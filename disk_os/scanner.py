"""Strictly read-only scanner, worktree proof inspector, and SQLite index store."""
from __future__ import annotations

import concurrent.futures
import glob
import json
import os
import re
import sqlite3
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from disk_os.btrfs import detect_engine
from disk_os.policy import Policy
from disk_os.traits import FsHealth

SENSITIVE_IGNORED_SUFFIXES = (
    ".sqlite",
    ".sqlite3",
    ".db",
    ".duckdb",
    ".pem",
    ".key",
    ".p12",
    ".jks",
    ".kdbx",
    ".tfstate",
)
SENSITIVE_IGNORED_NAMES = frozenset({".env", ".envrc", ".dev.vars", ".npmrc", ".netrc"})


def default_state_db() -> str:
    state_home = os.environ.get(
        "XDG_STATE_HOME", os.path.join(os.path.expanduser("~"), ".local", "state")
    )
    return os.path.join(state_home, "siso-disk", "index.sqlite")


def init_db(db_path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=5.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            engine TEXT NOT NULL,
            device_bytes INTEGER NOT NULL,
            allocated_bytes INTEGER NOT NULL,
            unallocated_bytes INTEGER NOT NULL,
            df_free_bytes INTEGER NOT NULL,
            data_used_bytes INTEGER NOT NULL,
            meta_phys_alloc_bytes INTEGER NOT NULL,
            meta_phys_used_bytes INTEGER NOT NULL,
            dynamic_reclaim INTEGER
        );
        CREATE TABLE IF NOT EXISTS regions (
            snapshot_id INTEGER NOT NULL,
            path TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            file_count INTEGER NOT NULL,
            level TEXT NOT NULL,
            reason TEXT NOT NULL,
            truncated INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (snapshot_id, path)
        );
        CREATE TABLE IF NOT EXISTS worktrees (
            snapshot_id INTEGER NOT NULL,
            path TEXT NOT NULL,
            branch TEXT NOT NULL,
            head_oid TEXT NOT NULL,
            dirty_count INTEGER NOT NULL,
            unpushed_count INTEGER NOT NULL,
            ignored_secret_count INTEGER NOT NULL,
            live_proc INTEGER NOT NULL,
            hibernatable_bytes INTEGER NOT NULL,
            level TEXT NOT NULL,
            blocker TEXT NOT NULL,
            PRIMARY KEY (snapshot_id, path)
        );
        CREATE TABLE IF NOT EXISTS watched_dbs (
            snapshot_id INTEGER NOT NULL,
            path TEXT NOT NULL,
            main_bytes INTEGER NOT NULL,
            wal_bytes INTEGER NOT NULL,
            freelist_bytes INTEGER NOT NULL,
            auto_vacuum INTEGER NOT NULL,
            PRIMARY KEY (snapshot_id, path)
        );
        CREATE TABLE IF NOT EXISTS worktree_cache (
            path TEXT PRIMARY KEY,
            root_mtime_ns INTEGER NOT NULL,
            git_index_mtime_ns INTEGER NOT NULL,
            git_head_mtime_ns INTEGER NOT NULL,
            branch TEXT NOT NULL,
            head_oid TEXT NOT NULL,
            dirty_count INTEGER NOT NULL,
            unpushed_count INTEGER NOT NULL,
            ignored_secret_count INTEGER NOT NULL,
            hibernatable_bytes INTEGER NOT NULL,
            level TEXT NOT NULL,
            blocker TEXT NOT NULL,
            updated_ts INTEGER NOT NULL
        );
        """
    )
    cols = {row[1] for row in conn.execute("PRAGMA table_info(regions)")}
    if "truncated" not in cols:
        conn.execute("ALTER TABLE regions ADD COLUMN truncated INTEGER NOT NULL DEFAULT 0")
    return conn


def _alloc_bytes(st: os.stat_result) -> int:
    """Bytes the file really holds on disk (sparse VM images report their cap in st_size)."""
    blocks = getattr(st, "st_blocks", None)
    return int(blocks) * 512 if blocks is not None else int(st.st_size)


def _bounded_tree_size(root: str, deadline: float) -> tuple[int, int, bool]:
    """Compute allocated byte total (du semantics) and file count without crossing mountpoints."""
    total = 0
    files = 0
    truncated = False
    try:
        root_dev = os.lstat(root).st_dev
    except OSError:
        return (0, 0, False)

    stack = [root]
    while stack:
        if time.monotonic() > deadline:
            truncated = True
            break
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if st.st_dev == root_dev:
                            stack.append(entry.path)
                    else:
                        total += _alloc_bytes(st)
                        files += 1
        except OSError:
            continue
    return (total, files, truncated)


def discover_live_proc_paths() -> set[str]:
    """Read-only scan of live process paths (/proc/*/cwd+exe+root+fd on Linux; lsof+ps on macOS)."""
    live: set[str] = set()
    if os.path.isdir("/proc"):
        for proc_dir in glob.glob("/proc/[0-9]*"):
            for link_name in ("cwd", "exe", "root"):
                try:
                    p = os.path.realpath(os.readlink(os.path.join(proc_dir, link_name)))
                    if p != "/":
                        live.add(p)
                except OSError:
                    pass
            fd_dir = os.path.join(proc_dir, "fd")
            try:
                for fd in os.listdir(fd_dir):
                    try:
                        live.add(os.path.realpath(os.readlink(os.path.join(fd_dir, fd))))
                    except OSError:
                        pass
            except OSError:
                pass
        return live

    # macOS / BSD (P0-1): use lsof cwd+txt to see active shells/editors/dev servers sitting inside worktrees.
    home = os.path.expanduser("~")
    try:
        out = subprocess.check_output(
            ["lsof", "-nP", "-a", "-u", str(os.getuid()), "-d", "cwd,txt", "-Fn"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
        )
        for line in out.splitlines():
            if line.startswith("n/"):
                p = line[1:].strip()
                if len(p) > 4 and not p.startswith(("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Frameworks/")):
                    live.add(p)
                    if os.path.exists(p):
                        try:
                            live.add(os.path.realpath(p))
                        except OSError:
                            pass
    except (OSError, subprocess.SubprocessError):
        pass

    # Supplement with running process command-line arguments.
    try:
        out = subprocess.check_output(
            ["ps", "-axo", "args="], text=True, stderr=subprocess.DEVNULL, timeout=5.0
        )
        for m in _ABS_PATH_RE.finditer(out):
            p = m.group(1).rstrip("\"',;)>")
            if p.startswith(home + os.sep) or p.startswith("/Users/"):
                live.add(p)
                if os.path.exists(p):
                    try:
                        live.add(os.path.realpath(p))
                    except OSError:
                        pass
    except (OSError, subprocess.SubprocessError):
        pass
    return live


_ABS_PATH_RE = re.compile(r"(/[A-Za-z0-9._@+/%~-]+)")


def discover_service_referenced_paths(home_dir: str | None = None) -> set[str]:
    """Read-only scan of systemd units/drop-ins (Linux) and LaunchAgents/Daemons (macOS)."""
    home = os.path.expanduser(home_dir or "~")
    refs: set[str] = set()
    candidates: list[str] = []
    candidates.extend(glob.glob(os.path.join(home, ".config", "systemd", "user", "*.service")))
    candidates.extend(glob.glob(os.path.join(home, ".config", "systemd", "user", "*.timer")))
    candidates.extend(glob.glob(os.path.join(home, ".config", "systemd", "user", "*.service.d", "*.conf")))
    candidates.extend(glob.glob(os.path.join(home, ".local", "share", "systemd", "user", "*.service")))
    candidates.extend(glob.glob(os.path.join(home, "Library", "LaunchAgents", "*.plist")))
    if home_dir is None:
        candidates.extend(glob.glob("/etc/systemd/system/*.service"))
        candidates.extend(glob.glob("/Library/LaunchDaemons/*.plist"))
    for unit_path in candidates:
        try:
            with open(unit_path, "r", encoding="utf-8", errors="ignore") as fh:
                raw = fh.read(262144)
        except OSError:
            continue
        expanded = raw.replace("%h", home).replace("$HOME", home)
        for m in _ABS_PATH_RE.finditer(expanded):
            p = m.group(1).rstrip("\"',;)>")
            if len(p) > 4 and not p.startswith(("/usr/", "/bin/", "/sbin/", "/etc/", "/System/", "/Library/Frameworks/")):
                refs.add(p)
                if os.path.exists(p):
                    try:
                        refs.add(os.path.realpath(p))
                    except OSError:
                        pass
    return refs


def _resolve_git_dir(wt_path: str) -> str | None:
    dot_git = os.path.join(wt_path, ".git")
    if os.path.isdir(dot_git):
        return dot_git
    if os.path.isfile(dot_git):
        try:
            with open(dot_git, "r", encoding="utf-8", errors="ignore") as fh:
                line = fh.readline().strip()
            if line.startswith("gitdir:"):
                gd = line.split(":", 1)[1].strip()
                if not os.path.isabs(gd):
                    gd = os.path.normpath(os.path.join(wt_path, gd))
                return gd
        except OSError:
            return None
    return None


def _git_mtime_sig(wt_path: str) -> tuple[int, int, int] | None:
    """Fast stat-only signature (root, git index, HEAD) for incremental worktree cache hits."""
    try:
        root_m = os.lstat(wt_path).st_mtime_ns
    except OSError:
        return None
    gd = _resolve_git_dir(wt_path)
    if not gd:
        return None
    try:
        idx_p = os.path.join(gd, "index")
        head_p = os.path.join(gd, "HEAD")
        idx_m = os.lstat(idx_p).st_mtime_ns if os.path.exists(idx_p) else 0
        head_m = os.lstat(head_p).st_mtime_ns if os.path.exists(head_p) else 0
        return (root_m, idx_m, head_m)
    except OSError:
        return None


def _has_allowlisted_build_dir(wt_path: str, allowlist: tuple[str, ...], max_depth: int = 2) -> bool:
    """Cheap shallow check so we never spawn `git ls-files` on already-hibernated worktrees."""
    allow = set(allowlist)
    stack = [(wt_path, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    name = entry.name
                    if name == ".git":
                        continue
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    if name in allow:
                        return True
                    if depth < max_depth:
                        stack.append((entry.path, depth + 1))
        except OSError:
            continue
    return False


def _git_ro(repo: str, args: list[str], timeout: float = 5.0) -> tuple[int, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", "-C", repo, "--no-optional-locks", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        return (proc.returncode, proc.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return (1, "")


def _is_sensitive_ignored(relpath: str) -> bool:
    base = os.path.basename(relpath.rstrip("/"))
    low = base.lower()
    if low.endswith((".example", ".sample", ".template", ".schema")):
        return False
    if low in SENSITIVE_IGNORED_NAMES or low.startswith(".env.") or low.startswith(".dev.vars."):
        return True
    return any(low.endswith(suf) for suf in SENSITIVE_IGNORED_SUFFIXES)


def estimate_hibernatable_bytes(
    worktree: str, allowlist: tuple[str, ...], tracked_files: set[str], budget_s: float = 1.5
) -> int:
    """Count bytes in allowlisted build dirs that hold zero tracked/secret/git files."""
    deadline = time.monotonic() + budget_s
    reclaimable = 0
    try:
        wt_dev = os.lstat(worktree).st_dev
    except OSError:
        return 0

    for root, dirs, _files in os.walk(worktree, topdown=True, followlinks=False):
        if time.monotonic() > deadline:
            break
        dirs[:] = [d for d in dirs if d != ".git"]
        matched = [d for d in dirs if d in allowlist]
        for d in matched:
            dirs.remove(d)
            cand = os.path.join(root, d)
            rel_prefix = os.path.relpath(cand, worktree).replace(os.sep, "/") + "/"
            # Refuse if any tracked file sits inside this directory.
            if any(tf.startswith(rel_prefix) for tf in tracked_files):
                continue
            try:
                if os.lstat(cand).st_dev != wt_dev:
                    continue
            except OSError:
                continue
            safe = True
            dir_bytes = 0
            for sr, sds, sfs in os.walk(cand, topdown=True, followlinks=False):
                if time.monotonic() > deadline:
                    safe = False
                    break
                if ".git" in sds or ".git" in sfs:
                    safe = False
                    break
                for fn in sfs:
                    if _is_sensitive_ignored(fn):
                        safe = False
                        break
                    try:
                        dir_bytes += os.lstat(os.path.join(sr, fn)).st_size
                    except OSError:
                        pass
                if not safe:
                    break
            if safe:
                reclaimable += dir_bytes
    return reclaimable


@dataclass(frozen=True)
class WorktreeReport:
    path: str
    branch: str
    head_oid: str
    dirty_count: int
    unpushed_count: int
    ignored_secret_count: int
    live_proc: bool
    hibernatable_bytes: int
    level: str
    blocker: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "branch": self.branch,
            "head_oid": self.head_oid,
            "dirty_count": self.dirty_count,
            "unpushed_count": self.unpushed_count,
            "ignored_secret_count": self.ignored_secret_count,
            "live_proc": self.live_proc,
            "hibernatable_bytes": self.hibernatable_bytes,
            "level": self.level,
            "blocker": self.blocker,
        }


def _count_sensitive_ignored(wt_path: str, max_depth: int = 4) -> int:
    """Fast descriptor walk for ignored secrets/DBs without descending into node_modules."""
    skip = {".git", "node_modules", ".next", ".turbo", "target", "__pycache__", ".venv"}
    count = 0
    stack = [(wt_path, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    name = entry.name
                    if entry.is_dir(follow_symlinks=False):
                        if name not in skip and depth < max_depth:
                            stack.append((entry.path, depth + 1))
                    elif _is_sensitive_ignored(name):
                        count += 1
        except OSError:
            continue
    return count


def inspect_worktree(
    wt_path: str,
    policy: Policy,
    live_paths: set[str],
    estimate_hib: bool = True,
    service_refs: set[str] | None = None,
) -> WorktreeReport | None:
    """Inspect a single git checkout strictly read-only."""
    rc, head = _git_ro(wt_path, ["rev-parse", "--short=12", "HEAD"])
    if rc != 0:
        return None
    head_oid = head.strip()
    _, br = _git_ro(wt_path, ["rev-parse", "--abbrev-ref", "HEAD"])
    branch = br.strip() or "DETACHED"

    # Use untracked/tracked status without expanding 80k ignored files inside node_modules.
    _, st_out = _git_ro(wt_path, ["status", "--porcelain=v1", "--ignored=no"])
    dirty = sum(1 for line in st_out.splitlines() if line)
    ignored_secrets = _count_sensitive_ignored(wt_path)

    _, unp_out = _git_ro(wt_path, ["rev-list", "--count", "HEAD", "--not", "--remotes"])
    try:
        unpushed = int(unp_out.strip())
    except ValueError:
        unpushed = 1

    real_wt = os.path.realpath(wt_path)
    is_live = any(lp == real_wt or lp.startswith(real_wt + os.sep) for lp in live_paths)
    is_service_ref = bool(
        service_refs
        and any(sp == real_wt or sp.startswith(real_wt + os.sep) for sp in service_refs)
    )

    hib_bytes = 0
    if estimate_hib and not is_live and not is_service_ref and _has_allowlisted_build_dir(
        wt_path, policy.hibernation_dirs, max_depth=2
    ):
        rc_ls, ls_out = _git_ro(wt_path, ["ls-files"])
        if rc_ls == 0:
            tracked = set(ls_out.splitlines())
            del ls_out
            hib_bytes = estimate_hibernatable_bytes(
                wt_path, policy.hibernation_dirs, tracked, budget_s=0.35
            )
            tracked.clear()

    base_level, base_reason = policy.classify(wt_path)
    if base_level == "L0" or os.path.basename(wt_path) in ("main", "live", "lander", "read-trunk"):
        level, blocker = ("L0", "protected-primary-branch")
    elif is_service_ref:
        level, blocker = ("L4", "referenced-by-installed-service")
    elif is_live:
        level, blocker = ("L4", "active-process-open-fd")
    elif ignored_secrets > 0:
        level, blocker = ("L4", f"ignored-secrets:{ignored_secrets}")
    elif dirty > 0:
        level, blocker = ("L4", f"dirty-files:{dirty}")
    elif unpushed > 0:
        level, blocker = ("L4", f"unpushed-commits:{unpushed}")
    else:
        level, blocker = ("L2", base_reason)

    return WorktreeReport(
        path=wt_path,
        branch=branch,
        head_oid=head_oid,
        dirty_count=dirty,
        unpushed_count=unpushed,
        ignored_secret_count=ignored_secrets,
        live_proc=is_live,
        hibernatable_bytes=hib_bytes,
        level=level,
        blocker=blocker,
    )


def discover_worktrees(roots: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        for cur, dirs, files in os.walk(root, topdown=True, followlinks=False):
            depth = cur[len(root) :].count(os.sep)
            if ".git" in files or ".git" in dirs:
                if cur != root:
                    found.append(cur)
                    dirs[:] = []
                    continue
            if depth >= 3:
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", ".snapshots")]
    return sorted(set(found))


def inspect_sqlite_db(path: str) -> dict[str, Any] | None:
    if not os.path.isfile(path):
        return None
    main_bytes = os.lstat(path).st_size
    wal_path = path + "-wal"
    wal_bytes = os.lstat(wal_path).st_size if os.path.isfile(wal_path) else 0
    freelist_bytes = 0
    auto_vacuum = -1
    uri = f"file:{path}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=0.5)
        try:
            conn.execute("PRAGMA query_only=ON")
            ps = conn.execute("PRAGMA page_size").fetchone()[0]
            fl = conn.execute("PRAGMA freelist_count").fetchone()[0]
            av = conn.execute("PRAGMA auto_vacuum").fetchone()[0]
            freelist_bytes = int(ps) * int(fl)
            auto_vacuum = int(av)
        finally:
            conn.close()
    except sqlite3.Error:
        pass
    return {
        "path": path,
        "main_bytes": main_bytes,
        "wal_bytes": wal_bytes,
        "freelist_bytes": freelist_bytes,
        "auto_vacuum": auto_vacuum,
    }


def run_scan(
    policy: Policy,
    db_path: str | None = None,
    budget_per_region_s: float = 2.0,
    scan_worktrees: bool = True,
    fast: bool = False,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Run a bounded read-only scan and persist a snapshot to index.sqlite.

    `fast=True` keeps hourly scans under ~5s / <80 MB RAM by scanning kernel health,
    SQLite DBs, and top-level regions with a tight budget while carrying forward
    worktree metadata from the previous snapshot. Full scans use `worktree_cache`
    keyed by (root, .git/index, HEAD) mtimes so unchanged lanes spawn zero git procs.
    """
    db_path = db_path or default_state_db()
    health: FsHealth = detect_engine("/").fs_health("/")
    now = int(time.time())
    if fast:
        budget_per_region_s = min(budget_per_region_s, 0.45)
        scan_worktrees = False

    # Collect depth-1 regions under configured scan_roots + explicit cache/archive/scratch roots.
    region_targets: list[str] = []
    for root in policy.scan_roots:
        if not os.path.isdir(root):
            continue
        try:
            with os.scandir(root) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False):
                        region_targets.append(entry.path)
        except OSError:
            continue
    for extra in policy.cache_paths + policy.scratch_roots + policy.archive_roots + policy.package_stores:
        if os.path.isdir(extra):
            region_targets.append(extra)
    region_targets = sorted(set(os.path.normpath(p) for p in region_targets))

    regions_data: list[tuple[str, int, int, str, str, int]] = []
    for target in region_targets:
        sz, cnt, trunc = _bounded_tree_size(target, time.monotonic() + budget_per_region_s)
        lvl, reason = policy.classify(target)
        regions_data.append((target, sz, cnt, lvl, reason, 1 if trunc else 0))

    conn = init_db(db_path)
    wt_reports: list[WorktreeReport] = []
    cache_hits = 0
    cache_misses = 0
    cache_updates: list[tuple[Any, ...]] = []
    try:
        if scan_worktrees and policy.worktree_roots:
            live_paths = discover_live_proc_paths()
            service_refs = discover_service_referenced_paths()
            wts = discover_worktrees(policy.worktree_roots)
            cached_map: dict[str, tuple[Any, ...]] = {}
            if use_cache:
                for row in conn.execute(
                    "SELECT path, root_mtime_ns, git_index_mtime_ns, git_head_mtime_ns, "
                    "branch, head_oid, dirty_count, unpushed_count, ignored_secret_count, "
                    "hibernatable_bytes, level, blocker FROM worktree_cache"
                ):
                    cached_map[row[0]] = row

            to_inspect: list[tuple[str, tuple[int, int, int] | None]] = []
            for wt in wts:
                real_wt = os.path.realpath(wt)
                is_live = any(lp == real_wt or lp.startswith(real_wt + os.sep) for lp in live_paths)
                is_svc = any(sp == real_wt or sp.startswith(real_wt + os.sep) for sp in service_refs)
                sig = _git_mtime_sig(wt)
                hit = cached_map.get(wt)
                if (
                    use_cache
                    and hit is not None
                    and sig is not None
                    and not is_live
                    and not is_svc
                    and (hit[1], hit[2], hit[3]) == sig
                ):
                    cache_hits += 1
                    wt_reports.append(
                        WorktreeReport(
                            path=wt,
                            branch=hit[4],
                            head_oid=hit[5],
                            dirty_count=int(hit[6]),
                            unpushed_count=int(hit[7]),
                            ignored_secret_count=int(hit[8]),
                            live_proc=False,
                            hibernatable_bytes=int(hit[9]),
                            level=hit[10],
                            blocker=hit[11],
                        )
                    )
                else:
                    cache_misses += 1
                    to_inspect.append((wt, sig))

            if to_inspect:
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    results = list(
                        pool.map(
                            lambda item: (
                                item[0],
                                item[1],
                                inspect_worktree(item[0], policy, live_paths, True, service_refs),
                            ),
                            to_inspect,
                        )
                    )
                for wt, sig, rep in results:
                    if rep:
                        wt_reports.append(rep)
                        # P2-2: Only cache non-L2 (blocked/protected) rows so stale cache can never falsely mark L4 as L2!
                        if (
                            sig is not None
                            and rep.level != "L2"
                            and not rep.live_proc
                            and rep.blocker != "referenced-by-installed-service"
                        ):
                            cache_updates.append(
                                (
                                    wt,
                                    sig[0],
                                    sig[1],
                                    sig[2],
                                    rep.branch,
                                    rep.head_oid,
                                    rep.dirty_count,
                                    rep.unpushed_count,
                                    rep.ignored_secret_count,
                                    rep.hibernatable_bytes,
                                    rep.level,
                                    rep.blocker,
                                    now,
                                )
                            )
        elif fast:
            prev_id = query_latest_snapshot_id(conn)
            if prev_id is not None:
                for r in conn.execute(
                    "SELECT path, branch, head_oid, dirty_count, unpushed_count, "
                    "ignored_secret_count, live_proc, hibernatable_bytes, level, blocker "
                    "FROM worktrees WHERE snapshot_id=?",
                    (prev_id,),
                ):
                    wt_reports.append(
                        WorktreeReport(
                            path=r[0],
                            branch=r[1],
                            head_oid=r[2],
                            dirty_count=int(r[3]),
                            unpushed_count=int(r[4]),
                            ignored_secret_count=int(r[5]),
                            live_proc=bool(r[6]),
                            hibernatable_bytes=int(r[7]),
                            level=r[8],
                            blocker=r[9],
                        )
                    )

        db_reports: list[dict[str, Any]] = []
        for db_watch in policy.sqlite_watches:
            info = inspect_sqlite_db(db_watch)
            if info:
                db_reports.append(info)

        with conn:
            cur = conn.execute(
                """
                INSERT INTO snapshots (
                    ts, engine, device_bytes, allocated_bytes, unallocated_bytes,
                    df_free_bytes, data_used_bytes, meta_phys_alloc_bytes,
                    meta_phys_used_bytes, dynamic_reclaim
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    health.engine,
                    health.device_bytes,
                    health.allocated_bytes,
                    health.unallocated_bytes,
                    health.df_free_bytes,
                    health.data_used_bytes,
                    health.meta_phys_alloc_bytes,
                    health.meta_phys_used_bytes,
                    health.dynamic_reclaim,
                ),
            )
            snap_id = cur.lastrowid
            conn.executemany(
                "INSERT INTO regions VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(snap_id, p, b, c, l, r, t) for (p, b, c, l, r, t) in regions_data],
            )
            conn.executemany(
                "INSERT INTO worktrees VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        snap_id,
                        w.path,
                        w.branch,
                        w.head_oid,
                        w.dirty_count,
                        w.unpushed_count,
                        w.ignored_secret_count,
                        1 if w.live_proc else 0,
                        w.hibernatable_bytes,
                        w.level,
                        w.blocker,
                    )
                    for w in wt_reports
                ],
            )
            if cache_updates:
                conn.executemany(
                    "INSERT OR REPLACE INTO worktree_cache VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    cache_updates,
                )
            conn.executemany(
                "INSERT INTO watched_dbs VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        snap_id,
                        d["path"],
                        d["main_bytes"],
                        d["wal_bytes"],
                        d["freelist_bytes"],
                        d["auto_vacuum"],
                    )
                    for d in db_reports
                ],
            )
    finally:
        conn.close()

    return {
        "snapshot_id": snap_id,
        "ts": now,
        "mode": "fast" if fast else "full",
        "db_path": db_path,
        "health": health.to_dict(),
        "regions_indexed": len(regions_data),
        "worktrees_indexed": len(wt_reports),
        "worktree_cache_hits": cache_hits,
        "worktree_cache_misses": cache_misses,
        "sqlite_dbs_indexed": len(db_reports),
    }


def query_latest_snapshot_id(conn: sqlite3.Connection) -> int | None:
    row = conn.execute("SELECT id FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
    return int(row[0]) if row else None


def parse_duration_seconds(spec: str) -> int:
    s = spec.strip().lower()
    if s.endswith("h"):
        return int(float(s[:-1]) * 3600)
    if s.endswith("d"):
        return int(float(s[:-1]) * 86400)
    if s.endswith("m"):
        return int(float(s[:-1]) * 60)
    if s.endswith("s"):
        return int(float(s[:-1]))
    return int(s)


def format_bytes(num: int) -> str:
    sign = "-" if num < 0 else ""
    val = float(abs(num))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{sign}{val:.2f} {unit}" if unit != "B" else f"{sign}{int(val)} B"
        val /= 1024.0
    return f"{sign}{val:.2f} TiB"


def dump_json_envelope(ok: bool, elapsed_ms: int, data: Any, hints: list[str] | None = None) -> str:
    return json.dumps(
        {
            "schema": "siso-disk.cli.v1",
            "ok": ok,
            "elapsed_ms": elapsed_ms,
            "data": data,
            "hints": hints or [],
        },
        indent=2,
        sort_keys=False,
    )
