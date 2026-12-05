"""Strictly read-only scanner, worktree proof inspector, and SQLite index store."""
from __future__ import annotations

import concurrent.futures
import glob
import json
import os
import sqlite3
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from disk_os.btrfs import detect_engine
from disk_os.policy import Policy
from disk_os.traits import FsHealth

SENSITIVE_IGNORED_SUFFIXES = (".sqlite", ".sqlite3", ".db", ".pem", ".key")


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
        """
    )
    cols = {row[1] for row in conn.execute("PRAGMA table_info(regions)")}
    if "truncated" not in cols:
        conn.execute("ALTER TABLE regions ADD COLUMN truncated INTEGER NOT NULL DEFAULT 0")
    return conn


def _bounded_tree_size(root: str, deadline: float) -> tuple[int, int, bool]:
    """Compute logical byte total and file count without crossing mountpoints."""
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
                        total += st.st_size
                        files += 1
        except OSError:
            continue
    return (total, files, truncated)


def discover_live_proc_paths() -> set[str]:
    """Read-only scan of /proc/*/cwd and open file descriptors."""
    live: set[str] = set()
    if not os.path.isdir("/proc"):
        return live
    for proc_dir in glob.glob("/proc/[0-9]*"):
        try:
            live.add(os.path.realpath(os.readlink(os.path.join(proc_dir, "cwd"))))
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
    if base == ".env" or base.startswith(".env."):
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
    wt_path: str, policy: Policy, live_paths: set[str], estimate_hib: bool = True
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

    tracked: set[str] = set()
    hib_bytes = 0
    if estimate_hib and not is_live:
        rc_ls, ls_out = _git_ro(wt_path, ["ls-files"])
        if rc_ls == 0:
            tracked = set(ls_out.splitlines())
            hib_bytes = estimate_hibernatable_bytes(
                wt_path, policy.hibernation_dirs, tracked, budget_s=0.35
            )

    base_level, base_reason = policy.classify(wt_path)
    if base_level == "L0" or os.path.basename(wt_path) in ("main", "live", "lander", "read-trunk"):
        level, blocker = ("L0", "protected-primary-branch")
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
    uri = f"file:{path}?mode=ro&immutable=1"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        try:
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
) -> dict[str, Any]:
    """Run a bounded read-only scan and persist a snapshot to index.sqlite."""
    db_path = db_path or default_state_db()
    health: FsHealth = detect_engine("/").fs_health("/")
    now = int(time.time())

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

    wt_reports: list[WorktreeReport] = []
    if scan_worktrees and policy.worktree_roots:
        live_paths = discover_live_proc_paths()
        wts = discover_worktrees(policy.worktree_roots)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            for rep in pool.map(lambda w: inspect_worktree(w, policy, live_paths, True), wts):
                if rep:
                    wt_reports.append(rep)

    db_reports: list[dict[str, Any]] = []
    for db_watch in policy.sqlite_watches:
        info = inspect_sqlite_db(db_watch)
        if info:
            db_reports.append(info)

    conn = init_db(db_path)
    try:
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
        "db_path": db_path,
        "health": health.to_dict(),
        "regions_indexed": len(regions_data),
        "worktrees_indexed": len(wt_reports),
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
