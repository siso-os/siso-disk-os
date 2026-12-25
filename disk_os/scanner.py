"""Strictly read-only scanner, worktree proof inspector, and SQLite index store."""
from __future__ import annotations

import bisect
import concurrent.futures
import contextlib
import glob
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any

from disk_os.btrfs import detect_engine
from disk_os.fs_ops import run_lock
from disk_os.holders import surveys
from disk_os.policy import Policy
from disk_os.sight import SpaceFell, survey
from disk_os.tracker import auto_resolve_cleared_fingerprints, open_or_bump_issue
from disk_os.traits import FsHealth

_REAL_ISDIR = os.path.isdir
_REAL_GLOB = glob.glob
_REAL_CHECK_OUTPUT = subprocess.check_output
_REAL_SUBPROCESS_RUN = subprocess.run


def _native_fn(name: str):
    if (
        os.environ.get("SISO_DISK_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_DISK_NO_NATIVE") == "1"
        or subprocess.run is not _REAL_SUBPROCESS_RUN
    ):
        return None
    try:
        from disk_os import native_fast
    except Exception:
        return None
    fn = getattr(native_fast, name, None)
    return fn if callable(fn) else None

SENSITIVE_IGNORED_SUFFIXES = (
    ".env",  # also prod.env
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
SENSITIVE_IGNORED_NAMES = frozenset({".envrc", ".dev.vars", ".npmrc", ".netrc", "id_rsa", "id_ed25519", "credentials.json"})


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
        CREATE TABLE IF NOT EXISTS usage (
            snapshot_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            path TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            files INTEGER NOT NULL,
            written INTEGER NOT NULL DEFAULT 0,
            read INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (snapshot_id, kind, path)
        ) WITHOUT ROWID;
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
    if "read" not in {row[1] for row in conn.execute("PRAGMA table_info(usage)")}:
        for name in ("written", "read"):
            conn.execute(f"ALTER TABLE usage ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0")
    cols = {row[1] for row in conn.execute("PRAGMA table_info(regions)")}
    if "truncated" not in cols:
        conn.execute("ALTER TABLE regions ADD COLUMN truncated INTEGER NOT NULL DEFAULT 0")
    conn.execute("CREATE INDEX IF NOT EXISTS regions_path_full ON regions(path, truncated, snapshot_id)")
    return conn


KEEP_HOURLY_S = 14 * 86400


def _thin(conn: sqlite3.Connection, now: int) -> None:
    """Keep every snapshot for two weeks, and the last of each day before that."""
    old = [row[0] for row in conn.execute(
        "SELECT id FROM snapshots WHERE ts < ? AND id NOT IN (SELECT max(id) FROM snapshots GROUP BY ts / 86400)",
        (now - KEEP_HOURLY_S,))]
    for table, key in (("usage", "snapshot_id"), ("regions", "snapshot_id"), ("worktrees", "snapshot_id"),
                       ("watched_dbs", "snapshot_id"), ("snapshots", "id")):
        conn.executemany(f"DELETE FROM {table} WHERE {key}=?", [(one,) for one in old])


TRUNC_LOWER_BOUND = 1  # walk hit its budget: the size is a lower bound
TRUNC_CARRIED = 2  # walk hit its budget: the last complete size (<= 7 days old) was carried forward
CARRY_FORWARD_MAX_AGE_S = 7 * 86400


def carry_forward_truncated(
    conn: sqlite3.Connection, regions_data: list[tuple[str, int, int, str, str, int]]
) -> tuple[list[tuple[str, int, int, str, str, int]], int]:
    """A walk that hit its budget is a lower bound (iss_8bc5204620: one folder showed 8.3 GiB of a real ~97).
    Carry forward the last complete size (at most 7 days old) when it is larger and mark the row
    truncated=2. Any non-zero truncated value keeps blame skipping it (INV-08); top prints >= or ~."""
    fixed: list[tuple[str, int, int, str, str, int]] = []
    carried = 0
    since = int(time.time()) - CARRY_FORWARD_MAX_AGE_S
    for path, size, count, level, reason, trunc in regions_data:
        if trunc:
            row = conn.execute(
                "SELECT r.bytes, r.file_count FROM regions r JOIN snapshots s ON s.id = r.snapshot_id "
                "WHERE r.path=? AND r.truncated=0 AND s.ts >= ? ORDER BY r.snapshot_id DESC LIMIT 1",
                (path, since),
            ).fetchone()
            if row and int(row[0]) > size:
                size, count = int(row[0]), max(count, int(row[1]))
                trunc = TRUNC_CARRIED
                carried += 1
        fixed.append((path, size, count, level, reason, trunc))
    return fixed, carried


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
    checked = 0
    while stack:
        if time.monotonic() > deadline:
            truncated = True
            break
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    checked += 1
                    if (checked & 63) == 0 and time.monotonic() > deadline:
                        truncated = True
                        break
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
        if truncated:
            break
    return (total, files, truncated)


_REAL_BOUNDED_TREE_SIZE = _bounded_tree_size


class ProbeError(RuntimeError):
    """Raised when a strict live-process probe fails and safety cannot be assumed."""


def _is_external_volume(path: str) -> bool:
    return path == "/Volumes" or path.startswith("/Volumes/")


def discover_live_proc_paths_checked() -> tuple[set[str], list[str]]:
    """Read-only scan returning `(paths, errors)` so callers never mistake probe failure for empty."""
    live: set[str] = set()
    errors: list[str] = []
    probe_patched = (
        os.path.isdir is not _REAL_ISDIR
        or glob.glob is not _REAL_GLOB
        or subprocess.check_output is not _REAL_CHECK_OUTPUT
    )
    if not probe_patched:
        native_live = _native_fn("native_live_procs")
        if native_live is not None:
            try:
                data = native_live(
                    include_fds=True,
                    include_argv=(sys.platform == "darwin"),
                    exclude_self_pid=os.getpid(),
                )
            except Exception:
                data = None
            if isinstance(data, dict) and data.get("ok"):
                raw_paths = data.get("paths")
                if isinstance(raw_paths, list):
                    paths = {p for p in raw_paths if isinstance(p, str) and p}
                    if paths:
                        if data.get("truncated"):
                            return paths, ["native_live_procs:truncated"]
                        return paths, []
    if os.path.isdir("/proc"):
        proc_dirs = glob.glob("/proc/[0-9]*")
        if not proc_dirs:
            errors.append("proc:empty")
            return live, errors
        for proc_dir in proc_dirs:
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
        return live, errors

    # macOS / BSD (P0-1): use lsof cwd+txt to see active shells/editors/dev servers sitting inside worktrees.
    home = os.path.expanduser("~")
    lsof = shutil.which("lsof") or "/usr/sbin/lsof"
    try:
        out = subprocess.check_output(
            [lsof, "-nP", "-a", "-u", str(os.getuid()), "-d", "cwd,txt", "-Fn"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
        )
        lsof_seen = False
        for line in out.splitlines():
            if line.startswith("n/"):
                lsof_seen = True
                p = line[1:].strip()
                if len(p) > 4 and not p.startswith(("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Frameworks/")):
                    live.add(p)
                    if not _is_external_volume(p) and os.path.exists(p):
                        try:
                            live.add(os.path.realpath(p))
                        except OSError:
                            pass
        if not lsof_seen:
            errors.append("lsof:empty")
    except (OSError, subprocess.SubprocessError) as exc:
        errors.append(f"lsof:{type(exc).__name__}:{exc}")

    # Supplement with running process command-line arguments, minus siso-disk's own call chain: the caller's
    # `siso-disk quarantine <abs path>` argv (and the shell that ran it) named the path and refused every
    # mutation by absolute path on macOS (iss_1e214ac3d2).
    try:
        out = subprocess.check_output(
            ["ps", "-axo", "pid=,ppid=,args="], text=True, stderr=subprocess.DEVNULL, timeout=5.0
        )
        if not out.strip():
            errors.append("ps:empty")
        else:
            live.update(_darwin_argv_paths(out, home))
    except (OSError, subprocess.SubprocessError) as exc:
        errors.append(f"ps:{type(exc).__name__}:{exc}")
    return live, errors


def discover_live_proc_paths(strict: bool = False) -> set[str]:
    """Read-only scan of live process paths (/proc/*/cwd+exe+root+fd on Linux; lsof+ps on macOS).

    When `strict=True`, raises `ProbeError` if a probe command fails, times out, or returns empty output.
    """
    live, errors = discover_live_proc_paths_checked()
    if errors:
        detail = "; ".join(errors)
        if strict:
            raise ProbeError(f"live process probe failed: {detail}")
        logging.getLogger(__name__).warning("discover_live_proc_paths incomplete: %s", detail)
    return live


def _self_chain_pids(ppid_of: dict[int, int], args_of: dict[int, str] | None = None,
                     start: int | None = None) -> set[int]:
    """This process plus the ancestors that are part of the siso-disk invocation itself (their argv names
    siso-disk, e.g. `sh -c "siso-disk quarantine /x"`). Other ancestors (`make -C /lane ...`) still count."""
    chain: set[int] = set()
    pid = os.getpid() if start is None else start
    seen: set[int] = set()
    first = True
    while pid > 1 and pid not in seen:
        seen.add(pid)
        if first or (args_of is not None and "siso-disk" in args_of.get(pid, "")):
            chain.add(pid)
        first = False
        pid = ppid_of.get(pid, 0)
    return chain


def _darwin_argv_paths(ps_out: str, home: str, self_pids: set[int] | None = None) -> set[str]:
    """Absolute home paths named in `ps -axo pid=,ppid=,args=` output, excluding our own call chain."""
    rows: list[tuple[int, int, str]] = []
    for line in ps_out.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            rows.append((int(parts[0]), int(parts[1]), parts[2]))
        except ValueError:
            continue
    if self_pids is None:
        self_pids = _self_chain_pids({pid: ppid for pid, ppid, _ in rows}, {pid: a for pid, _, a in rows})
    found: set[str] = set()
    for pid, _ppid, args in rows:
        if pid in self_pids:
            continue
        for m in _ABS_PATH_RE.finditer(args):
            p = m.group(1).rstrip("\"',;)>")
            if p.startswith(home + os.sep) or p.startswith("/Users/"):
                found.add(p)
                if not _is_external_volume(p) and os.path.exists(p):
                    try:
                        found.add(os.path.realpath(p))
                    except OSError:
                        pass
    return found


_ABS_PATH_RE = re.compile(r"(/[A-Za-z0-9._@+/%~-]+)")


def discover_service_referenced_paths(home_dir: str | None = None, strict: bool = False) -> set[str]:
    """Read-only scan of systemd units/drop-ins (Linux) and LaunchAgents/Daemons (macOS). `strict`: a file it may not
    read raises, because what it names is then unknown."""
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
        except OSError as exc:
            if strict and not isinstance(exc, FileNotFoundError):
                raise
            continue
        expanded = raw.replace("%h", home).replace("$HOME", home)
        for m in _ABS_PATH_RE.finditer(expanded):
            p = m.group(1).rstrip("\"',;)>")
            if len(p) > 4 and not p.startswith(("/usr/", "/bin/", "/sbin/", "/etc/", "/System/", "/Library/Frameworks/")):
                refs.add(p)
                if not _is_external_volume(p) and os.path.exists(p):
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
    worktree: str,
    allowlist: tuple[str, ...],
    tracked_files: set[str] | list[str] | tuple[str, ...],
    budget_s: float = 1.5,
) -> int:
    """Count bytes in allowlisted build dirs that hold zero tracked/secret/git files."""
    deadline = time.monotonic() + budget_s
    reclaimable = 0
    try:
        wt_dev = os.lstat(worktree).st_dev
    except OSError:
        return 0

    allowset = set(allowlist)
    tracked_sorted = sorted(tracked_files)
    for root, dirs, _files in os.walk(worktree, topdown=True, followlinks=False):
        if time.monotonic() > deadline:
            break
        dirs[:] = [d for d in dirs if d != ".git"]
        matched = [d for d in dirs if d in allowset]
        for d in matched:
            dirs.remove(d)
            cand = os.path.join(root, d)
            rel_prefix = os.path.relpath(cand, worktree).replace(os.sep, "/") + "/"
            # Refuse if any tracked file sits inside this directory (O(log N) bisect lookup).
            idx = bisect.bisect_left(tracked_sorted, rel_prefix)
            if idx < len(tracked_sorted) and tracked_sorted[idx].startswith(rel_prefix):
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
    existing = [r for r in roots if os.path.isdir(r)]
    if not existing:
        return []

    fallback_roots: list[str] = []
    native_roots: list[str] = []
    for root in existing:
        if os.path.exists(os.path.join(root, ".git")):
            fallback_roots.append(root)
        else:
            native_roots.append(root)

    if native_roots:
        native_git_scan = _native_fn("native_git_scan")
        used_native = False
        if native_git_scan is not None:
            try:
                data = native_git_scan(
                    native_roots,
                    max_depth=3,
                    skip_dirs=("node_modules", ".git", ".snapshots"),
                    include_bare=False,
                )
            except Exception:
                data = None
            if isinstance(data, dict) and isinstance(data.get("repos"), list) and (
                not data.get("truncated") or data["repos"]
            ):
                root_pairs = [(os.path.normpath(r), os.path.realpath(r)) for r in native_roots]
                root_norms = {orig for orig, _ in root_pairs} | {real for _, real in root_pairs}
                for repo in data["repos"]:
                    if not isinstance(repo, dict):
                        continue
                    if repo.get("is_bare") or repo.get("bare"):
                        continue
                    raw_path = repo.get("path")
                    if not isinstance(raw_path, str) or not raw_path:
                        continue
                    norm_p = os.path.normpath(raw_path)
                    if norm_p in root_norms:
                        continue
                    mapped = norm_p
                    for orig, real in root_pairs:
                        if orig != real and norm_p.startswith(real + os.sep):
                            mapped = os.path.join(orig, os.path.relpath(norm_p, real))
                            break
                    if mapped not in root_norms:
                        found.append(mapped)
                used_native = True
        if not used_native:
            fallback_roots.extend(native_roots)

    for root in fallback_roots:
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
    whole: bool = False,
    lines: tuple[int, ...] = (),
) -> dict[str, Any]:
    """Run a bounded read-only scan and persist a snapshot to index.sqlite.

    `fast=True` keeps hourly scans under ~5s / <80 MB RAM by scanning kernel health,
    SQLite DBs, and top-level regions with a tight budget while carrying forward
    worktree metadata from the previous snapshot. Full scans use `worktree_cache`
    keyed by (root, .git/index, HEAD) mtimes so unchanged lanes spawn zero git procs.

    `whole=True` measures the whole disk in one pass where the machine can (`disk_os.sight`), and the regions with it:
    no region is cut short, and each shared byte is counted once. Elsewhere it changes nothing.
    """
    db_path = db_path or default_state_db()
    health: FsHealth = detect_engine("/").fs_health("/")
    now = int(time.time())
    scan_start = time.monotonic()
    total_budget_s = 12.0 if fast else None
    global_deadline = (scan_start + total_budget_s) if total_budget_s is not None else None
    if fast:
        budget_per_region_s = min(budget_per_region_s, 0.45)
        scan_worktrees = False

    # Collect depth-1 regions under configured scan_roots + explicit cache/archive/scratch roots.
    region_targets: list[str] = []
    for root in policy.scan_roots:
        if not os.path.isdir(root):
            continue
        norm_root = os.path.normpath(root)
        if fast and ".code_sign_clone" in norm_root:
            region_targets.append(norm_root)
            continue
        try:
            children: list[str] = []
            too_many = False
            with os.scandir(root) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False):
                        children.append(entry.path)
                        if fast and len(children) > 64:
                            too_many = True
                            break
            if too_many:
                region_targets.append(norm_root)
            else:
                region_targets.extend(children)
        except OSError:
            continue
    for extra in policy.cache_paths + policy.scratch_roots + policy.archive_roots + policy.package_stores:
        if os.path.isdir(extra):
            region_targets.append(extra)
    region_targets = sorted(set(os.path.normpath(p) for p in region_targets))

    seen = survey(named=region_targets, lines=lines) if whole else None
    uncovered = [
        target for target in region_targets
        if not (seen and seen["whole"].get(os.path.realpath(target)))
    ]
    native_sizes: dict[str, tuple[int, int, bool]] = {}
    native_real_sizes: dict[str, tuple[int, int, bool]] = {}
    if uncovered and _bounded_tree_size is _REAL_BOUNDED_TREE_SIZE:
        native_reg = _native_fn("native_region_sizes")
        if native_reg is not None:
            per_region_ms = max(1, int(budget_per_region_s * 1000))
            native_total_ms = 10000 if fast else max(10000, min(60000, len(uncovered) * per_region_ms))
            try:
                res = native_reg(
                    uncovered,
                    budget_per_region_ms=per_region_ms,
                    total_budget_ms=native_total_ms,
                )
            except Exception:
                res = None
            if isinstance(res, dict) and isinstance(res.get("regions"), list):
                for item in res["regions"]:
                    if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                        continue
                    val = (
                        int(item.get("bytes", 0)),
                        int(item.get("files", 0)),
                        bool(item.get("truncated", False)),
                    )
                    norm_p = os.path.normpath(item["path"])
                    native_sizes[norm_p] = val
                    try:
                        native_real_sizes[os.path.realpath(norm_p)] = val
                    except OSError:
                        pass

    regions_data: list[tuple[str, int, int, str, str, int]] = []
    for target in region_targets:
        size = seen["whole"].get(os.path.realpath(target)) if seen else None
        if size:
            sz, cnt, trunc = int(size[0]), int(size[1]), False
        else:
            nat = native_sizes.get(target)
            if nat is None and native_real_sizes:
                with contextlib.suppress(OSError):
                    nat = native_real_sizes.get(os.path.realpath(target))
            if nat is not None:
                sz, cnt, trunc = nat
            elif global_deadline is not None and time.monotonic() >= global_deadline:
                sz, cnt, trunc = (0, 0, True)
            else:
                region_deadline = time.monotonic() + budget_per_region_s
                if global_deadline is not None:
                    region_deadline = min(region_deadline, global_deadline)
                sz, cnt, trunc = _bounded_tree_size(target, region_deadline)
        lvl, reason = policy.classify(target)
        regions_data.append((target, sz, cnt, lvl, reason, 1 if trunc else 0))

    conn = init_db(db_path)
    regions_data, carried_forward = carry_forward_truncated(conn, regions_data)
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
            if seen:
                conn.executemany("INSERT INTO usage VALUES (?, ?, ?, ?, ?, ?, ?)",
                                 [(snap_id, *row) for row in seen["rows"]])
            _thin(conn, now)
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
        "regions_truncated": sum(1 for r in regions_data if r[5]),
        "regions_carried_forward": carried_forward,
        "worktrees_indexed": len(wt_reports),
        "worktree_cache_hits": cache_hits,
        "worktree_cache_misses": cache_misses,
        "sqlite_dbs_indexed": len(db_reports),
        "whole_disk_rows": len(seen["rows"]) if seen else 0,
        "whole_disk_seconds": seen["seconds"] if seen else 0,
    }


SNAPSHOT_EVERY_S = 3600
SNAPSHOT_MISSING_S = 3 * 3600


def refresh_snapshot(policy: Policy, db_path: str, issues_path: str | None = None, lines: tuple[int, ...] = (),
                     every_s: float = SNAPSHOT_EVERY_S) -> dict[str, Any]:
    """Take a whole-disk snapshot when the newest is `every_s` old, an hour unless told otherwise. With none for three hours, open an issue that says why.
    A quick scan in between is no whole one. One process at a time: two at once slow each other down.

    `space_fell`: free space fell under one of `lines` meanwhile, so cleaning is more urgent than measuring."""
    def age() -> float:
        if not os.path.isfile(db_path):
            return float("inf")
        with contextlib.closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)) as conn:
            taken = surveys(conn)
        return time.time() - taken[-1][1] if taken else float("inf")

    out: dict[str, Any] = {"taken": False}
    try:
        with contextlib.ExitStack() as alone:
            try:
                alone.enter_context(run_lock(os.path.join(os.path.dirname(db_path), "survey.lock"), wait=False))
            except BlockingIOError as exc:
                raise OSError("another process is taking one now") from exc
            if age() < every_s:
                return out
            scan = run_scan(policy, db_path=db_path, fast=True, whole=True, lines=lines)
        out.update(taken=True, id=scan["snapshot_id"], seconds=scan["whole_disk_seconds"])
        auto_resolve_cleared_fingerprints(set(), ("index:",), issues_path)
        return out
    except (OSError, KeyError, ValueError, sqlite3.Error, subprocess.SubprocessError) as exc:
        out.update(error=f"{type(exc).__name__}: {exc}"[:300], space_fell=isinstance(exc, SpaceFell))
    try:
        hours = age() / 3600
    except sqlite3.Error:
        hours = float("inf")
    if hours * 3600 >= SNAPSHOT_MISSING_S:
        out["issue"] = open_or_bump_issue(
            title="No disk snapshot for over three hours, so growth cannot be explained",
            severity="HIGH", category="observability", fingerprint="index:no-snapshot", opened_by="autopilot",
            detail=(f"Newest is {hours:.1f} hours old. " if hours < float("inf") else "There is none. ") + out["error"],
            recommended_fix="Run `siso-disk scan --fast --whole` and read its error.", local_path=issues_path,
        ).get("id")
    return out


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
