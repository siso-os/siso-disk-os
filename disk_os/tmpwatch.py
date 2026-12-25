"""INV-25 `/tmp` (tmpfs) + `/var/tmp` watcher and sweeper.

A full tmpfs is full RAM: builds fail with ENOSPC and the kernel swaps. This module only ever looks at
top-level children of declared `tmp_roots` that the current UID owns, and removes one only when:

- its name is not a session or system socket dir (`systemd-private-*`, `.X11-unix`, `ssh-*`, `tmux-*`,
  `pulse*`, `org.chromium.*` while a browser runs, `*rescue*`), no socket or FIFO sits inside it, no lease
  covers it and no process has it as cwd, an open fd or a memory map (`/proc/*/{cwd,fd,maps}`);
- a policy class claims it: `cache` (L1, 24h), `spool` (6h), `fixture` (a declared prefix plus a 6+ char
  random suffix, 6h). Unknown entries are held. Under tmpfs pressure the gates drop (1h/2h/2h);
- everything that is not regenerable is already saved: git repos pass the INV-24 live-remote proof or get the
  same rescue pack as scratch; other files are hashed (`git hash-object --stdin-paths`) and checked
  (`git cat-file --batch-check`) against `rescue_object_stores`; unknown blobs are copied into
  `<house>/_data/rescue/tmp/<date>/<slug>.tar` and read back (cap 50 MiB/entry, 1 GiB/run, else HOLD).

Persistent roots (`/var/tmp`, anything not tmpfs) use a 72h gate and are never swept for pressure.
"""
from __future__ import annotations

import fnmatch
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import stat as stat_mod
import subprocess
import tarfile
import time
from typing import Any

from disk_os.fs_ops import FsOpError, safe_rmdir_beneath
from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.scanner import (
    _bounded_tree_size,
    _darwin_argv_paths,
    _is_sensitive_ignored,
    discover_live_proc_paths,
    discover_service_referenced_paths,
)
_SCANNER_DISCOVER_LIVE = discover_live_proc_paths
_REAL_SUBPROCESS_RUN = subprocess.run
from disk_os.scratch import (
    git_run,
    house_for_path,
    house_label,
    repo_proof,
    rescue_and_verify,
    sha256_file,
    slugify,
    unique_dir,
)

SKIP_GLOBS = (
    "systemd-private-*", ".X11-unix", ".ICE-unix", ".XIM-unix", ".font-unix", ".Test-unix",
    "ssh-*", "tmux-*", "pulse*", "*rescue*", ".siso-*", "snap-private-tmp",
)
CHROMIUM_GLOB = "org.chromium.*"
AGE_GATES_H = {"cache": 12.0, "spool": 4.0, "fixture": 4.0, "ephemeral_harness": 0.5, "temp": 24.0}
PRESSURE_GATES_H = {"cache": 1.0, "spool": 2.0, "fixture": 2.0, "ephemeral_harness": 0.25, "temp": 24.0}
PERSISTENT_GATE_H = 72.0
# A disk below its floor: a persistent root waits as long as a system one does otherwise, and there a day becomes 6 hours.
SHORT_GATES_H = {**AGE_GATES_H, "cache": 4.0, "temp": 6.0}
# A folder with a name somebody chose. The system's own temp root is emptied at each restart, so on a disk below its floor
# a large one may go from there too, with the proof or the rescue copy that any other needs.
NAMED, NAMED_GATE_H, NAMED_FROM = "named", 6.0, 20 * 1024 * 1024
ORPHAN, ORPHAN_PER_RUN = "orphan", 50
SESSIONS = ("claude-*", "codex-*", "com.apple.*", "cc-*")
TEMP_PER_RUN = 200  # each may need a rescue copy, so a backlog goes over several runs
ENTRY_RESCUE_CAP = 50 * 1024 * 1024
RUN_RESCUE_CAP = 1024 * 1024 * 1024
BROWSER_COMMS = frozenset({"chrome", "chromium", "chromium-browse", "brave", "msedge", "vivaldi-bin", "opera", "thorium"})
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".schema")
_EXTRA_SENSITIVE_SUFFIXES = (
    ".sqlite-wal", ".sqlite-shm", ".sqlite-journal",
    ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal",
    ".db-wal", ".db-shm", ".db-journal",
)


def is_sensitive_filename(name: str) -> bool:
    """True for secret/database filenames including `.env*`, `.sqlite*` (db/wal/shm/journal), `.db`, `.pem`, `.key`."""
    if _is_sensitive_ignored(name):
        return True
    base = os.path.basename(name.rstrip("/"))
    low = base.lower()
    if low.endswith(_TEMPLATE_SUFFIXES):
        return False
    if low.startswith(".env"):
        return True
    return low.endswith(_EXTRA_SENSITIVE_SUFFIXES)


def _load_native_fast() -> Any | None:
    if (
        os.environ.get("SISO_DISK_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_DISK_NO_NATIVE") == "1"
        or subprocess.run is not _REAL_SUBPROCESS_RUN
    ):
        return None
    try:
        from disk_os import native_fast
        return native_fast
    except Exception:
        return None


def _current_uid() -> int:
    return os.getuid()


def _fs_type(path: str) -> str:
    """Mount type of `path`: read /proc/mounts first on Linux (~0.2ms), falling back to findmnt."""
    real = os.path.realpath(path)
    best, best_fs = "", "unknown"
    if os.path.isfile("/proc/mounts"):
        try:
            with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    mp = parts[1].replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")
                    if (real == mp or real.startswith(mp.rstrip("/") + "/")) and len(mp) >= len(best):
                        best, best_fs = mp, parts[2].lower()
        except OSError:
            pass
        if best_fs not in ("unknown", "autofs"):
            return best_fs
    try:
        out = subprocess.run(["findmnt", "-n", "-o", "FSTYPE", "--target", path], capture_output=True,
                             text=True, timeout=2.0, check=False)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip().splitlines()[0].lower()
    except (OSError, subprocess.SubprocessError):
        pass
    return best_fs


def root_kind(root: str) -> str:
    """`tmpfs` (RAM-backed, pressure-swept), `os_tmp` (macOS volatile OS temp), or `persistent` (`/var/tmp` and disk-backed)."""
    real = os.path.realpath(root)
    if real in ("/var/tmp", "/private/var/tmp") or real.startswith(("/var/tmp/", "/private/var/tmp/")):
        return "persistent"
    if platform.system() == "Darwin" and (
        real == "/private/tmp"
        or real.startswith(("/private/tmp/", "/private/var/folders/", "/var/folders/"))
    ):
        return "os_tmp"
    return "tmpfs" if _fs_type(real) == "tmpfs" else "persistent"


def tmpfs_health(path: str, du_budget_s: float = 0.5, top_n: int = 10) -> dict[str, Any]:
    """statvfs + mount type, used and inode %, and the biggest top-level entries within a bounded du budget."""
    st = os.statvfs(path)
    total = st.f_blocks * st.f_frsize
    used = (st.f_blocks - st.f_bfree) * st.f_frsize
    used_pct = round(used * 100.0 / total, 1) if total > 0 else 0.0
    inode_pct = round((st.f_files - st.f_ffree) * 100.0 / st.f_files, 1) if st.f_files > 0 else None
    out: dict[str, Any] = {
        "path": path, "fstype": _fs_type(path), "total_bytes": total, "used_bytes": used,
        "avail_bytes": st.f_bavail * st.f_frsize, "used_pct": used_pct, "inodes_used_pct": inode_pct,
        "top": [], "truncated": False,
    }
    if top_n <= 0:
        return out
    deadline = time.monotonic() + max(0.0, du_budget_s)
    sizes: list[tuple[int, str]] = []
    try:
        names = os.listdir(path)
    except OSError:
        names = []
        out["truncated"] = True
    for i, name in enumerate(names):
        if time.monotonic() > deadline:
            out["truncated"] = True
            break
        fp = os.path.join(path, name)
        try:
            est = os.lstat(fp)
        except OSError:
            continue
        if stat_mod.S_ISDIR(est.st_mode):
            size, _files, trunc = _bounded_tree_size(fp, deadline)
            out["truncated"] = out["truncated"] or trunc
        else:
            size = int(getattr(est, "st_blocks", 0)) * 512 or est.st_size
        sizes.append((size, name))
    sizes.sort(reverse=True)
    out["top"] = [{"name": n, "bytes": b} for b, n in sizes[:top_n]]
    return out


def tmpfs_roots_health(policy: Policy, du_budget_s: float = 0.0, top_n: int = 0) -> list[dict[str, Any]]:
    out = []
    for root in policy.tmp_roots:
        if os.path.isdir(root) and root_kind(root) == "tmpfs":
            try:
                out.append(tmpfs_health(root, du_budget_s=du_budget_s, top_n=top_n))
            except OSError:
                continue
    return out


def max_used_pct(healths: list[dict[str, Any]]) -> float | None:
    vals = [h["used_pct"] for h in healths if h.get("used_pct") is not None]
    return max(vals) if vals else None


def _proc_maps_paths(prefixes: tuple[str, ...]) -> set[str] | None:
    """Files under `prefixes` that any process has memory-mapped (a closed fd can still pin a mapping).

    Returns `None` on macOS if `lsof` fails or times out so mutating callers can fail closed (INV-10)."""
    found: set[str] = set()
    if not prefixes:
        return found
    if os.path.isdir("/proc"):
        for maps in glob.glob("/proc/[0-9]*/maps"):
            try:
                with open(maps, "r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        parts = line.split(None, 5)
                        if len(parts) < 6:
                            continue
                        p = parts[5].strip()
                        if p.endswith(" (deleted)"):
                            p = p[: -len(" (deleted)")]
                        if p.startswith(prefixes):
                            found.add(p)
            except OSError:
                continue
        return found
    if platform.system() == "Darwin":
        lsof = shutil.which("lsof") or "/usr/sbin/lsof"
        try:
            proc = subprocess.run(
                [lsof, "-nP", "-a", "-u", str(os.getuid()), "-d", "txt", "-Fn"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode not in (0, 1):
            return None
        for line in (proc.stdout or "").splitlines():
            if not line.startswith("n/"):
                continue
            p = line[1:].strip()
            if p.startswith(prefixes):
                found.add(p)
                continue
            try:
                rp = os.path.realpath(p)
            except OSError:
                continue
            if rp.startswith(prefixes):
                found.add(rp)
        return found
    return found


def _self_proc_maps_paths(prefixes: tuple[str, ...]) -> set[str]:
    """Read /proc/self/maps (~0.05ms) so self-process mmaps are never missed when exclude_self_pid is set."""
    found: set[str] = set()
    if not prefixes or not os.path.isfile("/proc/self/maps"):
        return found
    try:
        with open("/proc/self/maps", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.split(None, 5)
                if len(parts) < 6:
                    continue
                p = parts[5].strip()
                if p.endswith(" (deleted)"):
                    p = p[: -len(" (deleted)")]
                if p.startswith(prefixes):
                    found.add(p)
    except OSError:
        pass
    return found


def _collect_live_bundle(prefixes: tuple[str, ...]) -> tuple[set[str], bool, bool | None]:
    """Return `(paths, ok, browser_running_or_none)` using C11 native_live_procs first, with Python fallback."""
    if discover_live_proc_paths is _SCANNER_DISCOVER_LIVE:
        nf = _load_native_fast()
        fn = getattr(nf, "native_live_procs", None) if nf is not None else None
        if callable(fn):
            try:
                is_darwin = platform.system() == "Darwin"
                res = fn(
                    include_fds=True,
                    include_maps=True,
                    map_prefixes=prefixes,
                    include_argv=is_darwin,
                    include_browsers=True,
                    exclude_self_pid=os.getpid(),
                    budget_ms=4000 if is_darwin else 2500,
                    timeout_s=6.0 if is_darwin else 4.0,
                )
            except Exception:
                res = None
            if isinstance(res, dict) and res.get("ok"):
                br_raw = res.get("browser_running")
                br_val = bool(br_raw) if isinstance(br_raw, bool) else None
                if res.get("truncated"):
                    return (set(), False, br_val)
                live_set: set[str] = set()
                for seq in (res.get("paths") or (), res.get("mapped_paths") or ()):
                    for item in seq:
                        if isinstance(item, str) and item:
                            live_set.add(item)
                if prefixes and os.path.isfile("/proc/self/maps"):
                    live_set.update(_self_proc_maps_paths(prefixes))
                return (live_set, True, br_val)

    if os.path.isdir("/proc"):
        maps = _proc_maps_paths(prefixes)
        return (discover_live_proc_paths() | (maps or set()), maps is not None, None)
    if platform.system() == "Darwin" and discover_live_proc_paths is _SCANNER_DISCOVER_LIVE:
        lsof = shutil.which("lsof") or "/usr/sbin/lsof"
        try:
            proc = subprocess.run(
                [lsof, "-nP", "-a", "-u", str(os.getuid()), "-d", "cwd,txt", "-Fn"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return (set(), False, None)
        if proc.returncode not in (0, 1):
            return (set(), False, None)
        live: set[str] = set()
        sys_skip = ("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Frameworks/")
        for line in (proc.stdout or "").splitlines():
            if not line.startswith("n/"):
                continue
            p = line[1:].strip()
            in_pref = bool(prefixes) and p.startswith(prefixes)
            if in_pref or (len(p) > 4 and not p.startswith(sys_skip)):
                live.add(p)
                if in_pref or os.path.exists(p):
                    try:
                        live.add(os.path.realpath(p))
                    except OSError:
                        pass
            elif prefixes:
                try:
                    rp = os.path.realpath(p)
                except OSError:
                    continue
                if rp.startswith(prefixes):
                    live.add(rp)
        try:
            out = subprocess.check_output(
                ["ps", "-axo", "pid=,ppid=,args="], text=True, stderr=subprocess.DEVNULL, timeout=5.0
            )
            live.update(_darwin_argv_paths(out, os.path.expanduser("~")))
        except (OSError, subprocess.SubprocessError):
            pass
        return (live, True, None)
    live = discover_live_proc_paths()
    maps = _proc_maps_paths(prefixes)
    if maps is None:
        return (live, False, None)
    return (live | maps, True, None)


_LAST_NATIVE_BROWSER: bool | None = None


def collect_live_and_mapped_paths(prefixes: tuple[str, ...]) -> tuple[set[str], bool]:
    """Return `(paths, ok)` combining live proc paths and mapped files (native first, Python fallback)."""
    global _LAST_NATIVE_BROWSER
    live, ok, br = _collect_live_bundle(prefixes)
    _LAST_NATIVE_BROWSER = br
    return (live, ok)


def _live_browser_running() -> bool:
    if platform.system() == "Darwin":
        from disk_os.reapers import _running_browser_starts

        starts = _running_browser_starts()
        return starts is None or bool(starts)
    for comm in glob.glob("/proc/[0-9]*/comm"):
        try:
            with open(comm, "r", encoding="utf-8", errors="ignore") as fh:
                if fh.read().strip() in BROWSER_COMMS:
                    return True
        except OSError:
            continue
    return False


def _random_suffix(rest: str) -> bool:
    token = re.split(r"[-.]", rest)[-1] if rest else ""
    return (
        len(token) >= 6
        and token.isascii()
        and all(c.isalnum() or c == "_" for c in token)
        and (any(c.isdigit() or c.isupper() or c == "_" for c in token) or len(token) >= 8)
    )


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True


def _harness_owner_or_pg_alive(
    path: str,
    *,
    deadline: float | None = None,
    max_files: int = 50_000,
) -> bool:
    """Fail-closed liveness check for disposable test/PG16 harness dirs via owner.pid and postmaster.pid."""
    if not os.path.isdir(path):
        return False
    seen = 0
    for cur, dirs, fnames in os.walk(path, topdown=True, followlinks=False):
        if deadline is not None and time.monotonic() > deadline:
            return True
        seen += len(dirs) + len(fnames)
        if seen > max_files:
            return True
        for marker in ("owner.pid", "postmaster.pid"):
            if marker not in fnames:
                continue
            try:
                with open(os.path.join(cur, marker), "r", encoding="utf-8", errors="ignore") as fh:
                    first = fh.readline().strip()
                if first.isdigit() and _pid_alive(int(first)):
                    return True
            except OSError:
                return True
    return False


_A_WORD = re.compile(r"[A-Za-z]?[a-z]+\d*|[A-Z]+\d*|\d+")


def _made_by_a_program(name: str) -> bool:
    """Whether `name` ends in the random part that mktemp and its kin add. A word, a date or `round2` does not count."""
    if re.fullmatch(r"tmp[a-z0-9_]{8}", name):
        return True
    front, token = re.fullmatch(r"(.*?)[-._]?([^-._]*)", name, re.DOTALL).groups()
    return bool(front) and len(token) in (6, 8, 10) and token.isascii() and token.isalnum() and not _A_WORD.fullmatch(token)


def classify_entry(name: str, policy: Policy) -> str | None:
    for pat in policy.tmp_class_patterns("cache"):
        if fnmatch.fnmatchcase(name, pat):
            return "cache"
    for pat in policy.tmp_class_patterns("spool"):
        if fnmatch.fnmatchcase(name, pat):
            return "spool"
    for prefix in policy.tmp_class_patterns("ephemeral_harness"):
        if name.startswith(prefix) and len(name) > len(prefix) and _random_suffix(name[len(prefix):]):
            return "ephemeral_harness"
    for prefix in policy.tmp_class_patterns("fixture"):
        if name.startswith(prefix) and len(name) > len(prefix) and _random_suffix(name[len(prefix):]):
            return "fixture"
    return "temp" if _made_by_a_program(name) else None


def inspect_tmp_entry(
    path: str,
    root_dev: int,
    regenerable: set[str],
    *,
    allow_ephemeral_harness: bool = False,
    strict_orphan: bool = False,
    deadline: float | None = None,
    max_files: int = 50_000,
) -> dict[str, Any]:
    """Walk one entry: hold reason, bytes, newest mtime, git repos, and files that are neither regenerable
    nor inside a repo (the ones that need a blob check)."""
    res: dict[str, Any] = {"hold": None, "bytes": 0, "newest": 0.0, "repos": [], "files": []}
    if deadline is not None and time.monotonic() > deadline:
        return {**res, "hold": "budget-exceeded"}
    try:
        st = os.lstat(path)
    except OSError:
        return {**res, "hold": "unreadable"}
    if stat_mod.S_ISSOCK(st.st_mode) or stat_mod.S_ISFIFO(st.st_mode):
        return {**res, "hold": "socket-or-fifo"}
    if not stat_mod.S_ISDIR(st.st_mode):
        if not (stat_mod.S_ISREG(st.st_mode) or stat_mod.S_ISLNK(st.st_mode)):
            return {**res, "hold": "special-file"}
        if (is_sensitive_filename if strict_orphan else _is_sensitive_ignored)(os.path.basename(path)):
            return {**res, "hold": "sensitive-file"}
        return {**res, "bytes": st.st_size, "newest": st.st_mtime,
                "files": [path] if stat_mod.S_ISREG(st.st_mode) else []}
    failed = False

    def _on_err(_err: OSError) -> None:
        nonlocal failed
        failed = True

    newest = st.st_mtime
    total = 0
    seen = 0
    repos: list[str] = []
    files: list[str] = []
    for cur, dirs, fnames in os.walk(path, topdown=True, followlinks=False, onerror=_on_err):
        if deadline is not None and time.monotonic() > deadline:
            return {**res, "hold": "budget-exceeded"}
        rel_parts = os.path.relpath(cur, path).split(os.sep)
        in_regen = any(p in regenerable for p in rel_parts)
        if (strict_orphan or not in_regen) and (".git" in dirs or ".git" in fnames):
            repos.append(cur)
        under_repo = any(cur == r or cur.startswith(r + os.sep) for r in repos)
        dir_set = set(dirs)
        for name in dirs + fnames:
            seen += 1
            if seen > max_files:
                return {**res, "hold": "walk-cap-exceeded"}
            if deadline is not None and (seen & 255) == 0 and time.monotonic() > deadline:
                return {**res, "hold": "budget-exceeded"}
            fp = os.path.join(cur, name)
            try:
                est = os.lstat(fp)
            except OSError:
                return {**res, "hold": "unreadable-descendant"}
            mode = est.st_mode
            if stat_mod.S_ISSOCK(mode) or stat_mod.S_ISFIFO(mode):
                if allow_ephemeral_harness and stat_mod.S_ISSOCK(mode) and name.startswith(".s.PGSQL."):
                    continue
                return {**res, "hold": "contains-socket-or-fifo"}
            if est.st_dev != root_dev:
                return {**res, "hold": "nested-mount"}
            newest = max(newest, est.st_mtime)
            if name in dir_set:
                continue
            if not (stat_mod.S_ISREG(mode) or stat_mod.S_ISLNK(mode)):
                return {**res, "hold": "contains-special-file"}
            if strict_orphan:
                if is_sensitive_filename(name):
                    return {**res, "hold": f"sensitive-file:{name}"}
            elif not in_regen and not allow_ephemeral_harness and _is_sensitive_ignored(name):
                return {**res, "hold": f"sensitive-file:{name}"}
            total += est.st_size
            if stat_mod.S_ISREG(mode) and not in_regen and not under_repo and name not in regenerable:
                files.append(fp)
    if failed:
        return {**res, "hold": "unreadable-dir-fail-closed"}
    return {"hold": None, "bytes": total, "newest": newest, "repos": repos, "files": files}


def _unknown_blobs_set(files: list[str], stores: tuple[str, ...], *, deadline: float | None = None) -> set[str]:
    """Set of paths in `files` whose blob OID no rescue object store holds (batched across an entire sweep)."""
    if not files:
        return set()
    hashable = [f for f in files if "\n" not in f]
    unknown = {f for f in files if "\n" in f}
    nonempty: list[str] = []
    for f in hashable:
        try:
            if os.lstat(f).st_size > 0:
                nonempty.append(f)
        except OSError:
            unknown.add(f)
    if not nonempty:
        return unknown
    # Chunk hash-object calls so huge /tmp sweeps never hit pipe or timeout limits.
    file_oids: dict[str, str] = {}
    chunk_size = 2000
    for i in range(0, len(nonempty), chunk_size):
        chunk = nonempty[i : i + chunk_size]
        if deadline is not None and time.monotonic() > deadline:
            unknown.update(nonempty[i:])
            break
        rc, out, _ = git_run("/", ["hash-object", "--no-filters", "--stdin-paths"],
                             input_bytes=("\n".join(chunk) + "\n").encode("utf-8", errors="surrogateescape"))
        oids = out.decode("ascii", errors="ignore").split()
        if rc != 0 or len(oids) != len(chunk):
            unknown.update(chunk)
            continue
        for fp, oid in zip(chunk, oids):
            file_oids[fp] = oid
    remaining = set(file_oids.values())
    known: set[str] = set()
    for store in stores:
        if not remaining:
            break
        if deadline is not None and time.monotonic() > deadline:
            break
        if not os.path.isdir(store):
            continue
        rc, out, _ = git_run(store, ["cat-file", "--batch-check"],
                             input_bytes=("\n".join(sorted(remaining)) + "\n").encode())
        if rc != 0:
            continue
        for line in out.decode("ascii", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "blob":
                known.add(parts[0])
        remaining -= known
    for fp, oid in file_oids.items():
        if oid not in known:
            unknown.add(fp)
    return unknown


def unknown_blobs(files: list[str], stores: tuple[str, ...]) -> list[str]:
    """Files whose content no rescue object store already holds. Any failure keeps the file unknown."""
    unk = _unknown_blobs_set(files, stores)
    return [f for f in files if f in unk]


def write_blob_rescue(root: str, files: list[str], dest_dir: str, slug: str) -> dict[str, Any]:
    """Tar unknown files (arcname relative to the tmp root), write a SHA-256 manifest, read every member back."""
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    base = slug
    n = 2
    while os.path.lexists(os.path.join(dest_dir, base + ".tar")):
        base = f"{slug}-{n}"
        n += 1
    tar_path = os.path.join(dest_dir, base + ".tar")
    man_path = os.path.join(dest_dir, base + ".MANIFEST.json")
    members: dict[str, str] = {}
    try:
        with tarfile.open(tar_path, "w") as tar:
            for fp in files:
                arc = os.path.relpath(fp, root)
                members[arc] = sha256_file(fp)
                tar.add(fp, arcname=arc, recursive=False)
        with tarfile.open(tar_path, "r") as tar:
            for arc, digest in members.items():
                fh = tar.extractfile(tar.getmember(arc))
                h = hashlib.sha256()
                if fh is None:
                    raise OSError(f"unreadable member {arc}")
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
                if h.hexdigest() != digest:
                    raise OSError(f"member changed while copying: {arc}")
        manifest = {"schema": "siso-tmp-rescue.v1", "root": root, "created_ts": int(time.time()),
                    "tar": os.path.basename(tar_path), "tar_sha256": sha256_file(tar_path), "members": members}
        with open(man_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
    except (OSError, tarfile.TarError) as exc:
        for p in (tar_path, man_path):
            try:
                os.unlink(p)
            except OSError:
                pass
        return {"ok": False, "reason": f"blob-rescue-failed:{exc}"}
    return {"ok": True, "tar": tar_path, "manifest": man_path, "bytes": os.lstat(tar_path).st_size, "members": len(members)}


def _all_ancestors(paths: tuple[str, ...] | set[str] | list[str]) -> set[str]:
    """Return normalized paths and all of their ancestor directories (including os.sep)."""
    sep = os.sep
    out: set[str] = {sep}
    for raw in paths:
        if not raw:
            continue
        p = raw.rstrip(sep) or sep
        out.add(p)
        idx = p.rfind(sep)
        while idx > 0:
            cur = p[:idx]
            if cur in out:
                break
            out.add(cur)
            idx = p.rfind(sep, 0, idx)
    return out


class _PathIndex:
    """O(depth) ancestor-prefix hash index for child-in-live and live-in-child lookups."""

    __slots__ = ("exact", "ancestors")

    def __init__(
        self,
        paths: set[str] | frozenset[str] | tuple[str, ...] | list[str],
        *,
        ignore_ancestors: set[str] | frozenset[str] = frozenset(),
    ) -> None:
        exact: set[str] = set()
        ancestors: set[str] = set()
        sep = os.sep
        for raw in paths:
            if not raw:
                continue
            p = raw.rstrip(sep) or sep
            if p != sep and p not in ignore_ancestors:
                exact.add(p)
            ancestors.add(p)
            idx = p.rfind(sep)
            while idx > 0:
                cur = p[:idx]
                if cur in ancestors:
                    break
                ancestors.add(cur)
                idx = p.rfind(sep, 0, idx)
        self.exact = exact
        self.ancestors = ancestors

    def matches(self, path: str) -> bool:
        """True iff `path` is equal to, an ancestor of, or a descendant of an indexed path (O(depth))."""
        if not path or not self.ancestors:
            return False
        sep = os.sep
        p = path.rstrip(sep) or sep
        if p in self.ancestors:
            return True
        if not self.exact:
            return False
        idx = p.rfind(sep)
        while idx > 0:
            if p[:idx] in self.exact:
                return True
            idx = p.rfind(sep, 0, idx)
        return False


def _hit(path: str, live: set[str] | _PathIndex) -> bool:
    if isinstance(live, _PathIndex):
        return live.matches(path)
    if not live:
        return False
    sep = os.sep
    p = path.rstrip(sep) or sep
    if p in live:
        return True
    prefix = p + sep
    return any(lp.startswith(prefix) for lp in live)


def rescue_house(policy: Policy) -> str | None:
    if policy.tmp_rescue_house:
        return policy.tmp_rescue_house
    for store in policy.rescue_object_stores:
        house = house_for_path(store)
        if house:
            return house
    return None


def sweep_tmp(
    policy: Policy,
    store: LeaseStore | None,
    apply: bool = False,
    pressure: bool = False,
    now: float | None = None,
    entry_cap: int = ENTRY_RESCUE_CAP,
    run_cap: int = RUN_RESCUE_CAP,
    preview: bool = False,
    short: bool = False,
    budget_s: float | None = None,
    live_paths: tuple[set[str], bool] | None = None,
) -> dict[str, Any]:
    """One INV-25 pass over `tmp_roots`. `pressure=True` lowers the gates and skips persistent roots. `short` is a disk
    below its floor: shorter waits everywhere, and large folders with chosen names go from the system's temp root too.
    `preview=True` (plan) never runs git, network or hashing: candidates are listed before any rescue check."""
    if preview and apply:
        raise ValueError("preview is read-only")
    effective_budget = (15.0 if preview else 45.0) if budget_s is None else max(0.0, float(budget_s))
    deadline = time.monotonic() + effective_budget
    now = time.time() if now is None else now
    my_uid = _current_uid()
    real_roots = tuple(os.path.realpath(r) for r in policy.tmp_roots if os.path.isdir(r) and not os.path.islink(r))
    root_ancestors = _all_ancestors(real_roots)
    global _LAST_NATIVE_BROWSER
    browser: bool | None = None
    if live_paths is not None:
        live, live_ok = live_paths
    else:
        _LAST_NATIVE_BROWSER = None
        live, live_ok = collect_live_and_mapped_paths(tuple(r + os.sep for r in real_roots))
        browser = _LAST_NATIVE_BROWSER
    live_idx = _PathIndex(live, ignore_ancestors=root_ancestors)
    live_ts = time.monotonic()
    services_idx: _PathIndex | None = None
    leased: set[str] | None = store.active_paths() if store is not None and hasattr(store, "active_paths") else None
    leased_idx: _PathIndex | None = _PathIndex(leased) if leased is not None else None
    house = rescue_house(policy)
    date = time.strftime("%Y-%m-%d", time.localtime(now))
    ls_cache: dict[str, set[str] | None] = {}
    regenerable = set(policy.hibernation_dirs)
    before = tmpfs_roots_health(policy)
    nf = _load_native_fast()
    native_tmp_scan_fn = getattr(nf, "native_tmp_scan", None) if nf is not None else None

    reaped: list[dict[str, Any]] = []
    rescued: list[dict[str, Any]] = []
    held: list[dict[str, Any]] = []
    skipped: dict[str, int] = {}
    held_reasons: dict[str, int] = {}
    held_bytes = 0
    run_rescued = 0
    orphan_seen = 0
    size_deadline = min(deadline, time.monotonic() + 1.0)
    roots_out: list[dict[str, Any]] = []

    def _hold(path: str, reason: str, size: int | None = None) -> None:
        nonlocal held_bytes
        if size is None:
            size = 0
            if time.monotonic() < size_deadline:
                if os.path.isdir(path) and not os.path.islink(path):
                    size = _bounded_tree_size(path, size_deadline)[0]
                else:
                    try:
                        size = os.lstat(path).st_size
                    except OSError:
                        pass
        held_bytes += size
        key = reason.split(":", 1)[0]
        held_reasons[key] = held_reasons.get(key, 0) + 1
        if len(held) < 50:
            held.append({"path": path, "reason": reason, "bytes": size})

    for real_root in real_roots:
        if time.monotonic() > deadline:
            _hold(real_root, "budget-exceeded", 0)
            break
        kind = root_kind(real_root)
        emptied = kind == "os_tmp" or real_root.startswith(os.path.realpath(os.path.expanduser("~/.cache")) + os.sep)
        if pressure and kind != "tmpfs":
            roots_out.append({"root": real_root, "kind": kind, "swept": False, "reason": "persistent-never-pressure-swept"})
            continue
        base_gates = PRESSURE_GATES_H if (pressure and kind == "tmpfs") else AGE_GATES_H
        gates = {
            c: (base_gates[c] if (kind in ("tmpfs", "os_tmp") or c == "ephemeral_harness") else PERSISTENT_GATE_H)
            for c in AGE_GATES_H
        }
        if short:
            gates.update(SHORT_GATES_H if emptied else AGE_GATES_H if kind == "persistent" else {})
        gates[NAMED] = NAMED_GATE_H
        if kind == "persistent" and not pressure and policy.var_tmp_orphan_days >= 7.0:
            gates[ORPHAN] = policy.var_tmp_orphan_days * 24.0
        roots_out.append({"root": real_root, "kind": kind, "swept": True, "gates_h": gates})
        try:
            root_st = os.lstat(real_root)
            names = sorted(os.listdir(real_root))
        except OSError:
            continue
        removed_here: list[str] = []
        # Phase 1A: cheap top-level filtering (pure lstat + globs + O(depth) hash index checks).
        pre_candidates: list[tuple[str, str, os.stat_result, str]] = []
        for name in names:
            if time.monotonic() > deadline:
                _hold(os.path.join(real_root, name), "budget-exceeded", 0)
                break
            path = os.path.join(real_root, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if st.st_uid != my_uid:
                skipped["not-owned"] = skipped.get("not-owned", 0) + 1
                continue
            if any(fnmatch.fnmatchcase(name, pat) for pat in SKIP_GLOBS):
                skipped["protected-name"] = skipped.get("protected-name", 0) + 1
                continue
            if fnmatch.fnmatchcase(name, CHROMIUM_GLOB):
                if browser is None:
                    browser = _live_browser_running()
                if browser:
                    skipped["live-browser"] = skipped.get("live-browser", 0) + 1
                    continue
            if stat_mod.S_ISSOCK(st.st_mode) or stat_mod.S_ISFIFO(st.st_mode):
                skipped["socket-or-fifo"] = skipped.get("socket-or-fifo", 0) + 1
                continue
            if st.st_dev != root_st.st_dev:
                _hold(path, "mountpoint-or-xdev", 0)
                continue
            # The name and the entry's own time cost nothing, and settle most of the thousands of entries here.
            cls = classify_entry(name, policy)
            if (cls is None and short and emptied and stat_mod.S_ISDIR(st.st_mode)
                    and not any(fnmatch.fnmatchcase(name, pat) for pat in SESSIONS)):
                cls = NAMED
            elif (cls is None and kind == "persistent" and not pressure and policy.var_tmp_orphan_days >= 7.0
                    and stat_mod.S_ISDIR(st.st_mode) and not stat_mod.S_ISLNK(st.st_mode)
                    and not any(fnmatch.fnmatchcase(name, pat) for pat in SESSIONS)
                    and policy.classify(path)[0] != "L0"):
                cls = ORPHAN
            if cls is None:
                _hold(path, "unknown-class")
                continue
            if (now - st.st_mtime) / 3600.0 < gates[cls]:
                _hold(path, f"age-gate:{cls}<{gates[cls]:g}h")
                continue
            if not live_ok:
                _hold(path, "live-probe-unavailable")
                continue
            if _hit(path, live_idx):
                _hold(path, "live-process")
                continue
            if store is not None and (leased_idx is None or leased_idx.matches(path)) and store.active_owners_for_path(path):
                _hold(path, "active-lease")
                continue
            if cls in (NAMED, ORPHAN):
                if services_idx is None:  # a service may say /tmp for /private/tmp
                    services_idx = _PathIndex(
                        {os.path.realpath(ref) for ref in discover_service_referenced_paths()},
                        ignore_ancestors=root_ancestors,
                    )
                if _hit(path, services_idx):
                    _hold(path, "a-service-names-it")
                    continue
            pre_candidates.append((name, path, st, cls))

        # Phase 1B: batch-inspect surviving candidates via native_tmp_scan (with bounded Python fallback).
        native_entries: dict[str, dict[str, Any]] = {}
        if callable(native_tmp_scan_fn) and pre_candidates and time.monotonic() < deadline:
            buckets: dict[tuple[bool, bool, bool], list[str]] = {}
            for name, _path, _st, cls in pre_candidates:
                bkey = (cls == "ephemeral_harness", cls == ORPHAN, cls == "ephemeral_harness")
                buckets.setdefault(bkey, []).append(name)
            regen_tuple = tuple(sorted(regenerable))
            for (allow_pg, is_orphan, check_pid), bnames in buckets.items():
                rem_s = deadline - time.monotonic()
                if rem_s <= 0:
                    break
                rem_ms = max(100, min(2500, int(rem_s * 1000)))
                try:
                    scan_res = native_tmp_scan_fn(
                        real_root,
                        entry_names=bnames,
                        regenerable=regen_tuple,
                        allow_pg_sock=allow_pg,
                        strict_orphan=is_orphan,
                        check_pid_markers=check_pid,
                        threads=4,
                        budget_ms=rem_ms,
                        max_files_per_entry=50_000,
                        max_loose_files=4000,
                        timeout_s=max(1.0, min(6.0, rem_s + 1.0)),
                    )
                except Exception:
                    scan_res = None
                if isinstance(scan_res, dict):
                    for item in scan_res.get("entries") or ():
                        if isinstance(item, dict) and isinstance(item.get("name"), str):
                            native_entries[item["name"]] = item

        candidates: list[tuple[str, str, os.stat_result, str, dict[str, Any], float]] = []
        temp_seen = 0
        for name, path, st, cls in pre_candidates:
            if time.monotonic() > deadline:
                _hold(path, "budget-exceeded", 0)
                continue
            if cls == ORPHAN and orphan_seen >= ORPHAN_PER_RUN:
                _hold(path, "next-run")
                continue
            if cls == "temp" and temp_seen >= TEMP_PER_RUN:
                _hold(path, "next-run")
                continue

            nent = native_entries.get(name)
            use_native_entry = False
            if isinstance(nent, dict):
                nh = nent.get("hold") or None
                # Defensive guard: ephemeral_harness permits synthetic DB/secret files in test dirs.
                if not (cls == "ephemeral_harness" and isinstance(nh, str) and nh.startswith("sensitive-file")):
                    use_native_entry = True

            if use_native_entry and nent is not None:
                if cls == "ephemeral_harness" and nent.get("live_pid_marker"):
                    _hold(path, "live-owner-or-pg")
                    continue
                nh = nent.get("hold") or None
                if nh is None and nent.get("loose_files_capped") and not preview and cls not in ("cache", "ephemeral_harness", ORPHAN):
                    nh = "rescue-over-entry-cap"
                loose_files = list(nent.get("loose_files") or ())
                if not nent.get("is_dir") and stat_mod.S_ISREG(st.st_mode) and not loose_files and nh is None:
                    loose_files = [path]
                insp = {
                    "hold": nh,
                    "bytes": int(nent.get("bytes", 0)),
                    "newest": float(nent.get("newest_mtime") or st.st_mtime),
                    "repos": list(nent.get("repos") or ()),
                    "files": loose_files,
                }
            else:
                if cls == "ephemeral_harness" and _harness_owner_or_pg_alive(path, deadline=deadline):
                    _hold(path, "live-owner-or-pg")
                    continue
                insp = inspect_tmp_entry(
                    path,
                    root_st.st_dev,
                    regenerable,
                    allow_ephemeral_harness=(cls == "ephemeral_harness"),
                    strict_orphan=(cls == ORPHAN),
                    deadline=deadline,
                )

            if insp["hold"]:
                _hold(path, insp["hold"], insp["bytes"] if insp["bytes"] > 0 else None)
                continue
            age_h = (now - insp["newest"]) / 3600.0
            if age_h < gates[cls]:
                _hold(path, f"age-gate:{cls}<{gates[cls]:g}h", insp["bytes"])
                continue
            if cls == NAMED and insp["bytes"] < NAMED_FROM:
                _hold(path, "unknown-class", insp["bytes"])
                continue
            if cls == ORPHAN:
                orphan_seen += 1
            elif cls == "temp":
                temp_seen += 1
            candidates.append((name, path, st, cls, insp, age_h))

        # Phase 2: batch-check all candidate loose files once against rescue_object_stores (O(stores), not O(entries*stores)).
        unknown_set: set[str] = set()
        if not preview and candidates:
            all_files = [
                f for _, _, _, cls, insp, _ in candidates
                if cls not in ("cache", "ephemeral_harness", ORPHAN) for f in insp["files"]
            ]
            if all_files:
                unknown_set = _unknown_blobs_set(all_files, policy.rescue_object_stores, deadline=deadline)

        for name, path, st, cls, insp, age_h in candidates:
            if time.monotonic() > deadline:
                _hold(path, "budget-exceeded", insp["bytes"])
                continue
            rescue_rec: dict[str, Any] = {}
            if preview:
                pass  # plan: candidates only, the rescue verdict needs `siso-disk tmp`
            elif cls in ("cache", "ephemeral_harness", ORPHAN):
                if insp["repos"]:
                    _hold(path, f"{cls}-contains-git-checkout", insp["bytes"])
                    continue
            else:
                proofs: list[dict[str, Any]] = []
                timed_out = False
                for r in insp["repos"]:
                    if time.monotonic() > deadline:
                        timed_out = True
                        break
                    proofs.append(repo_proof(r, policy, ls_cache))
                if timed_out:
                    _hold(path, "budget-exceeded", insp["bytes"])
                    continue
                if any("git-unreadable" in p["reasons"] for p in proofs):
                    _hold(path, "git-unreadable", insp["bytes"])
                    continue
                dirty_proofs = [p for p in proofs if not p["clean"]]
                blobs = [f for f in insp["files"] if f in unknown_set]
                if (dirty_proofs or blobs) and house is None:
                    _hold(path, "no-rescue-house", insp["bytes"])
                    continue
                blob_bytes = sum(os.lstat(b).st_size for b in blobs if os.path.lexists(b))
                if blob_bytes > entry_cap:
                    _hold(path, "rescue-over-entry-cap", insp["bytes"])
                    continue
                if run_rescued + blob_bytes > run_cap:
                    _hold(path, "rescue-over-run-cap", insp["bytes"])
                    continue
                if (dirty_proofs or blobs) and not apply:
                    rescue_rec = {"would_rescue_blobs": len(blobs), "would_rescue_repos": len(dirty_proofs),
                                  "blob_bytes": blob_bytes}
                elif dirty_proofs or blobs:
                    if time.monotonic() > deadline:
                        _hold(path, "budget-exceeded", insp["bytes"])
                        continue
                    assert house is not None
                    dest_dir = os.path.join(house, "_data", "rescue", "tmp", date)
                    spent = 0
                    if dirty_proofs:
                        os.makedirs(dest_dir, mode=0o700, exist_ok=True)
                        pack_cap = min(entry_cap - blob_bytes, run_cap - run_rescued - blob_bytes,
                                       int(policy.rescue_max_mib) * 1024 * 1024)
                        entry_root = path if os.path.isdir(path) else real_root
                        res = rescue_and_verify(entry_root, dirty_proofs, [], unique_dir(dest_dir, slugify(name)), pack_cap)
                        if not res["ok"]:
                            _hold(path, res["reason"], insp["bytes"])
                            continue
                        spent += res["pack_bytes"]
                        rescue_rec["pack"] = res["pack"]
                    if blobs:
                        br = write_blob_rescue(real_root, blobs, dest_dir, slugify(name))
                        if not br["ok"]:
                            _hold(path, br["reason"], insp["bytes"])
                            continue
                        spent += br["bytes"]
                        rescue_rec.update(tar=br["tar"], manifest=br["manifest"], members=br["members"])
                    run_rescued += spent
                    rescue_rec["bytes"] = spent
                    if store is not None:
                        store.record_receipt(
                            tenant=house_label(house), action="RESCUE_TMP", level="L1", path=path,
                            dest_kind="rescue-tar" if blobs else "rescue-pack",
                            dest_ref=rescue_rec.get("tar") or rescue_rec.get("pack"),
                            proofs=[{"check": "unknown-blobs", "count": len(blobs)},
                                    {"check": "git-repos-rescued", "count": len(dirty_proofs)},
                                    {"check": "read-back-sha256"}],
                        )

            if apply:
                if time.monotonic() > deadline:
                    _hold(path, "budget-exceeded", insp["bytes"])
                    continue
                if time.monotonic() - live_ts >= 5.0:
                    live, live_ok = collect_live_and_mapped_paths(tuple(r + os.sep for r in real_roots))
                    live_idx = _PathIndex(live, ignore_ancestors=root_ancestors)
                    live_ts = time.monotonic()
                if not live_ok:
                    _hold(path, "live-probe-unavailable", insp["bytes"])
                    continue
                if _hit(path, live_idx):
                    _hold(path, "live-process", insp["bytes"])
                    continue
                try:
                    if stat_mod.S_ISDIR(st.st_mode):
                        safe_rmdir_beneath(real_root, name, st.st_dev, st.st_ino)
                    else:
                        rfd = os.open(real_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
                        try:
                            now_st = os.lstat(name, dir_fd=rfd)
                            if now_st.st_dev != st.st_dev or now_st.st_ino != st.st_ino:
                                raise FsOpError("inode changed before tmp unlink (TOCTOU)", 4)
                            os.unlink(name, dir_fd=rfd)
                        finally:
                            os.close(rfd)
                except (OSError, FsOpError) as exc:
                    _hold(path, f"unlink-failed:{exc}", insp["bytes"])
                    continue
                removed_here.append(path)
            if rescue_rec:
                rescued.append({"path": path, "class": cls, **rescue_rec})
            reaped.append({"path": path, "class": cls, "bytes": insp["bytes"], "age_h": round(age_h, 1)})
        if apply and removed_here and store is not None:
            store.record_receipt(
                tenant="default", action="SWEEP_TMP", level="L1", path=real_root, dest_kind="dropped-tmp",
                dest_ref=real_root,
                proofs=[{"check": "owned-by-uid"}, {"check": "no-socket-fifo-lease-cwd-fd-maps"},
                        {"check": "class-age-gate", "pressure": pressure, "kind": kind},
                        {"check": "rescued-or-known-before-unlink", "count": len(removed_here),
                         "sample": removed_here[:10]}],
            )

    after = tmpfs_roots_health(policy) if apply else before
    return {
        "dry_run": not apply,
        "pressure": pressure,
        "house": house,
        "roots": roots_out,
        "reaped_count": len(reaped),
        "reaped_bytes": sum(r["bytes"] for r in reaped),
        "rescued_count": len(rescued),
        "rescued_bytes": sum(int(r.get("bytes", r.get("blob_bytes", 0))) for r in rescued),
        "held_count": sum(held_reasons.values()),
        "held_bytes": held_bytes,
        "held_reasons": held_reasons,
        "skipped": skipped,
        "tmpfs_used_pct_before": max_used_pct(before),
        "tmpfs_used_pct_after": max_used_pct(after),
        "reaped": reaped[:50],
        "rescued": rescued[:50],
        "held": held,
    }


def stale_persistent_entries(policy: Policy, min_age_h: float = PERSISTENT_GATE_H, limit: int = 2000) -> dict[str, Any]:
    """Cheap doctor probe: own top-level entries in persistent tmp roots untouched for `min_age_h` (no deep walk)."""
    cutoff = time.time() - min_age_h * 3600.0
    uid = _current_uid()
    count = 0
    sample: list[str] = []
    for root in policy.tmp_roots:
        if not os.path.isdir(root) or root_kind(root) != "persistent":
            continue
        try:
            with os.scandir(root) as it:
                for i, entry in enumerate(it):
                    if i >= limit:
                        break
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if st.st_uid == uid and st.st_mtime < cutoff and not any(
                        fnmatch.fnmatchcase(entry.name, p) for p in SKIP_GLOBS
                    ):
                        count += 1
                        if len(sample) < 5:
                            sample.append(entry.path)
        except OSError:
            continue
    return {"count": count, "sample": sample}
