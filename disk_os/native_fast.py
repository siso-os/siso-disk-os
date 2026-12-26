"""Python wrapper and on-demand builder for the C11 siso-disk-native engine (v5)."""
from __future__ import annotations

from collections.abc import Iterable
import fcntl
from functools import partial
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
from typing import Any

NATIVE_SRC: str = os.path.join(
    os.path.dirname(os.path.dirname(os.path.realpath(__file__))),
    "native",
    "siso_disk_native.c",
)

_REAL_SUBPROCESS_RUN = subprocess.run
_COMPILE_TIMEOUT_S = 30.0
_VERSION_TIMEOUT_S = 5.0
_BUILD_LOCK = threading.Lock()
_BIN_CACHE: dict[tuple[str, str], str] = {}
_SHA_BIN_CACHE: dict[tuple[str, str, str], str] = {}


def _os_tag() -> str:
    plat = sys.platform.lower()
    if plat == "darwin":
        return "darwin"
    if plat.startswith("linux"):
        return "linux"
    return platform.system().lower() or "unknown"


def _arch_tag() -> str:
    mach = platform.machine().lower()
    if mach in ("arm64", "aarch64"):
        return "arm64"
    if mach in ("x86_64", "amd64"):
        return "x64"
    return mach or "unknown"


def _bin_dir() -> str:
    xdg_cache = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = xdg_cache if xdg_cache else os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "siso", "native", "v1")


def _verify_version(bin_path: str) -> bool:
    try:
        proc = subprocess.run(
            [bin_path, "--version"],
            capture_output=True,
            text=True,
            timeout=_VERSION_TIMEOUT_S,
            check=False,
        )
        return proc.returncode == 0 and proc.stdout.strip().startswith("siso-disk-native ")
    except (OSError, subprocess.SubprocessError):
        return False


def _is_warm_binary(path: str) -> bool:
    try:
        st = os.stat(path)
        return st.st_size > 0 and os.access(path, os.X_OK)
    except OSError:
        return False


def is_native_disabled() -> bool:
    """True if any supported disable env var is set to '1'."""
    for var in ("SISO_DISK_NATIVE_DISABLE", "SISO_NATIVE_DISABLE", "SISO_DISK_NO_NATIVE"):
        if os.environ.get(var, "").strip() == "1":
            return True
    return False


def resolve_native_fn(name: str, *, build: bool = False):
    """Bind the build policy at dispatch, including every nested binary lookup."""
    if is_native_disabled() or subprocess.run is not _REAL_SUBPROCESS_RUN:
        return None
    if name not in {"native_capacity", "native_live_procs", "native_walk",
                    "native_fingerprint", "native_git_scan", "native_region_sizes"}:
        return None
    fn = globals().get(name)
    return partial(fn, build=build) if callable(fn) else None


def warm_native_bin(source_path: str | None = None) -> str | None:
    """Return the cached native binary path if already compiled on disk, else None (never compiles)."""
    return ensure_native_bin(source_path, build=False)


def ensure_native_bin(source_path: str | None = None, *, build: bool = True) -> str | None:
    """Ensure the host-compiled siso-disk-native binary matching source SHA-256[:16] exists.

    Cached under `${XDG_CACHE_HOME:-$HOME/.cache}/siso/native/v1/siso-disk-native-<os>-<arch>-<sha16>`
    with an `flock` anti-stampede lock and build-once `--version` smoke check (zero subprocesses on
    warm cache hits). Set `SISO_DISK_NATIVE_DISABLE=1` (or `SISO_NATIVE_DISABLE=1`) to disable cleanly.
    """
    if is_native_disabled():
        return None

    src = os.path.realpath(source_path) if source_path else NATIVE_SRC
    try:
        with open(src, "rb") as fh:
            sha16 = hashlib.sha256(fh.read()).hexdigest()[:16]
    except OSError:
        return None

    target_dir = _bin_dir()
    os_name = _os_tag()
    arch_name = _arch_tag()
    bin_name = f"siso-disk-native-{os_name}-{arch_name}-{sha16}"
    target = os.path.join(target_dir, bin_name)
    cache_key = (target, sha16)
    sha_key = (os_name, arch_name, sha16)

    # Lock-free warm cache hit: atomic os.replace guarantees the cached binary already passed --version.
    cached = _BIN_CACHE.get(cache_key)
    if cached and _is_warm_binary(cached):
        return cached
    if _is_warm_binary(target):
        _BIN_CACHE[cache_key] = target
        _SHA_BIN_CACHE[sha_key] = target
        return target
    sha_cached = _SHA_BIN_CACHE.get(sha_key)
    if sha_cached and _is_warm_binary(sha_cached):
        return sha_cached
    if not build:
        return None

    with _BUILD_LOCK:
        cached = _BIN_CACHE.get(cache_key)
        if cached and _is_warm_binary(cached):
            return cached
        if _is_warm_binary(target):
            _BIN_CACHE[cache_key] = target
            _SHA_BIN_CACHE[sha_key] = target
            return target
        sha_cached = _SHA_BIN_CACHE.get(sha_key)
        if sha_cached and _is_warm_binary(sha_cached):
            return sha_cached

        cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not cc:
            return None

        try:
            os.makedirs(target_dir, exist_ok=True)
        except OSError:
            return None

        lock_path = os.path.join(target_dir, f".{bin_name}.lock")
        lock_fd = -1
        tmp_out = f"{target}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)

            # Re-check after acquiring flock in case a sibling process finished compiling.
            if _is_warm_binary(target):
                _BIN_CACHE[cache_key] = target
                return target

            proc = subprocess.run(
                [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-pthread", "-o", tmp_out, src],
                capture_output=True,
                text=True,
                timeout=_COMPILE_TIMEOUT_S,
                check=False,
            )
            if proc.returncode != 0:
                return None
            os.chmod(tmp_out, 0o755)
            if not _verify_version(tmp_out):
                return None
            os.replace(tmp_out, target)
            _BIN_CACHE[cache_key] = target
            _SHA_BIN_CACHE[sha_key] = target
            return target
        except (OSError, subprocess.SubprocessError):
            return None
        finally:
            if os.path.exists(tmp_out):
                try:
                    os.unlink(tmp_out)
                except OSError:
                    pass
            if lock_fd >= 0:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    os.close(lock_fd)
                except OSError:
                    pass


def _run_json(
    args: list[str],
    timeout_s: float,
    *,
    stdin_text: str | None = None,
    ok_codes: tuple[int, ...] = (0,),
    build: bool = True,
) -> Any:
    bin_path = ensure_native_bin(build=build)
    if not bin_path:
        return None
    try:
        proc = subprocess.run(
            [bin_path, *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode not in ok_codes or not proc.stdout:
        return None
    try:
        return json.loads(proc.stdout)
    except (ValueError, TypeError):
        return None


def native_capacity(
    path: str = ".",
    cpu_sample_ms: int = 0,
    claims_dir: str | None = None,
    tmpfs_paths: Iterable[str] | None = None,
    timeout_s: float = 3.0,
    *,
    build: bool = True,
) -> dict[str, Any] | None:
    """Single-shot native host capacity probe (disk, RAM, swap, cgroup v2, CPU, tmpfs, claims)."""
    cmd = [
        "capacity",
        "--path",
        os.path.expanduser(path),
        "--cpu-sample-ms",
        str(max(0, int(cpu_sample_ms))),
    ]
    if claims_dir:
        cmd.extend(["--claims-dir", os.path.expanduser(claims_dir)])
    if tmpfs_paths:
        paths = [os.path.expanduser(p) for p in tmpfs_paths if p]
        if paths:
            cmd.append("--tmpfs")
            cmd.extend(paths)
    data = _run_json(cmd, timeout_s=timeout_s, build=build)
    return data if isinstance(data, dict) else None


def native_live_procs(
    include_fds: bool = True,
    include_maps: bool = False,
    map_prefixes: Iterable[str] = (),
    include_argv: bool = False,
    include_unlinked: bool = False,
    include_browsers: bool = False,
    exclude_self_pid: int | None = None,
    budget_ms: int = 2500,
    timeout_s: float = 4.0,
    *,
    build: bool = True,
) -> dict[str, Any] | None:
    """Native /proc (Linux) & libproc (macOS) live process, fd, map, argv, unlinked & browser probe."""
    cmd = ["live-procs", "--budget-ms", str(max(0, int(budget_ms)))]
    if include_fds:
        cmd.append("--include-fds")
    if include_maps:
        cmd.append("--include-maps")
    seen_prefs: set[str] = set()
    for pref in map_prefixes:
        if not pref:
            continue
        expanded = os.path.expanduser(pref)
        candidates = [expanded]
        real = os.path.realpath(expanded)
        if real and real != expanded:
            if expanded.endswith(os.sep) and not real.endswith(os.sep):
                real += os.sep
            candidates.append(real)
        for cand in candidates:
            if cand not in seen_prefs:
                seen_prefs.add(cand)
                cmd.extend(["--map-prefix", cand])
    if include_argv:
        cmd.append("--include-argv")
    if include_unlinked:
        cmd.append("--include-unlinked")
    if include_browsers:
        cmd.append("--include-browsers")
    if exclude_self_pid is not None and int(exclude_self_pid) > 0:
        cmd.extend(["--exclude-self-pid", str(int(exclude_self_pid))])
    data = _run_json(cmd, timeout_s=timeout_s, build=build)
    return data if isinstance(data, dict) else None


def native_tmp_scan(
    root: str,
    entry_names: Iterable[str] | None = None,
    regenerable: Iterable[str] = (),
    allow_pg_sock: bool = False,
    strict_orphan: bool = False,
    check_pid_markers: bool = False,
    threads: int = 4,
    budget_ms: int = 2500,
    max_files_per_entry: int = 50000,
    max_loose_files: int = 4000,
    timeout_s: float = 6.0,
) -> dict[str, Any] | None:
    """Parallel bounded tmpwatch entry inspector (single-pass O_NOFOLLOW + sensitive/pid/repo checks)."""
    cmd = [
        "tmp-scan",
        "--root",
        os.path.expanduser(root),
        "--threads",
        str(max(1, int(threads))),
        "--budget-ms",
        str(max(0, int(budget_ms))),
        "--max-files-per-entry",
        str(max(1, int(max_files_per_entry))),
        "--max-loose-files",
        str(max(0, int(max_loose_files))),
    ]
    stdin_text: str | None = None
    if entry_names is not None:
        cmd.append("--entries-stdin")
        clean_names = [n for n in entry_names if n and "\n" not in n and "/" not in n]
        stdin_text = ("\n".join(clean_names) + "\n") if clean_names else ""
    reg_list = [r for r in regenerable if r]
    if reg_list:
        cmd.append("--regen")
        cmd.extend(reg_list)
    if allow_pg_sock:
        cmd.append("--allow-pg-sock")
    if strict_orphan:
        cmd.append("--strict-orphan")
    if check_pid_markers:
        cmd.append("--check-pid-markers")
    data = _run_json(cmd, timeout_s=timeout_s, stdin_text=stdin_text)
    return data if isinstance(data, dict) else None


def native_fingerprint(
    path: str = "/",
    watches: Iterable[str] = (),
    worktree_roots: Iterable[str] = (),
    roots: Iterable[str] = (),
    sacred: Iterable[str] = (),
    threads: int = 4,
    budget_ms: int = 1500,
    timeout_s: float = 4.0,
    *,
    build: bool = True,
) -> dict[str, Any] | None:
    """Native growth-attribution counters (open_unlinked, swapfiles, sqlite, git_tmp_pack, worktrees, clones, logs)."""
    cmd = [
        "fingerprint",
        "--path",
        os.path.expanduser(path),
        "--threads",
        str(max(1, int(threads))),
        "--budget-ms",
        str(max(0, int(budget_ms))),
    ]
    for w in watches:
        if w:
            cmd.extend(["--watch", os.path.expanduser(w)])
    for wr in worktree_roots:
        if wr:
            cmd.extend(["--worktree-root", os.path.expanduser(wr)])
    for r in roots:
        if r:
            cmd.extend(["--root", os.path.expanduser(r)])
    for s in sacred:
        if s:
            cmd.extend(["--sacred", os.path.expanduser(s)])
    data = _run_json(cmd, timeout_s=timeout_s, build=build)
    return data if isinstance(data, dict) else None


def native_git_scan(
    roots: Iterable[str],
    max_depth: int = 3,
    threads: int = 4,
    budget_ms: int = 2500,
    skip_dirs: Iterable[str] = (),
    include_bare: bool = False,
    include_loose_count: bool = False,
    include_activity: bool = False,
    timeout_s: float = 5.0,
    *,
    build: bool = True,
) -> dict[str, Any] | None:
    """Parallel zero-subprocess git repository & worktree scanner with remote OID & INV-26 activity support."""
    if not ensure_native_bin(build=build):
        return None
    root_list = [os.path.expanduser(r) for r in roots if r]
    if not root_list:
        return {"elapsed_ms": 0, "truncated": False, "repos": []}
    cmd = [
        "git-scan",
        "--max-depth",
        str(max(0, int(max_depth))),
        "--threads",
        str(max(1, int(threads))),
        "--budget-ms",
        str(max(0, int(budget_ms))),
    ]
    for sd in skip_dirs:
        if sd:
            cmd.extend(["--skip-dir", sd])
    if include_bare:
        cmd.append("--include-bare")
    if include_loose_count:
        cmd.append("--include-loose-count")
    if include_activity:
        cmd.append("--include-activity")
    cmd.extend(root_list)
    data = _run_json(cmd, timeout_s=timeout_s, build=build)
    return data if isinstance(data, dict) else None


def native_region_sizes(
    regions: Iterable[str],
    budget_per_region_ms: int = 450,
    total_budget_ms: int = 8000,
    threads: int = 4,
    timeout_s: float = 12.0,
    *,
    build: bool = True,
) -> dict[str, Any] | None:
    """Parallel bounded allocated-byte sizer across multiple regions."""
    if not ensure_native_bin(build=build):
        return None
    region_list = [os.path.expanduser(r) for r in regions if r]
    if not region_list:
        return {"elapsed_ms": 0, "truncated": False, "regions": []}
    cmd = [
        "region-sizes",
        "--budget-per-region-ms",
        str(max(0, int(budget_per_region_ms))),
        "--total-budget-ms",
        str(max(0, int(total_budget_ms))),
        "--threads",
        str(max(1, int(threads))),
        *region_list,
    ]
    data = _run_json(cmd, timeout_s=timeout_s, build=build)
    return data if isinstance(data, dict) else None


def native_walk(
    root: str,
    depth: int = 6,
    least: int = 64 * 1024 * 1024,
    same_btrfs_fs: bool = True,
    threads: int = 4,
    timeout_s: float = 90.0,
    *,
    named: Iterable[str] = (),
    budget_ms: int | None = None,
    stop_below_free: int | None = None,
    mem_limit_mib: int | None = None,
    build: bool = True,
) -> dict[str, Any] | None:
    """Run one-pass native filesystem walk with hardlink/clone dedup, region folding, and guards."""
    expanded = os.path.expanduser(root)
    cmd = [
        "walk",
        expanded,
        "--depth",
        str(max(0, int(depth))),
        "--least",
        str(max(0, int(least))),
        "--threads",
        str(max(1, int(threads))),
    ]
    if same_btrfs_fs:
        cmd.append("--same-btrfs-fs")
    for n in named:
        if n:
            cmd.extend(["--named", os.path.expanduser(n)])
    if budget_ms is not None:
        cmd.extend(["--budget-ms", str(max(0, int(budget_ms)))])
    if stop_below_free is not None:
        cmd.extend(["--stop-below-free", str(max(0, int(stop_below_free)))])
    if mem_limit_mib is not None:
        cmd.extend(["--mem-limit-mib", str(max(0, int(mem_limit_mib)))])
    data = _run_json(cmd, timeout_s=timeout_s, ok_codes=(0, 28), build=build)
    return data if isinstance(data, dict) else None


def native_git_probe(
    roots: list[str],
    max_depth: int = 3,
    timeout_s: float = 15.0,
) -> list[dict[str, Any]] | None:
    """Zero-subprocess native probe of git repositories and worktrees under roots."""
    if not ensure_native_bin():
        return None
    if not roots:
        return []
    cmd = ["git-probe", "--max-depth", str(max(0, int(max_depth)))]
    cmd.extend(os.path.expanduser(r) for r in roots)
    data = _run_json(cmd, timeout_s=timeout_s)
    return data if isinstance(data, list) else None


def native_sqlite_probe(
    paths: list[str],
    timeout_s: float = 5.0,
) -> list[dict[str, Any]] | None:
    """Lock-free native 100-byte header probe of SQLite databases and their WAL files."""
    if not ensure_native_bin():
        return None
    if not paths:
        return []
    cmd = ["sqlite-probe", *(os.path.expanduser(p) for p in paths)]
    data = _run_json(cmd, timeout_s=timeout_s)
    return data if isinstance(data, list) else None


def native_fast_audit(
    extra_roots: list[str] | None = None,
    timeout_s: float = 10.0,
    budget_ms: int = 1500,
) -> dict[str, Any] | None:
    """Single-pass sub-50ms host storage audit (df, swap, tmpfs, loops, btrfs, pnpm, tmp, VM disks, chrome clones)."""
    cmd = ["fast-audit", "--budget-ms", str(max(0, int(budget_ms)))]
    if extra_roots:
        cmd.extend(os.path.expanduser(r) for r in extra_roots)
    data = _run_json(cmd, timeout_s=timeout_s)
    return data if isinstance(data, dict) else None
