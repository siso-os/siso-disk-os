"""Python wrapper and on-demand builder for the C11 siso-disk-native engine."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import threading
from typing import Any

NATIVE_SRC: str = os.path.join(
    os.path.dirname(os.path.dirname(os.path.realpath(__file__))),
    "native",
    "siso_disk_native.c",
)

_COMPILE_TIMEOUT_S = 30.0
_VERSION_TIMEOUT_S = 5.0
_BUILD_LOCK = threading.Lock()
_BIN_CACHE: dict[tuple[str, str], str] = {}


def _bin_dir() -> str:
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    base = xdg_data if xdg_data else os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "siso-disk", "bin")


def _verify_version(bin_path: str) -> bool:
    try:
        proc = subprocess.run(
            [bin_path, "version"],
            capture_output=True,
            text=True,
            timeout=_VERSION_TIMEOUT_S,
            check=False,
        )
        return proc.returncode == 0 and proc.stdout.strip().startswith("siso-disk-native ")
    except (OSError, subprocess.SubprocessError):
        return False


def ensure_native_bin(source_path: str | None = None) -> str | None:
    """Ensure the host-compiled siso-disk-native binary matching source SHA-256[:12] exists.

    Returns the executable path, or None gracefully if no C compiler is available or the build fails.
    """
    src = os.path.realpath(source_path) if source_path else NATIVE_SRC
    try:
        with open(src, "rb") as fh:
            sha12 = hashlib.sha256(fh.read()).hexdigest()[:12]
    except OSError:
        return None

    target_dir = _bin_dir()
    target = os.path.join(target_dir, f"siso-disk-native-{sha12}")
    cache_key = (target, sha12)

    with _BUILD_LOCK:
        cached = _BIN_CACHE.get(cache_key)
        if cached and os.access(cached, os.X_OK):
            return cached

        if os.access(target, os.X_OK) and _verify_version(target):
            _BIN_CACHE[cache_key] = target
            return target

        cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if not cc:
            return None

        try:
            os.makedirs(target_dir, exist_ok=True)
        except OSError:
            return None

        tmp_out = f"{target}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            proc = subprocess.run(
                [cc, "-O2", "-Wall", "-Wextra", "-pthread", "-o", tmp_out, src],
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
            return target
        except (OSError, subprocess.SubprocessError):
            return None
        finally:
            if os.path.exists(tmp_out):
                try:
                    os.unlink(tmp_out)
                except OSError:
                    pass


def _run_json(args: list[str], timeout_s: float) -> Any:
    bin_path = ensure_native_bin()
    if not bin_path:
        return None
    try:
        proc = subprocess.run(
            [bin_path, *args],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    try:
        return json.loads(proc.stdout)
    except (ValueError, TypeError):
        return None


def native_walk(
    root: str,
    depth: int = 6,
    least: int = 64 * 1024 * 1024,
    same_btrfs_fs: bool = True,
    threads: int = 4,
    timeout_s: float = 90.0,
) -> dict[str, Any] | None:
    """Run one-pass native filesystem walk with hardlink/clone dedup and region folding."""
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
    data = _run_json(cmd, timeout_s=timeout_s)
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
) -> dict[str, Any] | None:
    """Single-pass sub-50ms host storage audit (df, tmpfs, loops, btrfs, pnpm, tmp, VM disks)."""
    cmd = ["fast-audit"]
    if extra_roots:
        cmd.extend(os.path.expanduser(r) for r in extra_roots)
    data = _run_json(cmd, timeout_s=timeout_s)
    return data if isinstance(data, dict) else None
