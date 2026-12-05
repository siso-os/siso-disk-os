"""Descriptor-pinned filesystem operations backed by host-compiled siso_fs_helper."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Any


class FsOpError(RuntimeError):
    def __init__(self, message: str, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code


@dataclass(frozen=True)
class StatxInfo:
    dev: int
    ino: int
    mode: int
    has_btime: bool
    ctime_ns: str
    btime_ns: str | None


_HELPER_CACHE: str | None = None


def _source_path() -> str:
    pkg_root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    return os.path.join(pkg_root, "native", "siso_fs_helper.c")


def ensure_fs_helper() -> str:
    """Compile and cache the target-header-built C syscall helper on Linux."""
    global _HELPER_CACHE
    if _HELPER_CACHE and os.access(_HELPER_CACHE, os.X_OK):
        return _HELPER_CACHE
    if sys.platform != "linux":
        raise FsOpError("native Linux syscall helper unavailable on non-Linux platform", 2)

    src = _source_path()
    if not os.path.isfile(src):
        raise FsOpError(f"missing helper source: {src}", 2)
    with open(src, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()[:12]

    cache_home = os.environ.get(
        "XDG_CACHE_HOME", os.path.join(os.path.expanduser("~"), ".cache")
    )
    bin_dir = os.path.join(cache_home, "siso-disk", "bin")
    os.makedirs(bin_dir, exist_ok=True)
    arch = platform.machine() or "unknown"
    target = os.path.join(bin_dir, f"siso_fs_helper-{arch}-{digest}")
    if os.access(target, os.X_OK):
        _HELPER_CACHE = target
        return target

    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        raise FsOpError("no C compiler available to compile siso_fs_helper", 2)

    tmp_out = f"{target}.{os.getpid()}.tmp"
    proc = subprocess.run(
        [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-std=c11", src, "-o", tmp_out],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        try:
            os.unlink(tmp_out)
        except OSError:
            pass
        raise FsOpError(f"failed to compile siso_fs_helper: {proc.stderr.strip()}", 2)
    os.chmod(tmp_out, 0o755)
    os.replace(tmp_out, target)
    _HELPER_CACHE = target
    return target


def _run_helper(args: list[str]) -> dict[str, Any]:
    helper = ensure_fs_helper()
    proc = subprocess.run([helper, *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise FsOpError(proc.stderr.strip() or f"helper exited {proc.returncode}", proc.returncode)
    return json.loads(proc.stdout)


def statx_info(path: str) -> StatxInfo:
    if sys.platform == "linux":
        data = _run_helper(["statx", path])
        return StatxInfo(
            dev=int(data["dev"]),
            ino=int(data["ino"]),
            mode=int(data["mode"]),
            has_btime=bool(data["has_btime"]),
            ctime_ns=str(data["ctime_ns"]),
            btime_ns=str(data["btime_ns"]) if data.get("btime_ns") is not None else None,
        )
    st = os.lstat(path)
    btime = getattr(st, "st_birthtime_ns", None)
    return StatxInfo(
        dev=int(st.st_dev),
        ino=int(st.st_ino),
        mode=int(st.st_mode),
        has_btime=btime is not None,
        ctime_ns=str(st.st_ctime_ns),
        btime_ns=str(btime) if btime is not None else None,
    )


def safe_rename(
    src_parent: str,
    src_name: str,
    dst_parent: str,
    dst_name: str,
    expected_dev: int,
    expected_ino: int,
) -> dict[str, Any]:
    """Atomic same-subvolume rename pinned via openat2 + fstat + renameat2(RENAME_NOREPLACE)."""
    return _run_helper(
        [
            "safe-rename",
            src_parent,
            src_name,
            dst_parent,
            dst_name,
            str(expected_dev),
            str(expected_ino),
        ]
    )


def safe_rmdir_tree(
    parent_dir: str,
    child_name: str,
    expected_dev: int,
    expected_ino: int,
) -> dict[str, Any]:
    """Descriptor-pinned recursive unlink refusing symlink escapes and cross-mount traversal."""
    return safe_rmdir_beneath(parent_dir, child_name, expected_dev, expected_ino)


def safe_rmdir_beneath(
    anchor_dir: str,
    rel_path: str,
    expected_dev: int,
    expected_ino: int,
) -> dict[str, Any]:
    """Anchor full relative-path resolution at anchor_dir with RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV."""
    return _run_helper(
        [
            "safe-rmdir-beneath",
            anchor_dir,
            rel_path,
            str(expected_dev),
            str(expected_ino),
        ]
    )
