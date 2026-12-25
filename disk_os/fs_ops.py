"""Descriptor-pinned filesystem operations backed by host-compiled siso_fs_helper."""
from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import platform
import shutil
import stat as stat_mod
import subprocess
import sys
import time
from collections.abc import Iterator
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
# Told of more changes than it can pass on, macOS drops the notices and every service that follows files looks at
# everything again. So a delete stays under this many entries a second.
DELETES_A_SECOND = 1000
COMPILE_TIMEOUT_S = 30.0
HELPER_TIMEOUT_S = 120.0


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
    try:
        proc = subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-std=c11", src, "-o", tmp_out],
            capture_output=True,
            text=True,
            timeout=COMPILE_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        try:
            os.unlink(tmp_out)
        except OSError:
            pass
        raise FsOpError(f"timed out compiling siso_fs_helper after {exc.timeout}s", 2) from exc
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


def _run_helper(args: list[str], timeout: float | None = None) -> dict[str, Any]:
    helper = ensure_fs_helper()
    effective_timeout = HELPER_TIMEOUT_S if timeout is None else timeout
    try:
        proc = subprocess.run(
            [helper, *args],
            capture_output=True,
            text=True,
            timeout=effective_timeout,
        )
    except subprocess.TimeoutExpired as exc:
        op = args[0] if args else "helper"
        raise FsOpError(f"helper {op} timed out after {effective_timeout}s", 124) from exc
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


def _rename_exclusive(src_fd: int, src: str, dst_fd: int, dst: str) -> None:
    # Darwin <sys/stdio.h>. Plain POSIX rename would replace a racing destination.
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameatx_np
    except AttributeError as exc:
        raise FsOpError("renameatx_np unavailable", 2) from exc
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    if rename(src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), 0x00000004):  # RENAME_EXCL
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _darwin_rename(src_parent: str, src: str, dst_parent: str, dst: str, dev: int, ino: int) -> dict:
    if any(not n or "/" in n or n in (".", "..") or "\0" in n for n in (src, dst)):
        raise FsOpError("rename requires single component names", 2)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    moved = False
    with contextlib.ExitStack() as stack:
        def pin(path: str) -> int:
            if not os.path.isabs(path) or ".." in path.split("/"):
                raise FsOpError("unsafe parent", 2)
            fd = os.open("/", flags)
            stack.callback(os.close, fd)
            for part in filter(None, path.split("/")):
                fd = os.open(part, flags, dir_fd=fd)
                stack.callback(os.close, fd)
            if os.fstat(fd).st_dev != dev:
                raise FsOpError("parent device mismatch", 2)
            return fd

        try:
            a, b = pin(src_parent), pin(dst_parent)
            child = os.open(src, flags, dir_fd=a)
            stack.callback(os.close, child)
            st = os.fstat(child)
            if (st.st_dev, st.st_ino) != (dev, ino):
                raise FsOpError("source identity changed", 2)
            def verify_parents() -> None:
                for path, fd in ((src_parent, a), (dst_parent, b)):
                    if not os.path.samestat(os.lstat(path), os.fstat(fd)):
                        raise FsOpError("parent replaced", 4 if moved else 2)
            verify_parents()
            if not os.path.samestat(st, os.lstat(src, dir_fd=a)):
                raise FsOpError("source replaced", 2)
            _rename_exclusive(a, src, b, dst)
            moved = True
            verify_parents()
            if not os.path.samestat(st, os.lstat(dst, dir_fd=b)):
                raise FsOpError("renamed inode mismatch", 4)
        except OSError as exc:
            raise FsOpError(f"Darwin exclusive rename: {exc}", 4 if moved else 2) from exc
    return {"ok": True, "engine": "renameatx_np", "dev": dev, "ino": ino}


def safe_rename(
    src_parent: str,
    src_name: str,
    dst_parent: str,
    dst_name: str,
    expected_dev: int,
    expected_ino: int,
) -> dict[str, Any]:
    """Atomic no-replace directory move, pinned to the source inode."""
    if sys.platform == "darwin":
        return _darwin_rename(src_parent, src_name, dst_parent, dst_name, expected_dev, expected_ino)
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


def _posix_safe_rmdir_beneath(
    anchor_dir: str,
    rel_path: str,
    expected_dev: int,
    expected_ino: int,
) -> dict[str, Any]:
    """Descriptor-pinned O_NOFOLLOW recursive delete at a steady pace, for any POSIX host."""
    if os.path.isabs(rel_path) or not rel_path:
        raise FsOpError(f"rel_path must be relative and non-empty: {rel_path!r}", 2)
    parts = [p for p in rel_path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise FsOpError(f"path traversal refused: {rel_path!r}", 2)

    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)

    def _open_child_dir(pfd: int, name: str, dev_pin: int) -> int:
        try:
            cfd = os.open(name, os.O_RDONLY | o_dir | o_nofollow, dir_fd=pfd)
        except OSError as exc:
            raise FsOpError(f"refused non-dir or symlink component {name!r}: {exc}", 2) from exc
        st = os.fstat(cfd)
        if st.st_dev != dev_pin:
            os.close(cfd)
            raise FsOpError(f"cross-device/mount boundary refused at {name!r}", 2)
        return cfd

    gone, since = 0, time.monotonic()

    def _count() -> None:
        nonlocal gone, since
        gone += 1
        if gone % 100 == 0:
            time.sleep(max(0.0, since + 100 / DELETES_A_SECOND - time.monotonic()))
            since = time.monotonic()

    def _drain_dir_fd(dfd: int, dev_pin: int) -> None:
        mode = stat_mod.S_IMODE(os.fstat(dfd).st_mode)
        if mode & 0o300 != 0o300:  # a read-only folder keeps what is in it until its owner opens it
            with contextlib.suppress(PermissionError):
                os.fchmod(dfd, mode | 0o700)
        # Collect entry names from fd; os.listdir(fd) works on Linux & macOS.
        for name in os.listdir(dfd):
            if name in (".", ".."):
                continue
            st = os.lstat(name, dir_fd=dfd)
            if stat_mod.S_ISLNK(st.st_mode):
                os.unlink(name, dir_fd=dfd)
            elif stat_mod.S_ISDIR(st.st_mode):
                if st.st_dev != dev_pin:
                    raise FsOpError(f"cross-device mount refused inside {name!r}", 2)
                cfd = _open_child_dir(dfd, name, dev_pin)
                try:
                    _drain_dir_fd(cfd, dev_pin)
                finally:
                    os.close(cfd)
                os.rmdir(name, dir_fd=dfd)
            else:
                os.unlink(name, dir_fd=dfd)
            _count()

    anchor_fd = os.open(anchor_dir, os.O_RDONLY | o_dir | o_nofollow)
    cur_fd = anchor_fd
    opened: list[int] = [anchor_fd]
    try:
        ast = os.fstat(anchor_fd)
        if ast.st_dev != expected_dev:
            raise FsOpError("anchor_dir st_dev mismatch", 4)
        for comp in parts[:-1]:
            nxt = _open_child_dir(cur_fd, comp, expected_dev)
            opened.append(nxt)
            cur_fd = nxt
        leaf = parts[-1]
        lst = os.lstat(leaf, dir_fd=cur_fd)
        if stat_mod.S_ISLNK(lst.st_mode) or not stat_mod.S_ISDIR(lst.st_mode):
            raise FsOpError(f"target {rel_path!r} is not a real directory", 2)
        if lst.st_dev != expected_dev or lst.st_ino != expected_ino:
            raise FsOpError("target (dev, ino) changed before delete (TOCTOU)", 4)
        tfd = _open_child_dir(cur_fd, leaf, expected_dev)
        try:
            tst = os.fstat(tfd)
            if tst.st_dev != expected_dev or tst.st_ino != expected_ino:
                raise FsOpError("opened target (dev, ino) mismatch (TOCTOU)", 4)
            _drain_dir_fd(tfd, expected_dev)
        finally:
            os.close(tfd)
        os.rmdir(leaf, dir_fd=cur_fd)
        return {"ok": True, "removed": gone + 1, "engine": "posix-dirfd"}
    finally:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass


@contextlib.contextmanager
def run_lock(lock_path: str, wait: bool = True) -> Iterator[None]:
    """Exclusive process lock preventing concurrent reconcile/autopilot/mutator races (P1-5).
    With `wait` off, BlockingIOError when another process holds it."""
    os.makedirs(os.path.dirname(lock_path), mode=0o700, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def safe_rmdir_beneath(
    anchor_dir: str,
    rel_path: str,
    expected_dev: int,
    expected_ino: int,
) -> dict[str, Any]:
    """Anchor full relative-path resolution at anchor_dir with RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV."""
    if sys.platform != "linux":
        return _posix_safe_rmdir_beneath(anchor_dir, rel_path, expected_dev, expected_ino)
    return _run_helper(
        [
            "safe-rmdir-beneath",
            anchor_dir,
            rel_path,
            str(expected_dev),
            str(expected_ino),
        ]
    )
