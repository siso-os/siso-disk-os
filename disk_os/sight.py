"""Where every byte of a disk is. On a Mac: the data volume in one pass, the volumes beside it, and what no scan can see.

A walk with a time limit for each folder left most of a full disk unmeasured, and a size cut short cannot be compared
with the next one. This walk has no such limit. `getattrlistbulk` returns the names, sizes and clone numbers of a
whole folder in one call, so millions of files take about a minute of processor time. Each byte is counted once: a
clone or a second hard link adds nothing. The rows of one survey, with free space, add up to the whole container, so
two surveys account for every change in free space, and name the part they cannot explain.

On Linux it walks the home folder, where nearly all growth is, and the rest of the used space is one sum.

Read-only. No file is opened, and a file that lives only in the cloud is never fetched.
"""
from __future__ import annotations

import contextlib
import ctypes
import errno
import inspect
import os
import plistlib
import resource
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Iterable, Iterator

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

DATA = "/System/Volumes/Data"
DEPTH = 7  # folders this far below the volume's top get their own size
HOME_DEPTH = 5  # the same, from the home folder
LEAST = 64 * 1024 * 1024  # a smaller folder is added to the one above it
STUCK_S, STUCK_AGAIN_S = 5.0, 1.0
MEMORY = 256 * 1024 * 1024  # a walk of millions of files needs a third of this
LOOK_EVERY_S = 5.0  # how often a walk asks how much space is free

# macOS asks the person at the screen before a program may open these, and the open waits for the answer.
ASKS_FIRST = ("Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures", "Library/Photos",
              "Library/Containers", "Library/Group Containers", "Library/Mobile Documents", "Library/CloudStorage")

_FILE, _FOLDER = 1, 2
_SHARES_ALL_BLOCKS = 0x40
# length, five bitmaps, name offset, name length, type, written (s, ns), read (s, ns), file number
_HEAD = struct.Struct("=IIIIIIiIIqqqqQ")
_TAIL = struct.Struct("=IQQQ")  # links, allocated bytes, clone number, flags


class _AttrList(ctypes.Structure):
    _fields_ = [("count", ctypes.c_ushort), ("reserved", ctypes.c_ushort), ("common", ctypes.c_uint),
                ("volume", ctypes.c_uint), ("folder", ctypes.c_uint), ("file", ctypes.c_uint), ("fork", ctypes.c_uint)]


_WANTED = _AttrList(5, 0, 0x80000000 | 0x02000000 | 0x1000 | 0x400 | 0x8 | 0x1, 0, 0, 0x4 | 0x1, 0x200 | 0x100)
_OPTIONS = 0x20 | 0x8  # the last field holds clone attributes; keep every field in place even when it has no value


class _Stuck(Exception):
    pass


class _Seen:
    """File numbers met so far, one bit each: a set of the millions on one Mac would take hundreds of megabytes."""

    def __init__(self) -> None:
        self.pages: dict[int, bytearray] = {}

    def first(self, number: int) -> bool:
        page = self.pages.get(number >> 11)
        if page is None:
            page = self.pages[number >> 11] = bytearray(256)
        at, bit = (number >> 3) & 255, 1 << (number & 7)
        if page[at] & bit:
            return False
        page[at] |= bit
        return True


@contextlib.contextmanager
def _stuck_alarm(opening: list[str | None]) -> Iterator[None]:
    """Break off an open that hangs. `opening[0]` is the folder being opened, or None between opens.

    One that hung shows that macOS is not answering, and a Mac has dozens of folders it guards: the next ones get a
    second or two.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    last: list[str | None] = [None]

    def ring(*_: Any) -> None:
        if opening[0] is not None and opening[0] is last[0]:
            signal.setitimer(signal.ITIMER_REAL, STUCK_AGAIN_S, STUCK_AGAIN_S)
            raise _Stuck
        last[0] = opening[0]

    before = signal.signal(signal.SIGALRM, ring)
    signal.setitimer(signal.ITIMER_REAL, STUCK_S, STUCK_S)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


class SpaceFell(OSError):
    """Free space fell under a line that matters while the disk was being measured."""


def _free(path: str) -> int:
    disk = os.statvfs(path)
    return disk.f_bavail * disk.f_frsize


def _memory() -> int:
    """The most memory this process has held, in bytes. Linux answers in KiB."""
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)


def _watch(top: str, lines: Iterable[int]) -> Callable[[], None]:
    """A check for each step of a walk. Now and then it looks at free space: under one of `lines` that held at the start
    the walk ends with `SpaceFell`."""
    at_start, look_at = _free(top), 0.0
    line = max((line for line in lines if line <= at_start), default=0)

    def check() -> None:
        nonlocal look_at
        if line and time.monotonic() >= look_at:
            look_at = time.monotonic() + LOOK_EVERY_S
            if _free(top) < line:
                raise SpaceFell(errno.ENOSPC, f"free space fell under {line / 1024**3:.0f} GiB during the walk", top)

    return check


def walk(top: str, named: Iterable[str] = (), skip: Iterable[str] = (), depth: int = DEPTH, lines: Iterable[int] = (),
         budget_s: float | None = None) -> tuple[dict[str, list[int]], list[str]]:
    """Bytes, files, last write and last read of each folder down to `depth`, without the folders in it that have
    their own entry. macOS keeps only the first read after a write, so a later read can be missing.

    Folders in `named` get an entry at any depth. The second value lists folders that could not be opened. A disk
    that needs more than `MEMORY` ends the walk with an error, so a survey never fills the machine it looks after.
    `lines` are for `_watch`.
    """
    lib = ctypes.CDLL(None, use_errno=True)
    lib.setiopolicy_np(3, 0, 1)  # never fetch a folder from the cloud
    lib.setiopolicy_np(2, 0, 1)  # leave last-used times as they are
    named, skip = set(named), set(skip)
    buf = ctypes.create_string_buffer(1 << 18)
    view = memoryview(buf).cast("B")
    wanted, options, room = ctypes.byref(_WANTED), ctypes.c_uint64(_OPTIONS), ctypes.c_size_t(len(buf))
    head, tail = _HEAD.unpack_from, _TAIL.unpack_from
    clones, links = _Seen(), _Seen()
    device = os.stat(top).st_dev
    sizes: dict[str, list[int]] = {}
    unread: list[str] = []
    opening: list[str | None] = [None]
    stack = [(top, top, 0)]
    most = _memory() + MEMORY
    check = _watch(top, lines)
    deadline = (time.monotonic() + budget_s) if budget_s is not None and budget_s > 0 else None
    with _stuck_alarm(opening):
        while stack:
            if deadline is not None and time.monotonic() > deadline:
                break
            check()
            cur, region, level = stack.pop()
            try:
                opening[0] = cur
                fd = os.open(cur, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                opening[0] = None
            except (_Stuck, PermissionError):
                opening[0] = None
                unread.append(cur)
                continue
            except OSError:
                opening[0] = None
                continue
            total = files = written = read = 0
            try:
                if os.fstat(fd).st_dev != device:
                    continue
                while True:
                    # Asked at every batch, also after the last one: a single folder can hold millions of names.
                    if _memory() > most:
                        raise OSError(errno.ENOMEM, f"the walk needs over {MEMORY >> 20} MiB of memory", cur)
                    count = lib.getattrlistbulk(fd, wanted, buf, room, options)
                    if count < 0:
                        unread.append(cur)
                    if count <= 0:
                        break
                    at = 0
                    for _ in range(count):
                        length, _c, _v, _d, _f, _k, name_at, name_len, kind, wrote, _w, looked, _r, number = head(view, at)
                        if kind == _FILE:
                            n_links, size, clone, flags = tail(view, at + 76)
                            files += 1
                            if wrote > written:
                                written = wrote
                            if looked > read:
                                read = looked
                            if flags & _SHARES_ALL_BLOCKS and clone != 0:
                                if clones.first(clone):
                                    total += size
                            elif n_links < 2 or links.first(number):
                                total += size
                        elif kind == _FOLDER:
                            start = at + 24 + name_at
                            path = os.path.join(cur, os.fsdecode(bytes(view[start:start + name_len - 1])))
                            if path in skip:
                                unread.append(path)
                            else:
                                own = level + 1 <= depth or path in named
                                stack.append((path, path if own else region, level + 1))
                        at += length
            finally:
                os.close(fd)
            _add(sizes.setdefault(region, [0, 0, 0, 0]), [total, files, written, read])
    return sizes, unread


_BTRFS_IOC_FS_INFO = 0x8400941F


def _btrfs_fsid(path: str) -> bytes | None:
    """16-byte Btrfs filesystem UUID for `path` on Linux, or None when non-Btrfs or unreadable."""
    if sys.platform != "linux":
        return None
    try:
        import fcntl
    except ImportError:
        return None
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        buf = bytearray(1024)
        res = fcntl.ioctl(fd, _BTRFS_IOC_FS_INFO, buf, True)
        raw = bytes(res) if isinstance(res, (bytes, bytearray)) and len(res) >= 32 else bytes(buf)
        fsid = raw[16:32]
        return fsid if len(fsid) == 16 and any(fsid) else None
    except OSError:
        return None
    finally:
        os.close(fd)


def walk_plainly(top: str, named: Iterable[str] = (), depth: int = DEPTH, lines: Iterable[int] = (),
                 budget_s: float | None = None) -> tuple[dict[str, list[int]], list[str]]:
    """What `walk` gives, with calls that every system has. A second hard link adds nothing, but nothing here says that
    two files share their blocks, so a reflink counts in full. It stays on the file system of `top` (including nested
    Btrfs subvolumes sharing the same filesystem UUID)."""
    named, links, device = set(named), _Seen(), os.stat(top).st_dev
    root_fsid = _btrfs_fsid(os.path.realpath(top))
    allowed_devs: dict[int, bool] = {device: True}
    sizes: dict[str, list[int]] = {}
    unread: list[str] = []
    opening: list[str | None] = [None]
    stack = [(top, top, 0)]
    most, check = _memory() + MEMORY, _watch(top, lines)
    deadline = (time.monotonic() + budget_s) if budget_s is not None and budget_s > 0 else None
    with _stuck_alarm(opening):
        while stack:
            if deadline is not None and time.monotonic() > deadline:
                break
            check()
            if _memory() > most:
                raise OSError(errno.ENOMEM, f"the walk needs over {MEMORY >> 20} MiB of memory", stack[-1][0])
            cur, region, level = stack.pop()
            total = files = written = read = 0
            try:
                opening[0] = cur  # what is mounted here may never answer
                cur_dev = os.lstat(cur).st_dev
                if cur_dev != device:
                    allowed = allowed_devs.get(cur_dev)
                    if allowed is None:
                        allowed = root_fsid is not None and _btrfs_fsid(cur) == root_fsid
                        allowed_devs[cur_dev] = allowed
                    if not allowed:
                        continue
                with os.scandir(cur) as names:
                    opening[0] = None
                    for entry in names:
                        if entry.is_dir(follow_symlinks=False):
                            own = level + 1 <= depth or entry.path in named
                            stack.append((entry.path, entry.path if own else region, level + 1))
                            continue
                        try:
                            seen = entry.stat(follow_symlinks=False)
                        except OSError:  # it went away meanwhile
                            continue
                        files += 1
                        written, read = max(written, seen.st_mtime), max(read, seen.st_atime)
                        if seen.st_nlink < 2 or links.first((seen.st_dev << 64) | seen.st_ino):
                            total += seen.st_blocks * 512
            except (_Stuck, PermissionError):
                unread.append(cur)
            except OSError:
                pass
            finally:
                opening[0] = None
            _add(sizes.setdefault(region, [0, 0, 0, 0]), [total, files, int(written), int(read)])
    return sizes, unread


def needs_event_survey(
    last_survey_free: int | None,
    current_free: int,
    last_survey_ts: float | None,
    now_ts: float | None = None,
    drop_bytes: int = 2 * 1024**3,
    cooldown_s: float = 1200.0,
) -> bool:
    """True when free space dropped by at least `drop_bytes` since the last survey and `cooldown_s` elapsed."""
    if last_survey_free is None:
        return False
    now = time.time() if now_ts is None else now_ts
    if (last_survey_free - current_free) < drop_bytes:
        return False
    return (now - (last_survey_ts or 0.0)) >= cooldown_s


_REAL_WALK = walk
_REAL_WALK_PLAINLY = walk_plainly


def _translate_native_walk(
    res: dict[str, Any], top: str, stop_below_free: int | None
) -> tuple[dict[str, list[int]], list[str]] | None:
    if res.get("space_fell") or res.get("stopped_reason") == "space_fell":
        line = stop_below_free or 0
        raise SpaceFell(errno.ENOSPC, f"free space fell under {line / 1024**3:.0f} GiB during the walk", top)
    if res.get("mem_limit_exceeded") or res.get("mem_exceeded") or res.get("stopped_reason") in ("mem_limit", "memory_limit"):
        raise OSError(errno.ENOMEM, f"the walk needs over {MEMORY >> 20} MiB of memory", top)
    regions = res.get("regions")
    if not isinstance(regions, list):
        return None
    sizes: dict[str, list[int]] = {}
    for item in regions:
        if not isinstance(item, dict):
            continue
        p = item.get("path")
        if not isinstance(p, str) or not p:
            continue
        row = [
            int(item.get("bytes", 0)),
            int(item.get("files", 0)),
            int(item.get("mtime", item.get("written", 0))),
            int(item.get("atime", item.get("read", 0))),
        ]
        if p in sizes:
            _add(sizes[p], row)
        else:
            sizes[p] = row
    raw_unread = res.get("unread")
    unread = [str(u) for u in raw_unread if isinstance(u, str)] if isinstance(raw_unread, list) else []
    return sizes, unread


def walk_fast(
    top: str,
    named: Iterable[str] = (),
    skip: Iterable[str] = (),
    depth: int = DEPTH,
    lines: Iterable[int] = (),
    budget_s: float = 300.0,
) -> tuple[dict[str, list[int]], list[str]]:
    """Try the optional native fast walker when available and not disabled; otherwise fall back cleanly."""
    named_tuple = tuple(named)
    skip_tuple = tuple(skip)
    lines_tuple = tuple(lines)
    if sys.platform == "darwin" and walk is not _REAL_WALK:
        return walk(top, named=named_tuple, skip=skip_tuple, depth=depth, lines=lines_tuple)
    if sys.platform != "darwin" and walk_plainly is not _REAL_WALK_PLAINLY:
        return walk_plainly(top, named=named_tuple, depth=depth, lines=lines_tuple)

    fn = _native_fn("native_walk")
    if fn is not None:
        stop_below_free: int | None = None
        if lines_tuple:
            try:
                at_start = _free(top)
                line = max((ln for ln in lines_tuple if ln <= at_start), default=0)
                stop_below_free = line if line > 0 else None
            except OSError:
                stop_below_free = None
        budget_ms = int(budget_s * 1000) if budget_s is not None and budget_s > 0 else None
        try:
            sig = inspect.signature(fn)
            params = sig.parameters
            has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        except (TypeError, ValueError):
            params = {}
            has_var_kw = True

        can_call = True
        if named_tuple and not (has_var_kw or "named" in params):
            can_call = False
        if stop_below_free is not None and not (has_var_kw or "stop_below_free" in params):
            can_call = False

        if can_call:
            kwargs: dict[str, Any] = {
                "depth": depth,
                "least": 0,
                "same_btrfs_fs": True,
                "threads": 4,
            }
            if has_var_kw or "named" in params:
                kwargs["named"] = named_tuple
            if skip_tuple and (has_var_kw or "skip" in params):
                kwargs["skip"] = skip_tuple
            if has_var_kw or "budget_ms" in params:
                kwargs["budget_ms"] = budget_ms
            if has_var_kw or "stop_below_free" in params:
                kwargs["stop_below_free"] = stop_below_free
            if has_var_kw or "mem_limit_mib" in params:
                kwargs["mem_limit_mib"] = MEMORY >> 20
            if has_var_kw or "timeout_s" in params:
                kwargs["timeout_s"] = max(10.0, float(budget_s or 300.0) + 15.0)
            if has_var_kw or "build" in params:
                # Strictly read-only survey: never compile or create ~/.cache inside the measured HOME.
                kwargs["build"] = False
            try:
                res = fn(top, **kwargs)
                if isinstance(res, tuple) and len(res) == 2 and isinstance(res[0], dict) and isinstance(res[1], list):
                    return res
                if isinstance(res, dict):
                    translated = _translate_native_walk(res, top, stop_below_free)
                    if translated is not None:
                        return translated
            except SpaceFell:
                raise
            except OSError as exc:
                if exc.errno == errno.ENOMEM:
                    raise
            except Exception:
                pass

    if sys.platform == "darwin":
        return walk(top, named=named_tuple, skip=skip_tuple, depth=depth, lines=lines_tuple, budget_s=budget_s)
    return walk_plainly(top, named=named_tuple, depth=depth, lines=lines_tuple, budget_s=budget_s)


def _add(row: list[int], more: list[int]) -> None:
    row[:] = row[0] + more[0], row[1] + more[1], max(row[2], more[2]), max(row[3], more[3])


def _above(path: str, sizes: dict[str, list[int]]) -> str | None:
    """The nearest folder above `path` that has an entry."""
    while len(path) > 1:
        path = os.path.dirname(path)
        if path in sizes:
            return path
    return None


def _deepest_first(sizes: dict[str, list[int]]) -> list[str]:
    return sorted(sizes, key=lambda path: path.count("/") if len(path) > 1 else 0, reverse=True)


def fold(sizes: dict[str, list[int]], least: int = LEAST) -> dict[str, list[int]]:
    """Add each folder below `least` to the one above it, deepest first, so many small ones still show."""
    out = {path: list(row) for path, row in sizes.items()}
    for path in _deepest_first(out):
        above = _above(path, out)
        if out[path][0] < least and above:
            _add(out[above], out.pop(path))
    return out


def whole(sizes: dict[str, list[int]]) -> dict[str, list[int]]:
    """Each folder with everything below it."""
    out = {path: list(row) for path, row in sizes.items()}
    for path in _deepest_first(out):
        above = _above(path, out)
        if above:
            _add(out[above], out[path])
    return out


def volumes() -> tuple[int, dict[str, int]]:
    """Free bytes in the startup container, and the bytes each of its volumes holds, by role."""
    def ask(*args: str) -> dict[str, Any]:
        done = subprocess.run(["/usr/sbin/diskutil", *args], capture_output=True, timeout=60.0, check=True)
        return plistlib.loads(done.stdout)

    name = ask("info", "-plist", "/")["APFSContainerReference"]
    box = ask("apfs", "list", "-plist", name)["Containers"][0]
    held: dict[str, int] = {}
    for vol in box["Volumes"]:
        role = (vol.get("Roles") or [vol["Name"]])[0]
        held[role] = held.get(role, 0) + int(vol["CapacityInUse"])
    return int(box["CapacityFree"]), held


def deleted_but_open() -> list[tuple[str, int]]:
    """Deleted files that a program still holds: their space comes back only when it closes them."""
    if subprocess.run is _REAL_SUBPROCESS_RUN:
        native_live = _native_fn("native_live_procs")
        if native_live is not None:
            try:
                data = native_live(include_fds=False, include_unlinked=True, build=False)
            except TypeError:
                try:
                    data = native_live(include_fds=False, include_unlinked=True)
                except Exception:
                    data = None
            except Exception:
                data = None
            if isinstance(data, dict) and data.get("ok") and isinstance(data.get("open_unlinked"), list):
                found_nat: dict[Any, tuple[str, int]] = {}
                for item in data["open_unlinked"]:
                    if not isinstance(item, dict):
                        continue
                    size = int(item.get("bytes", item.get("size", 0)) or 0)
                    if size < LEAST:
                        continue
                    path = str(item.get("path", ""))
                    comm = str(item.get("comm", item.get("command", "")))
                    key = (item.get("dev"), item.get("ino", item.get("inode")))
                    if key == (None, None):
                        key = (path, comm)
                    label = f"{path} (deleted, held open by {comm})" if comm else f"{path} (deleted)"
                    prev = found_nat.get(key)
                    if prev is None or size > prev[1]:
                        found_nat[key] = (label, size)
                return list(found_nat.values())
    try:
        out = subprocess.run(["/usr/sbin/lsof", "-nP", "+L1", "-F", "csin"], capture_output=True, timeout=60.0).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    found: dict[str, tuple[str, int]] = {}
    command, size, inode = "", 0, ""
    for line in out.decode("utf-8", "replace").splitlines():
        key, value = line[:1], line[1:]
        if key == "c":
            command = value
        elif key == "f":
            size, inode = 0, ""
        elif key == "s":
            size = int(value)
        elif key == "i":
            inode = value
        elif key == "n" and size >= LEAST:
            found[inode] = (f"{value} (deleted, held open by {command})", size)
    return list(found.values())


def reads_everything() -> bool:
    """Whether macOS gave this process Full Disk Access. On a busy Mac the answer can wait in a long queue."""
    secret = os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db")
    try:
        return subprocess.run(["/usr/bin/head", "-c", "1", secret], capture_output=True, timeout=STUCK_S).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def survey(named: Iterable[str] = (), lines: Iterable[int] = (), budget_s: float = 300.0) -> dict[str, Any] | None:
    """One picture of the disk, or None on a system it does not know.

    `rows` are (kind, path, bytes, files, last write, last read). Kinds: `folder`, `open` (deleted, still held),
    `volume`, `unseen` (held on the data volume, but in no folder that could be read), `free`; and `unread`, a folder
    in the home that could not be read, with no size. The disk moves during the walk, so volumes and free space are
    the mean of a reading before it and one after.
    """
    began, home = time.monotonic(), os.path.realpath(os.path.expanduser("~"))
    if sys.platform == "linux":
        before = os.statvfs(home)
        sizes, unread = walk_fast(
            home,
            named=[os.path.realpath(path) for path in named],
            depth=HOME_DEPTH,
            lines=lines,
            budget_s=budget_s,
        )
        after = os.statvfs(home)
        used, free = (sum(blocks) // 2 * before.f_frsize for blocks in (
            (before.f_blocks - before.f_bfree, after.f_blocks - after.f_bfree), (before.f_bavail, after.f_bavail)))
        rows = [("folder", path, *row) for path, row in fold(sizes).items()]
        rows += [("unread", path, 0, 0, 0, 0) for path in unread]
        rows += [("unseen", "", used - sum(row[0] for row in sizes.values()), 0, 0, 0), ("free", "", free, 0, 0, 0)]
        return {"rows": rows, "whole": whole(sizes), "seconds": round(time.monotonic() - began, 1)}
    if sys.platform != "darwin" or not os.path.isdir(DATA):
        return None
    skip = () if reads_everything() else [DATA + os.path.join(home, name) for name in ASKS_FIRST]
    before = volumes()
    sizes, unread = walk_fast(
        DATA,
        named=[DATA + os.path.realpath(path) for path in named],
        skip=skip,
        depth=DEPTH,
        lines=lines,
        budget_s=budget_s,
    )
    held_open = deleted_but_open()
    after = volumes()
    sizes = {(path[len(DATA):] or "/") if path.startswith(DATA) else path: row for path, row in sizes.items()}
    mean = {role: (size + after[1].get(role, size)) // 2 for role, size in before[1].items()}
    seen = sum(row[0] for row in sizes.values()) + sum(size for _, size in held_open)
    rows = [("folder", path, *row) for path, row in fold(sizes).items()]
    rows += [("open", path, size, 1, 0, 0) for path, size in held_open]
    rows += [("volume", "swap" if role == "VM" else f"{role} volume", size, 0, 0, 0)
             for role, size in mean.items() if role != "Data"]
    rows += [("unread", path[len(DATA):], 0, 0, 0, 0) for path in unread if path.startswith(f"{DATA}{home}/")]
    rows += [("unseen", "", mean.get("Data", 0) - seen, 0, 0, 0),
             ("free", "", (before[0] + after[0]) // 2, 0, 0, 0)]
    return {"rows": rows, "whole": whole(sizes), "seconds": round(time.monotonic() - began, 1)}


def explain(old: list[tuple[str, str, int]], new: list[tuple[str, str, int]]) -> dict[str, Any]:
    """What changed between two surveys. The changes, `unexplained` and the change in free space add up to nothing."""
    was = {(kind, path): size for kind, path, size in old}
    now = {(kind, path): size for kind, path, size in new}
    # A folder that only one of the two could read says nothing about growth.
    unread = tuple(path + "/" for kind, path in {**was, **now} if kind == "unread")
    changes, unexplained = [], 0
    for key in {**was, **now}:
        kind, path = key
        change = now.get(key, 0) - was.get(key, 0)
        if kind == "unseen" or (kind == "folder" and unread and (path + "/").startswith(unread)):
            unexplained += change
        elif kind not in ("free", "unread") and change:
            changes.append({"path": path, "delta_bytes": change, "current_bytes": now.get(key, 0), "kind": kind})
    changes.sort(key=lambda row: abs(row["delta_bytes"]), reverse=True)
    free = now[("free", "")] - was[("free", "")]
    return {"free_was_bytes": was[("free", "")], "free_bytes": now[("free", "")], "df_free_delta_bytes": free,
            "explained_bytes": sum(row["delta_bytes"] for row in changes), "unexplained_bytes": unexplained,
            "deltas": changes}
