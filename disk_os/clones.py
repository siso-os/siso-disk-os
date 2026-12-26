"""Clone-aware unique-byte accounting for copy-on-write filesystems (APFS clonefile, Btrfs/XFS reflink).

`du`, `st_blocks` and every region total in index.sqlite count each clone of a file in full. On one Mac (11 Dec)
27 of 31 lanes of a repo shared one physical copy of node_modules (cloned from a deps store with `cp -c`), so du
reported 54 GiB where about 8 GiB was real, and every agent chased reclaim that freeing would never return.

Linux compares complete FIEMAP layouts for whole-file identity. For equal-sized files and hardlinks the
survey counts matching shared (physical address, length) ranges once. Differently split ranges, unmatched
sizes, unreported sharing and incomplete maps count as unique (an upper bound). On macOS, getattrlistbulk
reads APFS clone IDs, falling back to the first F_LOG2PHYS_EXT offset where bulk reads are unsupported.
"""
from __future__ import annotations

import contextlib
import ctypes
import fcntl
import os
import platform
import stat as stat_mod
import struct
import time
from typing import Any, NamedTuple

from disk_os.sight import (
    _FILE as _SIGHT_FILE,
    _FOLDER as _SIGHT_FOLDER,
    _HEAD as _SIGHT_HEAD,
    _OPTIONS as _SIGHT_OPTIONS,
    _SHARES_ALL_BLOCKS as _SIGHT_SHARES_ALL_BLOCKS,
    _TAIL as _SIGHT_TAIL,
    _WANTED as _SIGHT_WANTED,
)

_SYSTEM = platform.system()

# macOS <sys/fcntl.h>: struct log2phys { unsigned int l2p_flags; off_t l2p_contigbytes; off_t l2p_devoffset; }
# under #pragma pack(4): 20 bytes, no padding.
F_LOG2PHYS_EXT = 65
_L2P = struct.Struct("=Iqq")

# Linux <linux/fiemap.h>.
FS_IOC_FIEMAP = 0xC020660B
_FIEMAP_HDR = struct.Struct("=QQIIII")  # fm_start, fm_length, fm_flags, fm_mapped_extents, fm_extent_count, fm_reserved
_FIEMAP_EXT = struct.Struct("=QQQQQIIII")  # logical, physical, length, reserved64[2], flags, reserved[3]
FIEMAP_EXTENT_LAST = 0x1
_FIEMAP_PAGE_SIZE = 64
_FIEMAP_MAX_PAGES = 256
FIEMAP_EXTENT_UNKNOWN = 0x2
FIEMAP_EXTENT_DELALLOC = 0x4
FIEMAP_EXTENT_DATA_INLINE = 0x200
FIEMAP_EXTENT_SHARED = 0x2000
_UNMAPPABLE = FIEMAP_EXTENT_UNKNOWN | FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_DATA_INLINE


class _LinuxLayout(NamedTuple):
    size: int
    extents: tuple[tuple[int, int, int, bool], ...]  # logical, physical, length, shared

    @property
    def shared_bytes(self) -> int:
        return sum(min(length, self.size - start) for start, _, length, shared in self.extents if shared)

    @property
    def is_fully_cloned(self) -> bool:
        return self.size > 0 and self.shared_bytes == self.size


def _linux_layout(fd: int) -> _LinuxLayout | None:
    """A partial or stalled FIEMAP reply never establishes whole-file identity."""
    buf = bytearray(_FIEMAP_HDR.size + _FIEMAP_PAGE_SIZE * _FIEMAP_EXT.size)
    extents = []
    start = 0
    try:
        size = os.fstat(fd).st_size
        for _ in range(_FIEMAP_MAX_PAGES):
            _FIEMAP_HDR.pack_into(buf, 0, start, (1 << 64) - 1 - start, 0, 0, _FIEMAP_PAGE_SIZE, 0)
            fcntl.ioctl(fd, FS_IOC_FIEMAP, buf, True)
            mapped = _FIEMAP_HDR.unpack_from(buf)[3]
            if not 0 < mapped <= _FIEMAP_PAGE_SIZE:
                return None
            for i in range(mapped):
                offset = _FIEMAP_HDR.size + i * _FIEMAP_EXT.size
                logical, physical, length, _, _, flags, *_ = _FIEMAP_EXT.unpack_from(buf, offset)
                if (flags & _UNMAPPABLE or not physical or not length or logical < start
                        or logical >= size or logical + length >= 1 << 64):
                    return None
                extents.append((logical, physical, length, bool(flags & FIEMAP_EXTENT_SHARED)))
                start = logical + length
                if flags & FIEMAP_EXTENT_LAST:
                    return _LinuxLayout(size, tuple(extents)) if i == mapped - 1 else None
    except OSError:
        return None
    return None


def physical_key_fd(fd: int) -> int | _LinuxLayout | None:
    """Hashable physical identity, or None when the kernel cannot establish it."""
    if _SYSTEM == "Darwin":
        try:
            out = fcntl.fcntl(fd, F_LOG2PHYS_EXT, _L2P.pack(0, 4096, 0))
        except OSError:
            return None
        _flags, _contig, devoffset = _L2P.unpack(out)
        return int(devoffset) if devoffset > 0 else None
    if _SYSTEM == "Linux":
        return _linux_layout(fd)
    return None


def physical_key(path: str) -> int | _LinuxLayout | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        return physical_key_fd(fd)
    finally:
        os.close(fd)


def _alloc(st: os.stat_result) -> int:
    blocks = getattr(st, "st_blocks", None)
    return int(blocks) * 512 if blocks is not None else int(st.st_size)


def unique_usage(
    roots: list[str],
    depth: int = 1,
    min_bytes: int = 0,
    budget_s: float = 600.0,
) -> dict[str, Any]:
    """Walk `roots` (one filesystem each, no symlinks) and report logical vs physical bytes per region.

    A region is the path `depth` levels below its root (`depth=0`: the root itself). For each region:
    - logical_bytes: what du reports (every clone and copy counted in full, hardlinks once).
    - physical_bytes: each physical file counted once, among files whose clones all sit in this region.
    - cross_shared_bytes: physical files this region shares with another scanned region (counted once overall,
      listed against every region that references them).
    Files below `min_bytes` are not mapped and count as physical (cheap upper bound).
    """
    deadline = time.monotonic() + budget_s
    region_names: list[str] = []
    region_index: dict[str, int] = {}
    logical: list[int] = []
    unmapped: list[int] = []
    files: list[int] = []
    # key -> [bytes, region_idx]; region_idx -1 once a second region references it.
    # (device, kind, identity): 0 offset, 1 APFS clone ID, 2 Linux physical range.
    keys: dict[tuple[int, int, int | tuple[int, int]], list[int]] = {}
    multi: dict[tuple[int, int, int | tuple[int, int]], set[int]] = {}
    hardlinks: set[tuple[int, int]] = set()
    # Non-bulk path skips physical_key() (open/ioctl/close) for unique (st_dev, st_size) single-link files.
    pending_unique: dict[tuple[int, int], tuple[int, int, str, int]] = {}
    multi_size: set[tuple[int, int]] = set()
    truncated = False
    mapped_files = 0
    unmappable_files = 0
    used_bulk = False

    def _record_key(key: tuple[int, int, int | tuple[int, int]], size: int, ridx: int) -> None:
        slot = keys.get(key)
        if slot is None:
            keys[key] = [size, ridx]
        elif slot[1] != ridx:
            if slot[1] >= 0:
                multi[key] = {slot[1], ridx}
                slot[1] = -1
            else:
                multi[key].add(ridx)

    def _map_path(st_dev: int, path: str, size: int, ridx: int) -> None:
        nonlocal mapped_files, unmappable_files
        pk = physical_key(path)
        if pk is None:
            unmappable_files += 1
            unmapped[ridx] += size
            return
        mapped_files += 1
        if isinstance(pk, _LinuxLayout):
            # Allocation can differ from logical length (sparse or compressed files).
            # Never attribute more shared space than the file actually occupies.
            remaining = size
            for _, physical, length, shared in pk.extents:
                if shared and length <= remaining:
                    _record_key((st_dev, 2, (physical, length)), length, ridx)
                    remaining -= length
            unmapped[ridx] += remaining
        else:
            _record_key((st_dev, 0, pk), size, ridx)

    def _region_for(root: str, path: str) -> int:
        if depth <= 0:
            name = root
        else:
            rel = os.path.relpath(path, root)
            parts = rel.split(os.sep)
            name = os.path.join(root, *parts[:depth]) if parts and parts[0] != "." else root
        idx = region_index.get(name)
        if idx is None:
            idx = len(region_names)
            region_index[name] = idx
            region_names.append(name)
            logical.append(0)
            unmapped.append(0)
            files.append(0)
        return idx

    def _scan_dir_plain(root: str, cur: str, cur_depth: int, root_dev: int, stack: list[tuple[str, int]]) -> None:
        try:
            it = os.scandir(cur)
        except OSError:
            return
        with it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat_mod.S_ISDIR(st.st_mode):
                    if st.st_dev == root_dev:
                        stack.append((entry.path, cur_depth + 1))
                    continue
                if not stat_mod.S_ISREG(st.st_mode):
                    continue
                size = _alloc(st)
                if size <= 0:
                    continue
                if st.st_nlink > 1:
                    hk = (st.st_dev, st.st_ino)
                    if hk in hardlinks:
                        continue
                    hardlinks.add(hk)
                ridx = _region_for(root, entry.path)
                logical[ridx] += size
                files[ridx] += 1
                if size < min_bytes:
                    unmapped[ridx] += size
                    continue
                sk = (st.st_dev, st.st_size)
                if st.st_nlink > 1 or sk in multi_size:
                    prev = pending_unique.pop(sk, None)
                    if prev is not None:
                        _map_path(*prev)
                    multi_size.add(sk)
                    _map_path(st.st_dev, entry.path, size, ridx)
                elif sk in pending_unique:
                    prev = pending_unique.pop(sk)
                    multi_size.add(sk)
                    _map_path(*prev)
                    _map_path(st.st_dev, entry.path, size, ridx)
                else:
                    pending_unique[sk] = (st.st_dev, entry.path, size, ridx)

    lib: Any = None
    buf: Any = None
    view: Any = None
    wanted: Any = None
    options: Any = None
    room: Any = None
    if _SYSTEM == "Darwin":
        try:
            lib = ctypes.CDLL(None, use_errno=True)
            with contextlib.suppress(AttributeError):
                lib.setiopolicy_np(3, 0, 1)  # never fetch dataless cloud files
                lib.setiopolicy_np(2, 0, 1)  # leave access times unchanged
            buf = ctypes.create_string_buffer(1 << 18)
            view = memoryview(buf).cast("B")
            wanted = ctypes.byref(_SIGHT_WANTED)
            options = ctypes.c_uint64(_SIGHT_OPTIONS)
            room = ctypes.c_size_t(len(buf))
        except OSError:
            lib = None

    head = _SIGHT_HEAD.unpack_from
    tail = _SIGHT_TAIL.unpack_from

    for root in roots:
        root = os.path.realpath(os.path.expanduser(root))
        try:
            root_dev = os.lstat(root).st_dev
        except OSError:
            continue
        stack: list[tuple[str, int]] = [(root, 0)]
        while stack:
            if time.monotonic() > deadline:
                truncated = True
                break
            cur, cur_depth = stack.pop()
            if lib is None:
                _scan_dir_plain(root, cur, cur_depth, root_dev, stack)
                continue
            try:
                fd = os.open(cur, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError:
                continue
            fallback = False
            try:
                if os.fstat(fd).st_dev != root_dev:
                    continue
                dir_ridx = _region_for(root, cur) if (depth <= 0 or cur_depth >= depth) else -1
                seen_any = False
                while True:
                    if time.monotonic() > deadline:
                        truncated = True
                        break
                    count = lib.getattrlistbulk(fd, wanted, buf, room, options)
                    if count < 0:
                        if not seen_any:
                            fallback = True
                        break
                    if count == 0:
                        break
                    seen_any = True
                    used_bulk = True
                    at = 0
                    for _ in range(count):
                        length, _c, _v, _d, _f, _k, name_at, name_len, kind, _w1, _w2, _r1, _r2, number = head(view, at)
                        if kind == _SIGHT_FILE:
                            n_links, size, clone, flags = tail(view, at + 76)
                            if size > 0:
                                if n_links > 1:
                                    hk = (root_dev, number)
                                    if hk in hardlinks:
                                        at += length
                                        continue
                                    hardlinks.add(hk)
                                if dir_ridx >= 0:
                                    ridx = dir_ridx
                                else:
                                    start = at + 24 + name_at
                                    name = os.fsdecode(bytes(view[start:start + name_len - 1]))
                                    ridx = _region_for(root, os.path.join(cur, name))
                                logical[ridx] += size
                                files[ridx] += 1
                                if size < min_bytes:
                                    unmapped[ridx] += size
                                elif (flags & _SIGHT_SHARES_ALL_BLOCKS) and clone != 0:
                                    mapped_files += 1
                                    _record_key((root_dev, 1, clone), size, ridx)
                                elif flags & _SIGHT_SHARES_ALL_BLOCKS:
                                    # Unpopulated clone ID (0): never collapse unrelated files.
                                    unmappable_files += 1
                                    unmapped[ridx] += size
                                else:
                                    unmapped[ridx] += size
                        elif kind == _SIGHT_FOLDER:
                            start = at + 24 + name_at
                            name = os.fsdecode(bytes(view[start:start + name_len - 1]))
                            stack.append((os.path.join(cur, name), cur_depth + 1))
                        at += length
                    if truncated:
                        break
            finally:
                os.close(fd)
            if fallback:
                _scan_dir_plain(root, cur, cur_depth, root_dev, stack)
        if truncated:
            break

    # Unique-size single-link files left in pending_unique never needed open()/ioctl().
    for _st_dev, _path, size, ridx in pending_unique.values():
        unmapped[ridx] += size

    physical = list(unmapped)
    cross = [0] * len(region_names)
    cross_total = 0
    for key, (size, ridx) in keys.items():
        if ridx >= 0:
            physical[ridx] += size
        else:
            cross_total += size
            for r in multi[key]:
                cross[r] += size

    regions = [
        {
            "path": region_names[i],
            "logical_bytes": logical[i],
            "physical_bytes": physical[i],
            "cross_shared_bytes": cross[i],
            "clone_saved_bytes": max(0, logical[i] - physical[i] - cross[i]),
            "files": files[i],
        }
        for i in range(len(region_names))
    ]
    regions.sort(key=lambda r: r["physical_bytes"], reverse=True)
    total_logical = sum(logical)
    total_physical = sum(physical) + cross_total
    mapper = (
        ("getattrlistbulk" if (used_bulk or lib is not None) else "F_LOG2PHYS_EXT")
        if _SYSTEM == "Darwin"
        else ("FIEMAP" if _SYSTEM == "Linux" else "none")
    )
    return {
        "mapper": mapper,
        "roots": [os.path.realpath(os.path.expanduser(r)) for r in roots],
        "depth": depth,
        "min_bytes": min_bytes,
        "truncated": truncated,
        "mapped_files": mapped_files,
        "unmappable_files": unmappable_files,
        "total_logical_bytes": total_logical,
        "total_physical_bytes": total_physical,
        "cross_shared_bytes": cross_total,
        "clone_saved_bytes": max(0, total_logical - total_physical),
        "regions": regions,
    }
