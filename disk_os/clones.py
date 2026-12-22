"""Clone-aware unique-byte accounting for copy-on-write filesystems (APFS clonefile, Btrfs/XFS reflink).

`du`, `st_blocks` and every region total in index.sqlite count each clone of a file in full. On one Mac (11 Dec)
27 of 31 lanes of a repo shared one physical copy of node_modules (cloned from a deps store with `cp -c`), so du
reported 54 GiB where about 8 GiB was real, and every agent chased reclaim that freeing would never return.

This module keys every regular file by the physical address of its first extent (macOS `F_LOG2PHYS_EXT`, Linux
`FS_IOC_FIEMAP`) and counts each physical file once. Read-only: files are opened O_RDONLY and never written.

Limits, stated so nobody over-trusts it: the key is the first extent only, so a clone that was later partly
rewritten still counts as shared; bytes shared with files outside the scanned roots count as unique to the region
that holds them (an upper bound); files the kernel cannot map (inline, delalloc, errors) count as unique.
"""
from __future__ import annotations

import fcntl
import os
import platform
import stat as stat_mod
import struct
import time
from typing import Any

_SYSTEM = platform.system()

# macOS <sys/fcntl.h>: struct log2phys { unsigned int l2p_flags; off_t l2p_contigbytes; off_t l2p_devoffset; }
# under #pragma pack(4): 20 bytes, no padding.
F_LOG2PHYS_EXT = 65
_L2P = struct.Struct("=Iqq")

# Linux <linux/fiemap.h>.
FS_IOC_FIEMAP = 0xC020660B
_FIEMAP_HDR = struct.Struct("=QQIIII")  # fm_start, fm_length, fm_flags, fm_mapped_extents, fm_extent_count, fm_reserved
_FIEMAP_EXT = struct.Struct("=QQQQQIIII")  # logical, physical, length, reserved64[2], flags, reserved[3]
FIEMAP_EXTENT_UNKNOWN = 0x2
FIEMAP_EXTENT_DELALLOC = 0x4
FIEMAP_EXTENT_DATA_INLINE = 0x200
FIEMAP_EXTENT_SHARED = 0x2000
_UNMAPPABLE = FIEMAP_EXTENT_UNKNOWN | FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_DATA_INLINE


def physical_key_fd(fd: int) -> int | None:
    """Device byte offset of the file's first data extent, or None when the kernel cannot say."""
    if _SYSTEM == "Darwin":
        try:
            out = fcntl.fcntl(fd, F_LOG2PHYS_EXT, _L2P.pack(0, 4096, 0))
        except OSError:
            return None
        _flags, _contig, devoffset = _L2P.unpack(out)
        return int(devoffset) if devoffset > 0 else None
    if _SYSTEM == "Linux":
        buf = bytearray(_FIEMAP_HDR.size + _FIEMAP_EXT.size)
        _FIEMAP_HDR.pack_into(buf, 0, 0, 0xFFFFFFFFFFFFFFFF, 0, 0, 1, 0)
        try:
            fcntl.ioctl(fd, FS_IOC_FIEMAP, buf, True)
        except OSError:
            return None
        mapped = _FIEMAP_HDR.unpack_from(buf, 0)[3]
        if mapped < 1:
            return None
        ext = _FIEMAP_EXT.unpack_from(buf, _FIEMAP_HDR.size)
        physical, flags = ext[1], ext[5]
        if flags & _UNMAPPABLE or physical <= 0:
            return None
        return int(physical)
    return None


def physical_key(path: str) -> int | None:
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
    keys: dict[tuple[int, int], list[int]] = {}
    multi: dict[tuple[int, int], set[int]] = {}
    hardlinks: set[tuple[int, int]] = set()
    truncated = False
    mapped_files = 0
    unmappable_files = 0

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

    for root in roots:
        root = os.path.realpath(os.path.expanduser(root))
        try:
            root_dev = os.lstat(root).st_dev
        except OSError:
            continue
        stack = [root]
        while stack:
            if time.monotonic() > deadline:
                truncated = True
                break
            cur = stack.pop()
            try:
                it = os.scandir(cur)
            except OSError:
                continue
            with it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat_mod.S_ISDIR(st.st_mode):
                        if st.st_dev == root_dev:
                            stack.append(entry.path)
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
                    pk = physical_key(entry.path)
                    if pk is None:
                        unmappable_files += 1
                        unmapped[ridx] += size
                        continue
                    mapped_files += 1
                    key = (st.st_dev, pk)
                    slot = keys.get(key)
                    if slot is None:
                        keys[key] = [size, ridx]
                    elif slot[1] != ridx:
                        if slot[1] >= 0:
                            multi[key] = {slot[1], ridx}
                            slot[1] = -1
                        else:
                            multi[key].add(ridx)
        if truncated:
            break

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
    return {
        "mapper": "F_LOG2PHYS_EXT" if _SYSTEM == "Darwin" else ("FIEMAP" if _SYSTEM == "Linux" else "none"),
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
