"""Kernel-native Btrfs sysfs and POSIX storage health probes."""
from __future__ import annotations

import glob
import os
import sys
from typing import Iterable

from disk_os.apfs import ApfsEngine
from disk_os.traits import FsHealth


def _read_int(path: str, default: int | None = None) -> int | None:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return int(handle.read().strip())
    except (OSError, ValueError):
        return default


def _profile_ratio(alloc_kind_dir: str) -> float:
    """Infer physical replication multiplier from Btrfs sysfs profile subdirs."""
    ratios = {
        "dup": 2.0,
        "raid1": 2.0,
        "raid10": 2.0,
        "raid1c3": 3.0,
        "raid1c4": 4.0,
        "single": 1.0,
        "raid0": 1.0,
    }
    best = 1.0
    try:
        for entry in os.scandir(alloc_kind_dir):
            if entry.is_dir():
                r = ratios.get(entry.name.lower())
                if r and r > best:
                    best = r
    except OSError:
        return 1.0
    return best


def _find_btrfs_sysfs_dir(mount: str = "/", sysfs_root: str = "/sys/fs/btrfs") -> str | None:
    """Locate the Btrfs sysfs UUID directory for the mounted filesystem."""
    if not os.path.isdir(sysfs_root):
        return None
    candidates: list[str] = []
    for entry in sorted(os.listdir(sysfs_root)):
        full = os.path.join(sysfs_root, entry)
        if os.path.isdir(os.path.join(full, "allocation")) and os.path.isdir(
            os.path.join(full, "devices")
        ):
            candidates.append(full)
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    # Prefer the UUID matching mount's source device basename when multiple exist.
    mount_dev = _mount_source_basename(mount)
    if mount_dev:
        for cand in candidates:
            if os.path.exists(os.path.join(cand, "devices", mount_dev)):
                return cand
    return candidates[0]


def _mount_source_basename(mount: str) -> str | None:
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split(" - ", 1)
                if len(parts) != 2:
                    continue
                left = parts[0].split()
                right = parts[1].split()
                if len(left) >= 5 and left[4] == mount and len(right) >= 2:
                    src = right[1]
                    if src.startswith("/dev/"):
                        return os.path.basename(os.path.realpath(src))
    except OSError:
        return None
    return None


class PosixEngine:
    """Portable statvfs storage health fallback."""

    def fs_health(self, mount: str = "/") -> FsHealth:
        st = os.statvfs(mount)
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        used = max(0, total - (st.f_bfree * st.f_frsize))
        return FsHealth(
            engine="posix",
            mount=mount,
            device_bytes=total,
            allocated_bytes=used,
            unallocated_bytes=free,
            df_free_bytes=free,
            df_total_bytes=total,
            data_alloc_bytes=total,
            data_used_bytes=used,
            meta_phys_alloc_bytes=0,
            meta_phys_used_bytes=0,
            meta_ratio=1.0,
            dynamic_reclaim=None,
            fs_uuid=None,
        )


class BtrfsEngine:
    """Zero-privilege Btrfs telemetry from /sys/fs/btrfs."""

    def __init__(self, sysfs_root: str = "/sys/fs/btrfs") -> None:
        self._sysfs_root = sysfs_root

    def fs_health(self, mount: str = "/") -> FsHealth:
        fs_dir = _find_btrfs_sysfs_dir(mount, self._sysfs_root)
        if not fs_dir:
            return PosixEngine().fs_health(mount)

        alloc = os.path.join(fs_dir, "allocation")
        # Linux sysfs devices/*/size reports 512-byte sectors.
        sector_files: Iterable[str] = glob.glob(os.path.join(fs_dir, "devices", "*", "size"))
        device_bytes = sum((_read_int(p, 0) or 0) * 512 for p in sector_files)

        d_ratio = _profile_ratio(os.path.join(alloc, "data"))
        m_ratio = _profile_ratio(os.path.join(alloc, "metadata"))
        s_ratio = _profile_ratio(os.path.join(alloc, "system"))

        d_alloc = _read_int(os.path.join(alloc, "data", "total_bytes"), 0) or 0
        d_used = _read_int(os.path.join(alloc, "data", "bytes_used"), 0) or 0
        m_alloc = _read_int(os.path.join(alloc, "metadata", "total_bytes"), 0) or 0
        m_used = _read_int(os.path.join(alloc, "metadata", "bytes_used"), 0) or 0
        s_alloc = _read_int(os.path.join(alloc, "system", "total_bytes"), 0) or 0

        data_phys_alloc = int(d_alloc * d_ratio)
        meta_phys_alloc = int(m_alloc * m_ratio)
        meta_phys_used = int(m_used * m_ratio)
        sys_phys_alloc = int(s_alloc * s_ratio)

        allocated_bytes = data_phys_alloc + meta_phys_alloc + sys_phys_alloc
        unallocated_bytes = max(0, device_bytes - allocated_bytes)

        st = os.statvfs(mount)
        df_total = st.f_blocks * st.f_frsize
        df_free = st.f_bavail * st.f_frsize

        dyn = _read_int(os.path.join(alloc, "data", "dynamic_reclaim"), None)

        return FsHealth(
            engine="btrfs",
            mount=mount,
            device_bytes=device_bytes,
            allocated_bytes=allocated_bytes,
            unallocated_bytes=unallocated_bytes,
            df_free_bytes=df_free,
            df_total_bytes=df_total,
            data_alloc_bytes=data_phys_alloc,
            data_used_bytes=int(d_used * d_ratio),
            meta_phys_alloc_bytes=meta_phys_alloc,
            meta_phys_used_bytes=meta_phys_used,
            meta_ratio=m_ratio,
            dynamic_reclaim=dyn,
            fs_uuid=os.path.basename(fs_dir),
        )


def detect_engine(mount: str = "/") -> BtrfsEngine | ApfsEngine | PosixEngine:
    if sys.platform == "darwin":
        return ApfsEngine()
    if _find_btrfs_sysfs_dir(mount):
        return BtrfsEngine()
    return PosixEngine()
