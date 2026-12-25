"""macOS APFS storage health adapter (container free space + Volume UUID probe)."""
from __future__ import annotations

import os
import plistlib
import subprocess

from disk_os.traits import FsHealth


class ApfsEngine:
    """macOS APFS health probe using statvfs and diskutil -plist."""

    def fs_health(self, mount: str = "/") -> FsHealth:
        st = os.statvfs(mount)
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        used = max(0, total - (st.f_bfree * st.f_frsize))
        fs_uuid: str | None = None

        try:
            proc = subprocess.run(
                ["/usr/sbin/diskutil", "info", "-plist", mount],
                capture_output=True,
                timeout=5.0,
            )
            if proc.returncode == 0 and proc.stdout:
                info = plistlib.loads(proc.stdout)
                if info.get("VolumeUUID"):
                    fs_uuid = str(info["VolumeUUID"])
                if info.get("APFSContainerSize"):
                    total = int(info["APFSContainerSize"])
                container_free = info.get("APFSContainerFree")
                if container_free is not None:
                    free = int(container_free)
                    used = max(0, total - free)
        except (OSError, subprocess.SubprocessError, ValueError):
            pass

        return FsHealth(
            engine="apfs",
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
            fs_uuid=fs_uuid,
        )
