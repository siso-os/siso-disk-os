"""Internal protocol boundaries for storage, archive, and lease adapters."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class FsHealth:
    engine: str
    mount: str
    device_bytes: int
    allocated_bytes: int
    unallocated_bytes: int
    df_free_bytes: int
    df_total_bytes: int
    data_alloc_bytes: int
    data_used_bytes: int
    meta_phys_alloc_bytes: int
    meta_phys_used_bytes: int
    meta_ratio: float
    dynamic_reclaim: int | None
    fs_uuid: str | None = None

    @property
    def meta_slack_bytes(self) -> int:
        return max(0, self.meta_phys_alloc_bytes - self.meta_phys_used_bytes)

    @property
    def meta_pct_of_disk(self) -> float:
        if self.device_bytes <= 0:
            return 0.0
        return round((self.meta_phys_alloc_bytes / self.device_bytes) * 100.0, 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "mount": self.mount,
            "fs_uuid": self.fs_uuid,
            "device_bytes": self.device_bytes,
            "allocated_bytes": self.allocated_bytes,
            "unallocated_bytes": self.unallocated_bytes,
            "df_free_bytes": self.df_free_bytes,
            "df_total_bytes": self.df_total_bytes,
            "data_alloc_bytes": self.data_alloc_bytes,
            "data_used_bytes": self.data_used_bytes,
            "meta_phys_alloc_bytes": self.meta_phys_alloc_bytes,
            "meta_phys_used_bytes": self.meta_phys_used_bytes,
            "meta_slack_bytes": self.meta_slack_bytes,
            "meta_pct_of_disk": self.meta_pct_of_disk,
            "meta_ratio": self.meta_ratio,
            "dynamic_reclaim": self.dynamic_reclaim,
        }


class StorageEngine(Protocol):
    """Filesystem telemetry and safe-reclamation contract."""

    def fs_health(self, mount: str = "/") -> FsHealth: ...


class ArchiveBackend(Protocol):
    """Off-host archival and independent restore verification contract."""

    def preflight(self, target: str) -> dict[str, Any]: ...
    def verify(self, receipt_id: str) -> bool: ...


class LeaseProducer(Protocol):
    """Read-only discovery of active owners holding a workspace path."""

    def discover_active(self) -> set[str]: ...
