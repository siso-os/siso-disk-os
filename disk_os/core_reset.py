"""Disk OS v4 Declarative Core Manifest Diff & Fail-Closed Reset-to-Core Engine.

Computes `Current Disk - Role Core Spec = Drift`, separates every item into four strict safety tiers:
  1. `tier_auto_safe`          - 100% deterministic zero-data-loss proof only
  2. `tier_save_then_prune`    - dirty/unpushed idle worktrees requiring verified `refs/archive/*` save first
  3. `tier_relocate_or_offload`- recipes/commands only; NEVER auto-deleted regardless of flags
  4. `tier_protected_report`   - L0 sacred, `.t3/userdata`, `.t3/backups`, pinned caches, local-only workspaces; NEVER mutated

Default execution mode is `apply=False` (pure read-only dry-run plan).
"""
from __future__ import annotations

import dataclasses
import os
import platform
import shlex
import shutil
import stat as stat_mod
import subprocess
import sys
import time
from typing import Any

from disk_os import autopilot, finished, fleet, mutator, optimize_audit, reapers, saves, scanner, tmpwatch
from disk_os.atlas import (
    GIB,
    MIB,
    PACK_CHURN_THRESHOLD,
    SQLITE_FREELIST_MIN_BYTES,
    SQLITE_FREELIST_MIN_PCT,
    UNOWNED_DRIFT_MIN_BYTES,
    VM_SPARSE_GAP_MIN_BYTES,
    generate_atlas,
)
from disk_os.btrfs import detect_engine
from disk_os.fs_ops import FsOpError, safe_rmdir_beneath
from disk_os.policy import DEFAULT_SACRED_BASENAMES, Policy
from disk_os.scratch import house_for_path, house_label

PROTECTED_DURABLE_MARKERS = (
    ".t3/userdata",
    ".t3/backups",
)

AUTO_SAFE_KINDS = frozenset({
    "unmount-leaked-loop",
    "prune-tmp-expired",
    "prune-versioned-cache",
    "prune-clean-worktree",
    "trim-old-pnpm-store",
    "prune-codesign-clone",
    "prune-over-budget-cache",
})


class _NullLeaseStore:
    """Minimal read-only stand-in for mutators that expect a LeaseStore when caller passes `store=None`."""

    def active_paths(self) -> set[str]:
        return set()

    def active_owners_for_path(self, _path: str) -> list[dict[str, Any]]:
        return []

    def record_receipt(self, **_kwargs: Any) -> dict[str, Any]:
        return {}


def _real(path: str) -> str:
    expanded = os.path.normpath(os.path.expanduser(path))
    if os.path.exists(expanded):
        try:
            return os.path.realpath(expanded)
        except OSError:
            pass
    return expanded


def _overlaps(a: str, b: str) -> bool:
    if not a or not b:
        return False
    a_n = a.rstrip(os.sep) or os.sep
    b_n = b.rstrip(os.sep) or os.sep
    return a_n == b_n or a_n.startswith(b_n + os.sep) or b_n.startswith(a_n + os.sep)


class _PathIndex:
    """O(depth) prefix index with exact bidirectional overlap semantics matching `_overlaps`."""

    __slots__ = ("exact", "ancestors")

    def __init__(self, paths: set[str] | frozenset[str] | tuple[str, ...] | list[str]) -> None:
        exact: set[str] = set()
        ancestors: set[str] = set()
        sep = os.sep
        for raw in paths:
            if not raw:
                continue
            p = raw.rstrip(sep) or sep
            if p != sep:
                exact.add(p)
            ancestors.add(p)
            idx = p.rfind(sep)
            while idx > 0:
                cur = p[:idx]
                if cur in ancestors:
                    break
                ancestors.add(cur)
                idx = p.rfind(sep, 0, idx)
        self.exact = exact
        self.ancestors = ancestors

    def overlaps(self, path: str) -> bool:
        if not path or not self.ancestors:
            return False
        sep = os.sep
        p = path.rstrip(sep) or sep
        if p in self.ancestors:
            return True
        if not self.exact:
            return False
        idx = p.rfind(sep)
        while idx > 0:
            if p[:idx] in self.exact:
                return True
            idx = p.rfind(sep, 0, idx)
        return False


@dataclasses.dataclass(frozen=True)
class _ProtectionContext:
    sacred_real: tuple[str, ...]
    self_real: tuple[str, ...]
    cache_pin_real: tuple[str, ...]
    live_paths: set[str]
    live_ok: bool
    leased_paths: set[str]
    leased_from_store: bool
    sacred_index: _PathIndex
    self_index: _PathIndex
    cache_pin_index: _PathIndex
    live_index: _PathIndex
    leased_index: _PathIndex


def _path_has_durable_t3_marker(path: str) -> bool:
    norm = path.replace("\\", "/").rstrip("/")
    for marker in PROTECTED_DURABLE_MARKERS:
        if f"/{marker}" in norm or norm.endswith(marker):
            return True
    # Also refuse if `path` is a parent directory containing `.t3/userdata` or `.t3/backups`!
    if os.path.isdir(path) and not os.path.islink(path):
        for marker in PROTECTED_DURABLE_MARKERS:
            if os.path.exists(os.path.join(path, *marker.split("/"))):
                return True
    return False


def _self_protected_paths() -> tuple[str, ...]:
    home = os.path.expanduser("~")
    state_home = os.environ.get("XDG_STATE_HOME", os.path.join(home, ".local", "state"))
    cache_home = os.environ.get("XDG_CACHE_HOME", os.path.join(home, ".cache"))
    return (
        _real(os.path.join(state_home, "siso-disk")),
        _real(os.path.join(cache_home, "siso-disk")),
    )


def _policy_cache_pins(policy: Policy) -> tuple[str, ...]:
    raw = getattr(policy, "cache_pin", ()) or ()
    return tuple(_real(str(p)) for p in raw if isinstance(p, str) and p.strip())


def _collect_live_paths(extra_prefixes: tuple[str, ...] = ()) -> tuple[set[str], bool]:
    """Fail-closed INV-10 live-process + open-FD + mmap probe (native first, Python fallback)."""
    try:
        return tmpwatch.collect_live_and_mapped_paths(extra_prefixes)
    except Exception:
        return (set(), False)


def _collect_leased_paths_checked(store: Any) -> tuple[set[str], bool]:
    if store is None:
        return (set(), True)
    if hasattr(store, "active_paths"):
        try:
            return ({os.path.realpath(p) for p in store.active_paths() if p}, True)
        except Exception:
            return (set(), False)
    return (set(), False)


def _collect_leased_paths(store: Any) -> set[str]:
    return _collect_leased_paths_checked(store)[0]


def _extra_live_prefixes(policy: Policy) -> tuple[str, ...]:
    return tuple(
        _real(r) + os.sep
        for r in (
            *policy.cache_paths,
            *policy.tmp_roots,
            *(c["root"] for c in policy.cache_keep_latest if isinstance(c, dict) and c.get("root")),
        )
        if r and os.path.isdir(os.path.expanduser(r))
    )


def _build_protection_context(
    policy: Policy,
    store: Any,
    extra_prefixes: tuple[str, ...] = (),
    *,
    live_tuple: tuple[set[str], bool] | None = None,
) -> _ProtectionContext:
    sacred_real = tuple(_real(sp) for sp in policy.sacred_paths if sp)
    self_real = _self_protected_paths()
    cache_pin_real = _policy_cache_pins(policy)
    if live_tuple is not None:
        live_paths, live_ok = live_tuple
    else:
        live_paths, live_ok = _collect_live_paths(extra_prefixes)
    leased_paths, leased_from_store = _collect_leased_paths_checked(store)
    return _ProtectionContext(
        sacred_real=sacred_real,
        self_real=self_real,
        cache_pin_real=cache_pin_real,
        live_paths=live_paths,
        live_ok=live_ok,
        leased_paths=leased_paths,
        leased_from_store=leased_from_store,
        sacred_index=_PathIndex(sacred_real),
        self_index=_PathIndex(self_real),
        cache_pin_index=_PathIndex(cache_pin_real),
        live_index=_PathIndex(live_paths),
        leased_index=_PathIndex(leased_paths),
    )


def _is_cross_tenant(path: str, policy: Policy) -> bool:
    """INV-28 fail-closed cross-tenant isolation check."""
    if not path:
        return False
    house = house_for_path(path)
    if not house:
        return False
    h_label = house_label(house).lower()
    p_tenant = (policy.tenant or "default").lower()
    if p_tenant != "default" and h_label != "default" and h_label != p_tenant:
        return True
    return False


def _protection_reason(
    path: str,
    policy: Policy,
    cache_pin: tuple[str, ...],
    live_paths: set[str],
    live_ok: bool,
    leased_paths: set[str],
    store: Any = None,
    *,
    allow_live_probe_skip: bool = False,
    ctx: _ProtectionContext | None = None,
) -> str | None:
    """Return a refusal reason if `path` is protected by ANY invariant, else None."""
    if not path:
        return "empty-path"
    real = _real(path)

    # INV-01: L0 and sacred paths always win.
    level, why = policy.classify(real)
    if level == "L0":
        return f"sacred-L0:{why}"
    if ctx is not None:
        if ctx.sacred_index.overlaps(real):
            return "sacred-path"
    else:
        for sp in policy.sacred_paths:
            if _overlaps(real, _real(sp)):
                return "sacred-path"
    parts = set(real.split(os.sep))
    for name in DEFAULT_SACRED_BASENAMES:
        if name.startswith(".") and name in parts:
            return f"sacred-segment:{name}"

    # Hard universal local-durable durability guard (`.t3/userdata`, `.t3/backups`).
    if _path_has_durable_t3_marker(real):
        return "protected-local-durable-t3"

    # Pinned caches never mutated.
    if ctx is not None:
        if ctx.cache_pin_index.overlaps(real):
            return "cache-pin"
        if ctx.self_index.overlaps(real):
            return "self-state-protected"
    else:
        for pin in cache_pin:
            if _overlaps(real, pin):
                return "cache-pin"
        # Disk OS's own state/cache directories never mutated.
        for own in _self_protected_paths():
            if _overlaps(real, own):
                return "self-state-protected"

    # INV-28: Cross-tenant wall.
    if _is_cross_tenant(real, policy):
        return "cross-tenant-boundary"

    # INV-10: Active PID / open FD / memory map (fail closed if probe unavailable).
    if not allow_live_probe_skip:
        if not live_ok:
            return "live-probe-unavailable"
        if ctx is not None:
            if ctx.live_index.overlaps(real):
                return "live-process-or-open-fd"
        elif any(_overlaps(real, lp) for lp in live_paths):
            return "live-process-or-open-fd"

    # Active lease check.
    if ctx is not None:
        if ctx.leased_index.overlaps(real):
            return "active-lease"
        if not ctx.leased_from_store and store is not None and hasattr(store, "active_owners_for_path"):
            try:
                if store.active_owners_for_path(real):
                    return "active-lease"
            except Exception:
                return "lease-check-failed"
    else:
        if any(_overlaps(real, lp) for lp in leased_paths):
            return "active-lease"
        if store is not None and hasattr(store, "active_owners_for_path"):
            try:
                if store.active_owners_for_path(real):
                    return "active-lease"
            except Exception:
                return "lease-check-failed"

    return None


def _filter_safe_policy(
    policy: Policy,
    cache_pin: tuple[str, ...],
    *,
    cache_paths_override: tuple[str, ...] | None = None,
    ctx: _ProtectionContext | None = None,
) -> Policy:
    """Return a copy of `policy` stripped of any L0/sacred/pinned/`.t3` entries from mutable lists."""
    sacred_idx = ctx.sacred_index if ctx is not None else _PathIndex(tuple(_real(sp) for sp in policy.sacred_paths if sp))
    pin_idx = ctx.cache_pin_index if ctx is not None else _PathIndex(cache_pin)
    self_idx = ctx.self_index if ctx is not None else _PathIndex(_self_protected_paths())

    def _ok_root(p: str) -> bool:
        rp = _real(p)
        if policy.classify(rp)[0] == "L0":
            return False
        if _path_has_durable_t3_marker(rp):
            return False
        if sacred_idx.overlaps(rp):
            return False
        if pin_idx.overlaps(rp):
            return False
        if self_idx.overlaps(rp):
            return False
        if _is_cross_tenant(rp, policy):
            return False
        return True

    raw_caches = policy.cache_paths if cache_paths_override is None else cache_paths_override
    safe_caches = tuple(p for p in raw_caches if _ok_root(p))
    safe_tmp = tuple(p for p in policy.tmp_roots if _ok_root(p))
    safe_keep = tuple(
        rule for rule in policy.cache_keep_latest
        if isinstance(rule, dict) and isinstance(rule.get("root"), str) and _ok_root(rule["root"])
    )
    safe_wt = tuple(p for p in policy.worktree_roots if _ok_root(p))
    return dataclasses.replace(
        policy,
        cache_paths=safe_caches,
        tmp_roots=safe_tmp,
        cache_keep_latest=safe_keep,
        worktree_roots=safe_wt,
    )


def _safe_dir_walk_check(entry_path: str, root_dev: int, policy: Policy, max_entries: int = 100_000) -> tuple[bool, str, int]:
    """Fail-closed subtree inspection before deleting a duplicate pnpm store or dead clone dir."""
    try:
        st = os.lstat(entry_path)
    except OSError as exc:
        return (False, f"lstat-error:{exc}", 0)
    if stat_mod.S_ISLNK(st.st_mode):
        return (False, "symlink-refused", 0)
    if not stat_mod.S_ISDIR(st.st_mode):
        return (False, "not-a-directory", 0)
    if st.st_uid != os.getuid():
        return (False, "not-owned-by-uid", 0)
    if st.st_dev != root_dev or os.path.ismount(entry_path):
        return (False, "mountpoint-or-xdev", 0)
    if policy.classify(entry_path)[0] == "L0" or _path_has_durable_t3_marker(entry_path):
        return (False, "protected-root", 0)

    total = 0
    seen = 0
    walk_failed = False

    def _on_err(_err: OSError) -> None:
        nonlocal walk_failed
        walk_failed = True

    real_entry = os.path.realpath(entry_path)
    for cur, dirs, files in os.walk(real_entry, topdown=True, followlinks=False, onerror=_on_err):
        if walk_failed:
            return (False, "unreadable-dir-fail-closed", 0)
        if ".git" in dirs or ".git" in files:
            return (False, "contains-git-checkout", 0)
        for d in dirs:
            seen += 1
            if seen > max_entries:
                return (False, "exceeds-walk-cap", 0)
            dp = os.path.join(cur, d)
            try:
                dst = os.lstat(dp)
            except OSError:
                return (False, "unreadable-subdir", 0)
            if stat_mod.S_ISLNK(dst.st_mode):
                continue
            if dst.st_dev != root_dev or os.path.ismount(dp):
                return (False, "nested-mount-or-xdev", 0)
            if policy.classify(dp)[0] == "L0" or _path_has_durable_t3_marker(dp):
                return (False, "contains-protected-path", 0)
        for fn in files:
            seen += 1
            if seen > max_entries:
                return (False, "exceeds-walk-cap", 0)
            if tmpwatch.is_sensitive_filename(fn):
                return (False, f"sensitive-file:{fn}", 0)
            fp = os.path.join(cur, fn)
            try:
                fst = os.lstat(fp)
            except OSError:
                return (False, "unreadable-file", 0)
            total += int(getattr(fst, "st_blocks", 0)) * 512 or fst.st_size
    if walk_failed:
        return (False, "unreadable-dir-fail-closed", 0)
    return (True, "ok", total)


# ---------------------------------------------------------------------------
# Core Diff: `compute_core_diff`
# ---------------------------------------------------------------------------

def compute_core_diff(
    policy: Policy,
    atlas: dict[str, Any] | None = None,
    store: Any = None,
    *,
    _ctx: _ProtectionContext | None = None,
    _skip_tmp_preview: bool = False,
) -> dict[str, Any]:
    """Compute `Current Disk - Role Core Spec = Drift` partitioned into 4 strict safety tiers."""
    if atlas is None:
        atlas = generate_atlas(policy, store=store, write_files=False)

    role = str(atlas.get("role") or getattr(policy, "role", "") or policy.profile or "linux-workstation")
    role_spec = atlas.get("role_spec") or {}
    local_only = (
        bool(atlas.get("local_only", False))
        or (role_spec.get("allow_offload") is False)
        or (policy.profile == fleet.LOCAL_ONLY)
        or (getattr(policy, "role", "") == fleet.LOCAL_ONLY)
    )
    acc = atlas.get("accounting") or {}
    audit = atlas.get("audit") or {}
    zones = atlas.get("zones") or {}

    target_free_gib = float(
        role_spec.get("target_free_gib")
        or policy.aim_gib
        or fleet.GUARD_FLOOR_GIB.get(role, 25.0)
    )
    current_free_bytes = int(acc.get("df_free_bytes", 0))
    target_free_bytes = int(round(target_free_gib * GIB))
    deficit_bytes = max(0, target_free_bytes - current_free_bytes)

    ctx = _ctx if _ctx is not None else _build_protection_context(policy, store, _extra_live_prefixes(policy))
    cache_pin = ctx.cache_pin_real
    live_paths = ctx.live_paths
    live_ok = ctx.live_ok
    leased_paths = ctx.leased_paths
    safe_policy = _filter_safe_policy(policy, cache_pin, ctx=ctx)

    tier_auto_safe: list[dict[str, Any]] = []
    tier_save_then_prune: list[dict[str, Any]] = []
    tier_relocate_or_offload: list[dict[str, Any]] = []
    tier_protected_report: list[dict[str, Any]] = []

    seen_auto: set[tuple[str, str]] = set()
    seen_save: set[str] = set()
    seen_reloc: set[tuple[str, str]] = set()
    seen_prot: set[str] = set()

    def _add_protected(
        path: str,
        size_bytes: int,
        zone: str,
        provenance: str,
        reason: str,
        headroom_bytes: int = 0,
    ) -> None:
        rp = _real(path) if path else ""
        if not rp or rp in seen_prot:
            return
        seen_prot.add(rp)
        tier_protected_report.append({
            "kind": "protected",
            "tier": "tier_protected_report",
            "path": rp,
            "bytes": int(max(0, size_bytes)),
            "headroom_bytes": int(max(0, headroom_bytes)),
            "zone": zone,
            "provenance": provenance,
            "reason": reason,
            "auto_deletable": False,
            "command": "",
        })

    def _add_auto_safe(
        kind: str,
        path: str,
        size_bytes: int,
        zone: str,
        provenance: str,
        reason: str,
        command: str,
        meta: dict[str, Any] | None = None,
        *,
        skip_path_protection: bool = False,
    ) -> None:
        rp = _real(path) if (path and not skip_path_protection) else path
        if not skip_path_protection:
            prot = _protection_reason(rp, policy, cache_pin, live_paths, live_ok, leased_paths, store, ctx=ctx)
            if prot is not None:
                _add_protected(rp, size_bytes, zone, provenance, f"blocked-from-auto-safe:{prot}")
                return
        key = (kind, rp)
        if key in seen_auto:
            return
        seen_auto.add(key)
        tier_auto_safe.append({
            "kind": kind,
            "tier": "tier_auto_safe",
            "path": rp,
            "bytes": int(max(0, size_bytes)),
            "zone": zone,
            "provenance": provenance,
            "reason": reason,
            "command": command,
            "auto_deletable": True,
            "meta": meta or {},
        })

    def _add_relocate(
        kind: str,
        path: str,
        size_bytes: int,
        zone: str,
        provenance: str,
        reason: str,
        command: str,
        meta: dict[str, Any] | None = None,
    ) -> None:
        rp = _real(path) if path else ""
        key = (kind, rp)
        if not rp or key in seen_reloc:
            return
        seen_reloc.add(key)
        tier_relocate_or_offload.append({
            "kind": kind,
            "tier": "tier_relocate_or_offload",
            "path": rp,
            "bytes": int(max(0, size_bytes)),
            "zone": zone,
            "provenance": provenance,
            "reason": reason,
            "command": command,
            "auto_deletable": False,
            "meta": meta or {},
        })

    # --- 1A. `unmount-leaked-loop` (Linux `(deleted)` test loops only) ---
    for lp in audit.get("leaked_loops") or []:
        dev = str(lp.get("device") or "")
        if not dev.startswith("/dev/loop"):
            continue
        if not (lp.get("deleted") and lp.get("is_test_pattern")):
            continue
        q_dev = shlex.quote(dev)
        _add_auto_safe(
            kind="unmount-leaked-loop",
            path=dev,
            size_bytes=int(lp.get("bytes", 0)),
            zone="Z4_SCRATCH_TMP",
            provenance="EPHEMERAL-JUNK",
            reason="deleted-loop-backing-file-matching-test-pattern",
            command=f"udisksctl unmount -b {q_dev} && udisksctl loop-delete -b {q_dev}",
            meta={"device": dev, "mounts": lp.get("mounts") or [], "backing_file": lp.get("backing_file", "")},
            skip_path_protection=True,
        )

    # --- 1B. `prune-tmp-expired` (declared `tmp_classes` exceeding age gate) ---
    if not _skip_tmp_preview and safe_policy.tmp_roots and safe_policy.tmp_classes:
        try:
            tmp_preview = tmpwatch.sweep_tmp(
                safe_policy,
                store,
                apply=False,
                preview=True,
                budget_s=3.0,
                live_paths=(live_paths, live_ok),
            )
            for item in tmp_preview.get("reaped") or []:
                _add_auto_safe(
                    kind="prune-tmp-expired",
                    path=str(item.get("path") or ""),
                    size_bytes=int(item.get("bytes", 0)),
                    zone="Z4_SCRATCH_TMP",
                    provenance="EPHEMERAL-JUNK",
                    reason=f"declared-tmp-class:{item.get('class', 'cache')} age={item.get('age_h', 0)}h",
                    command="siso-disk tmp --apply",
                    meta={"tmp_class": item.get("class", ""), "age_h": item.get("age_h", 0)},
                )
        except Exception:
            pass

    # --- 1C. `prune-versioned-cache` (declared `cache_keep_latest` excess dirs) ---
    if safe_policy.cache_keep_latest:
        try:
            vc_preview = autopilot.prune_versioned_caches(safe_policy, store, dry_run=True, budget_s=3.0)
            for item in vc_preview.get("removed") or []:
                _add_auto_safe(
                    kind="prune-versioned-cache",
                    path=str(item.get("path") or ""),
                    size_bytes=int(item.get("bytes", 0)),
                    zone="Z3_CACHES",
                    provenance="REGENERABLE",
                    reason="declared-cache-keep-latest-excess",
                    command="siso-disk reset-to-core --tier safe --apply",
                    meta={"mtime": item.get("mtime", 0)},
                )
        except Exception:
            pass

    # --- 1D. `trim-old-pnpm-store` (only safe-prune when store root is declared in policy; else report in relocate) ---
    declared_store_idx = _PathIndex(tuple(_real(r) for r in (*policy.package_stores, *policy.cache_paths) if r))
    for pstore in audit.get("pnpm_stores") or []:
        versions = pstore.get("versions") or []
        if len(versions) < 2:
            continue
        newest = versions[0].get("version", "")
        store_root = _real(str(pstore.get("root") or ""))
        is_declared = declared_store_idx.overlaps(store_root)
        for old_v in versions[1:]:
            vpath = str(old_v.get("path") or "")
            if not vpath:
                continue
            if is_declared:
                _add_auto_safe(
                    kind="trim-old-pnpm-store",
                    path=vpath,
                    size_bytes=int(old_v.get("bytes", 0)),
                    zone="Z3_CACHES",
                    provenance="REGENERABLE",
                    reason=f"superseded-pnpm-store-version:{old_v.get('version', '')} (newest={newest})",
                    command="siso-disk reset-to-core --tier safe --apply",
                    meta={"store_root": store_root, "version": old_v.get("version", ""), "newest": newest},
                )
            else:
                _add_relocate(
                    kind="TRIM-OLD-PNPM-STORE",
                    path=vpath,
                    size_bytes=int(old_v.get("bytes", 0)),
                    zone="Z3_CACHES",
                    provenance="REGENERABLE",
                    reason=f"undeclared-superseded-pnpm-store:{old_v.get('version', '')} (newest={newest})",
                    command=f"pnpm store prune  # or add {shlex.quote(store_root)} to policy.package_stores",
                    meta={"store_root": store_root, "version": old_v.get("version", ""), "newest": newest},
                )

    # --- 1E. `prune-codesign-clone` (dead Chrome code_sign_clone dirs) ---
    for cl in audit.get("chrome_clones") or []:
        cpath = str(cl.get("path") or "")
        if not cpath:
            continue
        if cl.get("live_browser"):
            _add_protected(cpath, int(cl.get("bytes", 0)), "Z3_CACHES", "REGENERABLE", "live-browser-codesign-clone")
            continue
        _add_auto_safe(
            kind="prune-codesign-clone",
            path=cpath,
            size_bytes=int(cl.get("bytes", 0)),
            zone="Z3_CACHES",
            provenance="REGENERABLE",
            reason="dead-chrome-code-sign-clone",
            command="siso-disk reset-to-core --tier safe --apply",
            meta={"clone_root": cl.get("root", "")},
        )

    # --- 1F. `prune-over-budget-cache` (ONLY explicitly declared `cache_paths` NOT in `cache_pin` and NOT L0) ---
    # Fast bounded O(1)/top-level scan reusing rolled-up Atlas sizes (never unbounded `os.walk` over 50+ GiB caches).
    z3_over = any(str(z).startswith("Z3_") and bool(info.get("over_budget")) for z, info in zones.items())
    if safe_policy.cache_paths and (z3_over or deficit_bytes > 0):
        region_bytes_by_path: dict[str, int] = {}
        for reg in atlas.get("regions") or []:
            rp_reg = _real(str(reg.get("path") or ""))
            if rp_reg:
                region_bytes_by_path[rp_reg] = int(reg.get("physical_bytes", 0))
        age_cutoff = time.time() - 24.0 * 3600.0
        cache_deadline = time.monotonic() + 1.5
        for croot in safe_policy.cache_paths:
            if time.monotonic() > cache_deadline:
                break
            rcroot = _real(croot)
            if not rcroot or not os.path.isdir(rcroot) or os.path.islink(croot):
                continue
            try:
                with os.scandir(rcroot) as it:
                    for entry in it:
                        if time.monotonic() > cache_deadline:
                            break
                        if entry.is_symlink():
                            continue
                        try:
                            est = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if est.st_mtime > age_cutoff:
                            continue
                        cpath = _real(entry.path)
                        if not cpath:
                            continue
                        cbytes = region_bytes_by_path.get(cpath)
                        if cbytes is None:
                            prefix = cpath + os.sep
                            cbytes = sum(b for rp_k, b in region_bytes_by_path.items() if rp_k.startswith(prefix))
                        if cbytes <= 0 and entry.is_file(follow_symlinks=False):
                            cbytes = int(getattr(est, "st_blocks", 0)) * 512 or int(est.st_size)
                        _add_auto_safe(
                            kind="prune-over-budget-cache",
                            path=cpath,
                            size_bytes=int(cbytes),
                            zone="Z3_CACHES",
                            provenance="REGENERABLE",
                            reason="declared-L1-cache-over-budget-aged-gt-24h",
                            command="siso-disk reset-to-core --tier safe --apply",
                        )
            except OSError:
                continue

    # --- 2. Git Repos & Worktrees (`prune-clean-worktree`, `tier_save_then_prune`, `GITHUB-DUPLICATE`, `GITHUB-ARCHIVED-LOCAL`, `GIT-PACK-CHURN`) ---
    seen_pack_stores: set[str] = set()
    for repo in atlas.get("git_repos") or []:
        rpath = str(repo.get("path") or "")
        if not rpath:
            continue
        rbytes = int(repo.get("physical_bytes", 0))
        zone = str(repo.get("zone") or "Z2_ACTIVE_WORK")
        prov = str(repo.get("provenance") or "")
        wall = str(repo.get("privacy_wall") or "STANDARD")

        # Git pack churn (non-destructive config fix; deduplicate by shared common_dir)
        if (
            int(repo.get("pack_count", 0)) > PACK_CHURN_THRESHOLD
            or int(repo.get("tmp_pack_bytes", 0)) > 0
        ) and not (repo.get("gc_auto_off") and repo.get("maint_auto_off")):
            gdir = str(repo.get("common_dir") or repo.get("git_dir") or os.path.join(rpath, ".git"))
            store_key = os.path.realpath(gdir) if os.path.exists(gdir) else gdir
            if store_key not in seen_pack_stores:
                seen_pack_stores.add(store_key)
                _add_relocate(
                    kind="GIT-PACK-CHURN",
                    path=gdir,
                    size_bytes=int(repo.get("tmp_pack_bytes", 0)) or int(repo.get("pack_bytes", 0)),
                    zone=zone,
                    provenance=prov or "GITHUB-CANONICAL",
                    reason=f"background-git-gc-unprotected (packs={repo.get('pack_count', 0)})",
                    command=optimize_audit.recommended_gc_fix(gdir),
                    meta={"pack_count": repo.get("pack_count", 0), "tmp_pack_bytes": repo.get("tmp_pack_bytes", 0)},
                )

        if repo.get("is_worktree"):
            base = os.path.basename(rpath.rstrip("/"))
            prot = _protection_reason(rpath, policy, cache_pin, live_paths, live_ok, leased_paths, store, ctx=ctx)
            if prot is not None or base in mutator.PRIMARY_PROTECTED_NAMES:
                _add_protected(rpath, rbytes, zone, prov, prot or "primary-protected-worktree-name")
                continue
            if repo.get("dirty") is False and repo.get("head_pushed_hint") is True:
                _add_auto_safe(
                    kind="prune-clean-worktree",
                    path=rpath,
                    size_bytes=rbytes,
                    zone=zone,
                    provenance="GITHUB-WORKTREE-CLEAN",
                    reason="clean-and-head-pushed-hint-linked-worktree",
                    command="siso-disk finished --apply",
                    meta={"branch": repo.get("branch", ""), "head_oid": repo.get("head_oid", ""), "remote_key": repo.get("remote_key", "")},
                )
            else:
                if local_only or wall == "LOCAL-ONLY":
                    _add_protected(rpath, rbytes, zone, prov, "local-only-dirty-worktree-never-pushed")
                elif rpath not in seen_save:
                    seen_save.add(rpath)
                    q_path = shlex.quote(rpath)
                    tier_save_then_prune.append({
                        "kind": "save-then-prune-worktree",
                        "tier": "tier_save_then_prune",
                        "path": _real(rpath),
                        "bytes": rbytes,
                        "zone": zone,
                        "provenance": "GITHUB-WORKTREE-DIRTY",
                        "reason": "dirty-or-unpushed-worktree-requires-verified-archive-ref",
                        "command": f"siso-disk save --apply && siso-disk finished --apply  # target: {q_path}",
                        "auto_deletable": False,
                        "meta": {
                            "branch": repo.get("branch", ""),
                            "dirty": repo.get("dirty"),
                            "dirty_count": repo.get("dirty_count", 0),
                            "head_pushed_hint": repo.get("head_pushed_hint", False),
                        },
                    })
            continue

        # Full / bare clones
        if prov == "GITHUB-DUPLICATE":
            canon = str(repo.get("canonical_path") or "")
            _add_relocate(
                kind="GITHUB-DUPLICATE",
                path=rpath,
                size_bytes=rbytes,
                zone=zone,
                provenance=prov,
                reason=f"duplicate-clone-of:{repo.get('remote_key', '')}",
                command=(
                    f"git -C {shlex.quote(rpath)} status && "
                    f"# verify no unique commits vs {shlex.quote(canon)}, then archive/replace with symlink"
                ),
                meta={"remote_key": repo.get("remote_key", ""), "canonical_path": canon},
            )
        elif prov == "GITHUB-ARCHIVED-LOCAL":
            disp = str((repo.get("catalog") or {}).get("disposition") or "ARCHIVED")
            _add_relocate(
                kind="GITHUB-ARCHIVED-LOCAL",
                path=rpath,
                size_bytes=rbytes,
                zone=zone,
                provenance=prov,
                reason=f"repo-catalog:{disp}",
                command=f"siso-disk quarantine {shlex.quote(rpath)}  # verify remote bundle/archive first",
                meta={"remote_key": repo.get("remote_key", ""), "disposition": disp},
            )
        elif prov == "SISO-DATA-BACKED":
            _add_relocate(
                kind="SISO-DATA-BACKED",
                path=rpath,
                size_bytes=rbytes,
                zone=zone,
                provenance=prov,
                reason="backed-up-in-data-map-catalog",
                command=f"siso-disk offload {shlex.quote(rpath)}  # verify remote data-map copy before local trim",
                meta={"remote_key": repo.get("remote_key", "")},
            )
        elif repo.get("role_fit") == "WRONG-MACHINE":
            _add_relocate(
                kind="WRONG-MACHINE",
                path=rpath,
                size_bytes=rbytes,
                zone=zone,
                provenance=prov,
                reason="repo-does-not-fit-machine-role",
                command=f"# relocate {shlex.quote(rpath)} to owning host or archive",
                meta={"remote_key": repo.get("remote_key", "")},
            )

    # --- 3. VM Sparse Trim & SQLite Compaction (non-destructive recipes in `tier_relocate_or_offload`) ---
    for vm in audit.get("vm_images") or []:
        vpath = str(vm.get("path") or "")
        headroom = max(int(vm.get("fstrim_headroom_bytes", 0)), int(vm.get("sparse_gap_bytes", 0)))
        if not vpath or headroom < VM_SPARSE_GAP_MIN_BYTES:
            continue
        low = vpath.lower()
        if "colima" in low:
            cmd = "colima ssh -- sudo fstrim -av"
        elif "lima" in low:
            cmd = "limactl shell default sudo fstrim -av"
        else:
            cmd = f"# run guest `sudo fstrim -av` or offline `virt-sparsify --in-place {shlex.quote(vpath)}`"
        _add_relocate(
            kind="VM-FSTRIM",
            path=vpath,
            size_bytes=headroom,
            zone="Z5_LOCAL_DURABLE",
            provenance="LOCAL-DURABLE",
            reason="sparse-vm-disk-fstrim-headroom",
            command=cmd,
            meta={"allocated_bytes": vm.get("allocated_bytes", 0), "logical_bytes": vm.get("logical_bytes", 0)},
        )

    for db in atlas.get("sqlite_dbs") or []:
        dpath = str(db.get("path") or "")
        free_b = int(db.get("freelist_bytes", 0))
        free_pct = float(db.get("freelist_pct", 0.0))
        if not dpath:
            continue
        is_bloated = free_b >= SQLITE_FREELIST_MIN_BYTES or (free_pct >= SQLITE_FREELIST_MIN_PCT and free_b >= 8 * MIB)
        if not is_bloated:
            continue
        if _path_has_durable_t3_marker(dpath):
            # Protected local durable DB: report headroom in BOTH protected report and non-destructive recipe
            _add_protected(
                dpath,
                int(db.get("total_bytes", 0)),
                "Z5_LOCAL_DURABLE",
                "LOCAL-DURABLE",
                f"protected-local-sqlite-db (freelist={free_pct:.1f}%)",
                headroom_bytes=free_b,
            )
        _add_relocate(
            kind="SQLITE-COMPACT",
            path=dpath,
            size_bytes=free_b,
            zone="Z5_LOCAL_DURABLE",
            provenance="LOCAL-DURABLE",
            reason=f"sqlite-freelist-waste:{free_pct:.1f}%",
            command=f"siso-disk compact {shlex.quote(dpath)} --apply  # stop owning app first",
            meta={"total_bytes": db.get("total_bytes", 0), "freelist_pct": free_pct},
        )

    # --- 4. Regions sweep for remaining `WRONG-MACHINE`, `SISO-DATA-BACKED`, `UNOWNED-DRIFT`, and `tier_protected_report` ---
    for reg in atlas.get("regions") or []:
        rpath = str(reg.get("path") or "")
        if not rpath:
            continue
        rbytes = int(reg.get("physical_bytes", 0))
        zone = str(reg.get("zone") or "Z5_LOCAL_DURABLE")
        prov = str(reg.get("provenance") or "")
        wall = str(reg.get("privacy_wall") or "STANDARD")
        rfit = str(reg.get("role_fit") or "BELONGS-HERE")
        opt = reg.get("optimization") or {}
        headroom = int(opt.get("sqlite_freelist_bytes", 0)) + int(opt.get("vm_sparse_gap_bytes", 0))

        # Protected report items
        rpath_real = _real(rpath)
        is_cache_pin = ctx.cache_pin_index.overlaps(rpath_real)
        is_durable_t3 = _path_has_durable_t3_marker(rpath)
        if (
            zone.startswith("Z0_")
            or reg.get("level") == "L0"
            or is_durable_t3
            or wall == "LOCAL-ONLY"
            or prov == "LOCAL-DURABLE"
            or is_cache_pin
        ):
            reason = (
                "sacred-Z0" if (zone.startswith("Z0_") or reg.get("level") == "L0")
                else ("protected-local-durable-t3" if is_durable_t3
                      else ("cache-pin" if is_cache_pin
                            else ("local-only-privacy-wall" if wall == "LOCAL-ONLY" else "local-durable")))
            )
            _add_protected(rpath_real, rbytes, zone, prov, reason, headroom_bytes=headroom)
            continue

        if prov == "SISO-DATA-BACKED":
            _add_relocate(
                kind="SISO-DATA-BACKED",
                path=rpath,
                size_bytes=rbytes,
                zone=zone,
                provenance=prov,
                reason="backed-up-cold-data-region",
                command=f"siso-disk offload {shlex.quote(rpath)}",
            )
        elif rfit == "WRONG-MACHINE":
            _add_relocate(
                kind="WRONG-MACHINE",
                path=rpath,
                size_bytes=rbytes,
                zone=zone,
                provenance=prov,
                reason="region-does-not-belong-on-role",
                command=f"# relocate {shlex.quote(rpath)} off this host",
            )
        elif prov == "UNOWNED-DRIFT" and rbytes >= UNOWNED_DRIFT_MIN_BYTES:
            _add_relocate(
                kind="UNOWNED-DRIFT",
                path=rpath,
                size_bytes=rbytes,
                zone=zone,
                provenance=prov,
                reason="unowned-folder-over-2-gib",
                command=f"# inspect {shlex.quote(rpath)} and assign an owner or directory contract",
            )

    # Sort each tier descending by bytes
    tier_auto_safe.sort(key=lambda x: int(x["bytes"]), reverse=True)
    tier_save_then_prune.sort(key=lambda x: int(x["bytes"]), reverse=True)
    tier_relocate_or_offload.sort(key=lambda x: int(x["bytes"]), reverse=True)
    tier_protected_report.sort(key=lambda x: int(x["bytes"]), reverse=True)

    auto_safe_bytes = sum(int(x["bytes"]) for x in tier_auto_safe)
    save_then_prune_bytes = sum(int(x["bytes"]) for x in tier_save_then_prune)
    relocate_offload_bytes = sum(int(x["bytes"]) for x in tier_relocate_or_offload)
    protected_bytes = sum(int(x["bytes"]) for x in tier_protected_report)
    projected_after_safe_bytes = current_free_bytes + auto_safe_bytes
    projected_after_save_bytes = projected_after_safe_bytes + save_then_prune_bytes

    summary = {
        "role": role,
        "local_only": local_only,
        "live_probe_ok": live_ok,
        "current_free_bytes": current_free_bytes,
        "current_free_gib": round(current_free_bytes / GIB, 2),
        "target_free_bytes": target_free_bytes,
        "target_free_gib": round(target_free_gib, 2),
        "deficit_bytes": deficit_bytes,
        "deficit_gib": round(deficit_bytes / GIB, 2),
        "auto_safe_reclaim_bytes": auto_safe_bytes,
        "auto_safe_reclaim_gib": round(auto_safe_bytes / GIB, 2),
        "save_then_prune_bytes": save_then_prune_bytes,
        "save_then_prune_gib": round(save_then_prune_bytes / GIB, 2),
        "relocate_offload_bytes": relocate_offload_bytes,
        "relocate_offload_gib": round(relocate_offload_bytes / GIB, 2),
        "protected_bytes": protected_bytes,
        "protected_gib": round(protected_bytes / GIB, 2),
        "projected_free_after_safe_bytes": projected_after_safe_bytes,
        "projected_free_after_safe_gib": round(projected_after_safe_bytes / GIB, 2),
        "projected_free_after_save_bytes": projected_after_save_bytes,
        "projected_free_after_save_gib": round(projected_after_save_bytes / GIB, 2),
        "counts": {
            "tier_auto_safe": len(tier_auto_safe),
            "tier_save_then_prune": len(tier_save_then_prune),
            "tier_relocate_or_offload": len(tier_relocate_or_offload),
            "tier_protected_report": len(tier_protected_report),
        },
    }

    return {
        "schema": "disk-os.core-diff.v4",
        "generated_ts": int(time.time()),
        "summary": summary,
        "tier_auto_safe": tier_auto_safe,
        "tier_save_then_prune": tier_save_then_prune,
        "tier_relocate_or_offload": tier_relocate_or_offload,
        "tier_protected_report": tier_protected_report,
    }


# ---------------------------------------------------------------------------
# Fail-Closed Execution Helpers (called ONLY when `apply=True`)
# ---------------------------------------------------------------------------

def _unmount_leaked_test_loop(item: dict[str, Any], store: Any, policy: Policy) -> tuple[bool, str]:
    """Unmount & detach a verified Linux `(deleted)` test loop via zero-sudo `udisksctl`."""
    if sys.platform != "linux":
        return (False, "linux-only")
    meta = item.get("meta") or {}
    dev = str(meta.get("device") or item.get("path") or "")
    if not dev.startswith("/dev/loop"):
        return (False, "invalid-loop-device")
    # Re-verify live sysfs backing_file is still `(deleted)` right before detaching!
    loop_name = os.path.basename(dev)
    bf_path = f"/sys/block/{loop_name}/loop/backing_file"
    try:
        with open(bf_path, "r", encoding="utf-8", errors="ignore") as fh:
            backing = fh.read().strip()
    except OSError:
        return (False, "loop-already-detached")
    if not (backing.endswith(" (deleted)") or (backing.startswith("/") and not os.path.exists(backing))):
        return (False, "refused:loop-backing-file-still-exists")

    udisksctl = shutil.which("udisksctl")
    if not udisksctl:
        return (False, "udisksctl-unavailable")

    mounts = list(meta.get("mounts") or [])
    if mounts:
        r_um = subprocess.run([udisksctl, "unmount", "-b", dev], capture_output=True, text=True, timeout=20.0, check=False)
        if r_um.returncode != 0 and "not mounted" not in (r_um.stderr or "").lower():
            return (False, f"udisksctl-unmount-failed:{(r_um.stderr or r_um.stdout).strip()[:120]}")

    r_del = subprocess.run([udisksctl, "loop-delete", "-b", dev], capture_output=True, text=True, timeout=20.0, check=False)
    if r_del.returncode != 0:
        return (False, f"udisksctl-loop-delete-failed:{(r_del.stderr or r_del.stdout).strip()[:120]}")

    if store is not None and hasattr(store, "record_receipt"):
        store.record_receipt(
            tenant=policy.tenant or "local",
            action="UNMOUNT_LEAKED_LOOP",
            level="L1",
            path=dev,
            dest_kind="detached-loop",
            dest_ref=dev,
            proofs=[
                {"check": "deleted-backing-file", "backing_file": backing[:160]},
                {"check": "test-pattern-verified"},
                {"check": "udisksctl-zero-sudo"},
            ],
        )
    return (True, "detached")


def _safe_delete_child_dir(
    entry_path: str,
    action_name: str,
    policy: Policy,
    store: Any,
    cache_pin: tuple[str, ...],
    live_paths: set[str],
    live_ok: bool,
    leased_paths: set[str],
    proofs: list[dict[str, Any]],
    *,
    ctx: _ProtectionContext | None = None,
) -> tuple[bool, str, int]:
    """Descriptor-pinned fail-closed deletion of one verified directory child (`trim-old-pnpm-store` / dead clone)."""
    real = _real(entry_path)
    prot = _protection_reason(real, policy, cache_pin, live_paths, live_ok, leased_paths, store, ctx=ctx)
    if prot is not None:
        return (False, f"refused:{prot}", 0)
    parent = os.path.dirname(real)
    name = os.path.basename(real)
    if not parent or not name or parent == real:
        return (False, "refused:invalid-parent", 0)
    try:
        parent_st = os.lstat(parent)
        entry_st = os.lstat(real)
    except OSError as exc:
        return (False, f"stat-failed:{exc}", 0)
    ok, why, sz = _safe_dir_walk_check(real, parent_st.st_dev, policy)
    if not ok:
        return (False, f"refused:{why}", 0)
    # Re-check live processes immediately before deletion (INV-10).
    fresh_live, fresh_ok = _collect_live_paths((parent + os.sep,))
    if not fresh_ok:
        return (False, "refused:live-probe-unavailable", 0)
    if _PathIndex(fresh_live).overlaps(real):
        return (False, "refused:live-process-or-open-fd", 0)
    if store is not None and hasattr(store, "active_owners_for_path") and store.active_owners_for_path(real):
        return (False, "refused:active-lease", 0)

    try:
        safe_rmdir_beneath(parent, name, parent_st.st_dev, entry_st.st_ino)
    except (OSError, FsOpError) as exc:
        return (False, f"rmdir-failed:{exc}", 0)

    if store is not None and hasattr(store, "record_receipt"):
        store.record_receipt(
            tenant=policy.tenant or "local",
            action=action_name,
            level="L1",
            path=real,
            dest_kind="dropped-safe-dir",
            dest_ref=parent,
            proofs=proofs + [{"check": "safe-rmdir-beneath", "bytes": sz}],
        )
    return (True, "removed", sz)


# ---------------------------------------------------------------------------
# Main Reset Engine: `reset_to_core`
# ---------------------------------------------------------------------------

def reset_to_core(
    policy: Policy,
    store: Any = None,
    apply: bool = False,
    tier: str = "safe",
    max_actions: int = 50,
    atlas: dict[str, Any] | None = None,
    diff: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Reset disk toward its role core spec with strict fail-closed safety invariants.

    - Default `apply=False` returns a pure read-only dry-run plan.
    - NEVER mutates `L0`, `sacred_paths`, `cache_pin`, `.t3/userdata`, `.t3/backups`, active PIDs/open FDs (INV-10),
      leased paths, or cross-tenant data (INV-28).
    - NEVER auto-deletes `tier_relocate_or_offload` or `tier_protected_report` regardless of `tier` or flags!
    """
    if max_actions < 0:
        raise ValueError("max_actions must be >= 0")

    ctx: _ProtectionContext | None = None
    skip_tmp_preview = False
    if diff is None:
        ctx = _build_protection_context(policy, store, _extra_live_prefixes(policy))
        pre_safe_policy = _filter_safe_policy(policy, ctx.cache_pin_real, ctx=ctx)
        # Avoid running sweep_tmp twice when apply=True will execute sweep_tmp(apply=True) directly.
        skip_tmp_preview = bool(
            apply and max_actions > 0 and pre_safe_policy.tmp_roots and pre_safe_policy.tmp_classes and ctx.live_ok
        )
        diff = compute_core_diff(
            policy,
            atlas=atlas,
            store=store,
            _ctx=ctx,
            _skip_tmp_preview=skip_tmp_preview,
        )

    summary = diff["summary"]
    local_only = bool(summary["local_only"])
    cache_pin = ctx.cache_pin_real if ctx is not None else _policy_cache_pins(policy)
    safe_policy = _filter_safe_policy(policy, cache_pin, ctx=ctx)

    measure_mount = "/"
    if policy.scan_roots and os.path.exists(policy.scan_roots[0]):
        measure_mount = policy.scan_roots[0]
    eng = detect_engine(measure_mount)
    df_free_before = eng.fs_health(measure_mount).df_free_bytes

    executed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    norm_tier = (tier or "safe").strip().lower()
    # Explicitly refuse any attempt to auto-delete relocate/offload or protected tiers regardless of flags.
    if norm_tier not in ("safe", "save"):
        skipped.append({
            "kind": "tier-guard",
            "path": "",
            "reason": f"refused:tier-{norm_tier}-cannot-auto-delete-relocate-or-protected",
        })
    for rel_item in diff["tier_relocate_or_offload"]:
        skipped.append({
            "kind": rel_item["kind"],
            "path": rel_item["path"],
            "bytes": rel_item["bytes"],
            "reason": "never-auto-delete:tier_relocate_or_offload",
        })
    for prot_item in diff["tier_protected_report"]:
        skipped.append({
            "kind": prot_item["kind"],
            "path": prot_item["path"],
            "bytes": prot_item["bytes"],
            "reason": f"never-mutate:tier_protected_report ({prot_item['reason']})",
        })

    if not apply or max_actions == 0:
        return {
            "schema": "disk-os.core-reset.v4",
            "apply": False,
            "dry_run": True,
            "tier": norm_tier,
            "max_actions": max_actions,
            "role": summary["role"],
            "local_only": local_only,
            "df_free_before_bytes": df_free_before,
            "df_free_after_bytes": df_free_before,
            "net_free_bytes": 0,
            "executed_count": 0,
            "skipped_count": len(skipped),
            "error_count": 0,
            "executed": [],
            "skipped": skipped,
            "errors": [],
            "plan": diff,
        }

    # Live-process & lease snapshot before any apply mutation (INV-10); reuse ctx when freshly built above.
    if ctx is None:
        ctx = _build_protection_context(policy, store, _extra_live_prefixes(safe_policy))
    live_paths = ctx.live_paths
    live_ok = ctx.live_ok
    leased_paths = ctx.leased_paths
    remaining = int(max_actions)

    auto_items = diff["tier_auto_safe"]
    kinds_present = {it["kind"] for it in auto_items}

    # 1. `unmount-leaked-loop`
    for item in [it for it in auto_items if it["kind"] == "unmount-leaked-loop"]:
        if remaining <= 0:
            skipped.append({"kind": item["kind"], "path": item["path"], "reason": "max-actions-reached"})
            continue
        ok, msg = _unmount_leaked_test_loop(item, store, policy)
        if ok:
            remaining -= 1
            executed.append({"kind": item["kind"], "path": item["path"], "bytes": item["bytes"], "status": msg})
        else:
            errors.append({"kind": item["kind"], "path": item["path"], "error": msg})

    # 2. `prune-versioned-cache` -> delegates to `disk_os.autopilot.prune_versioned_caches` (bounded 15s)
    if "prune-versioned-cache" in kinds_present and remaining > 0:
        if not live_ok:
            skipped.append({"kind": "prune-versioned-cache", "path": "", "reason": "live-probe-unavailable"})
        else:
            try:
                res = autopilot.prune_versioned_caches(safe_policy, store, dry_run=False, budget_s=15.0)
                for rem in res.get("removed") or []:
                    remaining = max(0, remaining - 1)
                    executed.append({
                        "kind": "prune-versioned-cache",
                        "path": rem.get("path", ""),
                        "bytes": int(rem.get("bytes", 0)),
                        "status": "removed",
                    })
                for sk in res.get("skipped") or []:
                    skipped.append({
                        "kind": "prune-versioned-cache",
                        "path": sk.get("path", ""),
                        "reason": sk.get("reason", "skipped"),
                    })
            except Exception as exc:
                errors.append({"kind": "prune-versioned-cache", "path": "", "error": str(exc)[:200]})

    # 3. `prune-tmp-expired` -> delegates to `disk_os.tmpwatch.sweep_tmp` (bounded 20s, reusing pre-collected live_paths)
    if ("prune-tmp-expired" in kinds_present or skip_tmp_preview) and remaining > 0:
        if not live_ok:
            skipped.append({"kind": "prune-tmp-expired", "path": "", "reason": "live-probe-unavailable"})
        else:
            try:
                res = tmpwatch.sweep_tmp(
                    safe_policy,
                    store,
                    apply=True,
                    budget_s=20.0,
                    live_paths=(live_paths, live_ok),
                )
                for rem in res.get("reaped") or []:
                    remaining = max(0, remaining - 1)
                    executed.append({
                        "kind": "prune-tmp-expired",
                        "path": rem.get("path", ""),
                        "bytes": int(rem.get("bytes", 0)),
                        "status": "reaped",
                    })
                for hd in res.get("held") or []:
                    skipped.append({
                        "kind": "prune-tmp-expired",
                        "path": hd.get("path", ""),
                        "reason": hd.get("reason", "held"),
                    })
            except Exception as exc:
                errors.append({"kind": "prune-tmp-expired", "path": "", "error": str(exc)[:200]})

    # 4. `prune-codesign-clone` -> delegates to `reapers.prune_chrome_code_sign_clones` if present, else fail-closed delete
    clone_items = [it for it in auto_items if it["kind"] == "prune-codesign-clone"]
    if clone_items and remaining > 0:
        reaper_fn = getattr(reapers, "prune_chrome_code_sign_clones", None)
        if callable(reaper_fn):
            try:
                res = reaper_fn(safe_policy, store, dry_run=False)
                for rem in (res.get("removed") or []) if isinstance(res, dict) else ():
                    remaining = max(0, remaining - 1)
                    executed.append({
                        "kind": "prune-codesign-clone",
                        "path": rem.get("path", ""),
                        "bytes": int(rem.get("bytes", 0)),
                        "status": "removed",
                    })
            except Exception as exc:
                errors.append({"kind": "prune-codesign-clone", "path": "", "error": str(exc)[:200]})
        else:
            starts = reapers._running_browser_starts() if sys.platform == "darwin" else []
            for item in clone_items:
                if remaining <= 0:
                    skipped.append({"kind": item["kind"], "path": item["path"], "reason": "max-actions-reached"})
                    continue
                if sys.platform == "darwin":
                    try:
                        cst = os.lstat(item["path"])
                        if reapers.clone_belongs_to_live_browser(cst, starts):
                            skipped.append({"kind": item["kind"], "path": item["path"], "reason": "live-browser-clone"})
                            continue
                    except OSError:
                        continue
                ok, msg, sz = _safe_delete_child_dir(
                    item["path"],
                    "PRUNE_CODESIGN_CLONE",
                    policy,
                    store,
                    cache_pin,
                    live_paths,
                    live_ok,
                    leased_paths,
                    [{"check": "dead-chrome-code-sign-clone"}],
                    ctx=ctx,
                )
                if ok:
                    remaining -= 1
                    executed.append({"kind": item["kind"], "path": item["path"], "bytes": sz, "status": msg})
                else:
                    skipped.append({"kind": item["kind"], "path": item["path"], "reason": msg})

    # 5. `trim-old-pnpm-store` -> fail-closed deletion of verified superseded version subdirs under declared stores
    declared_store_idx = _PathIndex(tuple(_real(r) for r in (*safe_policy.package_stores, *safe_policy.cache_paths) if r))
    for item in [it for it in auto_items if it["kind"] == "trim-old-pnpm-store"]:
        if remaining <= 0:
            skipped.append({"kind": item["kind"], "path": item["path"], "reason": "max-actions-reached"})
            continue
        meta = item.get("meta") or {}
        store_root = _real(str(meta.get("store_root") or os.path.dirname(item["path"])))
        if not declared_store_idx.overlaps(store_root):
            skipped.append({"kind": item["kind"], "path": item["path"], "reason": "refused:undeclared-pnpm-store-root"})
            continue
        newest_ver = str(meta.get("newest") or "")
        # Re-verify newest sibling store version still exists on disk before deleting old version!
        if not newest_ver or not os.path.isdir(os.path.join(store_root, newest_ver)):
            skipped.append({"kind": item["kind"], "path": item["path"], "reason": "refused:newest-pnpm-version-missing"})
            continue
        ok, msg, sz = _safe_delete_child_dir(
            item["path"],
            "TRIM_OLD_PNPM_STORE",
            policy,
            store,
            cache_pin,
            live_paths,
            live_ok,
            leased_paths,
            [{"check": "superseded-pnpm-store", "newest_version": newest_ver}],
            ctx=ctx,
        )
        if ok:
            remaining -= 1
            executed.append({"kind": item["kind"], "path": item["path"], "bytes": sz, "status": msg})
        else:
            skipped.append({"kind": item["kind"], "path": item["path"], "reason": msg})

    # 6. `prune-over-budget-cache` -> delegates to `autopilot.prune_l1_caches` (strictly unpinned declared cache_paths, bounded 15s)
    if "prune-over-budget-cache" in kinds_present and remaining > 0:
        if not live_ok:
            skipped.append({"kind": "prune-over-budget-cache", "path": "", "reason": "live-probe-unavailable"})
        else:
            try:
                null_or_store = store if store is not None else _NullLeaseStore()
                try:
                    res = autopilot.prune_l1_caches(safe_policy, null_or_store, min_age_hours=24.0, dry_run=False, budget_s=15.0)
                except TypeError:
                    res = autopilot.prune_l1_caches(safe_policy, null_or_store, min_age_hours=24.0, dry_run=False)
                for rem in res.get("pruned") or []:
                    remaining = max(0, remaining - 1)
                    executed.append({
                        "kind": "prune-over-budget-cache",
                        "path": rem.get("path", ""),
                        "bytes": int(rem.get("bytes", 0)),
                        "status": "pruned",
                    })
                for sk in res.get("skipped") or []:
                    skipped.append({
                        "kind": "prune-over-budget-cache",
                        "path": sk.get("path", ""),
                        "reason": sk.get("reason", "skipped"),
                    })
            except Exception as exc:
                errors.append({"kind": "prune-over-budget-cache", "path": "", "error": str(exc)[:200]})

    # 7. `prune-clean-worktree` -> delegates to `disk_os.finished.sweep` (requires `finished_copies` + `store`)
    wt_items = [it for it in auto_items if it["kind"] == "prune-clean-worktree"]
    if wt_items and remaining > 0:
        if store is None or not safe_policy.finished_copies:
            for it in wt_items:
                skipped.append({
                    "kind": "prune-clean-worktree",
                    "path": it["path"],
                    "reason": "requires-finished_copies-policy-and-lease-store",
                })
        elif not live_ok:
            skipped.append({"kind": "prune-clean-worktree", "path": "", "reason": "live-probe-unavailable"})
        else:
            try:
                res = finished.sweep(safe_policy, store, apply=True, limit=remaining)
                if res.get("error"):
                    errors.append({"kind": "prune-clean-worktree", "path": "", "error": str(res["error"])})
                for rem in res.get("removed") or []:
                    remaining = max(0, remaining - 1)
                    executed.append({
                        "kind": "prune-clean-worktree",
                        "path": rem.get("path", ""),
                        "bytes": 0,
                        "status": "removed",
                        "op_id": rem.get("op_id", ""),
                    })
                for why in res.get("why") or []:
                    skipped.append({
                        "kind": "prune-clean-worktree",
                        "path": why.get("path", ""),
                        "reason": why.get("reason", "kept"),
                    })
            except Exception as exc:
                errors.append({"kind": "prune-clean-worktree", "path": "", "error": str(exc)[:200]})

    # 8. `tier == "save"`: save dirty/unpushed idle worktrees via `saves` BEFORE any removal
    if norm_tier == "save" and diff["tier_save_then_prune"] and remaining > 0:
        if local_only:
            for it in diff["tier_save_then_prune"]:
                skipped.append({
                    "kind": it["kind"],
                    "path": it["path"],
                    "reason": "refused:local-only-never-pushes-remote",
                })
        elif store is None:
            for it in diff["tier_save_then_prune"]:
                skipped.append({
                    "kind": it["kind"],
                    "path": it["path"],
                    "reason": "requires-lease-store-for-save-proof",
                })
        else:
            eligible_paths: list[str] = []
            for it in diff["tier_save_then_prune"]:
                if len(eligible_paths) >= remaining:
                    skipped.append({"kind": it["kind"], "path": it["path"], "reason": "max-actions-reached"})
                    continue
                prot = _protection_reason(it["path"], policy, cache_pin, live_paths, live_ok, leased_paths, store, ctx=ctx)
                if prot is not None:
                    skipped.append({"kind": it["kind"], "path": it["path"], "reason": f"refused:{prot}"})
                    continue
                eligible_paths.append(it["path"])

            if eligible_paths:
                save_one = getattr(saves, "save_worktree", None)
                if callable(save_one):
                    for cp in eligible_paths:
                        try:
                            res_one = save_one(cp, safe_policy, store, apply=True)
                            remaining = max(0, remaining - 1)
                            executed.append({
                                "kind": "save-worktree",
                                "path": cp,
                                "bytes": 0,
                                "status": "saved",
                                "detail": res_one if isinstance(res_one, dict) else {"result": str(res_one)},
                            })
                        except Exception as exc:
                            errors.append({"kind": "save-worktree", "path": cp, "error": str(exc)[:200]})
                else:
                    try:
                        res = saves.sweep(eligible_paths, safe_policy, store, apply=True)
                        if not res.get("enabled"):
                            for cp in eligible_paths:
                                skipped.append({"kind": "save-then-prune-worktree", "path": cp, "reason": "saves-disabled-in-policy"})
                        for s_item in res.get("saved") or []:
                            remaining = max(0, remaining - 1)
                            executed.append({
                                "kind": "save-then-prune-worktree",
                                "path": s_item.get("path", ""),
                                "bytes": 0,
                                "status": "saved",
                                "ref": s_item.get("ref", ""),
                            })
                        for ns in res.get("not_saved") or []:
                            skipped.append({
                                "kind": "save-then-prune-worktree",
                                "path": ns.get("path", ""),
                                "reason": ns.get("reason", "not-saved"),
                            })
                    except Exception as exc:
                        errors.append({"kind": "save-then-prune-worktree", "path": "", "error": str(exc)[:200]})

    df_free_after = eng.fs_health(measure_mount).df_free_bytes
    net_free_bytes = df_free_after - df_free_before

    if executed and store is not None and hasattr(store, "record_receipt"):
        try:
            store.record_receipt(
                tenant=policy.tenant or "local",
                action="CORE_RESET",
                level="L1",
                path=measure_mount,
                dest_kind="reset-to-core",
                dest_ref=f"tier:{norm_tier}",
                proofs=[
                    {"check": "fail-closed-invariants", "tier": norm_tier, "role": summary["role"]},
                    {"check": "executed-count", "count": len(executed), "net_free_bytes": net_free_bytes},
                ],
            )
        except Exception:
            pass

    return {
        "schema": "disk-os.core-reset.v4",
        "apply": True,
        "dry_run": False,
        "tier": norm_tier,
        "max_actions": max_actions,
        "role": summary["role"],
        "local_only": local_only,
        "df_free_before_bytes": df_free_before,
        "df_free_after_bytes": df_free_after,
        "net_free_bytes": net_free_bytes,
        "executed_count": len(executed),
        "skipped_count": len(skipped),
        "error_count": len(errors),
        "executed": executed,
        "skipped": skipped,
        "errors": errors,
        "plan": diff,
    }
