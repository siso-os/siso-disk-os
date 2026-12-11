"""Fail-closed autonomous cleanup engine (L1 cache + agent-session scratch, L1.5 hibernate, expired L2 purge) & kernel optimizer."""
from __future__ import annotations

import os
import platform
import socket
import time
from typing import Any

from disk_os.btrfs import detect_engine
from disk_os.ephemeral import prune_ephemeral_sessions
from disk_os.fs_ops import FsOpError, run_lock, safe_rmdir_beneath
from disk_os.leases import LeaseError, LeaseStore
from disk_os.mutator import SafetyRefusal, hibernate_worktree, purge_quarantine
from disk_os.policy import Policy
from disk_os.scanner import (
    _bounded_tree_size,
    _git_mtime_sig,
    _has_allowlisted_build_dir,
    _is_sensitive_ignored,
    _resolve_git_dir,
    discover_live_proc_paths,
    discover_service_referenced_paths,
    discover_worktrees,
    inspect_sqlite_db,
)
from disk_os.tracker import (
    auto_resolve_cleared_fingerprints,
    open_or_bump_issue,
    record_autopilot_run,
)


def _infer_tenant_label(path: str) -> str:
    """Derive a clean per-workspace tenant tag from the top-level workspace dir (never mixes houses)."""
    real = os.path.realpath(path)
    home = os.path.realpath(os.path.expanduser("~"))
    rel = os.path.relpath(real, home) if real.startswith(home + os.sep) else real.lstrip(os.sep)
    parts = [p for p in rel.split(os.sep) if p and p != "."]
    if not parts:
        return "default"
    first = parts[0].lower().lstrip(".")
    if first.endswith("_workspace"):
        first = first[: -len("_workspace")]
    cleaned = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in first).strip("-")
    return cleaned or "default"


def _macos_vm_swap_bytes() -> int:
    """On macOS, sum /System/Volumes/VM/swapfile* sizes to spot RAM-overcommit disk drops."""
    if platform.system() != "Darwin":
        return 0
    vm_dir = "/System/Volumes/VM"
    if not os.path.isdir(vm_dir):
        return 0
    total = 0
    try:
        with os.scandir(vm_dir) as it:
            for entry in it:
                if entry.name.startswith("swapfile"):
                    try:
                        total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
    except OSError:
        return 0
    return total


def _worktree_newest_activity_ns(wt_path: str, policy: Policy, cutoff_ns: int) -> int | None:
    """P1-3: True newest activity mtime across git refs, index, HEAD, and non-hibernation source files.

    Short-circuits immediately as soon as any file/ref newer than `cutoff_ns` is found.
    """
    sig = _git_mtime_sig(wt_path)
    if sig is None:
        return None
    newest = max(sig)
    if newest > cutoff_ns:
        return newest

    # Check resolved branch ref (commits update refs/heads/<branch> or packed-refs, not HEAD!).
    gd = _resolve_git_dir(wt_path)
    if gd:
        try:
            with open(os.path.join(gd, "HEAD"), "r", encoding="utf-8", errors="ignore") as fh:
                head_txt = fh.readline().strip()
            if head_txt.startswith("ref:"):
                ref_rel = head_txt.split(":", 1)[1].strip()
                # Linked worktrees store shared refs in commondir.
                commondir_f = os.path.join(gd, "commondir")
                base_git = gd
                if os.path.isfile(commondir_f):
                    with open(commondir_f, "r", encoding="utf-8", errors="ignore") as cfh:
                        cd_rel = cfh.readline().strip()
                    if cd_rel:
                        base_git = os.path.normpath(os.path.join(gd, cd_rel))
                for ref_cand in (os.path.join(base_git, ref_rel), os.path.join(base_git, "packed-refs")):
                    if os.path.exists(ref_cand):
                        rm = os.lstat(ref_cand).st_mtime_ns
                        if rm > newest:
                            newest = rm
                            if newest > cutoff_ns:
                                return newest
        except OSError:
            pass

    # Walk non-hibernation source files to catch edits in subdirectories without `git add`.
    hib_skip = set(policy.hibernation_dirs) | {".git"}
    walk_failed = False

    def _on_err(_err: OSError) -> None:
        nonlocal walk_failed
        walk_failed = True

    for cur, dirs, files in os.walk(wt_path, topdown=True, followlinks=False, onerror=_on_err):
        dirs[:] = [d for d in dirs if d not in hib_skip]
        try:
            dm = os.lstat(cur).st_mtime_ns
            if dm > newest:
                newest = dm
                if newest > cutoff_ns:
                    return newest
        except OSError:
            return cutoff_ns + 1
        for fn in files:
            try:
                fm = os.lstat(os.path.join(cur, fn)).st_mtime_ns
                if fm > newest:
                    newest = fm
                    if newest > cutoff_ns:
                        return newest
            except OSError:
                return cutoff_ns + 1
    if walk_failed:
        return cutoff_ns + 1
    return newest


def _cache_entry_is_safe(
    entry_path: str,
    root_dev: int,
    policy: Policy,
    cutoff: float | None = None,
    max_entries: int = 50_000,
) -> tuple[bool, str, int, float]:
    """Fail-closed walk of a single L1 cache child entry: zero symlinks/mounts/.git/.env/L0 + true newest mtime."""
    try:
        st = os.lstat(entry_path)
    except OSError as exc:
        return (False, f"lstat-error:{exc}", 0, time.time())
    if os.path.islink(entry_path):
        return (False, "symlink-refused", 0, time.time())
    if st.st_dev != root_dev or os.path.ismount(entry_path):
        return (False, "mountpoint-or-xdev", 0, time.time())
    if policy.classify(entry_path)[0] != "L1":
        return (False, f"not-L1:{policy.classify(entry_path)[0]}", 0, time.time())

    # Never prune our own helper cache directory (~/.cache/siso-disk).
    own_cache = os.path.realpath(
        os.path.join(
            os.environ.get("XDG_CACHE_HOME", os.path.join(os.path.expanduser("~"), ".cache")),
            "siso-disk",
        )
    )
    real_entry = os.path.realpath(entry_path)
    if real_entry == own_cache or real_entry.startswith(own_cache + os.sep) or own_cache.startswith(real_entry + os.sep):
        return (False, "self-cache-protected", 0, time.time())

    newest_mtime = st.st_mtime
    if cutoff is not None and newest_mtime > cutoff:
        return (False, "recent-descendant-file", 0, newest_mtime)
    if not os.path.isdir(entry_path):
        if _is_sensitive_ignored(os.path.basename(entry_path)):
            return (False, "sensitive-file", 0, newest_mtime)
        return (True, "ok", st.st_size, newest_mtime)

    # Pre-filter L0 sacred paths that actually live beneath real_entry (avoids per-file realpath syscalls).
    sacred_inside = [sp for sp in policy.sacred_paths if sp == real_entry or sp.startswith(real_entry + os.sep)]
    if any(sp == real_entry for sp in sacred_inside):
        return (False, "contains-L0", 0, newest_mtime)

    total = 0
    seen_entries = 0
    walk_failed = False

    def _on_err(_err: OSError) -> None:
        nonlocal walk_failed
        walk_failed = True

    for cur, dirs, files in os.walk(real_entry, topdown=True, followlinks=False, onerror=_on_err):
        if walk_failed:
            return (False, "unreadable-dir-fail-closed", 0, time.time())
        if ".git" in dirs or ".git" in files:
            return (False, "contains-git-checkout", 0, newest_mtime)
        for d in dirs:
            seen_entries += 1
            if seen_entries > max_entries:
                return (False, "exceeds-walk-cap-use-tool-prune", 0, time.time())
            dp = os.path.join(cur, d)
            try:
                dst = os.lstat(dp)
            except OSError:
                return (False, "unreadable-subdir", 0, time.time())
            if os.path.islink(dp) or dst.st_dev != root_dev or os.path.ismount(dp):
                return (False, "nested-mount-or-symlink", 0, newest_mtime)
            if sacred_inside and any(dp == sp or dp.startswith(sp + os.sep) for sp in sacred_inside):
                return (False, "contains-L0", 0, newest_mtime)
            if dst.st_mtime > newest_mtime:
                newest_mtime = dst.st_mtime
                if cutoff is not None and newest_mtime > cutoff:
                    return (False, "recent-descendant-file", 0, newest_mtime)
        for fn in files:
            seen_entries += 1
            if seen_entries > max_entries:
                return (False, "exceeds-walk-cap-use-tool-prune", 0, time.time())
            fp = os.path.join(cur, fn)
            if _is_sensitive_ignored(fn):
                return (False, f"sensitive-file:{fn}", 0, newest_mtime)
            try:
                fst = os.lstat(fp)
            except OSError:
                return (False, "unreadable-file", 0, time.time())
            if os.path.islink(fp):
                return (False, "nested-symlink-file", 0, newest_mtime)
            if sacred_inside and any(fp == sp or fp.startswith(sp + os.sep) for sp in sacred_inside):
                return (False, "contains-L0", 0, newest_mtime)
            total += fst.st_size
            if fst.st_mtime > newest_mtime:
                newest_mtime = fst.st_mtime
                if cutoff is not None and newest_mtime > cutoff:
                    return (False, "recent-descendant-file", 0, newest_mtime)
    if walk_failed:
        return (False, "unreadable-dir-fail-closed", 0, time.time())
    return (True, "ok", total, newest_mtime)


def prune_l1_caches(
    policy: Policy,
    store: LeaseStore,
    min_age_hours: float = 24.0,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Prune strictly declared >24h L1 cache children (never roots, never .git/.env/mounts/live)."""
    cutoff = time.time() - (min_age_hours * 3600.0)
    my_uid = os.getuid()
    service_refs = discover_service_referenced_paths()

    pruned: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    reclaimed = 0

    live_now = discover_live_proc_paths()
    live_ts = time.monotonic()

    for cache_root in policy.cache_paths:
        if not os.path.isdir(cache_root) or os.path.islink(cache_root):
            continue
        real_root = os.path.realpath(cache_root)
        if policy.classify(real_root)[0] != "L1":
            skipped.append({"path": real_root, "reason": "cache-root-not-L1"})
            continue
        try:
            root_st = os.lstat(real_root)
        except OSError:
            continue
        # P2-11: Cache roots under /tmp or /private/tmp MUST be owned by current user.
        if (real_root.startswith("/tmp/") or real_root.startswith("/private/tmp/")) and root_st.st_uid != my_uid:
            skipped.append({"path": real_root, "reason": "cache-root-not-owned-by-uid"})
            continue
        try:
            entries = list(os.scandir(real_root))
        except OSError:
            continue

        root_pruned_paths: list[str] = []
        root_pruned_bytes = 0
        # Open directory fd once per cache root for safe TOCTOU file unlinks in apply mode.
        rfd: int | None = None
        if not dry_run:
            try:
                rfd = os.open(real_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            except OSError as exc:
                skipped.append({"path": real_root, "reason": f"open-root-failed:{exc}"})
                continue

        try:
            for entry in entries:
                cand = entry.path
                real_cand = os.path.join(real_root, entry.name)
                try:
                    est = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if est.st_uid != my_uid:
                    skipped.append({"path": cand, "reason": "entry-not-owned-by-uid"})
                    continue
                if est.st_mtime > cutoff:
                    continue
                if any(sp == real_cand or sp.startswith(real_cand + os.sep) for sp in service_refs):
                    skipped.append({"path": cand, "reason": "service-referenced"})
                    continue

                safe, why, sz, newest_mtime = _cache_entry_is_safe(cand, root_st.st_dev, policy, cutoff=cutoff)
                if not safe:
                    skipped.append({"path": cand, "reason": why})
                    continue
                # P1-4: Judge age by the newest file INSIDE the folder, not only the top-level dir mtime!
                if newest_mtime > cutoff:
                    skipped.append({"path": cand, "reason": "recent-descendant-file"})
                    continue

                # P2-5: Refresh live process map every ~1s in apply mode (avoids 25k /proc walks per run!).
                if not dry_run and (time.monotonic() - live_ts) >= 1.0:
                    live_now = discover_live_proc_paths()
                    live_ts = time.monotonic()
                if any(lp == real_cand or lp.startswith(real_cand + os.sep) for lp in live_now):
                    skipped.append({"path": cand, "reason": "live-process"})
                    continue
                if store.active_owners_for_path(real_cand):
                    skipped.append({"path": cand, "reason": "active-lease"})
                    continue

                if not dry_run:
                    try:
                        if os.path.isdir(cand):
                            # P1-1: safe_rmdir_beneath dispatches cleanly to C11 openat2 (Linux) or dirfd O_NOFOLLOW (macOS).
                            safe_rmdir_beneath(real_root, entry.name, root_st.st_dev, est.st_ino)
                        else:
                            assert rfd is not None
                            st_check = os.lstat(entry.name, dir_fd=rfd)
                            if st_check.st_dev != root_st.st_dev or st_check.st_ino != est.st_ino:
                                raise FsOpError("inode changed before L1 cache unlink (TOCTOU)", 4)
                            os.unlink(entry.name, dir_fd=rfd)
                    except (OSError, FsOpError) as exc:
                        skipped.append({"path": cand, "reason": f"unlink-failed:{exc}"})
                        continue
                    root_pruned_paths.append(cand)
                    root_pruned_bytes += sz

                reclaimed += sz
                pruned.append({"path": cand, "bytes": sz})
        finally:
            if rfd is not None:
                os.close(rfd)

        if not dry_run and root_pruned_paths:
            store.record_receipt(
                tenant=_infer_tenant_label(real_root),
                action="PRUNE_L1_CACHE",
                level="L1",
                path=root_pruned_paths[0] if len(root_pruned_paths) == 1 else real_root,
                dest_kind="dropped-cache",
                dest_ref=real_root,
                proofs=[
                    {"check": "declared-L1-cache", "root": real_root},
                    {"check": "age-gt-hours", "hours": min_age_hours},
                    {
                        "check": "zero-git-env-mount",
                        "count": len(root_pruned_paths),
                        "bytes": root_pruned_bytes,
                        "sample": root_pruned_paths[:10],
                    },
                ],
            )

    return {
        "dry_run": dry_run,
        "pruned_count": len(pruned),
        "reclaimed_bytes": reclaimed,
        "pruned": pruned[:50],
        "skipped": skipped[:50],
    }


def optimize_audit(policy: Policy) -> dict[str, Any]:
    """Inspect per-project storage kernels & system multipliers; return actionable ranked findings."""
    findings: list[dict[str, Any]] = []
    health = detect_engine("/").fs_health("/")

    if health.engine == "btrfs":
        unalloc_gib = health.unallocated_bytes / (1024**3)
        if unalloc_gib < 8.0:
            findings.append(
                {
                    "fingerprint": "kernel:btrfs-low-unallocated",
                    "severity": "CRITICAL" if unalloc_gib < 2.0 else "WARN",
                    "category": "kernel",
                    "title": f"Btrfs unallocated space low ({unalloc_gib:.2f} GiB)",
                    "detail": f"Unallocated={unalloc_gib:.2f} GiB on {health.mount}; risks ENOSPC on chunk allocation.",
                    "recommended_fix": "Free L1/L1.5 space, then run stepped `sudo btrfs balance start -dusage=65 -dlimit=8 /`.",
                    "estimated_reclaim_bytes": 0,
                }
            )
        if health.meta_pct_of_disk >= 18.0:
            findings.append(
                {
                    "fingerprint": "kernel:btrfs-metadata-heavy",
                    "severity": "WARN",
                    "category": "kernel",
                    "title": f"Btrfs DUP metadata consumes {health.meta_pct_of_disk:.1f}% of SSD",
                    "detail": f"Metadata phys alloc {health.meta_phys_alloc_bytes / (1024**3):.1f} GiB, slack {health.meta_slack_bytes / (1024**3):.1f} GiB.",
                    "recommended_fix": "Once unallocated >= 12 GiB, run `sudo btrfs balance start -musage=65 -mlimit=4 /`.",
                    "estimated_reclaim_bytes": health.meta_slack_bytes // 2,
                }
            )
        if health.dynamic_reclaim == 0:
            findings.append(
                {
                    "fingerprint": "kernel:btrfs-dynamic-reclaim-off",
                    "severity": "WARN",
                    "category": "kernel",
                    "title": "Btrfs dynamic_reclaim is disabled (0)",
                    "detail": "Empty block groups will not automatically return to unallocated pool.",
                    "recommended_fix": "Enable dynamic_reclaim=1 and persist via /etc/tmpfiles.d/siso-btrfs-reclaim.conf.",
                    "estimated_reclaim_bytes": 0,
                }
            )
    elif health.engine == "apfs":
        free_gib = health.df_free_bytes / (1024**3)
        if free_gib < 25.0:
            findings.append(
                {
                    "fingerprint": "kernel:apfs-low-free-space",
                    "severity": "CRITICAL" if free_gib < 18.0 else "WARN",
                    "category": "kernel",
                    "title": f"macOS APFS free space low ({free_gib:.2f} GiB)",
                    "detail": f"Free space on / is {free_gib:.2f} GiB (CI floor typically >= 23 GiB).",
                    "recommended_fix": "Run `siso-disk autopilot --apply`, prune >24h caches, and check macOS VM swap pressure.",
                    "estimated_reclaim_bytes": 0,
                }
            )
        swap_bytes = _macos_vm_swap_bytes()
        if swap_bytes >= 6 * 1024**3:
            findings.append(
                {
                    "fingerprint": "kernel:macos-swap-pressure",
                    "severity": "WARN",
                    "category": "kernel",
                    "title": f"macOS VM swapfiles consuming {swap_bytes / (1024**3):.1f} GiB of APFS space",
                    "detail": "RAM overcommit spills into /System/Volumes/VM/swapfile* and drops APFS free headroom.",
                    "recommended_fix": "Stop idle local VMs / headless browser runners or cap concurrent test workers.",
                    "estimated_reclaim_bytes": swap_bytes // 2,
                }
            )

    active_pnpm_stores: list[tuple[str, int]] = []
    for store_path in policy.package_stores:
        if "pnpm" in os.path.basename(store_path).lower() and os.path.isdir(store_path):
            sz, _, _ = _bounded_tree_size(store_path, time.monotonic() + 0.6)
            if sz > 512 * 1024**2:
                active_pnpm_stores.append((store_path, sz))
    if len(active_pnpm_stores) > 1:
        total_pnpm = sum(sz for _, sz in active_pnpm_stores)
        findings.append(
            {
                "fingerprint": "optimize:duplicate-pnpm-stores",
                "severity": "WARN",
                "category": "project-kernel",
                "title": f"{len(active_pnpm_stores)} separate pnpm stores detected ({total_pnpm / (1024**3):.1f} GiB combined)",
                "detail": ", ".join(f"{p} ({s / (1024**3):.1f} GiB)" for p, s in active_pnpm_stores),
                "recommended_fix": "Configure one pnpm `store-dir` per filesystem/subvolume via `.npmrc` and run `pnpm store prune` periodically.",
                "estimated_reclaim_bytes": total_pnpm // 3,
            }
        )

    for db_path in policy.sqlite_watches:
        info = inspect_sqlite_db(db_path)
        if not info:
            continue
        total_db = info["main_bytes"] + info["wal_bytes"]
        if total_db >= 2 * 1024**3 or info["freelist_bytes"] >= 256 * 1024**2:
            findings.append(
                {
                    "fingerprint": f"sqlite:oversized:{os.path.basename(db_path)}",
                    "severity": "WARN",
                    "category": "sqlite",
                    "title": f"SQLite DB {os.path.basename(db_path)} is {total_db / (1024**3):.2f} GiB",
                    "detail": f"Path={db_path}, WAL={info['wal_bytes'] / (1024**2):.1f} MiB, freelist={info['freelist_bytes'] / (1024**2):.1f} MiB.",
                    "recommended_fix": "Schedule retention pruning + safe local `VACUUM INTO` during app maintenance window (never ship mixed-tenant DBs off-machine).",
                    "estimated_reclaim_bytes": info["freelist_bytes"],
                }
            )

    archive_cutoff = time.time() - (14 * 86400)
    stale_archives: list[tuple[str, int]] = []
    for arch_root in policy.archive_roots:
        if not os.path.isdir(arch_root):
            continue
        try:
            for entry in os.scandir(arch_root):
                if not entry.is_dir(follow_symlinks=False):
                    continue
                if os.path.isfile(os.path.join(entry.path, "VAULT-RECEIPT.md")):
                    continue
                try:
                    if entry.stat(follow_symlinks=False).st_mtime > archive_cutoff:
                        continue
                except OSError:
                    continue
                sz, _, _ = _bounded_tree_size(entry.path, time.monotonic() + 0.4)
                if sz >= 500 * 1024**2:
                    stale_archives.append((entry.path, sz))
        except OSError:
            continue
    if stale_archives:
        tot_arch = sum(s for _, s in stale_archives)
        findings.append(
            {
                "fingerprint": "optimize:unoffloaded-cold-archives",
                "severity": "INFO",
                "category": "cold-storage",
                "title": f"{len(stale_archives)} cold archive dir(s) >14d old ready for Vault offload ({tot_arch / (1024**3):.1f} GiB)",
                "detail": ", ".join(f"{os.path.basename(p)} ({s / (1024**3):.1f} GiB)" for p, s in stale_archives[:6]),
                "recommended_fix": "Offload via tenant-isolated `restic` append-only Vault 2.0 with restore verification + `VAULT-RECEIPT.md`.",
                "estimated_reclaim_bytes": tot_arch,
            }
        )

    heavy_caches: list[tuple[str, int]] = []
    for wt in discover_worktrees(policy.worktree_roots)[:120]:
        for rel_cache in (".next/cache", "target", ".turbo"):
            cp = os.path.join(wt, rel_cache)
            if os.path.isdir(cp) and not os.path.islink(cp):
                sz, _, _ = _bounded_tree_size(cp, time.monotonic() + 0.15)
                if sz >= 500 * 1024**2:
                    heavy_caches.append((cp, sz))
    if heavy_caches:
        tot_hc = sum(s for _, s in heavy_caches)
        findings.append(
            {
                "fingerprint": "optimize:heavy-project-build-caches",
                "severity": "INFO",
                "category": "project-kernel",
                "title": f"{len(heavy_caches)} project build cache(s) >= 500 MiB ({tot_hc / (1024**3):.1f} GiB)",
                "detail": ", ".join(f"{p} ({s / (1024**2):.0f} MiB)" for p, s in sorted(heavy_caches, key=lambda x: -x[1])[:5]),
                "recommended_fix": "Enable shared CARGO_TARGET_DIR/sccache for Rust, cap Next.js cache size, and let `siso-disk autopilot` hibernate >48h idle lanes.",
                "estimated_reclaim_bytes": tot_hc,
            }
        )

    findings.sort(key=lambda f: ({"CRITICAL": 0, "WARN": 1, "INFO": 2}.get(f["severity"], 3), -f["estimated_reclaim_bytes"]))
    return {
        "engine": health.engine,
        "df_free_bytes": health.df_free_bytes,
        "finding_count": len(findings),
        "estimated_reclaim_bytes": sum(f["estimated_reclaim_bytes"] for f in findings),
        "findings": findings,
    }


def run_autopilot(
    policy: Policy,
    store: LeaseStore,
    apply: bool = False,
    min_idle_hours: float = 48.0,
    min_hib_bytes: int = 100 * 1024 * 1024,
    cache_age_hours: float = 24.0,
    max_lanes_per_run: int = 25,
    machine: str | None = None,
    file_issues: bool = True,
    issues_path: str | None = None,
    runs_path: str | None = None,
) -> dict[str, Any]:
    """Fail-closed autonomous cleanup cycle under exclusive run_lock."""
    # P1-4: Never apply unattended mutations without an explicit machine policy file!
    if apply and policy.policy_source == "builtin-default":
        raise SafetyRefusal(
            "refused autopilot --apply without an explicit policy.json (run `siso-disk install-agent` first)", 2
        )

    lock_file = os.path.join(os.path.dirname(store.db_path), "run.lock")
    with run_lock(lock_file):
        t0 = time.monotonic()
        dry_run = not apply
        host = machine or socket.gethostname()
        health_before = detect_engine("/").fs_health("/")

        # P1-5: Reconcile only truly abandoned intents (>=15m old) under exclusive run_lock.
        reconciled = store.reconcile_crashed_intents(min_age_s=900) if apply else []

        l1_res = prune_l1_caches(policy, store, min_age_hours=cache_age_hours, dry_run=dry_run)
        eph_res = prune_ephemeral_sessions(policy, store, min_idle_hours=min_idle_hours, dry_run=dry_run)

        cutoff_ns = int((time.time() - min_idle_hours * 3600.0) * 1e9)
        wts = discover_worktrees(policy.worktree_roots)
        hibernated: list[dict[str, Any]] = []
        hib_skipped: list[dict[str, str]] = []
        hib_bytes_total = 0

        for wt in wts:
            if len(hibernated) >= max_lanes_per_run:
                break
            if policy.classify(wt)[0] == "L0":
                continue
            if not _has_allowlisted_build_dir(wt, policy.hibernation_dirs, max_depth=4):
                continue
            newest_ns = _worktree_newest_activity_ns(wt, policy, cutoff_ns)
            if newest_ns is None or newest_ns > cutoff_ns:
                continue
            try:
                dry = hibernate_worktree(wt, policy, store, dry_run=True)
            except (SafetyRefusal, LeaseError, OSError) as exc:
                hib_skipped.append({"path": wt, "reason": str(exc)})
                continue
            if dry["reclaimed_bytes"] < min_hib_bytes:
                continue
            tenant = _infer_tenant_label(wt)
            if dry_run:
                hibernated.append(
                    {
                        "path": wt,
                        "tenant": tenant,
                        "reclaimed_bytes": dry["reclaimed_bytes"],
                        "dir_count": len(dry["shed_dirs"]),
                    }
                )
                hib_bytes_total += dry["reclaimed_bytes"]
            else:
                try:
                    res = hibernate_worktree(wt, policy, store, tenant=tenant, dry_run=False)
                    hibernated.append(
                        {
                            "path": wt,
                            "tenant": tenant,
                            "reclaimed_bytes": res["reclaimed_bytes"],
                            "dir_count": len(res["shed_dirs"]),
                            "receipt_id": res.get("receipt_id"),
                        }
                    )
                    hib_bytes_total += res["reclaimed_bytes"]
                except (SafetyRefusal, LeaseError, FsOpError, OSError) as exc:
                    hib_skipped.append({"path": wt, "reason": str(exc)})

        now = int(time.time())
        purged_ops: list[dict[str, Any]] = []
        for intent in store.list_intents(state="QUARANTINED"):
            purge_after = int(intent.get("payload", {}).get("purge_after", 0))
            if purge_after <= 0 or now < purge_after:
                continue
            if dry_run:
                purged_ops.append({"op_id": intent["op_id"], "path": intent["src_path"], "dry_run": True})
            else:
                try:
                    pres = purge_quarantine(intent["op_id"], store, policy=policy)
                    purged_ops.append(pres)
                except (SafetyRefusal, LeaseError, FsOpError, OSError) as exc:
                    hib_skipped.append({"path": intent["src_path"], "reason": f"purge-refused:{exc}"})

        # P2-7: Wrap audit & issue filing so telemetry is ALWAYS recorded even if audit hits an error.
        audit: dict[str, Any] = {"findings": [], "finding_count": 0, "estimated_reclaim_bytes": 0}
        opened_issues: list[str] = []
        resolved_issues: list[str] = []
        audit_error: str | None = None
        try:
            audit = optimize_audit(policy)
            if file_issues:
                active_fps: set[str] = set()
                for f in audit["findings"]:
                    if f["severity"] in ("CRITICAL", "WARN"):
                        active_fps.add(f["fingerprint"])
                        iss = open_or_bump_issue(
                            title=f["title"],
                            severity=f["severity"],
                            category=f["category"],
                            detail=f["detail"],
                            fingerprint=f["fingerprint"],
                            recommended_fix=f["recommended_fix"],
                            machine=host,
                            opened_by="autopilot",
                            local_path=issues_path,
                        )
                        opened_issues.append(iss["id"])
                resolved_issues = auto_resolve_cleared_fingerprints(active_fps, local_path=issues_path)
        except Exception as exc:
            audit_error = str(exc)

        health_after = detect_engine("/").fs_health("/")
        total_reclaimed = l1_res["reclaimed_bytes"] + eph_res["reclaimed_bytes"] + hib_bytes_total
        summary = {
            "ts": int(time.time()),
            "machine": host,
            "mode": "apply" if apply else "dry-run",
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "df_free_before_bytes": health_before.df_free_bytes,
            "df_free_after_bytes": health_after.df_free_bytes,
            "reconciled_count": len(reconciled),
            "l1_pruned_count": l1_res["pruned_count"],
            "l1_reclaimed_bytes": l1_res["reclaimed_bytes"],
            "l1_sessions_reaped_count": eph_res["pruned_count"],
            "l1_sessions_reclaimed_bytes": eph_res["reclaimed_bytes"],
            "l1_sessions_held_count": eph_res["held_count"],
            "l1_5_hibernated_count": len(hibernated),
            "l1_5_reclaimed_bytes": hib_bytes_total,
            "l2_purged_count": len(purged_ops),
            "total_reclaimed_bytes": total_reclaimed,
            "issues_active": opened_issues,
            "issues_auto_resolved": resolved_issues,
            "audit_error": audit_error,
        }
        if apply:
            record_autopilot_run(summary, runs_path=runs_path)

        return {
            "summary": summary,
            "l1": l1_res,
            "l1_sessions": eph_res,
            "l1_5_hibernated": hibernated,
            "l1_5_skipped": hib_skipped[:40],
            "l2_purged": purged_ops,
            "optimize_audit": audit,
        }
