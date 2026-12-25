"""Read-only audit: git repos that can churn packs because background `git gc --auto` is still enabled.

Root cause of multi-GiB/hour disk leaks on CI hosts: bare CI mirrors (`*.git`) and large partial-clone repos
(many packs) that do not set `gc.auto=0` / `maintenance.auto=false` let every fetch spawn a background
`git gc --auto` -> `git repack`. When the runner kills that process mid-flight it leaves `tmp_pack_*` files and
duplicate packs behind. This check only reads: directory listings, file sizes and `git config --get`.
It never writes config, never repacks and never deletes. The fix it recommends is a one-line config change.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import time
from typing import Any

from disk_os.policy import Policy
from disk_os.reapers import SKIP_DIRS, discover_git_dirs, git_temp_name

PACK_COUNT_THRESHOLD = 50
MAX_FINDINGS = 25
BUDGET_S = 5.0
_CONFIG_TIMEOUT_S = 5.0


def _pack_stats(git_dir: str) -> tuple[int, int, int]:
    """(pack_count, tmp_file_count, tmp_bytes) for objects/pack. Missing/unreadable dir -> zeros."""
    packs = tmp_files = tmp_bytes = 0
    try:
        with os.scandir(os.path.join(git_dir, "objects", "pack")) as it:
            for e in it:
                if git_temp_name(e.name, True):
                    tmp_files += 1
                    try:
                        tmp_bytes += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
                elif e.name.endswith(".pack"):
                    packs += 1
    except OSError:
        pass
    return packs, tmp_files, tmp_bytes


def _git_config(git_dir: str, key: str, kind: str) -> str | None:
    """Effective value of `key` (system/global/local, the same view git has) or None when unset/unreadable."""
    try:
        r = subprocess.run(
            ["git", f"--git-dir={git_dir}", "config", f"--type={kind}", "--get", key],
            capture_output=True,
            text=True,
            timeout=_CONFIG_TIMEOUT_S,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def gc_protection(git_dir: str) -> tuple[bool, bool]:
    """(gc_auto_disabled, maintenance_auto_disabled) as git itself resolves them."""
    return _git_config(git_dir, "gc.auto", "int") == "0", _git_config(git_dir, "maintenance.auto", "bool") == "false"


def recommended_gc_fix(git_dir: str) -> str:
    q = shlex.quote(git_dir)
    return f"git --git-dir={q} config gc.auto 0 && git --git-dir={q} config maintenance.auto false"


def git_pack_churn_findings(policy: Policy, pack_threshold: int = PACK_COUNT_THRESHOLD,
                            looked: dict[str, bool] | None = None) -> list[dict[str, Any]]:
    """Findings for repos with pack_count > threshold or tmp_pack_* present AND background gc/maintenance enabled.

    `looked["all"]` says whether every repository was seen before the budget ran out: only then may a missing
    finding close its issue."""
    deadline = time.monotonic() + BUDGET_S
    flagged: list[dict[str, Any]] = []
    if looked is not None:
        looked["all"] = False
    for git_dir in discover_git_dirs(policy.git_garbage_roots):
        if time.monotonic() > deadline:
            break
        packs, tmp_files, tmp_bytes = _pack_stats(git_dir)
        if packs <= pack_threshold and tmp_files == 0:
            continue
        gc_off, maint_off = gc_protection(git_dir)
        if gc_off and maint_off:
            continue
        missing = [k for k, ok in (("gc.auto=0", gc_off), ("maintenance.auto=false", maint_off)) if not ok]
        why = []
        if packs > pack_threshold:
            why.append(f"{packs} packs (> {pack_threshold})")
        if tmp_files:
            why.append(f"{tmp_files} tmp_* file(s), {tmp_bytes / (1024**2):.0f} MiB")
        flagged.append(
            {
                "fingerprint": f"git:pack-churn-unprotected:{git_dir}",
                "severity": "CRITICAL" if tmp_bytes >= 1024**3 else "WARN",
                "category": "git-pack-churn",
                "title": f"Git repo can churn packs: missing {', '.join(missing)} ({os.path.basename(git_dir.rstrip('/')) or git_dir})",
                "detail": f"{git_dir}: {'; '.join(why)}. Background `git gc --auto`/`git repack` killed mid-flight leaks tmp_pack_* and duplicate packs.",
                "recommended_fix": recommended_gc_fix(git_dir),
                "estimated_reclaim_bytes": tmp_bytes,
            }
        )
    else:
        if looked is not None:
            looked["all"] = len(flagged) <= MAX_FINDINGS
    flagged.sort(key=lambda f: (-f["estimated_reclaim_bytes"], f["fingerprint"]))
    return flagged[:MAX_FINDINGS]


def _tm_has_no_destinations(tm_destinations_output: str) -> bool:
    """True only when `tmutil destinationinfo` explicitly reports no configured destinations."""
    low = (tm_destinations_output or "").strip().lower()
    return bool(low) and "no destinations configured" in low


def _is_tm_snapshot_name(name: str) -> bool:
    low = name.lower()
    return "timemachine" in low or ".backup" in low or ".local" in low


def abandoned_backup_volume_findings(
    tm_destinations_output: str,
    volumes_info: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Read-only WARN findings for external APFS volumes with Backup role or Time Machine snapshots
    when `tmutil destinationinfo` reports no configured destinations. Never mutates or deletes snapshots."""
    if not _tm_has_no_destinations(tm_destinations_output):
        return []
    findings: list[dict[str, Any]] = []
    for vol in volumes_info or ():
        if not isinstance(vol, dict):
            continue
        path = str(vol.get("path") or "").strip()
        if not path or path == "/":
            continue
        role = str(vol.get("role") or "").strip()
        raw_snaps = vol.get("snapshots") or ()
        if isinstance(raw_snaps, str):
            snaps = [raw_snaps.strip()] if raw_snaps.strip() else []
        elif isinstance(raw_snaps, (bytes, dict)):
            snaps = []
        else:
            snaps = [str(s).strip() for s in raw_snaps if str(s).strip()]
        tm_snaps = [s for s in snaps if _is_tm_snapshot_name(s)]
        is_backup_role = "backup" in role.lower()
        if not is_backup_role and not tm_snaps:
            continue
        reasons: list[str] = []
        if is_backup_role:
            reasons.append(f"APFS role is {role!r}")
        if tm_snaps:
            reasons.append(f"{len(tm_snaps)} Time Machine snapshot(s) present ({', '.join(tm_snaps[:3])})")
        vol_name = os.path.basename(path.rstrip("/")) or path
        quoted = shlex.quote(path)
        findings.append(
            {
                "fingerprint": f"kernel:abandoned-backup-volume:{vol_name}",
                "severity": "WARN",
                "category": "kernel",
                "title": f"External volume {vol_name} looks like an abandoned Time Machine backup",
                "detail": (
                    f"{path}: no Time Machine destination is configured; {'; '.join(reasons)}. "
                    "Read-only check (no snapshots deleted)."
                ),
                "recommended_fix": (
                    f"Inspect read-only with `diskutil apfs listSnapshots {quoted}`. "
                    f"If no longer needed, reclaim with `tmutil deletelocalsnapshots <date>` "
                    f"or `diskutil apfs deleteSnapshot {quoted} -name <snapshot-name>`."
                ),
                "estimated_reclaim_bytes": 0,
            }
        )
    return findings


_PNPM_STORE_VER_RE = re.compile(r"^v(\d+)$")


def volume_spotlight_suppressed(volume_path: str, mdutil_output: str = "") -> bool:
    """True when Spotlight indexing is suppressed by `.metadata_never_index` or `mdutil` status output."""
    if volume_path:
        try:
            if os.path.exists(os.path.join(volume_path, ".metadata_never_index")):
                return True
        except OSError:
            pass
    low = (mdutil_output or "").strip().lower()
    if not low:
        return False
    if (
        "indexing disabled" in low
        or "indexing and searching disabled" in low
        or "spotlight server is disabled" in low
    ):
        return True
    return False


def duplicate_pnpm_store_findings(home: str | None = None) -> list[dict[str, Any]]:
    """Detect duplicate pnpm content-addressable store version dirs (e.g. v3, v10, v11) under home."""
    root_home = os.path.expanduser(home or "~")
    candidates = (
        os.path.join(root_home, "Library", "pnpm", "store"),
        os.path.join(root_home, ".local", "share", "pnpm", "store"),
    )
    findings: list[dict[str, Any]] = []
    seen_real: set[str] = set()
    for store_dir in candidates:
        if not os.path.isdir(store_dir):
            continue
        real_store = os.path.realpath(store_dir)
        if real_store in seen_real:
            continue
        seen_real.add(real_store)
        versions: list[tuple[int, str]] = []
        try:
            with os.scandir(real_store) as it:
                for entry in it:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    match = _PNPM_STORE_VER_RE.match(entry.name)
                    if match:
                        versions.append((int(match.group(1)), entry.name))
        except OSError:
            continue
        if len(versions) < 2:
            continue
        versions.sort()
        ver_names = [name for _, name in versions]
        older = ver_names[:-1]
        latest = ver_names[-1]
        findings.append(
            {
                "fingerprint": f"pkg:duplicate-pnpm-store:{real_store}",
                "severity": "WARN",
                "category": "package-store",
                "title": f"Duplicate pnpm store versions ({', '.join(ver_names)}) in {store_dir}",
                "detail": (
                    f"{store_dir} holds {len(ver_names)} pnpm store versions ({', '.join(ver_names)}). "
                    "Older store versions duplicate package content across major pnpm upgrades."
                ),
                "recommended_fix": (
                    f"Run `pnpm store prune`, confirm active store with `pnpm store path` (expected {latest}), "
                    f"and remove unused older store directories ({', '.join(older)})."
                ),
                "estimated_reclaim_bytes": 0,
            }
        )
    return findings


def leaked_loop_mount_findings(sys_block: str = "/sys/block") -> list[dict[str, Any]]:
    """On Linux, read `/sys/block/loop*/loop/backing_file` (<2 ms) and warn on any `(deleted)` backing files."""
    if sys_block == "/sys/block" and sys.platform != "linux":
        return []
    findings: list[dict[str, Any]] = []
    try:
        entries = sorted(os.scandir(sys_block), key=lambda e: e.name)
    except OSError:
        return findings
    for entry in entries:
        if not entry.name.startswith("loop"):
            continue
        bf_path = os.path.join(entry.path, "loop", "backing_file")
        try:
            with open(bf_path, "r", encoding="utf-8", errors="replace") as fh:
                backing = fh.read(4096).strip()
        except OSError:
            continue
        if not backing.endswith(" (deleted)"):
            continue
        dev = f"/dev/{entry.name}"
        findings.append(
            {
                "fingerprint": f"kernel:leaked-loop-mount:{entry.name}",
                "severity": "WARN",
                "category": "kernel",
                "title": f"Loop device {entry.name} holds a deleted backing file",
                "detail": (
                    f"{dev} still references deleted backing file {backing!r}; "
                    "reclaimed disk blocks stay pinned until the loop device is detached."
                ),
                "recommended_fix": f"Check mounts with `findmnt {dev}` and detach with `sudo losetup -d {dev}`.",
                "estimated_reclaim_bytes": 0,
            }
        )
    return findings


def tmpfs_bloat_findings(threshold_bytes: int = 1024**3, path: str = "/tmp") -> list[dict[str, Any]]:
    """On Linux, check RAM-backed tmpfs usage at `path` and flag when used bytes >= `threshold_bytes`."""
    if sys.platform != "linux":
        return []
    from disk_os.tmpwatch import tmpfs_health

    try:
        health = tmpfs_health(path, du_budget_s=0.0, top_n=0)
    except OSError:
        return []
    if health.get("fstype") != "tmpfs":
        return []
    used = int(health.get("used_bytes") or 0)
    if used < threshold_bytes:
        return []
    total = int(health.get("total_bytes") or 0)
    used_pct = float(health.get("used_pct") or 0.0)
    return [
        {
            "fingerprint": f"tmpfs:bloat:{path}",
            "severity": "CRITICAL" if used_pct >= 85.0 else "WARN",
            "category": "tmpfs",
            "title": f"tmpfs {path} is holding {used / (1024**3):.2f} GiB of RAM ({used_pct:.1f}%)",
            "detail": (
                f"{path} is a RAM-backed tmpfs using {used / (1024**3):.2f} GiB of "
                f"{total / (1024**3):.2f} GiB ({used_pct:.1f}%), reducing available memory."
            ),
            "recommended_fix": "Run `siso-disk tmp --apply` or inspect large files under `/tmp` to reclaim RAM.",
            "estimated_reclaim_bytes": used,
        }
    ]


def worktree_index_blindspot_findings(policy: Policy, indexed_count: int) -> list[dict[str, Any]]:
    """Detect when the worktree index has 0 rows even though `policy.worktree_roots` hold >= 3 git worktrees."""
    if indexed_count > 0 or not policy.worktree_roots:
        return []
    deadline = time.monotonic() + 0.5
    found: set[str] = set()
    max_depth = 3
    for root in policy.worktree_roots:
        if time.monotonic() > deadline:
            break
        real_root = os.path.realpath(os.path.expanduser(root))
        if not os.path.isdir(real_root):
            continue
        stack = [(real_root, 0)]
        while stack and time.monotonic() <= deadline and len(found) < 50:
            cur, depth = stack.pop()
            if os.path.exists(os.path.join(cur, ".git")):
                found.add(cur)
                continue
            if depth >= max_depth:
                continue
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        if entry.name in SKIP_DIRS or entry.name.startswith(".siso-"):
                            continue
                        stack.append((entry.path, depth + 1))
            except OSError:
                continue
    if len(found) < 3:
        return []
    roots_preview = ", ".join(policy.worktree_roots[:3])
    return [
        {
            "fingerprint": "index:worktree-blindspot",
            "severity": "WARN",
            "category": "index",
            "title": f"Worktree index has 0 rows despite {len(found)} git worktrees on disk",
            "detail": (
                f"Indexed worktree count is 0, but {len(found)} git worktree(s) were found under "
                f"configured worktree_roots ({roots_preview})."
            ),
            "recommended_fix": "Run `siso-disk scan --budget 1.5` to rebuild the worktree index and inspect scanner logs.",
            "estimated_reclaim_bytes": 0,
        }
    ]
