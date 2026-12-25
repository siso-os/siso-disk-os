"""Disk OS v4 Regeneratable Disk Atlas: closed-world accounting (INV-43) and privacy-safe edge-case telemetry (INV-44).

Produces a deterministic, regeneratable inventory of physical disk usage joined across six axes:
  1. Physical footprint (`physical_bytes`, `files`, `mtime`)
  2. Provenance (`GITHUB-CANONICAL`, `GITHUB-DUPLICATE`, `GITHUB-WORKTREE-CLEAN`, `GITHUB-WORKTREE-DIRTY`,
     `GITHUB-ARCHIVED-LOCAL`, `SISO-DATA-BACKED`, `REGENERABLE`, `LOCAL-DURABLE`, `EPHEMERAL-JUNK`, `UNOWNED-DRIFT`)
  3. Zone (`Z0_SACRED`..`Z5_LOCAL_DURABLE`)
  4. Role fit (`BELONGS-HERE` | `OVER-BUDGET` | `WRONG-MACHINE`)
  5. Optimization headroom (`sqlite_freelist_bytes`, `vm_sparse_gap_bytes`, `leaked_loop_bytes`)
  6. Privacy wall (`LOCAL-ONLY` | `STANDARD`) & recommended action

Strictly read-only with zero network calls. All optional catalog paths come from policy/arguments.
"""
from __future__ import annotations

import contextlib
import csv
import fnmatch
import glob
import json
import os
import platform
import re
import socket
import sqlite3
import stat as stat_mod
import struct
import subprocess
import sys
import time
from collections import defaultdict
from typing import Any

from disk_os import fleet, holders, optimize_audit, reapers, scanner, sight, tmpwatch
from disk_os.btrfs import PosixEngine, detect_engine
from disk_os.policy import DEFAULT_SACRED_BASENAMES, Policy

GIB = 1024**3
MIB = 1024**2
DEFAULT_WALK_LEAST_BYTES = 64 * MIB
DEFAULT_SQLITE_MIN_BYTES = 50 * MIB
TMP_ENTRY_EXPLOSION_THRESHOLD = 500
UNOWNED_DRIFT_MIN_BYTES = 2 * GIB
SQLITE_FREELIST_MIN_BYTES = 32 * MIB
SQLITE_FREELIST_MIN_PCT = 20.0
VM_SPARSE_GAP_MIN_BYTES = 512 * MIB
PACK_CHURN_THRESHOLD = optimize_audit.PACK_COUNT_THRESHOLD

PROVENANCE_VALUES = (
    "GITHUB-CANONICAL",
    "GITHUB-DUPLICATE",
    "GITHUB-WORKTREE-CLEAN",
    "GITHUB-WORKTREE-DIRTY",
    "GITHUB-ARCHIVED-LOCAL",
    "SISO-DATA-BACKED",
    "REGENERABLE",
    "LOCAL-DURABLE",
    "EPHEMERAL-JUNK",
    "UNOWNED-DRIFT",
)

ROLE_FIT_VALUES = ("BELONGS-HERE", "OVER-BUDGET", "WRONG-MACHINE")
PRIVACY_WALL_VALUES = ("LOCAL-ONLY", "STANDARD")
RECOMMENDED_ACTIONS = (
    "KEEP",
    "AUTO-PRUNE",
    "SAVE-REF-THEN-PRUNE",
    "DEDUPE-COW",
    "FSTRIM-VM",
    "COMPACT-LOCAL",
    "UNMOUNT-LOOP",
    "OFFLOAD-DATA",
    "RELOCATE",
    "HUMAN-DECIDE",
)

_DEFAULT_ZONES: tuple[str, ...] = (
    "Z0_SACRED",
    "Z1_CANONICAL_CODE",
    "Z2_WORKTREES",
    "Z3_CACHES",
    "Z4_SCRATCH_TMP",
    "Z5_LOCAL_DURABLE",
)

_DEFAULT_ROLE_SPECS: dict[str, dict[str, Any]] = {
    "linux-workstation": {
        "role": "linux-workstation",
        "local_only": False,
        "allow_offload": True,
        "target_free_gib": 80.0,
        "max_caches_gib": 10.0,
        "max_scratch_gib": 3.0,
        "max_tmp_gib": 2.0,
        "max_active_worktrees": 15,
        "offload_provenances": ("SISO-DATA-BACKED", "GITHUB-ARCHIVED-LOCAL"),
    },
    "mac-server": {
        "role": "mac-server",
        "local_only": False,
        "allow_offload": True,
        "target_free_gib": 50.0,
        "max_caches_gib": 8.0,
        "max_scratch_gib": 2.0,
        "max_tmp_gib": 2.0,
        "max_active_worktrees": 12,
        "offload_provenances": ("SISO-DATA-BACKED", "GITHUB-ARCHIVED-LOCAL"),
    },
    "mac-worker": {
        "role": "mac-worker",
        "local_only": False,
        "allow_offload": True,
        "target_free_gib": 250.0,
        "max_caches_gib": 25.0,
        "max_scratch_gib": 15.0,
        "max_tmp_gib": 8.0,
        "max_active_worktrees": 40,
        "offload_provenances": ("SISO-DATA-BACKED", "GITHUB-ARCHIVED-LOCAL"),
    },
    "mac-client": {
        "role": "mac-client",
        "local_only": False,
        "allow_offload": True,
        "target_free_gib": 40.0,
        "max_caches_gib": 8.0,
        "max_scratch_gib": 2.0,
        "max_tmp_gib": 2.0,
        "max_active_worktrees": 10,
        "offload_provenances": ("SISO-DATA-BACKED", "GITHUB-ARCHIVED-LOCAL"),
    },
    fleet.LOCAL_ONLY: {
        "role": fleet.LOCAL_ONLY,
        "local_only": True,
        "allow_offload": False,
        "target_free_gib": 40.0,
        "max_caches_gib": 8.0,
        "max_scratch_gib": 2.0,
        "max_tmp_gib": 2.0,
        "max_active_worktrees": 10,
        "offload_provenances": (),
    },
    "linux-vps": {
        "role": "linux-vps",
        "local_only": False,
        "allow_offload": True,
        "target_free_gib": 20.0,
        "max_caches_gib": 6.0,
        "max_scratch_gib": 2.0,
        "max_tmp_gib": 2.0,
        "max_active_worktrees": 10,
        "offload_provenances": ("SISO-DATA-BACKED", "GITHUB-ARCHIVED-LOCAL"),
    },
}

_LOCAL_DURABLE_MARKERS = (
    ".t3/userdata",
    ".t3/backups",
    ".local/state/siso-disk",
    "Library/Application Support",
)

_VM_DISK_EXTS = (
    ".qcow2",
    ".raw",
    ".img",
    ".vdi",
    ".vmdk",
    ".vhdx",
    ".sparseimage",
)

_SQLITE_EXTS = (".sqlite", ".sqlite3", ".db")
_SQLITE_MAGIC = b"SQLite format 3\x00"
_GIT_SKIP_DIRS = frozenset({
    "node_modules", ".next", "target", ".venv", "dist", ".turbo", "__pycache__",
    ".cache", ".pnpm-store", "Library", ".Trash", ".local",
})
_REMOTE_SUFFIX_RE = re.compile(r"\.git/?$", re.IGNORECASE)
_GITHUB_URL_RE = re.compile(
    r"^(?:(?:ssh://)?git@github\.com[:/]|https?://(?:[^@]+@)?github\.com/|git://github\.com/|github\.com/)"
    r"([^/\s]+/[^/\s]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)
_GENERIC_SSH_RE = re.compile(r"^(?:ssh://)?[^@\s]+@([^:/\s]+)[:/](.+)$")
_GENERIC_HTTP_RE = re.compile(r"^https?://(?:[^@\s]+@)?([^/\s]+)/(.+)$")
_REMOTE_ORIGIN_RE = re.compile(
    r'^\s*\[remote\s+"origin"\](.*?)(?=^\s*\[|\Z)', re.MULTILINE | re.DOTALL
)
_CONFIG_URL_RE = re.compile(r"^\s*url\s*=\s*(.+?)\s*$", re.MULTILINE)
_BARE_TRUE_RE = re.compile(r"^\s*bare\s*=\s*true\s*$", re.IGNORECASE | re.MULTILINE)
_GC_AUTO_ZERO_RE = re.compile(r"^\s*auto\s*=\s*0\s*$", re.MULTILINE)
_MAINT_AUTO_FALSE_RE = re.compile(r"^\s*auto\s*=\s*false\s*$", re.IGNORECASE | re.MULTILINE)
_SECTION_GC_RE = re.compile(r"^\s*\[gc\](.*?)(?=^\s*\[|\Z)", re.MULTILINE | re.DOTALL)
_SECTION_MAINT_RE = re.compile(r"^\s*\[maintenance\](.*?)(?=^\s*\[|\Z)", re.MULTILINE | re.DOTALL)
_PII_PATH_RE = re.compile(r"(?:^|[\s'\"=(])(?:/(?:home|Users|var|tmp|private|etc|root|Volumes|opt|usr)/|~/|file://)")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_TEST_LOOP_HINTS = ("/tmp/", "/var/tmp/", "test", "fixture", "btrfs-", "siso-", "loop-", "disk-os")


# ---------------------------------------------------------------------------
# Lazy sibling adapters (`disk_os.native_fast` & `disk_os.catalog`)
# ---------------------------------------------------------------------------

def _load_native_fast() -> Any | None:
    if (
        os.environ.get("SISO_DISK_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_DISK_NO_NATIVE") == "1"
    ):
        return None
    try:
        from disk_os import native_fast  # type: ignore[import-not-found]
        return native_fast
    except Exception:
        return None


def _load_catalog() -> Any | None:
    try:
        from disk_os import catalog  # type: ignore[import-not-found]
        return catalog
    except Exception:
        return None


def _catalog_zones() -> tuple[str, ...]:
    cat = _load_catalog()
    raw = getattr(cat, "ZONES", None) if cat is not None else None
    if isinstance(raw, dict) and raw:
        return tuple(str(k) for k in raw.keys())
    if isinstance(raw, (list, tuple)) and raw:
        return tuple(str(k) for k in raw)
    return _DEFAULT_ZONES


def _zone_for_prefix(prefix: str, zones: tuple[str, ...] | None = None) -> str:
    zlist = zones or _catalog_zones()
    for z in zlist:
        if z.startswith(prefix):
            return z
    for z in _DEFAULT_ZONES:
        if z.startswith(prefix):
            return z
    return zlist[-1] if zlist else "Z5_LOCAL_DURABLE"


def _get_role_core_spec(role: str, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    cat = _load_catalog()
    fn = getattr(cat, "get_role_core_spec", None) if cat is not None else None
    if callable(fn):
        try:
            spec = fn(role, overrides=overrides)
            if isinstance(spec, dict):
                return dict(spec)
        except Exception:
            pass
    canonical = fleet.PROFILE_ALIASES.get(role, role) if role else ""
    base = dict(_DEFAULT_ROLE_SPECS.get(canonical, _DEFAULT_ROLE_SPECS["linux-workstation"]))
    base["role"] = canonical or base["role"]
    base["zone_budgets_gib"] = dict(base.get("zone_budgets_gib") or {})
    if isinstance(overrides, dict):
        for k, v in overrides.items():
            if k == "zone_budgets_gib" and isinstance(v, dict):
                base["zone_budgets_gib"].update(v)
            else:
                base[k] = v
    return base


def _classify_tool_signature(path: str, name: str | None = None) -> dict[str, Any]:
    cat = _load_catalog()
    fn = getattr(cat, "classify_tool_signature", None) if cat is not None else None
    if callable(fn):
        try:
            res = fn(path, name=name)
            if isinstance(res, dict):
                return res
            if hasattr(res, "__dict__"):
                return dict(res.__dict__)
            if isinstance(res, tuple) and res:
                return {"tool_family": str(res[0]), "reclaim_class": str(res[1]) if len(res) > 1 else ""}
            if isinstance(res, str) and res:
                return {"tool_family": res}
        except Exception:
            pass
    base = (name or os.path.basename(path.rstrip("/"))).lower()
    low = path.lower().replace("\\", "/")
    if ".t3/userdata" in low or ".t3/backups" in low:
        return {"tool_family": "t3-userdata", "zone": _zone_for_prefix("Z5_"), "regenerable": False, "reclaim_class": "protected"}
    if ".code_sign_clone" in low:
        return {"tool_family": "chrome-codesign-clone", "zone": _zone_for_prefix("Z3_"), "regenerable": True, "reclaim_class": "auto-safe"}
    if "/pnpm/store" in low or ".pnpm-store" in low:
        return {"tool_family": "pnpm", "zone": _zone_for_prefix("Z3_"), "regenerable": True, "reclaim_class": "dedupe-or-trim"}
    if any(seg in low for seg in ("/node_modules", "/.next", "/.turbo", "/__pycache__", "/.pytest_cache", "/.mypy_cache")):
        return {"tool_family": "build-cache", "zone": _zone_for_prefix("Z3_"), "regenerable": True, "reclaim_class": "auto-safe"}
    if any(seg in low for seg in ("/.cache/", "/library/caches/", "/.cargo/", "/.rustup/", "/go/pkg/", "/.npm/", "/.bun/install/cache", "/.uv/", "/ms-playwright")):
        return {"tool_family": "package-or-tool-cache", "zone": _zone_for_prefix("Z3_"), "regenerable": True, "reclaim_class": "cache"}
    if low.startswith(("/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/")) or base in ("tmp", ".tmp", "scratch"):
        return {"tool_family": "tmp-scratch", "zone": _zone_for_prefix("Z4_"), "regenerable": True, "reclaim_class": "ephemeral"}
    if any(low.endswith(ext) for ext in _VM_DISK_EXTS) or any(m in low for m in ("/colima/", "/.lima/", "/orbstack/", "/libvirt/", "/qemu/", "docker.raw")):
        return {"tool_family": "vm-disk", "zone": _zone_for_prefix("Z5_"), "regenerable": False, "reclaim_class": "fstrim-vm"}
    if any(low.endswith(ext) for ext in _SQLITE_EXTS):
        return {"tool_family": "sqlite", "zone": _zone_for_prefix("Z5_"), "regenerable": False, "reclaim_class": "compact-local"}
    return {}


def _classify_zone(path: str, home: str, policy: Policy | None = None) -> tuple[str, str]:
    zones = _catalog_zones()
    real = os.path.normpath(os.path.expanduser(path))
    if policy is not None:
        level, why = policy.classify(real)
        if level == "L0":
            return (_zone_for_prefix("Z0_", zones), f"policy-L0:{why}")
    norm_slash = real.replace("\\", "/")
    if any(m in norm_slash for m in _LOCAL_DURABLE_MARKERS):
        return (_zone_for_prefix("Z5_", zones), "local-durable-marker")

    cat = _load_catalog()
    fn = getattr(cat, "classify_zone", None) if cat is not None else None
    if callable(fn):
        try:
            res = fn(real, home, policy=policy)
            if isinstance(res, tuple) and res:
                return (str(res[0]), str(res[1]) if len(res) > 1 else "catalog")
            if isinstance(res, dict) and res.get("zone"):
                return (str(res["zone"]), str(res.get("reason", "catalog")))
            if isinstance(res, str) and res:
                return (res, "catalog")
        except Exception:
            pass

    if policy is not None:
        level, why = policy.classify(real)
        if level == "L1":
            return (_zone_for_prefix("Z3_", zones), f"policy-L1:{why}")
        if level == "L2":
            return (_zone_for_prefix("Z2_", zones), f"policy-L2:{why}")
        if level == "L3":
            return (_zone_for_prefix("Z5_", zones), f"policy-L3:{why}")
        for r in policy.tmp_roots + policy.scratch_roots:
            rr = os.path.realpath(r)
            if real == rr or real.startswith(rr + os.sep):
                return (_zone_for_prefix("Z4_", zones), "policy-tmp-or-scratch")
        for r in policy.primary_repo_roots:
            rr = os.path.realpath(r)
            if real == rr or real.startswith(rr + os.sep):
                return (_zone_for_prefix("Z1_", zones), "primary-repo-root")

    sig = _classify_tool_signature(real)
    if sig.get("zone"):
        return (str(sig["zone"]), f"tool-sig:{sig.get('tool_family', 'known')}")

    parts = set(real.split(os.sep))
    if any(seg in parts for seg in DEFAULT_SACRED_BASENAMES):
        return (_zone_for_prefix("Z0_", zones), "default-sacred-name")
    if real.startswith(("/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp")):
        return (_zone_for_prefix("Z4_", zones), "system-tmp")
    if "/.cache" in norm_slash or "/Library/Caches" in norm_slash:
        return (_zone_for_prefix("Z3_", zones), "user-cache")
    if "/worktrees/" in norm_slash or "/.t3/worktrees" in norm_slash:
        return (_zone_for_prefix("Z2_", zones), "worktree-path")
    if "/Projects/" in norm_slash or norm_slash.endswith("/Projects"):
        return (_zone_for_prefix("Z1_", zones), "projects-root")
    return (_zone_for_prefix("Z5_", zones), "default-local-durable")


def _extract_zone_budget_gib(role_spec: dict[str, Any], zone: str) -> float | None:
    budgets = (
        role_spec.get("zone_budgets_gib")
        or role_spec.get("budgets_gib")
        or role_spec.get("zone_budgets")
        or {}
    )
    val: Any = None
    if isinstance(budgets, dict) and budgets:
        val = budgets.get(zone)
        if val is None and "_" in zone:
            prefix = zone.split("_", 1)[0] + "_"
            for k, v in budgets.items():
                if str(k).startswith(prefix):
                    val = v
                    break
        if isinstance(val, dict):
            val = val.get("budget_gib", val.get("max_gib"))
    if val is None:
        if zone.startswith("Z3_"):
            val = role_spec.get("max_caches_gib")
        elif zone.startswith("Z4_"):
            sc = role_spec.get("max_scratch_gib")
            tm = role_spec.get("max_tmp_gib")
            if isinstance(sc, (int, float)) and not isinstance(sc, bool):
                val = float(sc) + (float(tm) if isinstance(tm, (int, float)) and not isinstance(tm, bool) else 0.0)
            elif isinstance(tm, (int, float)) and not isinstance(tm, bool):
                val = float(tm)
    if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
        return float(val)
    return None


def _is_pii_safe_value(value: Any) -> bool:
    if isinstance(value, str):
        if _PII_PATH_RE.search(value) or _IPV4_RE.search(value) or _EMAIL_RE.search(value):
            return False
        if "\\" in value and (":\\" in value or value.startswith("\\\\")):
            return False
        return True
    if isinstance(value, dict):
        return all(_is_pii_safe_value(k) and _is_pii_safe_value(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return all(_is_pii_safe_value(v) for v in value)
    return True


def _make_edge_case_event(
    pattern_id: str,
    os_name: str,
    fs: str,
    zone: str,
    shape: str,
    tool_family: str,
    bytes_val: int,
    inodes_val: int,
    reclaim_class: str,
    suggested_rule: str,
) -> dict[str, Any]:
    cat = _load_catalog()
    fn = getattr(cat, "make_edge_case_event", None) if cat is not None else None
    if callable(fn):
        try:
            ev = fn(
                pattern_id,
                os_name,
                fs,
                zone,
                shape,
                tool_family,
                int(max(0, bytes_val)),
                int(max(0, inodes_val)),
                reclaim_class,
                suggested_rule,
            )
            if isinstance(ev, dict):
                return dict(ev)
        except Exception:
            pass
    return {
        "schema": "disk-os.edge-case.v1",
        "ts": int(time.time()),
        "pattern_id": str(pattern_id),
        "os": str(os_name),
        "fs": str(fs),
        "zone": str(zone),
        "shape": str(shape),
        "tool_family": str(tool_family),
        "bytes": int(max(0, bytes_val)),
        "inodes": int(max(0, inodes_val)),
        "reclaim_class": str(reclaim_class),
        "suggested_rule": str(suggested_rule),
    }


def _validate_edge_case_event(event: dict[str, Any]) -> bool:
    if not isinstance(event, dict):
        return False
    if not _is_pii_safe_value(event):
        return False
    cat = _load_catalog()
    fn = getattr(cat, "validate_edge_case_event", None) if cat is not None else None
    if callable(fn):
        try:
            res = fn(event)
            if isinstance(res, tuple):
                return bool(res[0])
            return bool(res)
        except Exception:
            return False
    required = ("pattern_id", "zone", "shape", "tool_family", "reclaim_class", "suggested_rule")
    if not all(isinstance(event.get(k), str) and event.get(k) for k in required):
        return False
    if not (isinstance(event.get("os") or event.get("os_name"), str)):
        return False
    bval = event.get("bytes", event.get("bytes_val"))
    ival = event.get("inodes", event.get("inodes_val"))
    if not isinstance(bval, int) or bval < 0 or not isinstance(ival, int) or ival < 0:
        return False
    return True


# ---------------------------------------------------------------------------
# Public URL & Optional Catalog Loaders (read-only, zero network calls)
# ---------------------------------------------------------------------------

def normalize_git_remote(url: str) -> str:
    """Normalize git remote URLs (`git@github.com:org/repo.git`, `https://github.com/org/repo.git` -> `org/repo` lowercase)."""
    raw = (url or "").strip()
    if not raw:
        return ""
    m = _GITHUB_URL_RE.match(raw)
    if m:
        return m.group(1).strip("/").lower()
    m = _GENERIC_SSH_RE.match(raw)
    if m:
        host, path = m.group(1).lower(), _REMOTE_SUFFIX_RE.sub("", m.group(2).strip("/")).lower()
        return path if host == "github.com" else f"{host}/{path}"
    m = _GENERIC_HTTP_RE.match(raw)
    if m:
        host, path = m.group(1).lower(), _REMOTE_SUFFIX_RE.sub("", m.group(2).strip("/")).lower()
        return path if host == "github.com" else f"{host}/{path}"
    cleaned = _REMOTE_SUFFIX_RE.sub("", raw.strip("/")).lower()
    if cleaned.startswith("github.com/"):
        return cleaned[len("github.com/"):]
    return cleaned


def load_repo_homes_tsv(path: str) -> dict[str, dict[str, str]]:
    """Parse a tab-separated repo catalog indexed by normalized `owner/repo` lowercase key.

    Supports both multi-column (`org`, `repo`, `state`, `verdict`, `kind`, `home`, `why`, `evidence`,
    `house`, `disposition`, `visibility`) and generic (`owner/repo`, `action`/`status`, `local_path`, `notes`) TSVs.
    Strictly read-only; returns `{}` when `path` is empty or missing.
    """
    if not path:
        return {}
    expanded = os.path.expanduser(path)
    if not os.path.isfile(expanded):
        return {}
    catalog: dict[str, dict[str, str]] = {}
    try:
        with open(expanded, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh, delimiter="\t")
            if not reader.fieldnames:
                return {}
            for raw_row in reader:
                if not raw_row:
                    continue
                row: dict[str, str] = {}
                for k, v in raw_row.items():
                    if k is None:
                        continue
                    row[str(k).strip().lower()] = (v or "").strip() if isinstance(v, str) else ""

                key = ""
                org = row.get("org") or row.get("owner") or ""
                repo = row.get("repo") or row.get("name") or ""
                for slug_col in ("owner/repo", "full_name", "repo_slug", "slug", "remote", "repository", "url"):
                    if row.get(slug_col):
                        key = normalize_git_remote(row[slug_col])
                        break
                if not key:
                    if repo and "/" in repo:
                        key = normalize_git_remote(repo)
                    elif org and repo:
                        key = normalize_git_remote(f"{org}/{repo}")
                    elif repo:
                        key = normalize_git_remote(repo)
                if not key:
                    continue
                if "/" in key and (not org or not repo):
                    parts = key.split("/", 1)
                    org = org or parts[0]
                    repo = repo or parts[1]

                disposition = (
                    row.get("disposition")
                    or row.get("action")
                    or row.get("status")
                    or row.get("verdict")
                    or ""
                ).strip()
                disp_upper = disposition.upper()
                disp_parts = disp_upper.split(None, 1)
                disposition_kind = disp_parts[0] if disp_parts else ""
                merge_target = normalize_git_remote(disposition.split(None, 1)[1]) if disposition_kind == "MERGE-INTO" and len(disposition.split(None, 1)) > 1 else ""

                entry = dict(row)
                entry.update({
                    "key": key,
                    "org": org,
                    "repo": repo,
                    "disposition": disposition,
                    "disposition_kind": disposition_kind,
                    "merge_target": merge_target,
                    "state": (row.get("state") or "").lower(),
                    "verdict": (row.get("verdict") or "").upper(),
                    "kind": row.get("kind") or "",
                    "home": row.get("home") or "",
                    "house": row.get("house") or "",
                    "local_path": row.get("local_path") or (row.get("home") if (row.get("home") or "").startswith(("/", "~/")) else ""),
                    "notes": row.get("notes") or row.get("why") or "",
                    "visibility": (row.get("visibility") or "").upper(),
                })
                catalog[key] = entry
    except OSError:
        return {}
    return catalog


def load_data_map_json(path: str) -> dict[str, Any]:
    """Parse `data-map.json` so Atlas knows which cold data repos/datasets are backed up remotely.

    Strictly read-only; returns an empty structured dict when `path` is empty or missing.
    """
    empty: dict[str, Any] = {
        "source": path or "",
        "count": 0,
        "total_gb": 0.0,
        "entries": [],
        "by_repo": {},
        "by_name": {},
        "by_house": {},
        "backed_up_repos": [],
    }
    if not path:
        return empty
    expanded = os.path.expanduser(path)
    if not os.path.isfile(expanded):
        return empty
    try:
        with open(expanded, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return empty

    raw_items: list[dict[str, Any]] = []
    if isinstance(raw, list):
        raw_items = [x for x in raw if isinstance(x, dict)]
    elif isinstance(raw, dict):
        for list_key in ("entries", "repos", "items", "datasets"):
            val = raw.get(list_key)
            if isinstance(val, list):
                raw_items = [x for x in val if isinstance(x, dict)]
                break
        if not raw_items:
            for k, v in raw.items():
                if isinstance(v, dict):
                    item = dict(v)
                    item.setdefault("repo", k)
                    raw_items.append(item)

    entries: list[dict[str, Any]] = []
    by_repo: dict[str, dict[str, Any]] = {}
    by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_house: dict[str, list[dict[str, Any]]] = defaultdict(list)
    backed_up: set[str] = set()
    total_gb = 0.0

    for item in raw_items:
        org = str(item.get("org") or item.get("owner") or "").strip()
        repo = str(item.get("repo") or item.get("name") or "").strip()
        if not repo:
            continue
        key = normalize_git_remote(f"{org}/{repo}" if org and "/" not in repo else repo)
        gb_raw = item.get("gb", 0.0)
        gb = float(gb_raw) if isinstance(gb_raw, (int, float)) and not isinstance(gb_raw, bool) else 0.0
        state = str(item.get("state") or "").strip().lower()
        house = str(item.get("house") or "").strip()
        kind = str(item.get("kind") or "").strip().lower()
        normalized = {
            "key": key,
            "org": org,
            "repo": repo,
            "house": house,
            "kind": kind,
            "gb": round(gb, 3),
            "readable": bool(item.get("readable", False)),
            "state": state,
            "pushed": str(item.get("pushed") or ""),
            "about": str(item.get("about") or ""),
            "backed_up": (state != "empty") and (gb > 0.0 or state in ("data", "archived", "active", "live")),
        }
        entries.append(normalized)
        by_repo[key] = normalized
        repo_short = repo.split("/")[-1].lower()
        by_name[repo_short].append(normalized)
        if house:
            by_house[house.lower()].append(normalized)
        if normalized["backed_up"]:
            backed_up.add(key)
        total_gb += gb

    return {
        "source": expanded,
        "count": len(entries),
        "total_gb": round(total_gb, 2),
        "entries": entries,
        "by_repo": by_repo,
        "by_name": dict(by_name),
        "by_house": dict(by_house),
        "backed_up_repos": sorted(backed_up),
    }


def _resolve_catalog_paths(policy: Policy) -> tuple[str, str]:
    """Read optional repo-homes.tsv and data-map.json paths from `policy.catalog_paths` (never hardcoded)."""
    raw = getattr(policy, "catalog_paths", None)
    repo_homes_path = ""
    data_map_path = ""
    if isinstance(raw, dict):
        for k in ("repo_homes", "repo_homes_tsv", "repos_tsv", "github_catalog"):
            val = raw.get(k)
            if isinstance(val, str) and val.strip():
                repo_homes_path = os.path.expanduser(val.strip())
                break
        for k in ("data_map", "data_map_json", "cold_data_map"):
            val = raw.get(k)
            if isinstance(val, str) and val.strip():
                data_map_path = os.path.expanduser(val.strip())
                break
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if not isinstance(item, str) or not item.strip():
                continue
            p = os.path.expanduser(item.strip())
            low = p.lower()
            if not repo_homes_path and low.endswith(".tsv"):
                repo_homes_path = p
            elif not data_map_path and low.endswith(".json"):
                data_map_path = p
    return repo_homes_path, data_map_path


# ---------------------------------------------------------------------------
# Pure-Python Read-Only Fallbacks (used when `native_fast` is absent/returns None)
# ---------------------------------------------------------------------------

def _probe_leaked_loops_linux() -> list[dict[str, Any]]:
    """Zero-privilege check for Linux loop devices backed by `(deleted)` files."""
    if sys.platform != "linux" or not os.path.isdir("/sys/block"):
        return []
    mounts_by_dev: dict[str, list[str]] = defaultdict(list)
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0].startswith("/dev/loop"):
                    mounts_by_dev[parts[0]].append(parts[1].replace("\\040", " "))
    except OSError:
        pass

    leaked: list[dict[str, Any]] = []
    try:
        entries = sorted(os.listdir("/sys/block"))
    except OSError:
        return []
    for name in entries:
        if not name.startswith("loop"):
            continue
        bf_path = f"/sys/block/{name}/loop/backing_file"
        sz_path = f"/sys/block/{name}/size"
        try:
            with open(bf_path, "r", encoding="utf-8", errors="ignore") as fh:
                backing = fh.read().strip()
        except OSError:
            continue
        if not backing:
            continue
        is_deleted = backing.endswith(" (deleted)") or (backing.startswith("/") and not os.path.exists(backing))
        if not is_deleted:
            continue
        size_bytes = 0
        try:
            with open(sz_path, "r", encoding="utf-8") as fh:
                size_bytes = int(fh.read().strip()) * 512
        except (OSError, ValueError):
            pass
        dev = f"/dev/{name}"
        clean_backing = backing[:-len(" (deleted)")] if backing.endswith(" (deleted)") else backing
        low = clean_backing.lower()
        is_test_pattern = any(hint in low for hint in _TEST_LOOP_HINTS)
        leaked.append({
            "device": dev,
            "backing_file": backing,
            "clean_backing": clean_backing,
            "mounts": mounts_by_dev.get(dev, []),
            "bytes": size_bytes,
            "deleted": True,
            "is_test_pattern": is_test_pattern,
        })
    return leaked


def _probe_pnpm_stores(home: str, policy: Policy, deadline: float, *, include_walk: bool = True) -> list[dict[str, Any]]:
    """Detect pnpm store roots and check for multiple version subdirs (e.g. v3 + v10)."""
    candidates: list[str] = []
    for p in (
        os.path.join(home, ".local", "share", "pnpm", "store"),
        os.path.join(home, "Library", "pnpm", "store"),
        os.path.join(home, ".pnpm-store"),
        *policy.package_stores,
    ):
        if p and os.path.isdir(p) and not os.path.islink(p):
            rp = os.path.realpath(p)
            if rp not in candidates and ("pnpm" in rp.lower()):
                candidates.append(rp)

    stores: list[dict[str, Any]] = []
    for store_root in candidates:
        if time.monotonic() > deadline:
            break
        versions: list[dict[str, Any]] = []
        try:
            for e in sorted(os.scandir(store_root), key=lambda x: x.name):
                if not e.is_dir(follow_symlinks=False):
                    continue
                if not re.match(r"^v\d+$", e.name):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if include_walk:
                    sz, files, trunc = scanner._bounded_tree_size(e.path, min(deadline, time.monotonic() + 1.5))
                else:
                    sz, files, trunc = 0, 0, False
                ver_num = int(e.name[1:])
                versions.append({
                    "version": e.name,
                    "version_num": ver_num,
                    "path": e.path,
                    "bytes": sz,
                    "files": files,
                    "mtime": int(st.st_mtime),
                    "truncated": trunc,
                })
        except OSError:
            continue
        if versions:
            versions.sort(key=lambda v: (v["version_num"], v["mtime"]), reverse=True)
            older = versions[1:]
            stores.append({
                "root": store_root,
                "versions": versions,
                "newest_version": versions[0]["version"],
                "duplicate_versions": [v["version"] for v in older],
                "duplicate_bytes": sum(v["bytes"] for v in older),
                "duplicate_files": sum(v["files"] for v in older),
            })
    return stores


def _probe_vm_images(roots: list[str], deadline: float) -> list[dict[str, Any]]:
    """Detect sparse VM disk images and estimate fstrim / sparse headroom (read-only stat)."""
    found: dict[str, dict[str, Any]] = {}
    for root in roots:
        if time.monotonic() > deadline or not os.path.isdir(root):
            continue
        stack = [(os.path.realpath(root), 0)]
        while stack and time.monotonic() <= deadline:
            cur, depth = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for e in it:
                        try:
                            if e.is_dir(follow_symlinks=False):
                                if depth < 4 and e.name not in _GIT_SKIP_DIRS and e.name != ".git":
                                    stack.append((e.path, depth + 1))
                                continue
                            low = e.name.lower()
                            if not (low.endswith(_VM_DISK_EXTS) or low == "docker.raw"):
                                continue
                            st = e.stat(follow_symlinks=False)
                            alloc = int(getattr(st, "st_blocks", 0)) * 512
                            logical = int(st.st_size)
                            if max(alloc, logical) < 256 * MIB:
                                continue
                            rp = os.path.realpath(e.path)
                            if rp in found:
                                continue
                            # Large allocated images near logical capacity often carry reclaimable fstrim headroom.
                            sparse_gap = max(0, logical - alloc)
                            # Conservative heuristic when fstrim hasn't run: allocated portion above 2 GiB on raw/qcow2.
                            trim_candidate_bytes = alloc if (alloc >= 4 * GIB and logical > 0 and alloc / logical >= 0.65) else 0
                            found[rp] = {
                                "path": rp,
                                "logical_bytes": logical,
                                "allocated_bytes": alloc,
                                "sparse_gap_bytes": sparse_gap,
                                "fstrim_headroom_bytes": trim_candidate_bytes,
                                "mtime": int(st.st_mtime),
                            }
                        except OSError:
                            continue
            except OSError:
                continue
    return sorted(found.values(), key=lambda x: x["allocated_bytes"], reverse=True)


def _probe_chrome_codesign_clones(*, include_walk: bool = True) -> list[dict[str, Any]]:
    """Read-only probe of Chrome code_sign_clone directories (never mutates)."""
    roots = list(fleet._darwin_chrome_code_sign_clone_dir())
    if sys.platform == "linux":
        for cand in ("/tmp/com.google.Chrome.code_sign_clone", "/var/tmp/com.google.Chrome.code_sign_clone"):
            if os.path.isdir(cand):
                roots.append(cand)
    out: list[dict[str, Any]] = []
    starts = reapers._running_browser_starts() if sys.platform == "darwin" else []
    deadline = time.monotonic() + 2.0
    for root in roots:
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        try:
            for e in os.scandir(root):
                if not e.is_dir(follow_symlinks=False):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                live = reapers.clone_belongs_to_live_browser(st, starts) if sys.platform == "darwin" else False
                if include_walk:
                    sz, files, _ = scanner._bounded_tree_size(e.path, deadline)
                else:
                    sz, files = 0, 0
                out.append({
                    "root": root,
                    "path": e.path,
                    "name": e.name,
                    "bytes": sz,
                    "files": files,
                    "mtime": int(st.st_mtime),
                    "live_browser": live,
                })
        except OSError:
            continue
    return out


def _probe_swap() -> dict[str, Any]:
    if sys.platform == "linux":
        total = free = 0
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("SwapTotal:"):
                        total = int(line.split()[1]) * 1024
                    elif line.startswith("SwapFree:"):
                        free = int(line.split()[1]) * 1024
        except (OSError, ValueError):
            pass
        used = max(0, total - free)
        return {
            "total_bytes": total,
            "used_bytes": used,
            "used_pct": round(used * 100.0 / total, 1) if total > 0 else 0.0,
        }
    if sys.platform == "darwin":
        try:
            out = subprocess.run(["sysctl", "-n", "vm.swapusage"], capture_output=True, text=True, timeout=2.0).stdout
            m_t = re.search(r"total\s*=\s*([\d.]+)([MG])", out)
            m_u = re.search(r"used\s*=\s*([\d.]+)([MG])", out)
            mult = {"M": MIB, "G": GIB}
            total = int(float(m_t.group(1)) * mult[m_t.group(2)]) if m_t else 0
            used = int(float(m_u.group(1)) * mult[m_u.group(2)]) if m_u else 0
            return {
                "total_bytes": total,
                "used_bytes": used,
                "used_pct": round(used * 100.0 / total, 1) if total > 0 else 0.0,
            }
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    return {"total_bytes": 0, "used_bytes": 0, "used_pct": 0.0}


def _probe_tmp_counts(policy: Policy) -> list[dict[str, Any]]:
    roots: list[str] = []
    for r in (*policy.tmp_roots, "/tmp"):
        if r and os.path.isdir(r):
            rp = os.path.realpath(r)
            if rp not in roots:
                roots.append(rp)
    out: list[dict[str, Any]] = []
    for r in roots:
        try:
            health = tmpwatch.tmpfs_health(r, du_budget_s=0.0, top_n=0)
        except OSError:
            health = {"path": r, "fstype": "unknown", "total_bytes": 0, "used_bytes": 0, "avail_bytes": 0, "used_pct": 0.0}
        try:
            entry_count = sum(1 for _ in os.scandir(r))
        except OSError:
            entry_count = 0
        health["entry_count"] = entry_count
        out.append(health)
    return out


def _python_fast_audit(
    policy: Policy,
    home: str,
    extra_roots: list[str] | None = None,
    timeout_s: float = 10.0,
    *,
    include_walk: bool = True,
) -> dict[str, Any]:
    """Pure-Python fast system audit fallback."""
    t0 = time.monotonic()
    deadline = t0 + max(1.0, timeout_s)
    tmp_mounts = _probe_tmp_counts(policy)
    tmpfs = [m for m in tmp_mounts if m.get("fstype") == "tmpfs"]
    leaked_loops = _probe_leaked_loops_linux()
    pnpm_stores = _probe_pnpm_stores(home, policy, min(deadline, t0 + 3.0), include_walk=include_walk)

    vm_roots: list[str] = []
    for r in (
        os.path.join(home, ".colima"),
        os.path.join(home, ".lima"),
        os.path.join(home, ".orbstack"),
        os.path.join(home, ".local", "share", "libvirt"),
        os.path.join(home, "Library", "Containers", "com.docker.docker", "Data", "vms"),
        *(extra_roots or ()),
    ):
        if r and os.path.isdir(r):
            rp = os.path.realpath(r)
            if rp not in vm_roots:
                vm_roots.append(rp)
    vm_images = _probe_vm_images(vm_roots, min(deadline, t0 + 3.0))
    chrome_clones = _probe_chrome_codesign_clones(include_walk=include_walk)
    swap = _probe_swap()
    return {
        "source": "python-fallback",
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "tmp_mounts": tmp_mounts,
        "tmpfs": tmpfs,
        "leaked_loops": leaked_loops,
        "pnpm_stores": pnpm_stores,
        "vm_images": vm_images,
        "chrome_clones": chrome_clones,
        "swap": swap,
        "deleted_open_bytes": 0,
    }


def python_fast_audit_cli(policy: Policy | None = None, extra_roots: list[str] | None = None) -> dict[str, Any]:
    """CLI-compatible Python fallback for `siso-disk fast-audit` when native engine is disabled/unavailable."""
    pol = policy if policy is not None else Policy.load(None)
    home = os.path.expanduser("~")
    raw = _python_fast_audit(pol, home, extra_roots=extra_roots)
    try:
        sv = os.statvfs("/")
        fr = sv.f_frsize or sv.f_bsize
        total_b = int(sv.f_blocks * fr)
        free_b = int(sv.f_bavail * fr)
        used_b = max(0, int((sv.f_blocks - sv.f_bfree) * fr))
    except OSError:
        total_b = free_b = used_b = 0
    raw["os"] = "darwin" if sys.platform == "darwin" else ("linux" if sys.platform.startswith("linux") else sys.platform)
    raw["arch"] = platform.machine()
    raw["df"] = {"root": {"total_bytes": total_b, "free_bytes": free_b, "used_bytes": used_b}}
    raw["tmp_summary"] = raw.get("tmp_mounts", [])
    raw["vm_disks"] = raw.get("vm_images", [])
    return raw


def _read_git_file_head(git_dir: str) -> tuple[str, str]:
    """Read (branch, head_oid) lock-free from `.git/HEAD` and refs."""
    head_path = os.path.join(git_dir, "HEAD")
    try:
        with open(head_path, "r", encoding="utf-8", errors="ignore") as fh:
            raw = fh.read().strip()
    except OSError:
        return ("", "")
    if raw.startswith("ref:"):
        ref = raw[4:].strip()
        branch = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref
        oid = _resolve_git_ref(git_dir, ref)
        return (branch, oid)
    return ("", raw if len(raw) >= 40 else "")


def _resolve_git_ref(git_dir: str, ref: str) -> str:
    common = _resolve_common_dir(git_dir)
    for base in (git_dir, common):
        ref_path = os.path.join(base, *ref.split("/"))
        if os.path.isfile(ref_path):
            try:
                with open(ref_path, "r", encoding="utf-8", errors="ignore") as fh:
                    val = fh.read().strip()
                if val.startswith("ref:"):
                    return _resolve_git_ref(base, val[4:].strip())
                return val
            except OSError:
                pass
    packed = os.path.join(common, "packed-refs")
    if os.path.isfile(packed):
        try:
            with open(packed, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if not line or line.startswith(("#", "^")):
                        continue
                    parts = line.strip().split(None, 1)
                    if len(parts) == 2 and parts[1] == ref:
                        return parts[0]
        except OSError:
            pass
    return ""


def _resolve_common_dir(git_dir: str) -> str:
    cd_file = os.path.join(git_dir, "commondir")
    if os.path.isfile(cd_file):
        try:
            with open(cd_file, "r", encoding="utf-8", errors="ignore") as fh:
                rel = fh.read().strip()
            if rel:
                return os.path.realpath(rel if os.path.isabs(rel) else os.path.join(git_dir, rel))
        except OSError:
            pass
    return os.path.realpath(git_dir)


def _remote_oids_set(common_dir: str) -> set[str]:
    oids: set[str] = set()
    remotes_dir = os.path.join(common_dir, "refs", "remotes")
    if os.path.isdir(remotes_dir):
        for cur, _, files in os.walk(remotes_dir):
            for fn in files:
                try:
                    with open(os.path.join(cur, fn), "r", encoding="utf-8", errors="ignore") as fh:
                        val = fh.read().strip()
                    if len(val) >= 40 and not val.startswith("ref:"):
                        oids.add(val)
                except OSError:
                    pass
    packed = os.path.join(common_dir, "packed-refs")
    if os.path.isfile(packed):
        try:
            with open(packed, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if not line or line.startswith(("#", "^")):
                        continue
                    parts = line.strip().split(None, 1)
                    if len(parts) == 2 and parts[1].startswith("refs/remotes/"):
                        oids.add(parts[0])
        except OSError:
            pass
    return oids


def _has_live_linked_worktrees(git_dir: str) -> bool:
    """Return True if `git_dir/worktrees/*/gitdir` points to at least one existing linked worktree."""
    wt_root = os.path.join(git_dir, "worktrees")
    if not os.path.isdir(wt_root) or os.path.islink(wt_root):
        return False
    try:
        with os.scandir(wt_root) as it:
            for entry in it:
                if not entry.is_dir(follow_symlinks=False):
                    continue
                gitdir_file = os.path.join(entry.path, "gitdir")
                try:
                    with open(gitdir_file, "r", encoding="utf-8", errors="ignore") as fh:
                        target = fh.readline().strip()
                except OSError:
                    continue
                if not target:
                    continue
                if not os.path.isabs(target):
                    target = os.path.normpath(os.path.join(entry.path, target))
                wt_checkout = os.path.dirname(target)
                if wt_checkout and os.path.isdir(wt_checkout):
                    return True
    except OSError:
        return False
    return False


def _parse_git_config_meta(common_dir: str) -> dict[str, Any]:
    cfg_path = os.path.join(common_dir, "config")
    meta = {"remote_url": "", "is_bare": False, "gc_auto_off": False, "maint_auto_off": False}
    try:
        with open(cfg_path, "r", encoding="utf-8", errors="ignore") as fh:
            text = fh.read(65536)
    except OSError:
        return meta
    meta["is_bare"] = bool(_BARE_TRUE_RE.search(text))
    m_rem = _REMOTE_ORIGIN_RE.search(text)
    if m_rem:
        m_url = _CONFIG_URL_RE.search(m_rem.group(1))
        if m_url:
            meta["remote_url"] = m_url.group(1).strip()
    m_gc = _SECTION_GC_RE.search(text)
    if m_gc:
        meta["gc_auto_off"] = bool(_GC_AUTO_ZERO_RE.search(m_gc.group(1)))
    m_mt = _SECTION_MAINT_RE.search(text)
    if m_mt:
        meta["maint_auto_off"] = bool(_MAINT_AUTO_FALSE_RE.search(m_mt.group(1)))
    return meta


def _pack_dir_stats(common_dir: str) -> tuple[int, int, int, int]:
    """(pack_count, pack_bytes, tmp_pack_count, tmp_pack_bytes)."""
    pack_dir = os.path.join(common_dir, "objects", "pack")
    packs = pack_bytes = tmp_cnt = tmp_bytes = 0
    try:
        with os.scandir(pack_dir) as it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                sz = int(getattr(st, "st_blocks", 0)) * 512 or st.st_size
                if reapers.git_temp_name(e.name, True):
                    tmp_cnt += 1
                    tmp_bytes += sz
                elif e.name.endswith(".pack"):
                    packs += 1
                    pack_bytes += sz
    except OSError:
        pass
    return (packs, pack_bytes, tmp_cnt, tmp_bytes)


def _quick_git_dirty(repo_path: str, timeout_s: float = 1.2) -> tuple[bool | None, int]:
    """Bounded lock-free git status check; returns (is_dirty_or_None, count)."""
    env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
    try:
        r = subprocess.run(
            ["git", "-C", repo_path, "--no-optional-locks", "status", "--porcelain=v1", "--untracked-files=normal"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env=env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return (None, 0)
    if r.returncode != 0:
        return (None, 0)
    lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
    return (bool(lines), len(lines))


def _python_git_probe(roots: list[str], max_depth: int = 3, timeout_s: float = 15.0) -> list[dict[str, Any]]:
    """Fast bounded Python `.git` probe fallback (read-only, lock-free)."""
    deadline = time.monotonic() + max(1.0, timeout_s)
    dirty_deadline = min(deadline, time.monotonic() + 1.5)
    seen: set[str] = set()
    results: list[dict[str, Any]] = []
    remote_oids_cache: dict[str, set[str]] = {}
    config_cache: dict[str, dict[str, Any]] = {}
    pack_cache: dict[str, tuple[int, int, int, int]] = {}

    def _inspect_repo(repo_path: str, kind: str, git_dir: str) -> None:
        real_repo = os.path.realpath(repo_path)
        if real_repo in seen:
            return
        seen.add(real_repo)
        common_dir = _resolve_common_dir(git_dir)
        cfg = config_cache.get(common_dir)
        if cfg is None:
            cfg = _parse_git_config_meta(common_dir)
            config_cache[common_dir] = cfg
        packs = pack_cache.get(common_dir)
        if packs is None:
            packs = _pack_dir_stats(common_dir)
            pack_cache[common_dir] = packs

        branch, head_oid = _read_git_file_head(git_dir)
        if common_dir not in remote_oids_cache:
            remote_oids_cache[common_dir] = _remote_oids_set(common_dir)
        head_pushed_hint = bool(head_oid and head_oid in remote_oids_cache[common_dir])

        dirty: bool | None = False if kind == "bare" else None
        dirty_count = 0
        if kind != "bare" and time.monotonic() < dirty_deadline:
            dirty, dirty_count = _quick_git_dirty(
                real_repo, timeout_s=min(0.4, max(0.1, dirty_deadline - time.monotonic()))
            )

        try:
            mtime = int(os.lstat(real_repo).st_mtime)
        except OSError:
            mtime = 0
        idx = os.path.join(git_dir, "index")
        if os.path.isfile(idx):
            try:
                mtime = max(mtime, int(os.lstat(idx).st_mtime))
            except OSError:
                pass

        results.append({
            "path": real_repo,
            "kind": kind,
            "is_worktree": kind == "worktree",
            "is_bare": kind == "bare",
            "has_linked_worktrees": _has_live_linked_worktrees(git_dir) if kind != "worktree" else False,
            "git_dir": os.path.realpath(git_dir),
            "common_dir": common_dir,
            "remote_url": cfg["remote_url"],
            "remote_key": normalize_git_remote(cfg["remote_url"]),
            "branch": branch,
            "head_oid": head_oid,
            "dirty": dirty,
            "dirty_count": dirty_count,
            "head_pushed_hint": head_pushed_hint,
            "pack_count": packs[0],
            "pack_bytes": packs[1],
            "tmp_pack_count": packs[2],
            "tmp_pack_bytes": packs[3],
            "gc_auto_off": cfg["gc_auto_off"],
            "maint_auto_off": cfg["maint_auto_off"],
            "mtime": mtime,
            "physical_bytes": 0,
        })

    for root in roots:
        if time.monotonic() > deadline or not root or not os.path.isdir(root):
            continue
        real_root = os.path.realpath(root)
        stack: list[tuple[str, int]] = [(real_root, 0)]
        while stack and time.monotonic() <= deadline:
            cur, depth = stack.pop()
            dot_git = os.path.join(cur, ".git")
            if os.path.isdir(dot_git) and not os.path.islink(dot_git):
                _inspect_repo(cur, "clone", dot_git)
                # Still inspect nested worktrees only if cur is a workspace root, otherwise stop descending into repo
                continue
            if os.path.isfile(dot_git) and not os.path.islink(dot_git):
                try:
                    with open(dot_git, "r", encoding="utf-8", errors="ignore") as fh:
                        line = fh.readline().strip()
                    if line.startswith("gitdir:"):
                        gd = line[7:].strip()
                        gd = gd if os.path.isabs(gd) else os.path.join(cur, gd)
                        if os.path.isdir(gd):
                            _inspect_repo(cur, "worktree", gd)
                            continue
                except OSError:
                    pass
            if reapers._is_bare_git_dir(cur):
                _inspect_repo(cur, "bare", cur)
                continue
            if depth >= max_depth:
                continue
            try:
                with os.scandir(cur) as it:
                    for e in it:
                        if not e.is_dir(follow_symlinks=False):
                            continue
                        if e.name in _GIT_SKIP_DIRS or e.name.startswith(".siso-"):
                            continue
                        stack.append((e.path, depth + 1))
            except OSError:
                continue

    return results


def _python_sqlite_probe(paths: list[str], timeout_s: float = 5.0) -> list[dict[str, Any]]:
    """Lock-free 100-byte SQLite header probe (never acquires any SQLite lock)."""
    deadline = time.monotonic() + max(0.5, timeout_s)
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_path in paths:
        if time.monotonic() > deadline:
            break
        if not raw_path:
            continue
        expanded = os.path.expanduser(raw_path)
        if not os.path.isfile(expanded) or os.path.islink(expanded):
            continue
        rp = os.path.realpath(expanded)
        if rp in seen:
            continue
        seen.add(rp)
        try:
            st = os.lstat(rp)
            with open(rp, "rb") as fh:
                hdr = fh.read(100)
        except OSError:
            continue
        if len(hdr) < 100 or hdr[:16] != _SQLITE_MAGIC:
            continue
        raw_ps = struct.unpack(">H", hdr[16:18])[0]
        page_size = 65536 if raw_ps == 1 else raw_ps
        if page_size <= 0:
            continue
        page_count = struct.unpack(">I", hdr[28:32])[0]
        freelist_pages = struct.unpack(">I", hdr[36:40])[0]
        alloc_bytes = int(getattr(st, "st_blocks", 0)) * 512 or st.st_size
        logical_bytes = int(st.st_size)
        if page_count == 0 and logical_bytes > 0:
            page_count = logical_bytes // page_size
        freelist_bytes = freelist_pages * page_size
        wal_bytes = 0
        shm_bytes = 0
        for suf in ("-wal", "-shm"):
            side = rp + suf
            if os.path.isfile(side):
                try:
                    sst = os.lstat(side)
                    sz = int(getattr(sst, "st_blocks", 0)) * 512 or sst.st_size
                    if suf == "-wal":
                        wal_bytes = sz
                    else:
                        shm_bytes = sz
                except OSError:
                    pass
        total_bytes = alloc_bytes + wal_bytes + shm_bytes
        denom = max(1, page_count * page_size)
        freelist_pct = round(min(100.0, freelist_bytes * 100.0 / denom), 1)
        results.append({
            "path": rp,
            "size_bytes": alloc_bytes,
            "logical_bytes": logical_bytes,
            "wal_bytes": wal_bytes,
            "shm_bytes": shm_bytes,
            "total_bytes": total_bytes,
            "page_size": page_size,
            "page_count": page_count,
            "freelist_pages": freelist_pages,
            "freelist_bytes": freelist_bytes,
            "freelist_pct": freelist_pct,
            "mtime": int(st.st_mtime),
        })
    results.sort(key=lambda r: (r["freelist_bytes"], r["total_bytes"]), reverse=True)
    return results


def _discover_large_sqlite_files(roots: list[str], min_bytes: int = DEFAULT_SQLITE_MIN_BYTES, timeout_s: float = 3.0) -> list[str]:
    """Bounded discovery of `.sqlite`/`.sqlite3`/`.db` files above `min_bytes`."""
    deadline = time.monotonic() + max(0.5, timeout_s)
    found: list[str] = []
    seen: set[str] = set()
    skip = frozenset({"node_modules", ".git", "target", ".venv", "__pycache__", ".pnpm-store"})
    for root in roots:
        if time.monotonic() > deadline or not root or not os.path.isdir(root):
            continue
        real_root = os.path.realpath(root)
        try:
            root_dev = os.lstat(real_root).st_dev
        except OSError:
            continue
        stack = [(real_root, 0)]
        while stack and time.monotonic() <= deadline:
            cur, depth = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for e in it:
                        try:
                            if e.is_dir(follow_symlinks=False):
                                if depth < 5 and e.name not in skip:
                                    dst = e.stat(follow_symlinks=False)
                                    if dst.st_dev == root_dev:
                                        stack.append((e.path, depth + 1))
                                continue
                            if not e.name.lower().endswith(_SQLITE_EXTS):
                                continue
                            st = e.stat(follow_symlinks=False)
                            if not stat_mod.S_ISREG(st.st_mode):
                                continue
                            if st.st_size >= min_bytes:
                                rp = os.path.realpath(e.path)
                                if rp not in seen:
                                    seen.add(rp)
                                    found.append(rp)
                        except OSError:
                            continue
            except OSError:
                continue
    return found


# ---------------------------------------------------------------------------
# Normalizers for Native / Fallback Payloads
# ---------------------------------------------------------------------------

def _normalize_audit_payload(
    raw: dict[str, Any],
    policy: Policy,
    home: str,
    deadline: float,
    allowed_roots: tuple[str, ...] | None = None,
    *,
    include_walk: bool = True,
) -> dict[str, Any]:
    """Unify output from `native_fast.native_fast_audit()` and `_python_fast_audit()` into one schema."""
    def _in_scope(p: str) -> bool:
        if allowed_roots is None:
            return True
        if not p:
            return False
        rp = os.path.realpath(p) if os.path.exists(p) else os.path.normpath(p)
        return any(rp == ar or rp.startswith(ar + os.sep) for ar in allowed_roots)

    # Mount table for loop device enrichment on Linux
    loop_mounts: dict[str, list[str]] = defaultdict(list)
    if sys.platform == "linux":
        try:
            with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0].startswith("/dev/loop"):
                        loop_mounts[parts[0]].append(parts[1].replace("\\040", " "))
        except OSError:
            pass

    tmpfs_norm: list[dict[str, Any]] = []
    tmpfs_by_path: dict[str, dict[str, Any]] = {}
    for m in raw.get("tmpfs") or []:
        if not isinstance(m, dict):
            continue
        mp = str(m.get("path") or m.get("mount") or "")
        if not mp:
            continue
        item = {
            "path": mp,
            "fstype": str(m.get("fstype") or "tmpfs"),
            "total_bytes": int(m.get("total_bytes", 0)),
            "used_bytes": int(m.get("used_bytes", 0)),
            "avail_bytes": int(m.get("avail_bytes", 0)),
            "used_pct": float(m.get("used_pct", 0.0)),
            "entry_count": int(m.get("entry_count", 0)),
        }
        tmpfs_norm.append(item)
        tmpfs_by_path[mp] = item

    tmp_mounts_norm: list[dict[str, Any]] = []
    raw_tmps = raw.get("tmp_mounts") or raw.get("tmp_summary") or []
    for tm in raw_tmps:
        if not isinstance(tm, dict):
            continue
        tp = str(tm.get("path") or "")
        if not tp:
            continue
        tf = tmpfs_by_path.get(tp, {})
        entry_count = int(tm.get("entry_count", tm.get("total_entries", 0)))
        if tp in tmpfs_by_path:
            tmpfs_by_path[tp]["entry_count"] = entry_count
        tmp_mounts_norm.append({
            "path": tp,
            "fstype": str(tm.get("fstype") or tf.get("fstype") or "tmpfs"),
            "total_bytes": int(tm.get("total_bytes", tf.get("total_bytes", 0))),
            "used_bytes": int(tm.get("used_bytes", tf.get("used_bytes", 0))),
            "avail_bytes": int(tm.get("avail_bytes", tf.get("avail_bytes", 0))),
            "used_pct": float(tm.get("used_pct", tf.get("used_pct", 0.0))),
            "entry_count": entry_count,
            "older_than_12h": int(tm.get("older_than_12h", 0)),
        })

    loops_norm: list[dict[str, Any]] = []
    for lp in raw.get("leaked_loops") or []:
        if not isinstance(lp, dict):
            continue
        dev = str(lp.get("device") or "")
        if not dev:
            continue
        backing = str(lp.get("backing_file") or "")
        clean_backing = str(lp.get("clean_backing") or (
            backing[:-len(" (deleted)")] if backing.endswith(" (deleted)") else backing
        ))
        is_deleted = bool(
            lp.get("deleted", backing.endswith(" (deleted)") or (clean_backing.startswith("/") and not os.path.exists(clean_backing)))
        )
        is_test = bool(lp.get("is_test_pattern", any(h in clean_backing.lower() for h in _TEST_LOOP_HINTS)))
        loops_norm.append({
            "device": dev,
            "backing_file": backing,
            "clean_backing": clean_backing,
            "mounts": list(lp.get("mounts") or loop_mounts.get(dev, [])),
            "bytes": int(lp.get("bytes", lp.get("size_bytes", 0))),
            "deleted": is_deleted,
            "is_test_pattern": is_test,
        })

    pnpm_norm: list[dict[str, Any]] = []
    seen_pnpm_roots: set[str] = set()
    for ps in raw.get("pnpm_stores") or []:
        if not isinstance(ps, dict):
            continue
        root = str(ps.get("root") or ps.get("path") or "")
        if not root or not _in_scope(root):
            continue
        real_root = os.path.realpath(root) if os.path.exists(root) else root
        seen_pnpm_roots.add(real_root)
        raw_vers = ps.get("versions") or []
        versions: list[dict[str, Any]] = []
        for v in raw_vers:
            if isinstance(v, dict):
                vname = str(v.get("version") or "")
                m_num = re.match(r"^v(\d+)$", vname)
                vnum = int(v.get("version_num", int(m_num.group(1)) if m_num else 0))
                versions.append({
                    "version": vname,
                    "version_num": vnum,
                    "path": str(v.get("path") or os.path.join(root, vname)),
                    "bytes": int(v.get("bytes", 0)),
                    "files": int(v.get("files", 0)),
                    "mtime": int(v.get("mtime", 0)),
                })
            elif isinstance(v, str) and v:
                m_num = re.match(r"^v(\d+)$", v)
                vnum = int(m_num.group(1)) if m_num else 0
                vpath = os.path.join(root, v)
                sz = files = mtime = 0
                if os.path.isdir(vpath):
                    try:
                        mtime = int(os.lstat(vpath).st_mtime)
                    except OSError:
                        pass
                    if include_walk and len(raw_vers) >= 2 and time.monotonic() < deadline:
                        sz, files, _ = scanner._bounded_tree_size(vpath, min(deadline, time.monotonic() + 1.0))
                versions.append({
                    "version": v,
                    "version_num": vnum,
                    "path": vpath,
                    "bytes": sz,
                    "files": files,
                    "mtime": mtime,
                })
        if versions:
            versions.sort(key=lambda x: (x["version_num"], x["mtime"]), reverse=True)
            older = versions[1:]
            pnpm_norm.append({
                "root": real_root,
                "versions": versions,
                "newest_version": versions[0]["version"],
                "duplicate_versions": [x["version"] for x in older],
                "duplicate_bytes": sum(int(x["bytes"]) for x in older),
                "duplicate_files": sum(int(x["files"]) for x in older),
            })

    # Also inspect any declared `policy.package_stores` pnpm roots not covered by native_fast_audit.
    extra_pkg_stores = [
        p for p in policy.package_stores
        if p and os.path.isdir(p) and "pnpm" in p.lower() and _in_scope(p) and os.path.realpath(p) not in seen_pnpm_roots
    ]
    if extra_pkg_stores and time.monotonic() < deadline:
        for ps in _probe_pnpm_stores(home, policy, min(deadline, time.monotonic() + 1.5), include_walk=include_walk):
            pr = os.path.realpath(str(ps.get("root") or ""))
            if pr and pr not in seen_pnpm_roots and _in_scope(pr):
                seen_pnpm_roots.add(pr)
                pnpm_norm.append(ps)

    vm_norm: list[dict[str, Any]] = []
    for vm in (raw.get("vm_images") or raw.get("vm_disks") or []):
        if not isinstance(vm, dict) or not vm.get("path"):
            continue
        alloc = int(vm.get("allocated_bytes", 0))
        logical = int(vm.get("logical_bytes", 0))
        sparse_gap = int(vm.get("sparse_gap_bytes", max(0, logical - alloc)))
        fstrim_hr = int(
            vm.get(
                "fstrim_headroom_bytes",
                alloc if (alloc >= 4 * GIB and logical > 0 and alloc / logical >= 0.65) else 0,
            )
        )
        vm_norm.append({
            "path": str(vm["path"]),
            "logical_bytes": logical,
            "allocated_bytes": alloc,
            "sparse_gap_bytes": sparse_gap,
            "fstrim_headroom_bytes": fstrim_hr,
            "mtime": int(vm.get("mtime", 0)),
        })

    if "chrome_clones" in raw and isinstance(raw.get("chrome_clones"), list):
        chrome_clones: list[dict[str, Any]] = []
        for cl in raw["chrome_clones"]:
            if not isinstance(cl, dict) or not cl.get("path"):
                continue
            cpath = str(cl["path"])
            chrome_clones.append({
                "root": str(cl.get("root") or os.path.dirname(cpath)),
                "path": cpath,
                "name": str(cl.get("name") or os.path.basename(cpath.rstrip("/"))),
                "bytes": int(cl.get("bytes", cl.get("size_bytes", 0))),
                "files": int(cl.get("files", cl.get("file_count", 0))),
                "mtime": int(cl.get("mtime", 0)),
                "live_browser": bool(cl.get("live_browser", False)),
            })
    else:
        chrome_clones = _probe_chrome_codesign_clones(include_walk=include_walk)

    raw_swap = raw.get("swap")
    if isinstance(raw_swap, dict):
        sw_total = int(raw_swap.get("total_bytes", 0))
        sw_used = int(raw_swap.get("used_bytes", max(0, sw_total - int(raw_swap.get("free_bytes", sw_total)))))
        sw_pct = float(
            raw_swap.get("used_pct", round(sw_used * 100.0 / sw_total, 1) if sw_total > 0 else 0.0)
        )
        swap = {"total_bytes": sw_total, "used_bytes": sw_used, "used_pct": sw_pct}
    else:
        swap = _probe_swap()

    return {
        "source": str(raw.get("source") or "native_fast_audit"),
        "elapsed_ms": int(raw.get("elapsed_ms", 0)),
        "tmp_mounts": tmp_mounts_norm,
        "tmpfs": tmpfs_norm,
        "leaked_loops": loops_norm,
        "pnpm_stores": pnpm_norm,
        "vm_images": vm_norm,
        "chrome_clones": chrome_clones,
        "swap": swap,
        "deleted_open_bytes": int(raw.get("deleted_open_bytes", 0)),
        "system_os_bytes": int(raw.get("system_os_bytes", 0)),
    }


def _normalize_walk_payload(raw: dict[str, Any], target_root: str) -> dict[str, Any]:
    """Normalize output from `native_walk`, `sight.walk_plainly`, or SQLite usage snapshots."""
    regions: list[dict[str, Any]] = []
    unread: list[str] = list(raw.get("unread") or [])
    if isinstance(raw.get("regions"), list):
        for r in raw["regions"]:
            if isinstance(r, dict) and r.get("path"):
                regions.append({
                    "path": os.path.realpath(str(r["path"])) if os.path.exists(str(r["path"])) else str(r["path"]),
                    "physical_bytes": int(r.get("physical_bytes", r.get("bytes", r.get("allocated_bytes", r.get("size_bytes", 0))))),
                    "files": int(r.get("files", r.get("file_count", 0))),
                    "mtime": int(r.get("mtime", r.get("written", r.get("last_write", 0)))),
                })
    elif isinstance(raw.get("folders"), list):
        for r in raw["folders"]:
            if isinstance(r, dict) and r.get("path"):
                regions.append({
                    "path": os.path.realpath(str(r["path"])) if os.path.exists(str(r["path"])) else str(r["path"]),
                    "physical_bytes": int(r.get("physical_bytes", r.get("bytes", r.get("allocated_bytes", 0)))),
                    "files": int(r.get("files", r.get("file_count", 0))),
                    "mtime": int(r.get("mtime", r.get("written", 0))),
                })
    elif isinstance(raw.get("sizes"), dict):
        for p, row in raw["sizes"].items():
            if isinstance(row, (list, tuple)) and row:
                regions.append({
                    "path": str(p),
                    "physical_bytes": int(row[0]),
                    "files": int(row[1]) if len(row) > 1 else 0,
                    "mtime": int(row[2]) if len(row) > 2 else 0,
                })
            elif isinstance(row, dict):
                regions.append({
                    "path": str(p),
                    "physical_bytes": int(row.get("physical_bytes", row.get("bytes", 0))),
                    "files": int(row.get("files", 0)),
                    "mtime": int(row.get("mtime", row.get("written", 0))),
                })
    elif isinstance(raw.get("rows"), list):
        for row in raw["rows"]:
            if isinstance(row, (list, tuple)) and len(row) >= 3:
                kind = str(row[0])
                if kind == "folder":
                    regions.append({
                        "path": str(row[1]),
                        "physical_bytes": int(row[2]),
                        "files": int(row[3]) if len(row) > 3 else 0,
                        "mtime": int(row[4]) if len(row) > 4 else 0,
                    })
                elif kind == "unread" and row[1]:
                    unread.append(str(row[1]))
            elif isinstance(row, dict) and row.get("kind", "folder") == "folder" and row.get("path"):
                regions.append({
                    "path": str(row["path"]),
                    "physical_bytes": int(row.get("physical_bytes", row.get("bytes", 0))),
                    "files": int(row.get("files", 0)),
                    "mtime": int(row.get("mtime", row.get("written", 0))),
                })

    total_walked = int(raw.get("total_bytes", sum(r["physical_bytes"] for r in regions)))
    out: dict[str, Any] = {
        "root": target_root,
        "source": str(raw.get("source", "walk")),
        "regions": regions,
        "unread": unread,
        "total_bytes": total_walked,
    }
    df_nested = raw.get("df") if isinstance(raw.get("df"), dict) else {}
    for dst_k, nested_k in (
        ("df_total_bytes", "total_bytes"),
        ("df_used_bytes", "used_bytes"),
        ("df_free_bytes", "free_bytes"),
    ):
        val = raw.get(dst_k, df_nested.get(nested_k))
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
            out[dst_k] = int(val)
    if isinstance(raw.get("elapsed_ms"), (int, float)):
        out["elapsed_ms"] = int(raw["elapsed_ms"])
    return out


def _normalize_git_item(raw: dict[str, Any]) -> dict[str, Any]:
    path = str(raw.get("path") or raw.get("repo_path") or raw.get("root") or "")
    real_path = os.path.realpath(path) if path and os.path.exists(path) else path
    remote_url = str(raw.get("remote_url") or raw.get("remote") or raw.get("origin_url") or raw.get("origin") or "")
    remote_key = str(raw.get("remote_key") or normalize_git_remote(remote_url))
    is_bare = bool(raw.get("is_bare") or raw.get("kind") == "bare")
    is_worktree = bool(raw.get("is_worktree") or raw.get("kind") in ("worktree", "linked"))
    kind = "bare" if is_bare else ("worktree" if is_worktree else "clone")
    dirty_raw = raw.get("dirty", raw.get("is_dirty"))
    if dirty_raw is None and "dirty_count" in raw:
        dirty_raw = int(raw["dirty_count"]) > 0
    dirty: bool | None = bool(dirty_raw) if isinstance(dirty_raw, bool) else None
    pushed_raw = raw.get("head_pushed_hint", raw.get("pushed_hint"))
    if pushed_raw is None and "unpushed_count" in raw:
        pushed_raw = int(raw["unpushed_count"]) == 0
    head_pushed_hint = bool(pushed_raw) if pushed_raw is not None else False
    gc_raw = raw.get("gc_auto")
    gc_auto_off = bool(raw.get("gc_auto_off", str(gc_raw).strip() == "0" if gc_raw is not None else False))
    maint_raw = raw.get("maintenance_auto")
    maint_auto_off = bool(
        raw.get("maint_auto_off", str(maint_raw).strip().lower() == "false" if maint_raw is not None else False)
    )
    mtime_raw = raw.get("mtime", raw.get("index_mtime", raw.get("last_activity", 0)))
    if not mtime_raw and raw.get("activity_ns"):
        mtime_raw = int(raw["activity_ns"]) // 1_000_000_000
    elif not mtime_raw and raw.get("last_activity_ns"):
        mtime_raw = int(raw["last_activity_ns"]) // 1_000_000_000
    return {
        "path": real_path,
        "kind": kind,
        "is_worktree": is_worktree,
        "is_bare": is_bare,
        "git_dir": str(raw.get("git_dir") or ""),
        "common_dir": str(raw.get("common_dir") or ""),
        "remote_url": remote_url,
        "remote_key": remote_key,
        "branch": str(raw.get("branch") or raw.get("head_branch") or ""),
        "head_oid": str(raw.get("head_oid") or raw.get("head_sha") or raw.get("head") or ""),
        "dirty": dirty,
        "dirty_count": int(raw.get("dirty_count", 1 if dirty else 0)),
        "head_pushed_hint": head_pushed_hint,
        "pack_count": int(raw.get("pack_count", 0)),
        "pack_bytes": int(raw.get("pack_bytes", 0)),
        "tmp_pack_count": int(raw.get("tmp_pack_count", 0)),
        "tmp_pack_bytes": int(raw.get("tmp_pack_bytes", 0)),
        "gc_auto_off": gc_auto_off,
        "maint_auto_off": maint_auto_off,
        "mtime": int(mtime_raw or 0),
        "physical_bytes": int(raw.get("physical_bytes", raw.get("bytes", 0))),
    }


def _normalize_sqlite_item(raw: dict[str, Any]) -> dict[str, Any] | None:
    if raw.get("valid_sqlite") is False:
        return None
    path = str(raw.get("path") or "")
    if not path:
        return None
    size_bytes = int(raw.get("size_bytes", raw.get("file_bytes", raw.get("bytes", 0))))
    wal_bytes = int(raw.get("wal_bytes", 0))
    shm_bytes = int(raw.get("shm_bytes", 0))
    freelist_bytes = int(raw.get("freelist_bytes", raw.get("reclaimable_bytes", 0)))
    page_size = int(raw.get("page_size", 0))
    page_count = int(raw.get("page_count", 0))
    freelist_pages = int(raw.get("freelist_pages", raw.get("freelist_count", 0)))
    if freelist_bytes == 0 and freelist_pages > 0 and page_size > 0:
        freelist_bytes = freelist_pages * page_size
    total_bytes = int(raw.get("total_bytes", size_bytes + wal_bytes + shm_bytes))
    denom = max(1, size_bytes or total_bytes)
    freelist_pct = float(
        raw.get("freelist_pct", raw.get("reclaim_pct", raw.get("waste_pct", round(freelist_bytes * 100.0 / denom, 1))))
    )
    return {
        "path": path,
        "size_bytes": size_bytes,
        "wal_bytes": wal_bytes,
        "shm_bytes": shm_bytes,
        "total_bytes": total_bytes,
        "page_size": page_size,
        "page_count": page_count,
        "freelist_pages": freelist_pages,
        "freelist_bytes": freelist_bytes,
        "freelist_pct": round(freelist_pct, 1),
        "mtime": int(raw.get("mtime", 0)),
    }


def _load_latest_usage_from_store(store: Any) -> dict[str, Any] | None:
    """Read the newest whole-disk `usage` snapshot from `store` or sibling `index.sqlite`."""
    candidates: list[tuple[sqlite3.Connection | None, str | None]] = []
    if isinstance(store, sqlite3.Connection):
        candidates.append((store, None))
    elif store is not None and hasattr(store, "db_path"):
        db_path = str(getattr(store, "db_path"))
        candidates.append((None, db_path))
        sibling = os.path.join(os.path.dirname(db_path), "index.sqlite")
        if sibling != db_path:
            candidates.append((None, sibling))
    else:
        candidates.append((None, scanner.default_state_db()))

    for conn_in, path_in in candidates:
        conn: sqlite3.Connection | None = conn_in
        owned = False
        try:
            if conn is None:
                if not path_in or not os.path.isfile(path_in):
                    continue
                conn = sqlite3.connect(f"file:{path_in}?mode=ro", uri=True, timeout=2.0)
                owned = True
            taken = holders.surveys(conn)
            if not taken:
                continue
            last_id, last_ts = taken[-1]
            rows = conn.execute(
                "SELECT kind, path, bytes, files, written, read FROM usage WHERE snapshot_id=?",
                (last_id,),
            ).fetchall()
            return {
                "source": f"store-snapshot:{last_id}",
                "snapshot_id": last_id,
                "snapshot_ts": last_ts,
                "rows": rows,
            }
        except (OSError, sqlite3.Error):
            continue
        finally:
            if owned and conn is not None:
                conn.close()
    return None


def _bounded_system_os_bytes(target_root: str, home: str, deadline: float) -> int:
    """Bounded read-only estimate of Linux OS directories on the same filesystem when walking `home`."""
    if sys.platform != "linux":
        return 0
    if os.path.realpath(target_root) != os.path.realpath(home):
        return 0
    # Identify mount source device for `/` so Btrfs subvolumes (@, @pkg, @log) on the same device are included.
    root_src = ""
    same_src_mounts: set[str] = {"/"}
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="ignore") as fh:
            entries: list[tuple[str, str, str]] = []
            for line in fh:
                if " - " not in line:
                    continue
                left, right = line.split(" - ", 1)
                lp, rp = left.split(), right.split()
                if len(lp) >= 5 and len(rp) >= 2:
                    mp, fstype, src = lp[4], rp[0], rp[1]
                    entries.append((mp, fstype, src))
                    if mp == "/":
                        root_src = src
            if root_src:
                for mp, _fs, src in entries:
                    if src == root_src and mp != "/home" and not mp.startswith("/home/"):
                        same_src_mounts.add(mp)
    except OSError:
        pass

    allowed_devs: set[int] = set()
    for mp in same_src_mounts:
        try:
            allowed_devs.add(os.lstat(mp).st_dev)
        except OSError:
            pass
    try:
        home_dev = os.lstat(home).st_dev
    except OSError:
        home_dev = -1

    total = 0
    seen_inos: set[tuple[int, int]] = set()
    os_roots = ("/usr", "/var", "/opt", "/boot", "/etc", "/srv")
    for r in os_roots:
        if time.monotonic() > deadline or not os.path.isdir(r) or os.path.islink(r):
            continue
        try:
            st0 = os.lstat(r)
        except OSError:
            continue
        if allowed_devs and st0.st_dev not in allowed_devs:
            continue
        stack = [r]
        while stack and time.monotonic() <= deadline:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for e in it:
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if (not allowed_devs or st.st_dev in allowed_devs) and st.st_dev != home_dev:
                                if e.path not in ("/var/tmp", "/var/run"):
                                    stack.append(e.path)
                        else:
                            if st.st_nlink > 1:
                                key = (st.st_dev, st.st_ino)
                                if key in seen_inos:
                                    continue
                                seen_inos.add(key)
                            total += int(getattr(st, "st_blocks", 0)) * 512
            except OSError:
                continue
    return total


# ---------------------------------------------------------------------------
# Six-Axis Classification & INV-43 / INV-44 Builders
# ---------------------------------------------------------------------------

def _select_canonical_clones(git_repos: list[dict[str, Any]], policy: Policy, repo_homes: dict[str, dict[str, str]]) -> dict[str, str]:
    """For each normalized remote key with >= 1 full clone, select the canonical checkout path."""
    by_remote: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in git_repos:
        if not r["is_worktree"] and r["remote_key"]:
            by_remote[r["remote_key"]].append(r)

    prim_roots = tuple(os.path.realpath(p) for p in policy.primary_repo_roots)
    chosen: dict[str, str] = {}
    for remote_key, clones in by_remote.items():
        if len(clones) == 1:
            chosen[remote_key] = clones[0]["path"]
            continue
        cat_entry = repo_homes.get(remote_key, {})
        expected_local = os.path.realpath(os.path.expanduser(cat_entry["local_path"])) if cat_entry.get("local_path") else ""

        def _rank(c: dict[str, Any]) -> tuple[int, int, int, int, int, str]:
            p = c["path"]
            hosts_wt = 0 if c.get("has_linked_worktrees") else 1
            exact_cat = 0 if (expected_local and p == expected_local) else 1
            in_prim = 0 if any(p.startswith(pr + os.sep) for pr in prim_roots) else 1
            is_l0 = 0 if policy.classify(p)[0] == "L0" else 1
            not_bare = 0 if not c["is_bare"] else 1
            return (hosts_wt, exact_cat, in_prim, is_l0, not_bare, p)

        clones_sorted = sorted(clones, key=_rank)
        chosen[remote_key] = clones_sorted[0]["path"]
    return chosen


def _match_data_map(path: str, remote_key: str, data_map: dict[str, Any]) -> dict[str, Any] | None:
    by_repo = data_map.get("by_repo") or {}
    if remote_key and remote_key in by_repo:
        return by_repo[remote_key]
    base = os.path.basename(path.rstrip("/")).lower()
    if base.endswith(".git"):
        base = base[:-4]
    matches = (data_map.get("by_name") or {}).get(base)
    if matches:
        for m in matches:
            if m.get("backed_up"):
                return m
        return matches[0]
    return None


def _is_path_local_durable(path: str) -> bool:
    norm = path.replace("\\", "/")
    return any(m in norm for m in _LOCAL_DURABLE_MARKERS)


def _is_pinned_cache(path: str, cache_pin: tuple[str, ...]) -> bool:
    real = os.path.realpath(path) if os.path.exists(path) else os.path.normpath(path)
    for pin in cache_pin:
        if real == pin or real.startswith(pin + os.sep) or pin.startswith(real + os.sep):
            return True
    return False


def _classify_git_checkout(
    repo: dict[str, Any],
    policy: Policy,
    home: str,
    role_spec: dict[str, Any],
    repo_homes: dict[str, dict[str, str]],
    data_map: dict[str, Any],
    canonical_by_remote: dict[str, str],
    local_only: bool,
    zones: tuple[str, ...],
) -> dict[str, Any]:
    path = repo["path"]
    remote_key = repo["remote_key"]
    cat_entry = repo_homes.get(remote_key, {})
    dm_entry = _match_data_map(path, remote_key, data_map)
    level, _level_why = policy.classify(path)
    zone, zone_reason = _classify_zone(path, home, policy)

    # Provenance
    if repo["is_worktree"]:
        if repo["dirty"] is False and repo["head_pushed_hint"] is True:
            provenance = "GITHUB-WORKTREE-CLEAN"
        else:
            provenance = "GITHUB-WORKTREE-DIRTY"
        if not zone.startswith("Z0_"):
            zone = _zone_for_prefix("Z2_", zones)
    elif dm_entry and dm_entry.get("backed_up"):
        provenance = "SISO-DATA-BACKED"
    elif cat_entry and (
        cat_entry.get("disposition_kind") in ("DELETE-AFTER-BUNDLE", "KEEP-ARCHIVED", "GONE", "MERGE-INTO")
        or cat_entry.get("state") in ("archived", "gone", "deleted")
    ):
        provenance = "GITHUB-ARCHIVED-LOCAL"
    elif (
        remote_key
        and canonical_by_remote.get(remote_key)
        and canonical_by_remote[remote_key] != path
        and not repo.get("has_linked_worktrees")
    ):
        provenance = "GITHUB-DUPLICATE"
    elif remote_key:
        provenance = "GITHUB-CANONICAL"
        if not zone.startswith("Z0_"):
            zone = _zone_for_prefix("Z1_", zones)
    else:
        provenance = "LOCAL-DURABLE"

    # Privacy wall
    house_tag = (cat_entry.get("house") or (dm_entry or {}).get("house") or "").strip().lower()
    tenant_mismatch = bool(
        cat_entry.get("disposition_kind") == "TENANT-OWNER"
        or (house_tag and policy.tenant != "default" and house_tag != policy.tenant.lower() and house_tag != "siso")
    )
    privacy_wall = (
        "LOCAL-ONLY"
        if (local_only or zone.startswith("Z0_") or tenant_mismatch or _is_path_local_durable(path))
        else "STANDARD"
    )

    # Role fit
    offload_provs = set(role_spec.get("offload_provenances") or ("SISO-DATA-BACKED", "GITHUB-ARCHIVED-LOCAL"))
    if provenance in offload_provs and not local_only:
        role_fit = "WRONG-MACHINE"
    elif tenant_mismatch:
        role_fit = "WRONG-MACHINE"
    else:
        role_fit = "BELONGS-HERE"

    # Recommended action
    if level == "L0" or zone.startswith("Z0_"):
        if provenance == "GITHUB-ARCHIVED-LOCAL" and not local_only:
            action = "OFFLOAD-DATA"
        elif provenance == "SISO-DATA-BACKED" and not local_only:
            action = "OFFLOAD-DATA"
        elif provenance == "GITHUB-DUPLICATE":
            action = "RELOCATE"
        else:
            action = "KEEP"
    elif provenance == "GITHUB-WORKTREE-CLEAN":
        action = "AUTO-PRUNE"
    elif provenance == "GITHUB-WORKTREE-DIRTY":
        action = "HUMAN-DECIDE" if privacy_wall == "LOCAL-ONLY" else "SAVE-REF-THEN-PRUNE"
    elif provenance in ("GITHUB-ARCHIVED-LOCAL", "SISO-DATA-BACKED"):
        action = "HUMAN-DECIDE" if privacy_wall == "LOCAL-ONLY" else "OFFLOAD-DATA"
    elif provenance == "GITHUB-DUPLICATE":
        action = "RELOCATE"
    elif role_fit == "WRONG-MACHINE":
        action = "RELOCATE"
    else:
        action = "KEEP"

    enriched = dict(repo)
    enriched.update({
        "level": level,
        "provenance": provenance,
        "zone": zone,
        "zone_reason": zone_reason,
        "role_fit": role_fit,
        "privacy_wall": privacy_wall,
        "recommended_action": action,
        "optimization": {
            "sqlite_freelist_bytes": 0,
            "vm_sparse_gap_bytes": 0,
            "leaked_loop_bytes": 0,
        },
        "catalog": {
            "disposition": cat_entry.get("disposition", ""),
            "disposition_kind": cat_entry.get("disposition_kind", ""),
            "state": cat_entry.get("state", ""),
            "home": cat_entry.get("home", ""),
            "house": cat_entry.get("house", ""),
            "data_backed": bool(dm_entry and dm_entry.get("backed_up")),
        },
        "canonical_path": canonical_by_remote.get(remote_key, path) if remote_key else path,
    })
    return enriched


def _classify_region(
    region: dict[str, Any],
    policy: Policy,
    home: str,
    role_spec: dict[str, Any],
    data_map: dict[str, Any],
    git_by_path: dict[str, dict[str, Any]],
    sqlite_by_region: dict[str, int],
    vm_by_region: dict[str, int],
    loop_by_region: dict[str, int],
    local_only: bool,
    cache_pin: tuple[str, ...],
    zones: tuple[str, ...],
) -> dict[str, Any]:
    path = region["path"]
    pbytes = int(region["physical_bytes"])
    files = int(region["files"])
    mtime = int(region["mtime"])

    opt = {
        "sqlite_freelist_bytes": int(sqlite_by_region.get(path, 0)),
        "vm_sparse_gap_bytes": int(vm_by_region.get(path, 0)),
        "leaked_loop_bytes": int(loop_by_region.get(path, 0)),
    }

    # If this region IS a known git checkout (or direct child of one), inherit its git classification!
    git_match = git_by_path.get(path)
    if git_match is not None:
        return {
            "path": path,
            "physical_bytes": pbytes,
            "files": files,
            "mtime": mtime,
            "level": git_match["level"],
            "provenance": git_match["provenance"],
            "zone": git_match["zone"],
            "role_fit": git_match["role_fit"],
            "optimization": opt,
            "privacy_wall": git_match["privacy_wall"],
            "recommended_action": git_match["recommended_action"],
            "tool_family": "git-worktree" if git_match["is_worktree"] else "git",
            "owner": holders.owner_of(path, policy),
        }

    level, _why = policy.classify(path)
    zone, _zwhy = _classify_zone(path, home, policy)
    sig = _classify_tool_signature(path)
    tool_family = str(sig.get("tool_family") or "")
    dm_entry = _match_data_map(path, "", data_map)
    owner = holders.owner_of(path, policy)
    in_tmp_or_eph = any(
        path == os.path.realpath(r) or path.startswith(os.path.realpath(r) + os.sep)
        for r in policy.tmp_roots
    ) or any(fnmatch.fnmatchcase(path, pat) for pat in policy.ephemeral_roots)
    in_scratch = any(
        path == os.path.realpath(r) or path.startswith(os.path.realpath(r) + os.sep)
        for r in policy.scratch_roots
    )
    in_declared_cache = any(
        path == os.path.realpath(c) or path.startswith(os.path.realpath(c) + os.sep)
        for c in policy.cache_paths
    )
    is_durable_marker = _is_path_local_durable(path)

    # Provenance
    if level == "L0" or zone.startswith("Z0_") or is_durable_marker:
        provenance = "LOCAL-DURABLE"
    elif dm_entry and dm_entry.get("backed_up"):
        provenance = "SISO-DATA-BACKED"
    elif level == "L3":
        provenance = "SISO-DATA-BACKED"
    elif in_tmp_or_eph or zone.startswith("Z4_") or sig.get("reclaim_class") == "ephemeral":
        provenance = "EPHEMERAL-JUNK"
    elif level == "L1" or zone.startswith("Z3_") or sig.get("regenerable") is True:
        provenance = "REGENERABLE"
    elif owner or zone.startswith(("Z1_", "Z2_")) or in_scratch:
        provenance = "LOCAL-DURABLE" if not in_scratch else "EPHEMERAL-JUNK"
    else:
        provenance = "UNOWNED-DRIFT"

    # Privacy wall
    privacy_wall = (
        "LOCAL-ONLY"
        if (local_only or level == "L0" or zone.startswith("Z0_") or is_durable_marker)
        else "STANDARD"
    )

    # Role fit (limits checked here; zone-level OVER-BUDGET applied in second pass)
    role_fit = "BELONGS-HERE"
    offload_provs = set(role_spec.get("offload_provenances") or ("SISO-DATA-BACKED", "GITHUB-ARCHIVED-LOCAL"))
    if provenance in offload_provs and not local_only:
        role_fit = "WRONG-MACHINE"
    else:
        for lim_path, lim_gib in policy.limits:
            if (path == lim_path or path.startswith(lim_path + os.sep)) and pbytes > lim_gib * GIB:
                role_fit = "OVER-BUDGET"
                break

    # Recommended action
    pinned = _is_pinned_cache(path, cache_pin)
    if level == "L0" or zone.startswith("Z0_"):
        action = "KEEP"
    elif is_durable_marker:
        action = "COMPACT-LOCAL" if opt["sqlite_freelist_bytes"] >= SQLITE_FREELIST_MIN_BYTES else "KEEP"
    elif opt["leaked_loop_bytes"] > 0:
        action = "UNMOUNT-LOOP"
    elif opt["vm_sparse_gap_bytes"] >= VM_SPARSE_GAP_MIN_BYTES:
        action = "FSTRIM-VM"
    elif opt["sqlite_freelist_bytes"] >= SQLITE_FREELIST_MIN_BYTES:
        action = "COMPACT-LOCAL"
    elif provenance == "SISO-DATA-BACKED":
        action = "HUMAN-DECIDE" if privacy_wall == "LOCAL-ONLY" else "OFFLOAD-DATA"
    elif tool_family == "pnpm":
        action = "DEDUPE-COW"
    elif provenance == "EPHEMERAL-JUNK":
        action = "AUTO-PRUNE" if (in_tmp_or_eph or in_declared_cache) and not pinned else "HUMAN-DECIDE"
    elif provenance == "REGENERABLE":
        if pinned:
            action = "KEEP"
        elif in_declared_cache and role_fit == "OVER-BUDGET":
            action = "AUTO-PRUNE"
        elif tool_family == "chrome-codesign-clone":
            action = "AUTO-PRUNE"
        else:
            action = "KEEP"
    elif provenance == "UNOWNED-DRIFT":
        action = "HUMAN-DECIDE"
    else:
        action = "KEEP"

    return {
        "path": path,
        "physical_bytes": pbytes,
        "files": files,
        "mtime": mtime,
        "level": level,
        "provenance": provenance,
        "zone": zone,
        "role_fit": role_fit,
        "optimization": opt,
        "privacy_wall": privacy_wall,
        "recommended_action": action,
        "tool_family": tool_family or "directory",
        "owner": owner,
    }


def _build_edge_cases(
    os_name: str,
    fs_engine: str,
    role_spec: dict[str, Any],
    policy: Policy,
    audit: dict[str, Any],
    git_repos: list[dict[str, Any]],
    sqlite_probes: list[dict[str, Any]],
    regions: list[dict[str, Any]],
    zone_totals: dict[str, dict[str, Any]],
    zones: tuple[str, ...],
) -> list[dict[str, Any]]:
    """Build strictly INV-44 validated, zero-PII, zero-path closed-enum edge-case observations."""
    raw_events: list[dict[str, Any]] = []
    z1 = _zone_for_prefix("Z1_", zones)
    z2 = _zone_for_prefix("Z2_", zones)
    z3 = _zone_for_prefix("Z3_", zones)
    z4 = _zone_for_prefix("Z4_", zones)
    z5 = _zone_for_prefix("Z5_", zones)
    safe_os = os_name if os_name in ("darwin", "linux") else "unknown"
    safe_fs = fs_engine if fs_engine in ("apfs", "btrfs", "ext4", "tmpfs") else "other"

    def _emit(
        pattern_id: str,
        zone: str,
        shape: str,
        tool_family: str,
        bytes_val: int,
        inodes_val: int,
        reclaim_class: str,
        suggested_rule: str,
        fs_override: str | None = None,
    ) -> None:
        fs_val = fs_override if fs_override in ("apfs", "btrfs", "ext4", "tmpfs", "other") else safe_fs
        ev = _make_edge_case_event(
            pattern_id=pattern_id,
            os_name=safe_os,
            fs=fs_val,
            zone=zone,
            shape=shape,
            tool_family=tool_family,
            bytes_val=int(max(0, bytes_val)),
            inodes_val=int(max(0, inodes_val)),
            reclaim_class=reclaim_class,
            suggested_rule=suggested_rule,
        )
        if _validate_edge_case_event(ev):
            raw_events.append(ev)

    # 1. dup-pnpm-store-versions
    pnpm_stores = [s for s in (audit.get("pnpm_stores") or []) if len(s.get("versions") or []) >= 2]
    if pnpm_stores:
        dup_bytes = sum(int(s.get("duplicate_bytes", 0)) for s in pnpm_stores)
        dup_files = sum(int(s.get("duplicate_files", 0)) for s in pnpm_stores)
        _emit(
            "dup-pnpm-store-versions",
            z3,
            "sibling-store-versions",
            "pnpm",
            dup_bytes,
            dup_files,
            "regenerable",
            "pnpm-single-store",
        )

    # 2. btrfs-leaked-loop
    loops = [lp for lp in (audit.get("leaked_loops") or []) if lp.get("deleted", True)]
    if loops:
        _emit(
            "btrfs-leaked-loop",
            z4,
            "leaked-loop-mount",
            "btrfs",
            sum(int(lp.get("bytes", 0)) for lp in loops),
            len(loops),
            "ephemeral",
            "unmount-leaked-loop",
        )

    # 3. tmpfs-ram-pressure
    hot_tmpfs = [
        m for m in (audit.get("tmpfs") or [])
        if float(m.get("used_pct", 0.0)) >= policy.tmp_pressure_pct
        or (float(m.get("used_pct", 0.0)) >= 75.0 and int(m.get("used_bytes", 0)) >= 512 * MIB)
    ]
    if hot_tmpfs:
        _emit(
            "tmpfs-ram-pressure",
            z4,
            "tmpfs-ram-usage",
            "tmpfs",
            sum(int(m.get("used_bytes", 0)) for m in hot_tmpfs),
            sum(int(m.get("entry_count", 0)) for m in hot_tmpfs),
            "ephemeral",
            "tmpfs-cap",
            fs_override="tmpfs",
        )

    # 4. unindexed-worktrees
    indexed_wt_roots = tuple(
        os.path.realpath(os.path.expanduser(r))
        for r in (*policy.worktree_roots, *(policy.finished_copies.get("more_roots") or ()))
        if r
    )
    linked_wts = [r for r in git_repos if r["is_worktree"]]
    unindexed_wts = [
        r for r in linked_wts
        if not any(r["path"] == wr or r["path"].startswith(wr + os.sep) for wr in indexed_wt_roots)
    ]
    if unindexed_wts:
        _emit(
            "unindexed-worktrees",
            z2,
            "untracked-worktrees",
            "worktree",
            sum(int(r.get("physical_bytes", 0)) for r in unindexed_wts),
            len(unindexed_wts),
            "relocatable",
            "worktree-index-fix",
        )

    # 5. worktree-sprawl
    max_wts = int(role_spec.get("max_active_worktrees", role_spec.get("max_worktrees", 15)))
    if len(linked_wts) > max_wts:
        _emit(
            "worktree-sprawl",
            z2,
            "untracked-worktrees",
            "worktree",
            sum(int(r.get("physical_bytes", 0)) for r in linked_wts),
            len(linked_wts),
            "dedupable",
            "cow-share-worktrees",
        )

    # 6. tmp-entry-explosion
    noisy_tmps = [
        m for m in (audit.get("tmp_mounts") or [])
        if int(m.get("entry_count", 0)) >= TMP_ENTRY_EXPLOSION_THRESHOLD
    ]
    if noisy_tmps:
        total_entries = sum(int(m.get("entry_count", 0)) for m in noisy_tmps)
        t_fs = str(noisy_tmps[0].get("fstype") or "tmpfs")
        _emit(
            "tmp-entry-explosion",
            z4,
            "many-small-files",
            "tmp",
            sum(int(m.get("used_bytes", 0)) for m in noisy_tmps),
            total_entries,
            "ephemeral",
            "tmp-class-pattern",
            fs_override=t_fs if t_fs in ("apfs", "btrfs", "ext4", "tmpfs") else "other",
        )

    # 7. vm-sparse-fstrim-gap
    vm_gaps = [
        v for v in (audit.get("vm_images") or [])
        if int(v.get("fstrim_headroom_bytes", 0)) >= VM_SPARSE_GAP_MIN_BYTES
        or int(v.get("sparse_gap_bytes", 0)) >= 2 * GIB
    ]
    if vm_gaps:
        gap_bytes = sum(max(int(v.get("fstrim_headroom_bytes", 0)), int(v.get("sparse_gap_bytes", 0))) for v in vm_gaps)
        sample_p = str(vm_gaps[0].get("path") or "").lower()
        vm_tool = "colima" if "colima" in sample_p else ("lima" if "lima" in sample_p else "other")
        _emit(
            "vm-sparse-fstrim-gap",
            z5,
            "sparse-vm-image",
            vm_tool,
            gap_bytes,
            len(vm_gaps),
            "compactable",
            "vm-fstrim",
        )

    # 8. sqlite-freelist-bloat
    bloated_dbs = [
        d for d in sqlite_probes
        if int(d.get("freelist_bytes", 0)) >= SQLITE_FREELIST_MIN_BYTES
        or (float(d.get("freelist_pct", 0.0)) >= SQLITE_FREELIST_MIN_PCT and int(d.get("freelist_bytes", 0)) >= 8 * MIB)
    ]
    if bloated_dbs:
        _emit(
            "sqlite-freelist-bloat",
            z5,
            "sqlite-freelist",
            "sqlite",
            sum(int(d.get("freelist_bytes", 0)) for d in bloated_dbs),
            len(bloated_dbs),
            "compactable",
            "sqlite-compact-offline",
        )

    # 9. duplicate-git-clone
    dup_clones = [r for r in git_repos if r.get("provenance") == "GITHUB-DUPLICATE"]
    if dup_clones:
        _emit(
            "duplicate-git-clone",
            z1,
            "duplicate-repos",
            "git",
            sum(int(r.get("physical_bytes", 0)) for r in dup_clones),
            len(dup_clones),
            "dedupable",
            "manual-review",
        )

    # 10. archived-repo-local
    archived_clones = [r for r in git_repos if r.get("provenance") == "GITHUB-ARCHIVED-LOCAL"]
    if archived_clones:
        _emit(
            "archived-repo-local",
            z1,
            "duplicate-repos",
            "git",
            sum(int(r.get("physical_bytes", 0)) for r in archived_clones),
            len(archived_clones),
            "relocatable",
            "offload-cold-archive",
        )

    # 11. git-pack-churn (deduplicate by shared common_dir so linked worktrees never double-count packs)
    churn_by_store: dict[str, dict[str, Any]] = {}
    for r in git_repos:
        if (int(r.get("pack_count", 0)) > PACK_CHURN_THRESHOLD or int(r.get("tmp_pack_bytes", 0)) > 0) and not (
            r.get("gc_auto_off") and r.get("maint_auto_off")
        ):
            store_key = os.path.realpath(str(r.get("common_dir") or r.get("git_dir") or r.get("path") or ""))
            if store_key and store_key not in churn_by_store:
                churn_by_store[store_key] = r
    if churn_by_store:
        _emit(
            "git-pack-churn",
            z1,
            "pack-churn",
            "git",
            sum(int(r.get("tmp_pack_bytes", 0)) or int(r.get("pack_bytes", 0)) for r in churn_by_store.values()),
            len(churn_by_store),
            "compactable",
            "gc-auto-disable",
        )

    # 12. over-budget-cache
    z3_info = zone_totals.get(z3) or {}
    if z3_info.get("over_budget"):
        over_b = int(z3_info.get("over_budget_bytes", 0))
        _emit(
            "over-budget-cache",
            z3,
            "single-large-dir",
            "cache",
            over_b,
            int(z3_info.get("files", 0)),
            "regenerable",
            "cache-keep-latest",
        )

    # 13. over-budget-scratch
    z4_info = zone_totals.get(z4) or {}
    if z4_info.get("over_budget"):
        over_b = int(z4_info.get("over_budget_bytes", 0))
        _emit(
            "over-budget-scratch",
            z4,
            "single-large-dir",
            "scratch",
            over_b,
            int(z4_info.get("files", 0)),
            "ephemeral",
            "tmp-class-pattern",
        )

    # 14. unowned-home-drift
    unowned = [r for r in regions if r.get("provenance") == "UNOWNED-DRIFT"]
    unowned_bytes = sum(int(r.get("physical_bytes", 0)) for r in unowned)
    if unowned_bytes >= UNOWNED_DRIFT_MIN_BYTES:
        _emit(
            "unowned-home-drift",
            z5,
            "single-large-dir",
            "other",
            unowned_bytes,
            sum(int(r.get("files", 0)) for r in unowned),
            "unknown",
            "manual-review",
        )

    return raw_events


# ---------------------------------------------------------------------------
# Atomic Writers, Markdown Renderer, and Ultra-Compact Brief
# ---------------------------------------------------------------------------

def _atomic_write_text(path: str, content: str, mode: int = 0o600) -> None:
    parent = os.path.dirname(path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _fmt_gib(num_bytes: int | float) -> str:
    val = float(num_bytes) / GIB
    if abs(val) >= 10.0:
        return f"{val:.1f} GiB"
    if abs(val) >= 0.1:
        return f"{val:.2f} GiB"
    mib = float(num_bytes) / MIB
    return f"{mib:.1f} MiB" if abs(mib) >= 1.0 else f"{int(num_bytes)} B"


def _compact_path(path: str, home: str) -> str:
    if not path:
        return "-"
    if home and (path == home or path.startswith(home + os.sep)):
        return "~" + path[len(home):]
    return path


def render_atlas_markdown(atlas: dict[str, Any]) -> str:
    """Render a clean, scannable Markdown report (`ATLAS.md`) from an atlas dict."""
    home = str(atlas.get("home") or "")
    acc = atlas.get("accounting") or {}
    opt = atlas.get("optimization") or {}
    role = str(atlas.get("role") or "unknown")
    local_only = bool(atlas.get("local_only", False))
    target_gib = float((atlas.get("role_spec") or {}).get("target_free_gib") or 0.0)
    free_gib = float(acc.get("df_free_bytes", 0)) / GIB
    deficit_gib = max(0.0, target_gib - free_gib)
    inv43_badge = "PASS" if acc.get("inv43_ok") else "WARN"
    ts_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(atlas.get("generated_ts", time.time()))))

    lines: list[str] = [
        f"# Disk OS v4 Atlas — `{role}`",
        "",
        f"- **Generated:** {ts_str}",
        f"- **OS / FS:** `{atlas.get('os', 'unknown')}` / `{atlas.get('fs_engine', 'posix')}`",
        f"- **Privacy Wall:** `{'LOCAL-ONLY' if local_only else 'STANDARD'}` (`edge_cases_export_allowed={not local_only}`)",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Disk Total | {_fmt_gib(acc.get('df_total_bytes', 0))} |",
        f"| Disk Used | {_fmt_gib(acc.get('df_used_bytes', 0))} |",
        f"| Disk Free | {_fmt_gib(acc.get('df_free_bytes', 0))} (target: {target_gib:.1f} GiB; deficit: {deficit_gib:.1f} GiB) |",
        f"| Accounted (INV-43) | {_fmt_gib(acc.get('accounted_bytes', 0))} ({acc.get('unexplained_pct', 0.0):.2f}% unexplained — **{inv43_badge}**) |",
        f"| SQLite Freelist Headroom | {_fmt_gib(opt.get('sqlite_freelist_bytes', 0))} |",
        f"| VM Sparse / fstrim Headroom | {_fmt_gib(opt.get('vm_sparse_gap_bytes', 0))} |",
        f"| Leaked Loop Bytes | {_fmt_gib(opt.get('leaked_loop_bytes', 0))} |",
        "",
        "## Zone Budgets vs Actual",
        "",
        "| Zone | Actual | Budget | Status | Regions |",
        "| --- | --- | --- | --- | --- |",
    ]
    for zone, info in (atlas.get("zones") or {}).items():
        budget = info.get("budget_gib")
        budget_str = f"{budget:.1f} GiB" if isinstance(budget, (int, float)) else "unbounded"
        status = "OVER-BUDGET" if info.get("over_budget") else "OK"
        lines.append(
            f"| `{zone}` | {_fmt_gib(info.get('physical_bytes', 0))} | {budget_str} | {status} | {info.get('region_count', 0)} |"
        )

    lines.extend([
        "",
        "## Top Regions by Provenance",
        "",
        "| Path | Size | Provenance | Zone | Role Fit | Action |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    top_regions = sorted(atlas.get("regions") or [], key=lambda r: int(r.get("physical_bytes", 0)), reverse=True)[:25]
    if not top_regions:
        lines.append("| *(none)* | 0 B | - | - | - | - |")
    else:
        for r in top_regions:
            lines.append(
                f"| `{_compact_path(str(r.get('path', '')), home)}` | {_fmt_gib(r.get('physical_bytes', 0))} "
                f"| `{r.get('provenance', '')}` | `{r.get('zone', '')}` | `{r.get('role_fit', '')}` | `{r.get('recommended_action', '')}` |"
            )

    git_repos = atlas.get("git_repos") or []
    flagged_git = [
        r for r in git_repos
        if r.get("provenance") in ("GITHUB-DUPLICATE", "GITHUB-ARCHIVED-LOCAL", "SISO-DATA-BACKED", "GITHUB-WORKTREE-CLEAN", "GITHUB-WORKTREE-DIRTY")
    ]
    lines.extend([
        "",
        "## Duplicate, Archived & Worktree GitHub Repos",
        "",
        "| Path | Remote | Provenance | Dirty | Action |",
        "| --- | --- | --- | --- | --- |",
    ])
    if not flagged_git:
        lines.append("| *(none)* | - | - | - | - |")
    else:
        for g in sorted(flagged_git, key=lambda x: int(x.get("physical_bytes", 0)), reverse=True)[:25]:
            dirty_s = "unknown" if g.get("dirty") is None else ("yes" if g.get("dirty") else "no")
            lines.append(
                f"| `{_compact_path(str(g.get('path', '')), home)}` | `{g.get('remote_key') or '-'}` "
                f"| `{g.get('provenance', '')}` | {dirty_s} | `{g.get('recommended_action', '')}` |"
            )

    lines.extend([
        "",
        "## SQLite Freelist & VM Trim Headroom",
        "",
    ])
    sq_list = [d for d in (atlas.get("sqlite_dbs") or []) if int(d.get("freelist_bytes", 0)) > 0][:10]
    if sq_list:
        lines.extend([
            "### SQLite Databases",
            "",
            "| Path | Total | Freelist | Waste % |",
            "| --- | --- | --- | --- |",
        ])
        for d in sq_list:
            lines.append(
                f"| `{_compact_path(str(d.get('path', '')), home)}` | {_fmt_gib(d.get('total_bytes', 0))} "
                f"| {_fmt_gib(d.get('freelist_bytes', 0))} | {d.get('freelist_pct', 0.0):.1f}% |"
            )
        lines.append("")
    vm_list = (atlas.get("audit") or {}).get("vm_images") or []
    if vm_list:
        lines.extend([
            "### VM Disk Images",
            "",
            "| Path | Allocated | Logical | Trim / Sparse Headroom |",
            "| --- | --- | --- | --- |",
        ])
        for v in vm_list[:10]:
            headroom = max(int(v.get("fstrim_headroom_bytes", 0)), int(v.get("sparse_gap_bytes", 0)))
            lines.append(
                f"| `{_compact_path(str(v.get('path', '')), home)}` | {_fmt_gib(v.get('allocated_bytes', 0))} "
                f"| {_fmt_gib(v.get('logical_bytes', 0))} | {_fmt_gib(headroom)} |"
            )
        lines.append("")
    if not sq_list and not vm_list:
        lines.append("No material SQLite freelist waste or VM sparse trim headroom detected.\n")

    lines.extend([
        "## Edge Cases (INV-44 Privacy-Safe)",
        "",
        "| Pattern | Zone | Shape | Bytes | Reclaim Class | Suggested Rule |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    ecs = atlas.get("edge_cases") or []
    if not ecs:
        lines.append("| *(none)* | - | - | 0 B | - | - |")
    else:
        for ev in ecs:
            size_label = ev.get("bytes_bucket") or _fmt_gib(ev.get("bytes", ev.get("bytes_val", 0)))
            lines.append(
                f"| `{ev.get('pattern_id', '')}` | `{ev.get('zone', '')}` | `{ev.get('shape', '')}` "
                f"| `{size_label}` | `{ev.get('reclaim_class', '')}` | `{ev.get('suggested_rule', '')}` |"
            )
    lines.append("")
    return "\n".join(lines)


def _write_atlas_files(atlas: dict[str, Any], out_dir: str) -> dict[str, str]:
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    atlas_json_path = os.path.join(out_dir, "atlas.json")
    atlas_md_path = os.path.join(out_dir, "ATLAS.md")
    edge_jsonl_path = os.path.join(out_dir, "edge-cases.jsonl")

    _atomic_write_text(atlas_json_path, json.dumps(atlas, indent=2, sort_keys=True) + "\n")
    _atomic_write_text(atlas_md_path, render_atlas_markdown(atlas))

    local_only = bool(atlas.get("local_only", False))
    export_allowed = not local_only
    jsonl_lines: list[str] = []
    valid_events = [ev for ev in (atlas.get("edge_cases") or []) if _validate_edge_case_event(ev)]
    if local_only:
        jsonl_lines.append(json.dumps({
            "_header": True,
            "schema": "disk-os.edge-cases.header.v1",
            "export_allowed": False,
            "local_only": True,
            "count": len(valid_events),
        }, sort_keys=True, separators=(",", ":")))
    for ev in valid_events:
        # Check if catalog validator permits inline export_allowed; if not, header above carries it.
        candidate = {**ev, "export_allowed": export_allowed}
        row = candidate if _validate_edge_case_event(candidate) else ev
        jsonl_lines.append(json.dumps(row, sort_keys=True, separators=(",", ":")))
    _atomic_write_text(edge_jsonl_path, ("\n".join(jsonl_lines) + "\n") if jsonl_lines else "")
    return {
        "atlas_json": atlas_json_path,
        "atlas_md": atlas_md_path,
        "edge_cases_jsonl": edge_jsonl_path,
    }


def format_brief(atlas: dict[str, Any], core_diff: dict[str, Any] | None = None) -> str:
    """Ultra-compact <600-token deterministic forensic brief replacing multi-turn LLM disk digs."""
    home = str(atlas.get("home") or "")
    role = str(atlas.get("role") or "unknown")
    os_name = str(atlas.get("os") or "unknown")
    fs_engine = str(atlas.get("fs_engine") or "posix")
    acc = atlas.get("accounting") or {}
    opt = atlas.get("optimization") or {}
    audit = atlas.get("audit") or {}
    role_spec = atlas.get("role_spec") or {}

    free_gib = float(acc.get("df_free_bytes", 0)) / GIB
    total_gib = float(acc.get("df_total_bytes", 0)) / GIB
    target_gib = float(role_spec.get("target_free_gib") or 0.0)
    if core_diff and isinstance(core_diff.get("summary"), dict):
        target_gib = float(core_diff["summary"].get("target_free_gib", target_gib))
    delta_gib = free_gib - target_gib
    delta_str = f"+{delta_gib:.1f} GiB surplus" if delta_gib >= 0 else f"{abs(delta_gib):.1f} GiB deficit"
    inv43_str = f"{acc.get('unexplained_pct', 0.0):.1f}% unexplained ({'OK' if acc.get('inv43_ok') else 'WARN'})"

    # Active alerts (only when active)
    alerts: list[str] = []
    tmpfs_hot = [m for m in (audit.get("tmpfs") or []) if float(m.get("used_pct", 0.0)) >= 75.0]
    if tmpfs_hot:
        alerts.append(f"tmpfs={max(float(m.get('used_pct', 0.0)) for m in tmpfs_hot):.0f}%")
    loops = audit.get("leaked_loops") or []
    if loops:
        alerts.append(f"loops={len(loops)}({_fmt_gib(opt.get('leaked_loop_bytes', 0))})")
    if int(opt.get("vm_sparse_gap_bytes", 0)) >= VM_SPARSE_GAP_MIN_BYTES:
        alerts.append(f"vm-trim={_fmt_gib(opt.get('vm_sparse_gap_bytes', 0))}")
    dup_pnpm = [s for s in (audit.get("pnpm_stores") or []) if len(s.get("versions") or []) >= 2]
    if dup_pnpm:
        alerts.append(f"pnpm-dup={_fmt_gib(sum(int(s.get('duplicate_bytes', 0)) for s in dup_pnpm))}")
    swap = audit.get("swap") or {}
    if float(swap.get("used_pct", 0.0)) >= 50.0 and int(swap.get("used_bytes", 0)) >= 1 * GIB:
        alerts.append(f"swap={swap.get('used_pct', 0):.0f}%({_fmt_gib(swap.get('used_bytes', 0))})")
    if int(opt.get("sqlite_freelist_bytes", 0)) >= SQLITE_FREELIST_MIN_BYTES:
        alerts.append(f"sqlite-free={_fmt_gib(opt.get('sqlite_freelist_bytes', 0))}")

    # Top 8 reclaim/drift items
    items: list[tuple[int, str, str, str]] = []
    if core_diff:
        for tier_key, tag in (
            ("tier_auto_safe", "SAFE"),
            ("tier_save_then_prune", "SAVE"),
            ("tier_relocate_or_offload", "RELOC"),
        ):
            for it in core_diff.get(tier_key) or []:
                items.append((
                    int(it.get("bytes", 0)),
                    tag,
                    str(it.get("kind", "drift")),
                    _compact_path(str(it.get("path", "")), home),
                ))
    if not items:
        for r in atlas.get("regions") or []:
            act = str(r.get("recommended_action") or "KEEP")
            if act != "KEEP" or r.get("role_fit") != "BELONGS-HERE":
                items.append((
                    int(r.get("physical_bytes", 0)),
                    act,
                    str(r.get("provenance", "")),
                    _compact_path(str(r.get("path", "")), home),
                ))
    items.sort(key=lambda x: x[0], reverse=True)
    top8 = items[:8]

    # Single next CLI command
    next_cmd = "siso-disk brief"
    if core_diff:
        summ = core_diff.get("summary") or {}
        if int(summ.get("auto_safe_reclaim_bytes", 0)) > 0 or (core_diff.get("tier_auto_safe") or []):
            next_cmd = "siso-disk reset-to-core --tier safe --apply"
        elif int(summ.get("save_then_prune_bytes", 0)) > 0 and not atlas.get("local_only"):
            next_cmd = "siso-disk reset-to-core --tier save --apply"
        elif core_diff.get("tier_relocate_or_offload"):
            first_cmd = str((core_diff["tier_relocate_or_offload"][0]).get("command") or "").strip()
            next_cmd = first_cmd or "siso-disk reset-to-core"
    else:
        if any(r.get("recommended_action") in ("AUTO-PRUNE", "UNMOUNT-LOOP") for r in (atlas.get("regions") or [])):
            next_cmd = "siso-disk reset-to-core --tier safe --apply"
        elif any(r.get("recommended_action") == "SAVE-REF-THEN-PRUNE" for r in (atlas.get("regions") or [])):
            next_cmd = "siso-disk save --apply"

    lines = [
        f"DISK ATLAS BRIEF | role={role} ({os_name}/{fs_engine}) | wall={'LOCAL-ONLY' if atlas.get('local_only') else 'STANDARD'}",
        f"Free: {free_gib:.1f}/{total_gib:.1f} GiB vs target {target_gib:.1f} GiB ({delta_str}) | INV-43: {inv43_str}",
        f"Alerts: {', '.join(alerts) if alerts else 'none'}",
        "Top reclaim/drift:",
    ]
    if not top8:
        lines.append("  (none - disk matches role core spec)")
    else:
        for sz, tag, kind, cpath in top8:
            short_p = cpath if len(cpath) <= 56 else ("..." + cpath[-53:])
            lines.append(f"  - {_fmt_gib(sz):>9} | {tag:<6} | {kind:<22} | {short_p}")
    lines.append(f"Next: {next_cmd}")

    text = "\n".join(lines)
    # Hard token cap (<600 tokens; keep well under ~2000 chars).
    if len(text) > 2000:
        trimmed = lines[:4] + lines[4:10] + [lines[-1]]
        text = "\n".join(trimmed)[:2000]
    return text


def _dedup_ancestor_roots(roots: list[str]) -> list[str]:
    """Deduplicate existing directories and drop any root nested under another root in the list."""
    unique: list[str] = []
    seen: set[str] = set()
    for gr in roots:
        if not gr or not os.path.isdir(gr):
            continue
        rp = os.path.realpath(gr)
        if rp not in seen:
            seen.add(rp)
            unique.append(rp)
    unique.sort(key=lambda p: (p.count(os.sep), len(p), p))
    kept: list[str] = []
    for rp in unique:
        if any(rp == parent or rp.startswith(parent.rstrip(os.sep) + os.sep) for parent in kept):
            continue
        kept.append(rp)
    return kept


def _known_durable_sqlite_paths(effective_home: str, real_home: str, walk_scope: str) -> list[str]:
    """Fast O(1) discovery of known durable `.t3/userdata` and `siso-disk` state SQLite files."""
    out: list[str] = []
    t3_dir = os.path.join(effective_home, ".t3", "userdata")
    if os.path.isdir(t3_dir):
        for pat in ("*.sqlite", "*.sqlite3", "*.db", "*/*.sqlite", "*/*.sqlite3", "*/*.db"):
            for match in glob.glob(os.path.join(t3_dir, pat)):
                if os.path.isfile(match) and not os.path.islink(match):
                    out.append(match)
    state_dirs = [os.path.join(effective_home, ".local", "state", "siso-disk")]
    if walk_scope == "host":
        xdg_state = os.environ.get("XDG_STATE_HOME", os.path.join(real_home, ".local", "state"))
        state_dirs.append(os.path.join(xdg_state, "siso-disk"))
    for sdir in state_dirs:
        for fn in ("index.sqlite", "state.sqlite"):
            cand = os.path.join(sdir, fn)
            if os.path.isfile(cand) and not os.path.islink(cand):
                out.append(cand)
    return out


# ---------------------------------------------------------------------------
# Main Entrypoint: `generate_atlas`
# ---------------------------------------------------------------------------

def generate_atlas(
    policy: Policy,
    store: Any = None,
    use_native: bool = True,
    write_files: bool = True,
    out_dir: str | None = None,
    include_walk: bool = True,
    walk_root: str | None = None,
) -> dict[str, Any]:
    """Build the complete Disk OS v4 Regeneratable Disk Atlas (read-only; optional atomic file emission)."""
    t0 = time.monotonic()
    real_home = os.path.realpath(os.path.expanduser("~"))
    target_root = os.path.realpath(os.path.expanduser(walk_root)) if walk_root else real_home
    # Respect isolated test sandboxes when policy.scan_roots points outside real_home and walk_root wasn't given.
    if walk_root is None and policy.scan_roots:
        real_scans = [os.path.realpath(os.path.expanduser(r)) for r in policy.scan_roots if r]
        if real_scans and not any(
            rs == real_home or rs.startswith(real_home + os.sep) or real_home.startswith(rs + os.sep)
            for rs in real_scans
        ):
            target_root = real_scans[0]
    effective_home = target_root if target_root != "/" else real_home
    walk_scope = "host" if target_root in ("/", real_home) else "subtree"

    os_name = "darwin" if sys.platform == "darwin" else ("linux" if sys.platform == "linux" else sys.platform)
    role = (
        getattr(policy, "role", "")
        or policy.profile
        or fleet.installed_profile()
        or ("mac-client" if os_name == "darwin" else "linux-workstation")
    )
    role_spec = _get_role_core_spec(role, overrides=getattr(policy, "core_manifest", None))
    local_only = (
        bool(role_spec.get("local_only"))
        or (role_spec.get("allow_offload") is False)
        or (policy.profile == fleet.LOCAL_ONLY)
        or (getattr(policy, "role", "") == fleet.LOCAL_ONLY)
    )
    zones = _catalog_zones()
    cache_pin = tuple(
        os.path.realpath(os.path.expanduser(p))
        for p in (getattr(policy, "cache_pin", ()) or ())
        if isinstance(p, str) and p.strip()
    )

    repo_homes_path, data_map_path = _resolve_catalog_paths(policy)
    repo_homes = load_repo_homes_tsv(repo_homes_path)
    data_map = load_data_map_json(data_map_path)

    nf = _load_native_fast() if use_native else None

    # Step 1: Physical truth (audit + walk/store fallback)
    raw_audit: dict[str, Any] | None = None
    fa_fn = getattr(nf, "native_fast_audit", None) if nf is not None else None
    if callable(fa_fn):
        try:
            extra = [r for r in (policy.scan_roots + policy.archive_roots) if os.path.isdir(r)]
            try:
                raw_audit = fa_fn(extra_roots=extra, budget_ms=1500, timeout_s=10.0)
            except TypeError:
                raw_audit = fa_fn(extra_roots=extra, timeout_s=10.0)
        except Exception:
            raw_audit = None
    subtree_allowed: tuple[str, ...] | None = None
    if walk_scope == "subtree":
        subtree_allowed = tuple(
            os.path.realpath(os.path.expanduser(r))
            for r in (target_root, *policy.scan_roots, *policy.package_stores, *policy.cache_paths, *policy.archive_roots, *policy.tmp_roots)
            if r
        )

    if isinstance(raw_audit, dict):
        audit = _normalize_audit_payload(
            raw_audit,
            policy,
            effective_home,
            time.monotonic() + 3.0,
            allowed_roots=subtree_allowed,
            include_walk=include_walk,
        )
    else:
        audit = _python_fast_audit(
            policy,
            effective_home,
            extra_roots=list(policy.archive_roots),
            timeout_s=10.0,
            include_walk=include_walk,
        )

    # Keep subtree/sandbox audits strictly isolated to `target_root` and declared policy roots.
    if subtree_allowed is not None:
        def _in_scope(p: str) -> bool:
            if not p:
                return False
            rp = os.path.realpath(p) if os.path.exists(p) else os.path.normpath(p)
            return any(rp == ar or rp.startswith(ar + os.sep) for ar in subtree_allowed)

        audit["pnpm_stores"] = [s for s in audit.get("pnpm_stores") or [] if _in_scope(str(s.get("root") or ""))]
        audit["vm_images"] = [v for v in audit.get("vm_images") or [] if _in_scope(str(v.get("path") or ""))]
        audit["chrome_clones"] = [c for c in audit.get("chrome_clones") or [] if _in_scope(str(c.get("path") or ""))]
        audit["tmp_mounts"] = [m for m in audit.get("tmp_mounts") or [] if _in_scope(str(m.get("path") or ""))]
        audit["tmpfs"] = [m for m in audit.get("tmpfs") or [] if _in_scope(str(m.get("path") or ""))]
        audit["leaked_loops"] = [lp for lp in audit.get("leaked_loops") or [] if _in_scope(str(lp.get("clean_backing") or ""))]

    health_mount = target_root if os.path.exists(target_root) else "/"
    mount_fs = tmpwatch._fs_type(health_mount) if sys.platform == "linux" else ""
    if sys.platform == "linux" and mount_fs and mount_fs not in ("btrfs", "unknown"):
        fs_health = PosixEngine().fs_health(health_mount)
        fs_engine = mount_fs
    else:
        eng = detect_engine(health_mount)
        fs_health = eng.fs_health(health_mount)
        fs_engine = fs_health.engine

    walk_payload: dict[str, Any] | None = None
    if include_walk and os.path.isdir(target_root):
        if nf is not None and callable(getattr(nf, "native_walk", None)):
            try:
                raw_w = nf.native_walk(
                    target_root,
                    depth=6,
                    least=DEFAULT_WALK_LEAST_BYTES,
                    same_btrfs_fs=True,
                    threads=4,
                    timeout_s=90.0,
                )
                if isinstance(raw_w, dict):
                    if int(raw_w.get("total_bytes", 0)) < DEFAULT_WALK_LEAST_BYTES and len(raw_w.get("regions") or []) <= 2:
                        raw_small = nf.native_walk(
                            target_root,
                            depth=6,
                            least=0,
                            same_btrfs_fs=True,
                            threads=4,
                            timeout_s=15.0,
                        )
                        if isinstance(raw_small, dict):
                            raw_w = raw_small
                    raw_w = {**raw_w, "source": raw_w.get("source", "native_walk")}
                    walk_payload = _normalize_walk_payload(raw_w, target_root)
            except Exception:
                walk_payload = None
        if walk_payload is None:
            # Keep policy roots + direct children visible even in small test sandboxes.
            named_paths: list[str] = []
            for r in (
                *policy.sacred_paths,
                *policy.cache_paths,
                *policy.worktree_roots,
                *policy.scratch_roots,
                *policy.archive_roots,
                *policy.primary_repo_roots,
            ):
                rp = os.path.realpath(r)
                if rp.startswith(target_root + os.sep):
                    named_paths.append(rp)
            try:
                for e in os.scandir(target_root):
                    if e.is_dir(follow_symlinks=False):
                        named_paths.append(os.path.realpath(e.path))
            except OSError:
                pass
            try:
                if sys.platform == "darwin" and os.path.isdir(sight.DATA) and target_root == real_home:
                    sizes, unread = sight.walk(sight.DATA + target_root, named=[sight.DATA + p for p in named_paths], depth=5)
                    sizes = {p[len(sight.DATA):] or "/": row for p, row in sizes.items()}
                else:
                    sizes, unread = sight.walk_plainly(target_root, named=named_paths, depth=5)
                total_sz = sum(row[0] for row in sizes.values())
                fold_least = DEFAULT_WALK_LEAST_BYTES if total_sz >= DEFAULT_WALK_LEAST_BYTES else 0
                folded = sight.fold(sizes, least=fold_least) if fold_least > 0 else sizes
                walk_payload = _normalize_walk_payload(
                    {"source": "sight.walk_plainly", "sizes": folded, "unread": unread, "total_bytes": total_sz},
                    target_root,
                )
            except OSError:
                walk_payload = None

    if walk_payload is None:
        snap = _load_latest_usage_from_store(store)
        if snap is not None:
            walk_payload = _normalize_walk_payload(snap, target_root)
        else:
            walk_payload = _normalize_walk_payload({"source": "empty", "regions": []}, target_root)

    # Step 2: Git repos & worktrees (never scan broad policy.scan_roots like ~; ancestor-dedup roots)
    git_roots_raw: list[str] = [
        *policy.primary_repo_roots,
        *policy.worktree_roots,
        *policy.git_garbage_roots,
        *policy.scratch_roots,
    ]
    if walk_scope == "host":
        git_roots_raw.extend([
            os.path.join(real_home, "Projects"),
            os.path.join(real_home, ".t3", "worktrees"),
        ])
    elif walk_root:
        git_roots_raw.append(target_root)
        for sub in ("Projects", os.path.join(".t3", "worktrees")):
            cand = os.path.join(target_root, sub)
            if os.path.isdir(cand):
                git_roots_raw.append(cand)
    git_roots = _dedup_ancestor_roots(git_roots_raw)

    raw_git: list[dict[str, Any]] | None = None
    if nf is not None:
        git_scan_fn = getattr(nf, "native_git_scan", None)
        if callable(git_scan_fn):
            try:
                res = git_scan_fn(
                    git_roots,
                    max_depth=3,
                    budget_ms=2500,
                    include_bare=False,
                    include_activity=True,
                    timeout_s=5.0,
                )
                if isinstance(res, dict) and isinstance(res.get("repos"), list):
                    raw_git = [x for x in res["repos"] if isinstance(x, dict)]
                elif isinstance(res, list):
                    raw_git = [x for x in res if isinstance(x, dict)]
            except Exception:
                raw_git = None
        if raw_git is None:
            git_probe_fn = getattr(nf, "native_git_probe", None)
            if callable(git_probe_fn):
                try:
                    res = git_probe_fn(git_roots, max_depth=3, timeout_s=15.0)
                    if isinstance(res, list):
                        raw_git = [x for x in res if isinstance(x, dict)]
                except Exception:
                    raw_git = None
    if raw_git is None:
        raw_git = _python_git_probe(git_roots, max_depth=3, timeout_s=15.0)

    normalized_git_map: dict[str, dict[str, Any]] = {}
    for item in raw_git:
        norm = _normalize_git_item(item)
        if norm["path"] and norm["path"] not in normalized_git_map:
            normalized_git_map[norm["path"]] = norm
    git_list = list(normalized_git_map.values())

    # Enrich linked worktrees with lock-free remote OID check + strictly bounded dirty check (<= 1.5s total).
    remote_oids_cache: dict[str, set[str]] = {}
    dirty_deadline = time.monotonic() + 1.5
    for repo in git_list:
        if not repo["head_pushed_hint"] and repo["head_oid"] and repo["common_dir"]:
            cd = repo["common_dir"]
            if cd not in remote_oids_cache:
                remote_oids_cache[cd] = _remote_oids_set(cd)
            if repo["head_oid"] in remote_oids_cache[cd]:
                repo["head_pushed_hint"] = True
        if repo["is_worktree"] and repo["dirty"] is None and time.monotonic() < dirty_deadline:
            d_flag, d_cnt = _quick_git_dirty(
                repo["path"], timeout_s=min(0.4, max(0.1, dirty_deadline - time.monotonic()))
            )
            repo["dirty"] = d_flag
            repo["dirty_count"] = d_cnt

    # Attach rolled-up walked sizes to each git repo when walk covered it
    walked_regions = walk_payload["regions"]
    for repo in git_list:
        if repo["physical_bytes"] <= 0:
            rp = repo["path"]
            prefix = rp + os.sep
            repo_bytes = sum(
                int(reg["physical_bytes"])
                for reg in walked_regions
                if reg["path"] == rp or reg["path"].startswith(prefix)
            )
            if repo_bytes > 0:
                repo["physical_bytes"] = repo_bytes

    # Step 3: SQLite probes (lock-free 100-byte header read only)
    sqlite_candidates: list[str] = []
    for sw in policy.sqlite_watches:
        expanded = os.path.expanduser(sw)
        if any(ch in expanded for ch in "*?["):
            sqlite_candidates.extend(glob.glob(expanded))
        elif os.path.isfile(expanded):
            sqlite_candidates.append(expanded)
    if include_walk:
        disc_roots = [target_root] if os.path.isdir(target_root) else list(policy.scan_roots)
        sqlite_candidates.extend(_discover_large_sqlite_files(disc_roots, min_bytes=DEFAULT_SQLITE_MIN_BYTES, timeout_s=2.5))
    else:
        sqlite_candidates.extend(_known_durable_sqlite_paths(effective_home, real_home, walk_scope))
    # Deduplicate SQLite candidates by realpath before lock-free probing.
    dedup_sqlite_candidates: list[str] = []
    seen_sq: set[str] = set()
    for p in sqlite_candidates:
        rp = os.path.realpath(p) if os.path.exists(p) else p
        if rp not in seen_sq:
            seen_sq.add(rp)
            dedup_sqlite_candidates.append(p)
    sqlite_candidates = dedup_sqlite_candidates

    raw_sqlite: list[dict[str, Any]] | None = None
    if sqlite_candidates and nf is not None and callable(getattr(nf, "native_sqlite_probe", None)):
        try:
            res = nf.native_sqlite_probe(sqlite_candidates, timeout_s=5.0)
            if isinstance(res, list):
                raw_sqlite = [x for x in res if isinstance(x, dict)]
        except Exception:
            raw_sqlite = None
    if raw_sqlite is None:
        raw_sqlite = _python_sqlite_probe(sqlite_candidates, timeout_s=5.0)
    sqlite_dbs = [
        norm for x in raw_sqlite
        if (norm := _normalize_sqlite_item(x)) is not None
    ]

    # Map optimization bytes onto their nearest owning walked region
    region_paths = {r["path"] for r in walked_regions}

    def _nearest_region(file_path: str) -> str:
        cur = os.path.realpath(file_path) if os.path.exists(file_path) else file_path
        while cur and len(cur) > 1:
            if cur in region_paths:
                return cur
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        return target_root

    sqlite_by_region: dict[str, int] = defaultdict(int)
    for db in sqlite_dbs:
        if db["freelist_bytes"] > 0:
            sqlite_by_region[_nearest_region(db["path"])] += int(db["freelist_bytes"])

    vm_by_region: dict[str, int] = defaultdict(int)
    vm_total_gap = 0
    for vm in (audit.get("vm_images") or []):
        gap = max(int(vm.get("fstrim_headroom_bytes", 0)), int(vm.get("sparse_gap_bytes", 0)))
        vm_total_gap += gap
        if gap > 0 and vm.get("path"):
            vm_by_region[_nearest_region(str(vm["path"]))] += gap

    loop_by_region: dict[str, int] = defaultdict(int)
    loop_total_bytes = 0
    for lp in (audit.get("leaked_loops") or []):
        b = int(lp.get("bytes", 0))
        loop_total_bytes += b
        if b > 0 and lp.get("clean_backing"):
            loop_by_region[_nearest_region(str(lp["clean_backing"]))] += b

    # Step 4: Join across all 6 axes
    canonical_by_remote = _select_canonical_clones(git_list, policy, repo_homes)
    classified_git = [
        _classify_git_checkout(
            repo, policy, effective_home, role_spec, repo_homes, data_map, canonical_by_remote, local_only, zones
        )
        for repo in git_list
    ]
    git_by_path = {g["path"]: g for g in classified_git}

    classified_regions = [
        _classify_region(
            reg, policy, effective_home, role_spec, data_map, git_by_path,
            sqlite_by_region, vm_by_region, loop_by_region, local_only, cache_pin, zones
        )
        for reg in walked_regions
    ]

    # Ensure discovered git checkouts not individually listed in walked_regions are still visible in zone summaries
    region_path_set = {r["path"] for r in classified_regions}
    for g in classified_git:
        if g["path"] not in region_path_set and not any(g["path"].startswith(rp + os.sep) for rp in region_path_set):
            classified_regions.append({
                "path": g["path"],
                "physical_bytes": int(g.get("physical_bytes", 0)),
                "files": 0,
                "mtime": int(g.get("mtime", 0)),
                "level": g["level"],
                "provenance": g["provenance"],
                "zone": g["zone"],
                "role_fit": g["role_fit"],
                "optimization": dict(g["optimization"]),
                "privacy_wall": g["privacy_wall"],
                "recommended_action": g["recommended_action"],
                "tool_family": "git-worktree" if g["is_worktree"] else "git",
                "owner": holders.owner_of(g["path"], policy),
            })

    # Compute zone totals and apply zone-level OVER-BUDGET role_fit pass
    zone_totals: dict[str, dict[str, Any]] = {}
    for z in zones:
        z_regs = [r for r in classified_regions if r["zone"] == z]
        z_bytes = sum(int(r["physical_bytes"]) for r in z_regs)
        z_files = sum(int(r["files"]) for r in z_regs)
        budget_gib = _extract_zone_budget_gib(role_spec, z)
        budget_bytes = int(budget_gib * GIB) if budget_gib is not None else None
        over_bytes = max(0, z_bytes - budget_bytes) if budget_bytes is not None else 0
        zone_totals[z] = {
            "zone": z,
            "physical_bytes": z_bytes,
            "physical_gib": round(z_bytes / GIB, 2),
            "files": z_files,
            "region_count": len(z_regs),
            "budget_gib": budget_gib,
            "over_budget": over_bytes > 0,
            "over_budget_bytes": over_bytes,
        }

    for r in classified_regions:
        zinfo = zone_totals.get(r["zone"])
        if zinfo and zinfo["over_budget"] and r["role_fit"] == "BELONGS-HERE":
            r["role_fit"] = "OVER-BUDGET"
            if (
                r["provenance"] == "REGENERABLE"
                and r["recommended_action"] == "KEEP"
                and r["level"] == "L1"
                and not _is_pinned_cache(r["path"], cache_pin)
            ):
                r["recommended_action"] = "AUTO-PRUNE"

    # Step 5: INV-43 Closed-World Accounting
    st_vfs = os.statvfs(health_mount)
    df_total_bytes = int(walk_payload.get("df_total_bytes") or fs_health.df_total_bytes or (st_vfs.f_blocks * st_vfs.f_frsize))
    df_free_bytes = int(walk_payload.get("df_free_bytes") or fs_health.df_free_bytes or (st_vfs.f_bavail * st_vfs.f_frsize))
    df_used_bytes = int(walk_payload.get("df_used_bytes") or max(0, (st_vfs.f_blocks - st_vfs.f_bfree) * st_vfs.f_frsize))

    walked_bytes = int(walk_payload.get("total_bytes", sum(int(r["physical_bytes"]) for r in walked_regions)))
    btrfs_meta_dup_bytes = int(fs_health.meta_phys_used_bytes) if fs_engine == "btrfs" else 0
    btrfs_meta_slack_bytes = int(fs_health.meta_slack_bytes) if fs_engine == "btrfs" else 0
    deleted_open_bytes = int(audit.get("deleted_open_bytes", 0))

    system_os_bytes = int(audit.get("system_os_bytes", 0))
    apfs_other_volumes_bytes = 0
    if walk_scope == "host":
        if include_walk and system_os_bytes <= 0 and sys.platform == "linux":
            system_os_bytes = _bounded_system_os_bytes(target_root, real_home, time.monotonic() + 3.0)
        elif sys.platform == "darwin" and os.path.isdir(sight.DATA):
            try:
                _free, vols = sight.volumes()
                apfs_other_volumes_bytes = sum(sz for role_k, sz in vols.items() if role_k != "Data")
            except Exception:
                apfs_other_volumes_bytes = 0

    measured_data_bytes = walked_bytes + system_os_bytes + deleted_open_bytes + loop_total_bytes
    cow_compression_savings_bytes = 0
    if fs_engine == "btrfs" and walk_scope == "host" and fs_health.data_used_bytes > 0:
        if measured_data_bytes > fs_health.data_used_bytes:
            cow_compression_savings_bytes = measured_data_bytes - int(fs_health.data_used_bytes)
            effective_data_bytes = int(fs_health.data_used_bytes)
        else:
            effective_data_bytes = measured_data_bytes
        accounted_bytes = effective_data_bytes + btrfs_meta_dup_bytes
    else:
        accounted_bytes = measured_data_bytes + btrfs_meta_dup_bytes + apfs_other_volumes_bytes

    unexplained_signed_bytes = df_used_bytes - accounted_bytes
    unexplained_bytes = abs(unexplained_signed_bytes)
    unexplained_pct = round(unexplained_bytes * 100.0 / max(1, df_used_bytes), 2)
    inv43_ok = unexplained_pct < 5.0

    accounting = {
        "scope": walk_scope,
        "df_total_bytes": df_total_bytes,
        "df_used_bytes": df_used_bytes,
        "df_free_bytes": df_free_bytes,
        "accounted_bytes": accounted_bytes,
        "unexplained_bytes": unexplained_bytes,
        "unexplained_signed_bytes": unexplained_signed_bytes,
        "unexplained_pct": unexplained_pct,
        "inv43_ok": inv43_ok,
        "buckets": {
            "walked_regions_bytes": walked_bytes,
            "btrfs_metadata_dup_bytes": btrfs_meta_dup_bytes,
            "btrfs_metadata_slack_bytes": btrfs_meta_slack_bytes,
            "system_os_bytes": system_os_bytes,
            "apfs_other_volumes_bytes": apfs_other_volumes_bytes,
            "deleted_open_bytes": deleted_open_bytes,
            "leaked_loop_bytes": loop_total_bytes,
            "cow_compression_savings_bytes": cow_compression_savings_bytes,
        },
    }

    # Step 6: INV-44 Privacy-Safe Edge-Case Observations
    edge_cases = _build_edge_cases(
        os_name=os_name,
        fs_engine=fs_engine,
        role_spec=role_spec,
        policy=policy,
        audit=audit,
        git_repos=classified_git,
        sqlite_probes=sqlite_dbs,
        regions=classified_regions,
        zone_totals=zone_totals,
        zones=zones,
    )

    provenance_summary: dict[str, dict[str, int]] = {}
    for p in PROVENANCE_VALUES:
        matched = [r for r in classified_regions if r["provenance"] == p]
        provenance_summary[p] = {
            "count": len(matched),
            "physical_bytes": sum(int(r["physical_bytes"]) for r in matched),
        }

    atlas: dict[str, Any] = {
        "schema": "disk-os.atlas.v4",
        "generated_ts": int(time.time()),
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "os": os_name,
        "fs_engine": fs_engine,
        "role": role,
        "role_spec": role_spec,
        "local_only": local_only,
        "edge_cases_export_allowed": not local_only,
        "home": effective_home,
        "walk_root": target_root,
        "walk_source": walk_payload["source"],
        "catalogs": {
            "repo_homes_count": len(repo_homes),
            "data_map_count": int(data_map.get("count", 0)),
        },
        "fs_health": fs_health.to_dict(),
        "accounting": accounting,
        "optimization": {
            "sqlite_freelist_bytes": sum(int(d["freelist_bytes"]) for d in sqlite_dbs),
            "vm_sparse_gap_bytes": vm_total_gap,
            "leaked_loop_bytes": loop_total_bytes,
        },
        "zones": zone_totals,
        "provenance_summary": provenance_summary,
        "regions": sorted(classified_regions, key=lambda r: int(r["physical_bytes"]), reverse=True),
        "git_repos": sorted(classified_git, key=lambda r: int(r["physical_bytes"]), reverse=True),
        "sqlite_dbs": sqlite_dbs,
        "audit": audit,
        "edge_cases": edge_cases,
        "unread": walk_payload["unread"],
    }

    # Step 7: Atomic emission
    if write_files:
        state_home = os.environ.get("XDG_STATE_HOME", os.path.join(real_home, ".local", "state"))
        target_out = os.path.expanduser(out_dir) if out_dir else os.path.join(state_home, "siso-disk", "atlas")
        atlas["files"] = _write_atlas_files(atlas, target_out)

    return atlas
