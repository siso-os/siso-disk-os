"""Universal shipped rule catalog, 6-zone taxonomy, role manifests, and INV-44 privacy validator."""
from __future__ import annotations

import fnmatch
import math
import os as _os
import re
from typing import Any

# ---------------------------------------------------------------------------
# 1. Closed-World 6-Zone Taxonomy
# ---------------------------------------------------------------------------

ZONES: tuple[str, ...] = (
    "Z0_SACRED",
    "Z1_CANONICAL_CODE",
    "Z2_WORKTREES",
    "Z3_CACHES",
    "Z4_SCRATCH_TMP",
    "Z5_LOCAL_DURABLE",
)

_SACRED_DOT_SEGMENTS: frozenset[str] = frozenset({
    ".ssh",
    ".aws",
    ".gnupg",
    ".credentials",
    ".kube",
    ".password-store",
})

_SACRED_HOME_RELPATHS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".credentials",
    ".kube",
    ".password-store",
    ".netrc",
    "Documents",
    "Pictures",
    "Desktop",
    "personal",
    "Movies",
    "Music",
    "Library/Keychains",
)

_CANONICAL_CODE_HOME_RELPATHS: tuple[str, ...] = (
    "Projects",
    "projects",
    "src",
    "code",
    "repos",
    "workspace",
    "SISO_Workspace",
)

_SYSTEM_TMP_ROOTS: tuple[str, ...] = (
    "/tmp",
    "/private/tmp",
    "/var/tmp",
    "/private/var/tmp",
    "/dev/shm",
)

_DARWIN_TMP_RE = re.compile(r"^/(?:private/)?var/folders/[^/]+/[^/]+/T(?:/|$)")
_DARWIN_CACHE_RE = re.compile(r"^/(?:private/)?var/folders/[^/]+/[^/]+/C(?:/|$)")
_SHA_DIR_RE = re.compile(r"^(?:sha-)?[0-9a-f]{7,40}$")
_NAMED_SHA_DIR_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}-[0-9a-f]{7,40}$")


# ---------------------------------------------------------------------------
# 2. Declarative Machine Role Core Manifests
# ---------------------------------------------------------------------------

ROLE_CORE_SPECS: dict[str, dict[str, Any]] = {
    "mac-server": {
        "role": "mac-server",
        "description": "Always-on macOS server hosting lightweight services and steady local storage.",
        "target_free_gib": 50.0,
        "max_caches_gib": 8.0,
        "max_scratch_gib": 2.0,
        "max_tmp_gib": 2.0,
        "max_tmpfs_gib": None,
        "max_swap_gib": 4.0,
        "max_active_worktrees": 12,
        "allow_heavy_ci": False,
        "local_only": False,
        "telemetry_default": "enum-only",
        "allow_offload": True,
    },
    "linux-workstation": {
        "role": "linux-workstation",
        "description": "Interactive Linux developer workstation balancing responsiveness and local caches.",
        "target_free_gib": 80.0,
        "max_caches_gib": 10.0,
        "max_scratch_gib": 3.0,
        "max_tmp_gib": 2.0,
        "max_tmpfs_gib": 1.0,
        "max_swap_gib": 4.0,
        "max_active_worktrees": 15,
        "allow_heavy_ci": False,
        "local_only": False,
        "telemetry_default": "enum-only",
        "allow_offload": True,
    },
    "mac-worker": {
        "role": "mac-worker",
        "description": "High-headroom macOS build and CI worker sized for parallel worktrees and heavy runs.",
        "target_free_gib": 250.0,
        "max_caches_gib": 25.0,
        "max_scratch_gib": 15.0,
        "max_tmp_gib": 8.0,
        "max_tmpfs_gib": None,
        "max_swap_gib": 3.0,
        "max_active_worktrees": 40,
        "allow_heavy_ci": True,
        "local_only": False,
        "telemetry_default": "enum-only",
        "allow_offload": True,
    },
    "mac-client": {
        "role": "mac-client",
        "description": "Standard macOS client workstation with conservative cache and scratch budgets.",
        "target_free_gib": 40.0,
        "max_caches_gib": 8.0,
        "max_scratch_gib": 2.0,
        "max_tmp_gib": 2.0,
        "max_tmpfs_gib": None,
        "max_swap_gib": 4.0,
        "max_active_worktrees": 10,
        "allow_heavy_ci": False,
        "local_only": False,
        "telemetry_default": "enum-only",
        "allow_offload": True,
    },
    "mac-client-local-only": {
        "role": "mac-client-local-only",
        "description": "Air-gapped/local-only macOS client with telemetry and remote offload strictly disabled.",
        "target_free_gib": 40.0,
        "max_caches_gib": 8.0,
        "max_scratch_gib": 2.0,
        "max_tmp_gib": 2.0,
        "max_tmpfs_gib": None,
        "max_swap_gib": 4.0,
        "max_active_worktrees": 10,
        "allow_heavy_ci": False,
        "local_only": True,
        "telemetry_default": "off",
        "allow_offload": False,
    },
    "linux-vps": {
        "role": "linux-vps",
        "description": "Compact Linux cloud VPS authorized for CI workloads under tight disk and swap caps.",
        "target_free_gib": 20.0,
        "max_caches_gib": 6.0,
        "max_scratch_gib": 2.0,
        "max_tmp_gib": 2.0,
        "max_tmpfs_gib": 1.0,
        "max_swap_gib": 2.0,
        "max_active_worktrees": 10,
        "allow_heavy_ci": True,
        "local_only": False,
        "telemetry_default": "enum-only",
        "allow_offload": True,
    },
}

ROLE_ALIASES: dict[str, str] = {
    "mac-server": "mac-server",
    "mac_server": "mac-server",
    "mini": "mac-server",
    "mac-mini": "mac-server",
    "linux-workstation": "linux-workstation",
    "linux_workstation": "linux-workstation",
    "laptop": "linux-workstation",
    "omarchy-laptop": "linux-workstation",
    "linux": "linux-workstation",
    "workstation": "linux-workstation",
    "mac-worker": "mac-worker",
    "mac_worker": "mac-worker",
    "worker": "mac-worker",
    "build-worker": "mac-worker",
    "mac-client": "mac-client",
    "mac_client": "mac-client",
    "client": "mac-client",
    "mac-client-local-only": "mac-client-local-only",
    "mac_client_local_only": "mac-client-local-only",
    "local-only": "mac-client-local-only",
    "local_only": "mac-client-local-only",
    "client-local-only": "mac-client-local-only",
    "linux-vps": "linux-vps",
    "linux_vps": "linux-vps",
    "vps": "linux-vps",
    "server": "linux-vps",
}

_FLOAT_BUDGET_LIMITS: dict[str, tuple[float, float]] = {
    "target_free_gib": (1.0, 100_000.0),
    "max_caches_gib": (0.0, 100_000.0),
    "max_scratch_gib": (0.0, 100_000.0),
    "max_tmp_gib": (0.0, 100_000.0),
    "max_tmpfs_gib": (0.0, 10_000.0),
    "max_swap_gib": (0.0, 10_000.0),
}
_INT_BUDGET_LIMITS: dict[str, tuple[int, int]] = {
    "max_active_worktrees": (1, 10_000),
}


def resolve_role(role: str) -> str:
    """Resolve a role name or alias into its canonical key in ROLE_CORE_SPECS."""
    if not isinstance(role, str) or not role.strip():
        raise ValueError(f"unknown machine role: {role!r}")
    key = role.strip().lower()
    canonical = ROLE_ALIASES.get(key)
    if canonical is None:
        raise ValueError(f"unknown machine role: {role!r}")
    return canonical


def get_role_core_spec(role: str, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return a copy of the role core manifest, merging safe numeric overrides only.

    Security-sensitive flags (`local_only`, `allow_offload`, `telemetry_default`, `allow_heavy_ci`)
    are never weakened via numeric manifest overrides.
    """
    canonical = resolve_role(role)
    spec = dict(ROLE_CORE_SPECS[canonical])
    if not overrides or not isinstance(overrides, dict):
        return spec

    for key, (lo, hi) in _FLOAT_BUDGET_LIMITS.items():
        if key not in overrides:
            continue
        val = overrides[key]
        if key == "max_tmpfs_gib" and val is None:
            if spec["max_tmpfs_gib"] is None:
                spec[key] = None
            continue
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            continue
        fval = float(val)
        if math.isfinite(fval) and lo <= fval <= hi:
            spec[key] = fval

    for key, (lo, hi) in _INT_BUDGET_LIMITS.items():
        if key not in overrides:
            continue
        val = overrides[key]
        if type(val) is int and lo <= val <= hi:
            spec[key] = val

    return spec


# ---------------------------------------------------------------------------
# 3. INV-44 Strict Closed-Enum Privacy Validator
# ---------------------------------------------------------------------------

EDGE_CASE_PATTERN_IDS: frozenset[str] = frozenset({
    "dup-pnpm-store-versions",
    "btrfs-subvol-blindspot",
    "btrfs-leaked-loop",
    "tmpfs-ram-pressure",
    "unindexed-worktrees",
    "worktree-sprawl",
    "versioned-cache-bloat",
    "git-cache-prune-blocked",
    "tmp-entry-explosion",
    "vm-sparse-fstrim-gap",
    "sqlite-freelist-bloat",
    "duplicate-git-clone",
    "archived-repo-local",
    "unowned-home-drift",
    "browser-codesign-clone-bloat",
    "swap-pressure-spill",
    "git-pack-churn",
    "over-budget-cache",
    "over-budget-scratch",
    "wrong-machine-heavy-data",
})

EDGE_CASE_OSES: frozenset[str] = frozenset({"darwin", "linux", "unknown"})

EDGE_CASE_FSES: frozenset[str] = frozenset({"apfs", "btrfs", "ext4", "tmpfs", "other"})

EDGE_CASE_ZONES: frozenset[str] = frozenset(ZONES) | frozenset({"UNCLASSIFIED"})

EDGE_CASE_SHAPES: frozenset[str] = frozenset({
    "single-large-dir",
    "many-small-files",
    "sibling-store-versions",
    "versioned-sha-dirs",
    "duplicate-repos",
    "sparse-vm-image",
    "sqlite-freelist",
    "leaked-loop-mount",
    "tmpfs-ram-usage",
    "untracked-worktrees",
    "pack-churn",
})

EDGE_CASE_TOOL_FAMILIES: frozenset[str] = frozenset({
    "pnpm",
    "npm",
    "uv",
    "pip",
    "cargo",
    "go",
    "homebrew",
    "git",
    "worktree",
    "chrome",
    "playwright",
    "lima",
    "colima",
    "sqlite",
    "btrfs",
    "apfs",
    "tmpfs",
    "tmp",
    "cache",
    "scratch",
    "other",
})

EDGE_CASE_BYTES_BUCKETS: frozenset[str] = frozenset({
    "<100MiB",
    "100MiB-1GiB",
    "1-5GiB",
    "5-10GiB",
    "10-25GiB",
    "25-100GiB",
    "100GiB+",
})

EDGE_CASE_INODES_BUCKETS: frozenset[str] = frozenset({
    "<10k",
    "10k-100k",
    "100k-1M",
    "1M-5M",
    "5M+",
})

EDGE_CASE_RECLAIM_CLASSES: frozenset[str] = frozenset({
    "regenerable",
    "ephemeral",
    "dedupable",
    "compactable",
    "relocatable",
    "durable-report-only",
    "unknown",
})

EDGE_CASE_SUGGESTED_RULES: frozenset[str] = frozenset({
    "pnpm-single-store",
    "cache-keep-latest",
    "allow-git-cache",
    "tmp-class-pattern",
    "vm-fstrim",
    "sqlite-compact-offline",
    "cow-share-worktrees",
    "btrfs-subvol-walk",
    "unmount-leaked-loop",
    "tmpfs-cap",
    "worktree-index-fix",
    "relocate-to-worker",
    "offload-cold-archive",
    "gc-auto-disable",
    "manual-review",
})

_EDGE_CASE_STRING_ALLOWLISTS: dict[str, frozenset[str]] = {
    "pattern_id": EDGE_CASE_PATTERN_IDS,
    "os": EDGE_CASE_OSES,
    "fs": EDGE_CASE_FSES,
    "zone": EDGE_CASE_ZONES,
    "shape": EDGE_CASE_SHAPES,
    "tool_family": EDGE_CASE_TOOL_FAMILIES,
    "bytes_bucket": EDGE_CASE_BYTES_BUCKETS,
    "inodes_bucket": EDGE_CASE_INODES_BUCKETS,
    "reclaim_class": EDGE_CASE_RECLAIM_CLASSES,
    "suggested_rule": EDGE_CASE_SUGGESTED_RULES,
}

_EDGE_CASE_REQUIRED_KEYS: frozenset[str] = frozenset({"v"}) | frozenset(_EDGE_CASE_STRING_ALLOWLISTS)
_FORBIDDEN_VALUE_CHARS: frozenset[str] = frozenset({"/", "\\", "@", ".", "~", ":"})
_MAX_ENUM_VALUE_LEN = 48

_MIB = 1024 * 1024
_GIB = 1024 * 1024 * 1024


def bucket_bytes(bytes_val: int | float) -> str:
    """Bucket a raw byte count into an INV-44 closed enum range."""
    if isinstance(bytes_val, bool) or not isinstance(bytes_val, (int, float)):
        raise ValueError("bytes_val must be a non-negative number")
    val = float(bytes_val)
    if not math.isfinite(val) or val < 0:
        raise ValueError("bytes_val must be finite and >= 0")
    if val < 100 * _MIB:
        return "<100MiB"
    if val < 1 * _GIB:
        return "100MiB-1GiB"
    if val < 5 * _GIB:
        return "1-5GiB"
    if val < 10 * _GIB:
        return "5-10GiB"
    if val < 25 * _GIB:
        return "10-25GiB"
    if val < 100 * _GIB:
        return "25-100GiB"
    return "100GiB+"


def bucket_inodes(inodes_val: int | float) -> str:
    """Bucket a raw inode/entry count into an INV-44 closed enum range."""
    if isinstance(inodes_val, bool) or not isinstance(inodes_val, (int, float)):
        raise ValueError("inodes_val must be a non-negative number")
    val = float(inodes_val)
    if not math.isfinite(val) or val < 0:
        raise ValueError("inodes_val must be finite and >= 0")
    if val < 10_000:
        return "<10k"
    if val < 100_000:
        return "10k-100k"
    if val < 1_000_000:
        return "100k-1M"
    if val < 5_000_000:
        return "1M-5M"
    return "5M+"


def validate_edge_case_event(event: Any) -> tuple[bool, list[str]]:
    """INV-44 strict closed-enum validator for privacy-safe cross-fleet edge-case events.

    Rejects unknown keys, missing keys, invalid types, path/email/PII punctuation,
    whitespace, values longer than 48 chars, and any value outside its closed allowlist.
    """
    if not isinstance(event, dict):
        return (False, ["event must be a dict"])

    errors: list[str] = []

    for key in event:
        if not isinstance(key, str):
            errors.append("non-string key in event")
        elif key not in _EDGE_CASE_REQUIRED_KEYS:
            errors.append(f"unknown key: {key}")

    for req in sorted(_EDGE_CASE_REQUIRED_KEYS):
        if req not in event:
            errors.append(f"missing required key: {req}")

    if "v" in event:
        ver = event["v"]
        if type(ver) is not int or ver != 1:
            errors.append("v: must be integer 1")

    for field_name, allowlist in _EDGE_CASE_STRING_ALLOWLISTS.items():
        if field_name not in event:
            continue
        val = event[field_name]
        if type(val) is not str:
            errors.append(f"{field_name}: must be a string")
            continue
        if len(val) > _MAX_ENUM_VALUE_LEN:
            errors.append(f"{field_name}: exceeds max length {_MAX_ENUM_VALUE_LEN}")
        if any(ch in _FORBIDDEN_VALUE_CHARS for ch in val):
            errors.append(f"{field_name}: contains forbidden character")
        if any(ch.isspace() for ch in val):
            errors.append(f"{field_name}: contains whitespace")
        if not val.isascii() or any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
            errors.append(f"{field_name}: contains non-ASCII or control character")
        if val not in allowlist:
            errors.append(f"{field_name}: value not in closed allowlist")

    return (len(errors) == 0, errors)


def make_edge_case_event(
    pattern_id: str,
    os: str = "unknown",
    fs: str = "other",
    zone: str = "UNCLASSIFIED",
    shape: str = "single-large-dir",
    tool_family: str = "other",
    bytes_val: int | float = 0,
    inodes_val: int | float = 0,
    reclaim_class: str = "unknown",
    suggested_rule: str = "manual-review",
    *,
    v: int = 1,
) -> dict[str, Any]:
    """Construct and strictly validate an INV-44 closed-enum edge-case event."""
    event: dict[str, Any] = {
        "v": v,
        "pattern_id": pattern_id,
        "os": os,
        "fs": fs,
        "zone": zone,
        "shape": shape,
        "tool_family": tool_family,
        "bytes_bucket": bucket_bytes(bytes_val),
        "inodes_bucket": bucket_inodes(inodes_val),
        "reclaim_class": reclaim_class,
        "suggested_rule": suggested_rule,
    }
    ok, errors = validate_edge_case_event(event)
    if not ok:
        raise ValueError("invalid INV-44 edge-case event: " + "; ".join(errors))
    return event


# ---------------------------------------------------------------------------
# 4. Universal Shipped Tool & Cache Signatures
# ---------------------------------------------------------------------------

# Ordered fail-closed: protected Z5 durable signatures are evaluated BEFORE
# disposable cache/tmp patterns so durable state is never misclassified.
TOOL_SIGNATURES: tuple[dict[str, Any], ...] = (
    # Local durable (NEVER auto-delete!)
    {
        "id": "t3-userdata",
        "path_suffixes": (".t3/userdata", ".t3/backups"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "sqlite",
        "zone": "Z5_LOCAL_DURABLE",
        "reclaim_class": "durable-report-only",
        "suggested_rule": "manual-review",
        "protected": True,
        "notes": "t3-userdata: local user state and SQLite backups; never auto-delete.",
    },
    {
        "id": "agent-transcripts",
        "path_suffixes": (".claude/projects", ".codex/sessions", "siso-seat-hub"),
        "basename_patterns": ("siso-seat-hub",),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "other",
        "zone": "Z5_LOCAL_DURABLE",
        "reclaim_class": "durable-report-only",
        "suggested_rule": "manual-review",
        "protected": True,
        "notes": "agent-transcripts: local session history and seat hub state; never auto-delete.",
    },
    # VM disk images (durable & compactable — NEVER auto-delete!)
    {
        "id": "lima-cache",
        "path_suffixes": ("Library/Caches/lima", ".cache/lima"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "lima",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "lima: Lima base image download cache (regenerable).",
    },
    {
        "id": "lima",
        "path_suffixes": (".lima", "_data/lima"),
        "basename_patterns": (".lima",),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "lima",
        "zone": "Z5_LOCAL_DURABLE",
        "reclaim_class": "compactable",
        "suggested_rule": "vm-fstrim",
        "protected": True,
        "notes": "lima: live VM disk images; compact via fstrim, never auto-delete.",
    },
    {
        "id": "colima",
        "path_suffixes": (".colima",),
        "basename_patterns": (".colima",),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "colima",
        "zone": "Z5_LOCAL_DURABLE",
        "reclaim_class": "compactable",
        "suggested_rule": "vm-fstrim",
        "protected": True,
        "notes": "colima: live VM disk images; compact via fstrim, never auto-delete.",
    },
    # Ephemeral agent tmp (evaluated before generic .cache/)
    {
        "id": "agent-tmp",
        "path_suffixes": (".cache/agent-tmp", ".claude/tmp", "tmp-parked"),
        "basename_patterns": ("tmp-parked",),
        "path_globs": ("claude-*/tmp", "*/claude-*/tmp", "*/claude-*/tmp/*"),
        "cache_context_basenames": (),
        "tool_family": "tmp",
        "zone": "Z4_SCRATCH_TMP",
        "reclaim_class": "ephemeral",
        "suggested_rule": "tmp-class-pattern",
        "protected": False,
        "notes": "agent-tmp: ephemeral agent scratch and parked temporary workspaces.",
    },
    # Package stores & caches
    {
        "id": "pnpm",
        "path_suffixes": ("Library/pnpm/store", ".local/share/pnpm/store", ".pnpm-store"),
        "basename_patterns": (".pnpm-store",),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "pnpm",
        "zone": "Z3_CACHES",
        "reclaim_class": "dedupable",
        "suggested_rule": "pnpm-single-store",
        "protected": False,
        "notes": "pnpm: content-addressable package store (consolidate to a single store version).",
    },
    {
        "id": "npm",
        "path_suffixes": (".npm/_cacache", ".npm/_npx"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "npm",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "npm: npm download and npx cache (regenerable).",
    },
    {
        "id": "uv",
        "path_suffixes": (".cache/uv", "Library/Caches/uv"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "uv",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "uv: Python wheel and archive cache (regenerable via uv cache prune).",
    },
    {
        "id": "pip",
        "path_suffixes": (".cache/pip", "Library/Caches/pip"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "pip",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "pip: Python pip download cache (regenerable).",
    },
    {
        "id": "cargo",
        "path_suffixes": (".cargo/registry", ".cargo/git"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "cargo",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "cargo: Rust crate registry and git checkout cache (regenerable).",
    },
    {
        "id": "go",
        "path_suffixes": (".cache/go-build", "Library/Caches/go-build"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "go",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "go: Go compiler build cache (regenerable via go clean -cache).",
    },
    {
        "id": "homebrew",
        "path_suffixes": ("Library/Caches/Homebrew", ".cache/Homebrew"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "homebrew",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "homebrew: Homebrew bottle and download cache (regenerable via brew cleanup).",
    },
    {
        "id": "bun",
        "path_suffixes": (".bun/install/cache",),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "bun: Bun package install cache (regenerable).",
    },
    # Browser & test caches
    {
        "id": "chrome-code-sign-clone",
        "path_suffixes": ("com.google.Chrome.code_sign_clone",),
        "basename_patterns": ("com.google.Chrome.code_sign_clone",),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "chrome",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "chrome-code-sign-clone: macOS headless Chrome app bundle clone cache (regenerable).",
    },
    {
        "id": "playwright",
        "path_suffixes": (
            ".cache/ms-playwright",
            "Library/Caches/ms-playwright",
            ".cache/playwright",
            "Library/Caches/playwright",
        ),
        "basename_patterns": ("ms-playwright",),
        "path_globs": (),
        "cache_context_basenames": ("playwright",),
        "tool_family": "playwright",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "playwright: Playwright browser binary cache (regenerable).",
    },
    {
        "id": "puppeteer",
        "path_suffixes": (".cache/puppeteer", "Library/Caches/puppeteer"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": ("puppeteer",),
        "tool_family": "chrome",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "puppeteer: Puppeteer browser binary cache (regenerable).",
    },
    {
        "id": "camoufox",
        "path_suffixes": (".cache/camoufox", "Library/Caches/camoufox"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": ("camoufox",),
        "tool_family": "playwright",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "camoufox: Camoufox browser binary cache (regenerable).",
    },
    {
        "id": "chromium-headless",
        "path_suffixes": (),
        "basename_patterns": ("chromium_headless_shell*", "chromium-headless*", "headless_shell*"),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "chrome",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "chromium-headless: headless Chromium binary cache (regenerable).",
    },
    # Build & tool caches
    {
        "id": "node-compile-cache",
        "path_suffixes": (".cache/node-compile-cache", "Library/Caches/node-compile-cache"),
        "basename_patterns": ("node-compile-cache", "node-compile-cache-*"),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "tmp-class-pattern",
        "protected": False,
        "notes": "node-compile-cache: Node.js V8 bytecode compile cache (regenerable).",
    },
    {
        "id": "v8-compile-cache",
        "path_suffixes": (),
        "basename_patterns": ("v8-compile-cache", "v8-compile-cache-*"),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "tmp-class-pattern",
        "protected": False,
        "notes": "v8-compile-cache: V8 bytecode compile cache (regenerable).",
    },
    {
        "id": "typescript",
        "path_suffixes": (".cache/typescript", "Library/Caches/typescript"),
        "basename_patterns": ("typescript-cache",),
        "path_globs": (),
        "cache_context_basenames": ("typescript",),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "typescript: TypeScript automatic type acquisition and build cache (regenerable).",
    },
    {
        "id": "turbo",
        "path_suffixes": (".cache/turbo", "Library/Caches/turbo"),
        "basename_patterns": (".turbo",),
        "path_globs": (),
        "cache_context_basenames": ("turbo",),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "turbo: Turborepo local build cache (regenerable).",
    },
    {
        "id": "next",
        "path_suffixes": (".next/cache",),
        "basename_patterns": (".next",),
        "path_globs": (),
        "cache_context_basenames": ("next",),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "next: Next.js build output and incremental cache (regenerable).",
    },
    {
        "id": "vite",
        "path_suffixes": ("node_modules/.vite", ".cache/vite", "Library/Caches/vite"),
        "basename_patterns": (".vite",),
        "path_globs": (),
        "cache_context_basenames": ("vite",),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "vite: Vite pre-bundled dependency cache (regenerable).",
    },
    {
        "id": "mise",
        "path_suffixes": (".cache/mise", "Library/Caches/mise"),
        "basename_patterns": (),
        "path_globs": (),
        "cache_context_basenames": ("mise",),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "mise: mise tool download cache (regenerable).",
    },
    {
        "id": "codegraph",
        "path_suffixes": (".cache/codegraph", "Library/Caches/codegraph"),
        "basename_patterns": (".codegraph", "codegraph-cache"),
        "path_globs": (),
        "cache_context_basenames": ("codegraph",),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "codegraph: regenerable code-index cache.",
    },
    {
        "id": "versioned-release-cache",
        "path_suffixes": (".local/share/siso-disk-releases", ".cache/siso-disk-releases"),
        "basename_patterns": ("siso-disk-releases",),
        "path_globs": (),
        "cache_context_basenames": (),
        "tool_family": "cache",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "cache-keep-latest",
        "protected": False,
        "notes": "versioned-release-cache: versioned release bundle cache (prune with cache_keep_latest).",
    },
    {
        "id": "siso-disk-zones",
        "path_suffixes": (".local/state/siso-disk/zones",),
        "basename_patterns": (),
        "path_globs": ("*/.local/state/siso-disk/zones", "*/.local/state/siso-disk/zones/*"),
        "cache_context_basenames": (),
        "tool_family": "cache",
        "zone": "Z4_SCRATCH_TMP",
        "reclaim_class": "regenerable",
        "suggested_rule": "zone-reap",
        "protected": False,
        "notes": "siso-disk-zones: Disk OS managed agent session temp and shared caches (reaped automatically by zones.reap_zones).",
    },
    {
        "id": "versioned-git-cache",
        "path_suffixes": (".cache/git-cache", "Library/Caches/git-cache"),
        "basename_patterns": ("versioned-git-cache",),
        "path_globs": (),
        "cache_context_basenames": ("git-cache",),
        "tool_family": "git",
        "zone": "Z3_CACHES",
        "reclaim_class": "regenerable",
        "suggested_rule": "allow-git-cache",
        "protected": False,
        "notes": "versioned-git-cache: SHA-versioned cache directory (retain newest with allow_git_cache).",
    },
)

_NON_CODE_CACHE_PARENT_SEGMENTS: frozenset[str] = frozenset({
    ".cache",
    "Caches",
    "cache",
    "tmp",
    "node_modules",
})

_CODE_PARENT_SEGMENTS: frozenset[str] = frozenset({
    "Projects",
    "projects",
    "src",
    "code",
    "repos",
    "workspace",
    "SISO_Workspace",
})


def _to_posix(path: str) -> str:
    cleaned = _os.path.normpath(path).replace("\\", "/")
    if cleaned != "/" and cleaned.endswith("/"):
        cleaned = cleaned.rstrip("/")
    return cleaned


def _has_suffix_segment(norm_path: str, suffix: str) -> bool:
    suf = suffix.strip("/")
    if not suf:
        return False
    return (
        norm_path == suf
        or norm_path.endswith("/" + suf)
        or ("/" + suf + "/") in norm_path
        or norm_path.startswith(suf + "/")
    )


def _is_cache_context(norm_path: str) -> bool:
    parts = [p for p in norm_path.split("/") if p]
    if len(parts) <= 1:
        return True
    parent_parts = parts[:-1]
    for seg in reversed(parent_parts):
        if seg in _NON_CODE_CACHE_PARENT_SEGMENTS:
            return True
        if seg in _CODE_PARENT_SEGMENTS:
            return False
    if _DARWIN_CACHE_RE.match(norm_path) or _DARWIN_TMP_RE.match(norm_path):
        return True
    return True


def _is_sha_cache_segment(segment: str) -> bool:
    if _SHA_DIR_RE.fullmatch(segment):
        hex_part = segment[4:] if segment.startswith("sha-") else segment
        return len(hex_part) >= 32 or any(ch.isdigit() for ch in hex_part)
    if _NAMED_SHA_DIR_RE.fullmatch(segment):
        tail = segment.rsplit("-", 1)[-1]
        return len(tail) >= 32 or any(ch.isdigit() for ch in tail)
    return False


def _signature_result(sig: dict[str, Any]) -> dict[str, Any]:
    return {
        "tool_family": sig["tool_family"],
        "zone": sig["zone"],
        "reclaim_class": sig["reclaim_class"],
        "suggested_rule": sig["suggested_rule"],
        "protected": bool(sig["protected"]),
        "notes": sig["notes"],
    }


def classify_tool_signature(path: str, name: str | None = None) -> dict[str, Any] | None:
    """Match a directory path or basename against TOOL_SIGNATURES.

    Returns a dict with keys:
      tool_family, zone, reclaim_class, suggested_rule, protected, notes
    or None if no shipped signature matches.
    """
    if not isinstance(path, str) or not path.strip():
        if not name or not isinstance(name, str) or not name.strip():
            return None
        norm = _to_posix(name.strip())
    else:
        norm = _to_posix(path.strip())

    base = name.strip() if isinstance(name, str) and name.strip() else _os.path.basename(norm)
    parts = [p for p in norm.split("/") if p]
    in_cache_ctx = _is_cache_context(norm)

    for sig in TOOL_SIGNATURES:
        if any(_has_suffix_segment(norm, suf) for suf in sig["path_suffixes"]):
            return _signature_result(sig)
        if any(fnmatch.fnmatchcase(norm, pat) or fnmatch.fnmatchcase(norm.lstrip("/"), pat) for pat in sig["path_globs"]):
            return _signature_result(sig)
        for pat in sig["basename_patterns"]:
            if (base and fnmatch.fnmatchcase(base, pat)) or any(fnmatch.fnmatchcase(seg, pat) for seg in parts):
                return _signature_result(sig)
        if in_cache_ctx:
            for pat in sig["cache_context_basenames"]:
                if (base and fnmatch.fnmatchcase(base, pat)) or any(fnmatch.fnmatchcase(seg, pat) for seg in parts):
                    return _signature_result(sig)

    # Generic SHA-named versioned cache dirs inside an explicit cache root.
    if any(seg in (".cache", "Caches", "cache") for seg in parts[:-1]):
        if base and _is_sha_cache_segment(base):
            for sig in TOOL_SIGNATURES:
                if sig["id"] == "versioned-git-cache":
                    return _signature_result(sig)

    return None


# ---------------------------------------------------------------------------
# 5. Universal Default tmp_classes
# ---------------------------------------------------------------------------

def default_tmp_classes(uid: int) -> dict[str, list[str]]:
    """Return the universal safe default tmp_classes map for a POSIX user ID."""
    if type(uid) is not int or uid < 0:
        raise ValueError("uid must be a non-negative integer")
    return {
        "cache": [
            "node-compile-cache",
            f"tsx-{uid}",
            "jiti",
            "v8-compile-cache-*",
            "biome-*",
            "vitest-cache-*",
        ],
        "spool": [
            "*.log",
            "quiet-pass-*.log",
            "sh-thd-*",
            "*-web-spool",
            "*-spool",
        ],
        "ephemeral_harness": [
            "playwright_chromiumdev_profile-",
            "puppeteer_dev_chrome_profile-",
        ],
        "fixture": [
            "tmp.",
            "audit-",
            "vitest-",
            "playwright-",
            "bwrap-",
            "ci-run-",
            "box-run.",
            "kit-prove-",
            "ae-draft-",
            "ae-lib-",
            "ae-prep-",
        ],
    }


# ---------------------------------------------------------------------------
# 6. Deterministic 6-Zone Path Classifier
# ---------------------------------------------------------------------------

def _expand_with_home(path: str, norm_home: str) -> str:
    raw = path.strip()
    if raw == "~":
        return norm_home
    if raw.startswith("~/"):
        return _to_posix(_os.path.join(norm_home, raw[2:]))
    return _to_posix(_os.path.expanduser(raw))


def _under(candidate: str, root: str) -> bool:
    r = root.rstrip("/")
    if not r:
        return candidate.startswith("/")
    return candidate == r or candidate.startswith(r + "/")


def _path_variants(path: str, norm_home: str) -> tuple[str, ...]:
    expanded = _expand_with_home(path, norm_home)
    out = [expanded]
    if _os.path.exists(expanded):
        try:
            real = _to_posix(_os.path.realpath(expanded))
            if real not in out:
                out.append(real)
        except OSError:
            pass
    return tuple(out)


def _any_under(candidates: tuple[str, ...], roots: Any, norm_home: str) -> str | None:
    best: str | None = None
    for root in roots or ():
        if not isinstance(root, str) or not root.strip():
            continue
        for rvar in _path_variants(root, norm_home):
            for cvar in candidates:
                if _under(cvar, rvar):
                    if best is None or len(rvar) > len(best):
                        best = rvar
    return best


def _matches_ephemeral(candidates: tuple[str, ...], patterns: Any, norm_home: str) -> str | None:
    best: str | None = None
    for pat in patterns or ():
        if not isinstance(pat, str) or not pat.strip():
            continue
        exp = _expand_with_home(pat, norm_home)
        base_root = exp.rstrip("*").rstrip("/")
        for cvar in candidates:
            matched = fnmatch.fnmatchcase(cvar, exp) or (
                bool(base_root) and "*" not in base_root and _under(cvar, base_root)
            )
            if matched and (best is None or len(base_root) > len(best)):
                best = base_root or exp
    return best


def _rel_to_home(candidates: tuple[str, ...], home_variants: tuple[str, ...]) -> str | None:
    for hvar in home_variants:
        prefix = hvar.rstrip("/") + "/"
        for cvar in candidates:
            if cvar == hvar.rstrip("/"):
                return ""
            if cvar.startswith(prefix):
                return cvar[len(prefix):]
    return None


def classify_zone(path: str, home: str, policy: Any | None = None) -> str:
    """Deterministically map a path into one of ZONES (Z0_SACRED..Z5_LOCAL_DURABLE).

    Precedence is fail-closed:
      1. Z0_SACRED (policy sacred_paths, sacred dot segments, standard sacred home paths)
      2. Z5_LOCAL_DURABLE pins/durable policy roots (cache_pin, sqlite_watches, archive_roots)
      3. Protected durable tool signatures (t3-userdata, agent-transcripts, VM disk images)
      4. Deepest matching policy root (worktree_roots, scratch/tmp/ephemeral, cache/stores, primary_repo_roots)
         with nested worktree/scratch/agent-tmp overrides respected
      5. Non-protected tool signatures (Z3_CACHES / Z4_SCRATCH_TMP)
      6. Universal structural defaults, failing closed to Z5_LOCAL_DURABLE
    """
    norm_home = _to_posix(_os.path.expanduser(home))
    home_variants = _path_variants(norm_home, norm_home)
    candidates = _path_variants(path, norm_home)
    norm = candidates[0]
    parts = [p for p in norm.split("/") if p]
    rel = _rel_to_home(candidates, home_variants)

    # 1. Z0_SACRED always wins.
    if policy is not None and _any_under(candidates, getattr(policy, "sacred_paths", ()), norm_home):
        return "Z0_SACRED"
    if any(seg in _SACRED_DOT_SEGMENTS for seg in parts):
        return "Z0_SACRED"
    if rel is not None:
        for sacred_rel in _SACRED_HOME_RELPATHS:
            if rel == sacred_rel or rel.startswith(sacred_rel + "/"):
                return "Z0_SACRED"

    # 2. Explicit local-durable pins & watches override Z3 cache rules.
    if policy is not None:
        for attr in ("cache_pin", "sqlite_watches", "archive_roots"):
            if _any_under(candidates, getattr(policy, attr, ()), norm_home):
                return "Z5_LOCAL_DURABLE"

    # 3. Protected durable tool signatures (never auto-pruned even inside workspaces).
    sig = classify_tool_signature(norm)
    if sig is not None and sig["protected"]:
        return str(sig["zone"])

    # 4. Explicit policy roots — deepest prefix wins (tie-broken safely).
    if policy is not None:
        keep_roots = tuple(
            entry["root"]
            for entry in (getattr(policy, "cache_keep_latest", ()) or ())
            if isinstance(entry, dict) and isinstance(entry.get("root"), str)
        )
        policy_hits: list[tuple[int, int, str]] = []
        zone_sources: tuple[tuple[str, int, str | None], ...] = (
            ("Z2_WORKTREES", 50, _any_under(candidates, getattr(policy, "worktree_roots", ()), norm_home)),
            ("Z4_SCRATCH_TMP", 40, _any_under(candidates, getattr(policy, "scratch_roots", ()), norm_home)),
            ("Z4_SCRATCH_TMP", 40, _any_under(candidates, getattr(policy, "tmp_roots", ()), norm_home)),
            ("Z4_SCRATCH_TMP", 40, _matches_ephemeral(candidates, getattr(policy, "ephemeral_roots", ()), norm_home)),
            ("Z3_CACHES", 30, _any_under(candidates, getattr(policy, "cache_paths", ()), norm_home)),
            ("Z3_CACHES", 30, _any_under(candidates, getattr(policy, "package_stores", ()), norm_home)),
            ("Z3_CACHES", 30, _any_under(candidates, keep_roots, norm_home)),
            ("Z1_CANONICAL_CODE", 20, _any_under(candidates, getattr(policy, "primary_repo_roots", ()), norm_home)),
        )
        for zone_name, priority, matched_root in zone_sources:
            if matched_root is not None:
                policy_hits.append((len(matched_root), priority, zone_name))
        if policy_hits:
            policy_hits.sort(reverse=True)
            chosen_zone = policy_hits[0][2]
            # Respect more specific nested subzones inside coarse policy roots.
            if chosen_zone == "Z3_CACHES" and sig is not None and sig["zone"] == "Z4_SCRATCH_TMP":
                return "Z4_SCRATCH_TMP"
            if chosen_zone == "Z1_CANONICAL_CODE":
                if any(seg in ("worktrees", ".worktrees") for seg in parts):
                    return "Z2_WORKTREES"
                if "/_data/scratch" in norm or norm.endswith("/_data/scratch"):
                    return "Z4_SCRATCH_TMP"
            return chosen_zone

    # 5. Non-protected tool signatures (Z3_CACHES / Z4_SCRATCH_TMP).
    if sig is not None and sig["zone"] in ZONES:
        return str(sig["zone"])

    # 6. Universal structural defaults.
    # Only apply system /tmp and macOS /var/folders rules to paths outside `home`
    # (so tests or sandboxes whose home lives under /tmp still classify home subpaths accurately).
    if rel is None:
        if any(_under(cvar, root) for cvar in candidates for root in _SYSTEM_TMP_ROOTS):
            return "Z4_SCRATCH_TMP"
        if any(_DARWIN_TMP_RE.match(cvar) for cvar in candidates):
            return "Z4_SCRATCH_TMP"
    if "/_data/scratch" in norm or norm.endswith("/_data/scratch"):
        return "Z4_SCRATCH_TMP"
    if rel is not None and (
        rel in ("tmp", "scratch", "tmp-parked")
        or rel.startswith(("tmp/", "scratch/", "tmp-parked/"))
    ):
        return "Z4_SCRATCH_TMP"

    if any(seg in ("worktrees", ".worktrees") for seg in parts):
        return "Z2_WORKTREES"

    if rel is None and any(_DARWIN_CACHE_RE.match(cvar) for cvar in candidates):
        return "Z3_CACHES"
    if rel is not None and (
        rel in (".cache", "Library/Caches")
        or rel.startswith((".cache/", "Library/Caches/"))
    ):
        return "Z3_CACHES"

    if rel is not None:
        for code_rel in _CANONICAL_CODE_HOME_RELPATHS:
            if rel == code_rel or rel.startswith(code_rel + "/"):
                return "Z1_CANONICAL_CODE"

    # Live filesystem git marker check (when path exists on disk).
    dot_git = _os.path.join(norm, ".git")
    if _os.path.isfile(dot_git) and not _os.path.islink(dot_git):
        return "Z2_WORKTREES"
    if _os.path.isdir(dot_git) and not _os.path.islink(dot_git):
        return "Z1_CANONICAL_CODE"

    # Fail closed to local durable state (never auto-deleted).
    return "Z5_LOCAL_DURABLE"
