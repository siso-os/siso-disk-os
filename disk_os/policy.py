"""Fail-closed 6-tier (L0/L1/L1.5/L2/L3/L4) storage policy evaluator."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any

LEVEL_ORDER = ("L0", "L4", "L3", "L2", "L1.5", "L1")

DEFAULT_SACRED_BASENAMES = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".credentials",
    "Documents",
    "Pictures",
    "Desktop",
    "personal",
)

DEFAULT_HIBERNATION_DIRS = (
    "node_modules",
    ".next",
    "dist",
    ".turbo",
    "target",
    "__pycache__",
)


def _expand(path: str) -> str:
    expanded = os.path.normpath(os.path.expanduser(path))
    if os.path.exists(expanded):
        try:
            return os.path.realpath(expanded)
        except OSError:
            pass
    return expanded


@dataclass(frozen=True)
class Policy:
    scan_roots: tuple[str, ...] = field(default_factory=tuple)
    sacred_paths: tuple[str, ...] = field(default_factory=tuple)
    cache_paths: tuple[str, ...] = field(default_factory=tuple)
    worktree_roots: tuple[str, ...] = field(default_factory=tuple)
    scratch_roots: tuple[str, ...] = field(default_factory=tuple)
    archive_roots: tuple[str, ...] = field(default_factory=tuple)
    sqlite_watches: tuple[str, ...] = field(default_factory=tuple)
    package_stores: tuple[str, ...] = field(default_factory=tuple)
    # Globs matching dirs whose children are single agent sessions (see disk_os/ephemeral.py).
    ephemeral_roots: tuple[str, ...] = field(default_factory=tuple)
    hibernation_dirs: tuple[str, ...] = DEFAULT_HIBERNATION_DIRS
    policy_source: str = "builtin-default"

    @classmethod
    def load(cls, explicit_path: str | None = None) -> Policy:
        home = os.path.expanduser("~")
        candidates = [
            explicit_path,
            os.environ.get("SISO_DISK_POLICY"),
            os.path.join(
                os.environ.get("XDG_CONFIG_HOME", os.path.join(home, ".config")),
                "siso-disk",
                "policy.json",
            ),
        ]
        chosen: str | None = None
        for cand in candidates:
            if cand and os.path.isfile(os.path.expanduser(cand)):
                chosen = os.path.expanduser(cand)
                break

        default_sacred = tuple(os.path.join(home, name) for name in DEFAULT_SACRED_BASENAMES)
        if not chosen:
            return cls(
                scan_roots=(home,),
                sacred_paths=default_sacred,
                cache_paths=(),
                policy_source="builtin-default",
            )

        with open(chosen, "r", encoding="utf-8") as handle:
            raw: dict[str, Any] = json.load(handle)

        def _paths(key: str, fallback: tuple[str, ...] = ()) -> tuple[str, ...]:
            vals = raw.get(key)
            if not isinstance(vals, list):
                return fallback
            return tuple(_expand(str(p)) for p in vals if isinstance(p, str) and p.strip())

        eph = raw.get("ephemeral_roots")
        ephemeral = (
            tuple(os.path.expanduser(str(g)) for g in eph if isinstance(g, str) and g.strip())
            if isinstance(eph, list)
            else ()
        )
        sacred = tuple(dict.fromkeys(default_sacred + _paths("sacred_paths")))
        hib = raw.get("hibernation_dirs")
        hib_dirs = (
            tuple(str(x) for x in hib if isinstance(x, str) and x)
            if isinstance(hib, list) and hib
            else DEFAULT_HIBERNATION_DIRS
        )
        return cls(
            scan_roots=_paths("scan_roots", (home,)),
            sacred_paths=sacred,
            cache_paths=_paths("cache_paths", (os.path.join(home, ".cache"),)),
            worktree_roots=_paths("worktree_roots"),
            scratch_roots=_paths("scratch_roots"),
            archive_roots=_paths("archive_roots"),
            sqlite_watches=_paths("sqlite_watches"),
            package_stores=_paths("package_stores"),
            ephemeral_roots=ephemeral,
            hibernation_dirs=hib_dirs,
            policy_source=chosen,
        )

    def classify(self, path: str) -> tuple[str, str]:
        """Classify any path with L0-wins precedence and L4 fail-closed default."""
        norm = _expand(path)
        parts = set(norm.split(os.sep))

        # L0 always overrides every other rule.
        for sacred in self.sacred_paths:
            if norm == sacred or norm.startswith(sacred + os.sep):
                return ("L0", f"sacred-root:{sacred}")
        for name in DEFAULT_SACRED_BASENAMES:
            if name in parts and name.startswith("."):
                return ("L0", f"sacred-segment:{name}")

        # Check declared disposable caches (L1).
        for cache in self.cache_paths:
            if norm == cache or norm.startswith(cache + os.sep):
                return ("L1", "declared-cache")

        # Worktree roots default to L2 candidate (subject to live git/proc proof).
        for wt_root in self.worktree_roots:
            if norm == wt_root or norm.startswith(wt_root + os.sep):
                return ("L2", "worktree-root")

        # Archive roots route to L3 Vault offload.
        for arc in self.archive_roots:
            if norm == arc or norm.startswith(arc + os.sep):
                return ("L3", "cold-archive")

        # Legacy/untagged scratch fails closed to L4 until explicitly adopted/offloaded.
        for scr in self.scratch_roots:
            if norm == scr or norm.startswith(scr + os.sep):
                return ("L4", "untagged-scratch")

        # Unclassified paths fail closed to L4 (never auto-deleted).
        return ("L4", "unclassified-default")
