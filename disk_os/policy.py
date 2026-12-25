"""Fail-closed 6-tier (L0/L1/L1.5/L2/L3/L4) storage policy evaluator."""
from __future__ import annotations

import json
import math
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

# v2.9 scratch lifecycle (INV-24): top-level scratch children never touched by name.
DEFAULT_SCRATCH_KEEP = ("estate-index", "siso-verify.*", "siso-backup-lanes.*", "*rescue*")
DEFAULT_TMP_PRESSURE_PCT = 85.0
DEFAULT_SCRATCH_IDLE_DAYS = 7.0
DEFAULT_RESCUE_MAX_MIB = 200
TMP_CLASS_NAMES = ("cache", "spool", "ephemeral_harness", "fixture")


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
    rescue_sessions: tuple[str, ...] = field(default_factory=tuple)  # INV-15: globs whose old unsaved sessions are packed
    hibernation_dirs: tuple[str, ...] = DEFAULT_HIBERNATION_DIRS
    # Sibling-lane groups whose dependency trees are deduped into shared clones (disk_os/dedupe.py, INV-16):
    # [{"name": str, "members": [glob, ...], "dirs": ["node_modules", ...]}]. L0 members are read-only sources.
    dedupe_groups: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    # Roots searched for git repos whose `.git/objects` hold abandoned tmp_pack/tmp_idx/tmp_obj garbage (INV-17).
    git_garbage_roots: tuple[str, ...] = field(default_factory=tuple)
    # L0 repos whose shared object store may still be swept of git's own temp garbage. Explicit per repo: the
    # object store of a repo with linked worktrees is written by every lane's fetch; its checkout stays L0.
    git_garbage_l0_ok: tuple[str, ...] = field(default_factory=tuple)
    # Tool-native prune commands run only below the free-space floor, e.g. ["brew", "cleanup", "--prune=30"].
    native_prunes: tuple[tuple[str, ...], ...] = field(default_factory=tuple)
    # Tool-native prune commands run only when free < floor AND urgent (is_urgent(...)).
    emergency_native_prunes: tuple[tuple[str, ...], ...] = field(default_factory=tuple)
    # Retention rules for versioned caches: [{"root": str, "keep": int (>=1), "skip_open": bool (default True)}].
    cache_keep_latest: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    # Optional path to a CI hold sentinel file (expanded when non-empty; zero hardcoded host paths).
    ci_hold_file: str = ""
    # Opt-in orphan directory age gate (days) for persistent tmp roots (/var/tmp); 0 disables, else 7..3650.
    var_tmp_orphan_days: float = 0.0
    # v2.9 (INV-25): roots whose top-level children the tmp watcher may sweep (empty = never sweep).
    tmp_roots: tuple[str, ...] = field(default_factory=tuple)
    # {"cache": [glob, ...], "spool": [glob, ...], "fixture": [prefix, ...]}; unknown entries are held.
    tmp_classes: tuple[tuple[str, tuple[str, ...]], ...] = field(default_factory=tuple)
    tmp_pressure_pct: float = DEFAULT_TMP_PRESSURE_PCT
    # Optional house for /tmp rescues; defaults to the house of the first rescue object store (INV-06).
    tmp_rescue_house: str | None = None
    # v2.9 (INV-24): scratch_roots children kept by name, idle gate and rescue pack cap.
    scratch_keep: tuple[str, ...] = DEFAULT_SCRATCH_KEEP
    scratch_idle_days: float = DEFAULT_SCRATCH_IDLE_DAYS
    # Git repos whose object stores prove a /tmp blob is already saved (`git cat-file --batch-check`).
    rescue_object_stores: tuple[str, ...] = field(default_factory=tuple)
    rescue_max_mib: int = DEFAULT_RESCUE_MAX_MIB
    # 0 disables the autopilot l2_quarantine stage (INV-26 activity, live ls-remote proof).
    l2_quarantine_idle_days: float = 0.0
    # Children of these roots holding a real `.git` dir are primary clones: L0.
    primary_repo_roots: tuple[str, ...] = field(default_factory=tuple)
    tenant: str = "default"
    # Who to ask about a folder: {"~/path": "name"}. The deepest entry wins. Names belong here, never in code.
    owners: tuple[tuple[str, str], ...] = ()
    # The most each of those folders may hold, in GiB, where its owner agreed to one.
    limits: tuple[tuple[str, float], ...] = ()
    # When a working copy whose commit is on its remote goes by itself. Empty: never.
    finished_copies: dict[str, Any] = field(default_factory=dict)
    # Whose working copies share the files they have in common: {"roots": [...], "min_kib": 16}. Empty: nobody's (INV-41).
    # `folders`: where any two large files with the same bytes are stored once, whatever they are.
    share: dict[str, Any] = field(default_factory=dict)
    # Who is told when free space falls below a line, and at every 5 GiB further down: {"below_gib": 25, "command": [...]}.
    # The text is on stdin.
    alarm: dict[str, Any] = field(default_factory=dict)
    # macOS: restart the system's file watcher once it holds this much memory. 0: never.
    file_watcher_limit_gib: float = 0.0
    # Below this much free space finished copies go after a third of their quiet hours. The floor stays what holds jobs back.
    aim_gib: float = 0.0
    # macOS: folders of installed programs whose files are stored compressed (disk_os/compress.py, INV-36).
    compress_folders: tuple[str, ...] = ()
    # Partial clones whose old, large files go once the remote is proven to hold them (disk_os/thin.py, INV-37).
    thin_clones: tuple[str, ...] = ()
    # Processors that heavy jobs share (disk_os/gate.py). Fewer than the machine has when something else always needs some.
    job_cores: float | None = None
    # Scheduled jobs that make room when the machine is full: {"lower": ["com.example.*"], "most": 3} (disk_os/usage.py, INV-42).
    processors: dict[str, Any] = field(default_factory=dict)
    # How to run a heavy job on another machine. Said to each one that starts here while the disk is nearly full.
    elsewhere: str = ""
    profile: str = ""
    role: str = ""
    catalog_paths: dict[str, str] = field(default_factory=dict)
    core_manifest: dict[str, Any] = field(default_factory=dict)
    cache_pin: tuple[str, ...] = ()
    use_catalog_defaults: bool = True
    directory_contracts: tuple[dict[str, Any], ...] = ()
    cold_tiers: dict[str, Any] = field(default_factory=dict)
    policy_source: str = "builtin-default"

    def tmp_class_patterns(self, name: str) -> tuple[str, ...]:
        for key, pats in self.tmp_classes:
            if key == name:
                return pats
        return ()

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
        groups: list[dict[str, Any]] = []
        for grp in raw.get("dedupe_groups") or []:
            if not isinstance(grp, dict):
                continue
            members = [os.path.expanduser(str(m)) for m in grp.get("members", []) if isinstance(m, str) and m.strip()]
            dirs = [str(d) for d in grp.get("dirs", ["node_modules"]) if isinstance(d, str) and d and "/" not in d]
            if members and dirs:
                groups.append({"name": str(grp.get("name", "group")), "members": members, "dirs": dirs})
        prunes: list[tuple[str, ...]] = []
        for cmd in raw.get("native_prunes") or []:
            if isinstance(cmd, list) and cmd and all(isinstance(c, str) and c for c in cmd):
                prunes.append(tuple(os.path.expanduser(c) for c in cmd))

        raw_em_prunes = raw.get("emergency_native_prunes")
        em_prunes: list[tuple[str, ...]] = []
        if raw_em_prunes is not None:
            if not isinstance(raw_em_prunes, list):
                raise ValueError("emergency_native_prunes must be a list of argv string lists")
            for cmd in raw_em_prunes:
                if not (isinstance(cmd, list) and cmd and all(isinstance(c, str) and c for c in cmd)):
                    raise ValueError("each emergency_native_prunes entry must be a non-empty list of non-empty strings")
                em_prunes.append(tuple(os.path.expanduser(c) for c in cmd))

        raw_keep = raw.get("cache_keep_latest")
        keep_latest: list[dict[str, Any]] = []
        if raw_keep is not None:
            if not isinstance(raw_keep, list):
                raise ValueError("cache_keep_latest must be a list of objects")
            for entry in raw_keep:
                if not isinstance(entry, dict):
                    raise ValueError("each cache_keep_latest entry must be an object")
                root = entry.get("root")
                keep = entry.get("keep")
                skip_open = entry.get("skip_open", True)
                if not isinstance(root, str) or not root.strip():
                    raise ValueError("cache_keep_latest entry requires a non-empty string 'root'")
                if type(keep) is not int or keep < 1:
                    raise ValueError("cache_keep_latest entry 'keep' must be an integer >= 1")
                if not isinstance(skip_open, bool):
                    raise ValueError("cache_keep_latest entry 'skip_open' must be a boolean")
                parsed_entry: dict[str, Any] = {"root": _expand(root.strip()), "keep": keep, "skip_open": skip_open}
                if "allow_git_cache" in entry:
                    allow_git_cache = entry.get("allow_git_cache")
                    if not isinstance(allow_git_cache, bool):
                        raise ValueError("cache_keep_latest entry 'allow_git_cache' must be a boolean")
                    parsed_entry["allow_git_cache"] = allow_git_cache
                keep_latest.append(parsed_entry)

        raw_ci_hold = raw.get("ci_hold_file")
        if raw_ci_hold is None or raw_ci_hold == "":
            ci_hold_file = ""
        elif isinstance(raw_ci_hold, str):
            ci_hold_file = _expand(raw_ci_hold.strip()) if raw_ci_hold.strip() else ""
        else:
            raise ValueError("ci_hold_file must be a string path")

        raw_vto = raw.get("var_tmp_orphan_days")
        if raw_vto is None:
            var_tmp_orphan_days = 0.0
        elif isinstance(raw_vto, bool) or not isinstance(raw_vto, (int, float)):
            raise ValueError("var_tmp_orphan_days must be 0 (disabled) or a number between 7.0 and 3650.0")
        else:
            vto = float(raw_vto)
            if not math.isfinite(vto) or (vto != 0.0 and not (7.0 <= vto <= 3650.0)):
                raise ValueError("var_tmp_orphan_days must be 0 (disabled) or between 7.0 and 3650.0")
            var_tmp_orphan_days = vto

        def _num(key: str, default: float, lo: float, hi: float) -> float:
            val = raw.get(key)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return default
            return float(val) if lo <= float(val) <= hi else default

        def _strs(key: str, default: tuple[str, ...]) -> tuple[str, ...]:
            vals = raw.get(key)
            if not isinstance(vals, list):
                return default
            return tuple(str(v) for v in vals if isinstance(v, str) and v.strip())

        classes: list[tuple[str, tuple[str, ...]]] = []
        raw_classes = raw.get("tmp_classes")
        if isinstance(raw_classes, dict):
            for cname in TMP_CLASS_NAMES:
                pats = raw_classes.get(cname)
                if isinstance(pats, list):
                    clean = tuple(str(p) for p in pats if isinstance(p, str) and p.strip() and "/" not in p)
                    if clean:
                        classes.append((cname, clean))
        contracts = raw.get("directory_contracts", [])
        if not isinstance(contracts, list) or not all(isinstance(c, dict) for c in contracts):
            raise ValueError("directory_contracts must be an array of objects")
        owners = raw.get("owners") or {}
        finished = raw.get("finished_copies") or {}
        if finished:
            hours = [finished.get("landed_hours"), finished.get("joined_hours", 1), finished.get("pushed_hours", 1),
                     finished.get("saved_hours", 1)]
            if not all(type(h) in (int, float) and h > 0 for h in hours):
                raise ValueError("finished_copies needs landed_hours, and hours are numbers above zero")
        share = raw.get("share") or {}
        built, folders = share.get("built", []), share.get("folders", [])
        if share and not (isinstance(share.get("roots"), list) and type(share.get("min_kib", 16)) is int and share.get("min_kib", 16) >= 4
                          and isinstance(built, list) and all(isinstance(one, str) and one and "/" not in one for one in built)
                          and isinstance(folders, list) and all(isinstance(one, str) and one.startswith(("/", "~/")) for one in folders)):
            raise ValueError("share needs roots, a list, min_kib is a whole number from 4, built is a list of folder names, folders of paths")
        alarm = raw.get("alarm") or {}
        if alarm and not (type(alarm.get("below_gib")) in (int, float) and isinstance(alarm.get("command"), list)
                          and alarm["command"] and all(isinstance(part, str) for part in alarm["command"])):
            raise ValueError("alarm needs below_gib and a command given as a list of words")
        house = raw.get("tmp_rescue_house")
        processors = raw.get("processors") or {}
        lower, most = processors.get("lower", []), processors.get("most", 1)
        if not (isinstance(lower, list) and all(isinstance(one, str) and one.strip("*?.") for one in lower) and type(most) in (int, float) and most > 0):
            raise ValueError("processors: lower is a list of job names, and most is a number of processors above zero")
        cores = raw.get("job_cores")
        if cores is not None and (type(cores) not in (int, float) or not 0 < cores <= 1024):
            raise ValueError("job_cores must be a number of processors")
        profile_val = raw.get("profile", "")
        raw_role = raw.get("role")
        if raw_role is not None and not isinstance(raw_role, str):
            raise ValueError("role must be a string")
        role_val = (
            raw_role.strip()
            if isinstance(raw_role, str) and raw_role.strip()
            else (profile_val.strip() if isinstance(profile_val, str) else "")
        )
        raw_catalog_paths = raw.get("catalog_paths")
        catalog_paths: dict[str, str] = {}
        if raw_catalog_paths is not None:
            if not isinstance(raw_catalog_paths, dict):
                raise ValueError("catalog_paths must be an object mapping names to paths")
            for k, v in raw_catalog_paths.items():
                if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
                    raise ValueError("catalog_paths entries must map non-empty strings to non-empty path strings")
                catalog_paths[k.strip()] = _expand(v.strip())
        raw_core_manifest = raw.get("core_manifest")
        core_manifest: dict[str, Any] = {}
        if raw_core_manifest is not None:
            if not isinstance(raw_core_manifest, dict):
                raise ValueError("core_manifest must be an object")
            core_manifest = dict(raw_core_manifest)
        raw_use_catalog = raw.get("use_catalog_defaults", True)
        if not isinstance(raw_use_catalog, bool):
            raise ValueError("use_catalog_defaults must be a boolean")
        return cls(
            tenant=raw.get("tenant", "default"),
            job_cores=cores,
            processors=processors,
            elsewhere=str(raw.get("elsewhere") or ""),
            profile=profile_val,
            role=role_val,
            catalog_paths=catalog_paths,
            core_manifest=core_manifest,
            cache_pin=_paths("cache_pin"),
            use_catalog_defaults=raw_use_catalog,
            directory_contracts=tuple(contracts),
            owners=tuple((_expand(path), str(one["owner"] if isinstance(one, dict) else one)) for path, one in owners.items()),
            limits=tuple((_expand(path), float(one["limit_gib"])) for path, one in owners.items()
                         if isinstance(one, dict) and "limit_gib" in one),
            finished_copies=finished,
            share=share,
            alarm=alarm,
            file_watcher_limit_gib=_num("file_watcher_limit_gib", 0.0, 0.0, 1024.0),
            aim_gib=_num("aim_gib", 0.0, 0.0, 1024.0 * 1024.0),
            compress_folders=_paths("compress_folders"),
            thin_clones=_paths("thin_clones"),
            cold_tiers=raw.get("cold_tiers", {}),
            tmp_roots=_paths("tmp_roots"),
            tmp_classes=tuple(classes),
            tmp_pressure_pct=_num("tmp_pressure_pct", DEFAULT_TMP_PRESSURE_PCT, 1.0, 100.0),
            tmp_rescue_house=_expand(house) if isinstance(house, str) and house.strip() else None,
            scratch_keep=_strs("scratch_keep", DEFAULT_SCRATCH_KEEP),
            scratch_idle_days=_num("scratch_idle_days", DEFAULT_SCRATCH_IDLE_DAYS, 1.0, 3650.0),
            rescue_object_stores=_paths("rescue_object_stores"),
            rescue_max_mib=int(_num("rescue_max_mib", DEFAULT_RESCUE_MAX_MIB, 0, 1024 * 1024)),
            l2_quarantine_idle_days=_num("l2_quarantine_idle_days", 0.0, 0.0, 3650.0),
            primary_repo_roots=_paths("primary_repo_roots"),
            dedupe_groups=tuple(groups),
            git_garbage_roots=_paths("git_garbage_roots"),
            git_garbage_l0_ok=_paths("git_garbage_l0_ok"),
            native_prunes=tuple(prunes),
            emergency_native_prunes=tuple(em_prunes),
            cache_keep_latest=tuple(keep_latest),
            ci_hold_file=ci_hold_file,
            var_tmp_orphan_days=var_tmp_orphan_days,
            scan_roots=_paths("scan_roots", (home,)),
            sacred_paths=sacred,
            cache_paths=_paths("cache_paths", (os.path.join(home, ".cache"),)),
            worktree_roots=_paths("worktree_roots"),
            scratch_roots=_paths("scratch_roots"),
            archive_roots=_paths("archive_roots"),
            sqlite_watches=_paths("sqlite_watches"),
            package_stores=_paths("package_stores"),
            ephemeral_roots=ephemeral,
            rescue_sessions=_strs("rescue_sessions", ()),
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
        # A real clone (`.git` directory, not a linked worktree file or a symlinked lane) directly under a
        # primary repo root is a person's primary checkout: everything inside it is L0.
        for prim in self.primary_repo_roots:
            if norm.startswith(prim + os.sep):
                child = os.path.join(prim, norm[len(prim) + 1 :].split(os.sep, 1)[0])
                dot_git = os.path.join(child, ".git")
                if not os.path.islink(child) and os.path.isdir(dot_git) and not os.path.islink(dot_git):
                    return ("L0", "primary-clone")

        # Pinned cache paths fail closed to L4 (never auto-pruned as disposable L1 cache).
        for pin in self.cache_pin:
            if norm == pin or norm.startswith(pin + os.sep):
                return ("L4", "cache-pin")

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
