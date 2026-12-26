"""Read-only policy feedback loop: propose config updates without writing policy.json or deleting files."""
from __future__ import annotations

from collections import defaultdict
import fnmatch
import os
import re
import time
from typing import Any

from disk_os.scanner import _bounded_tree_size

UNCOVERED_MIN_BYTES = 512 * 1024 * 1024  # 512 MiB
SCAN_BUDGET_S = 3.0
VERSIONED_MIN_CHILDREN = 5
VERSIONED_KEEP = 3
TMP_PREFIX_MIN_COUNT = 3
EXCLUDED_TMP_PREFIXES = (
    "ssh-",
    "systemd-",
    "tmux-",
    "org.chromium.",
    "claude-",
    "codex-",
    ".x11-",
    ".ice-",
    ".xim-",
    ".font-",
    "pulse",
)
_VERSIONED_NAME_RE = re.compile(
    r"^(?:"
    r"[0-9a-fA-F]{7,64}"
    r"|v?\d+\.\d+\.\d+(?:[-+._][0-9A-Za-z.-]+)?"
    r"|v?\d+\.\d+(?:[-+._][0-9A-Za-z.-]+)?"
    r"|[A-Za-z0-9._-]+[-_][0-9a-fA-F]{7,64}"
    r")$"
)
_TMP_PREFIX_RE = re.compile(r"^([A-Za-z][A-Za-z0-9._]*[-_])")
_PATH_TOKEN_RE = re.compile(r"(?:~|/[A-Za-z0-9._-]+)(?:/[A-Za-z0-9._-]+)+")
_SAFE_NATIVE_PRUNES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (".cache/uv", ("uv", "cache", "clean")),
    (".npm/_cacache", ("npm", "cache", "clean", "--force")),
    (".local/share/pnpm/store", ("pnpm", "store", "prune")),
    ("Library/pnpm/store", ("pnpm", "store", "prune")),
    (".cache/pip", ("pip", "cache", "purge")),
    (".cache/go-build", ("go", "clean", "-cache")),
    ("Library/Caches/Homebrew", ("brew", "cleanup", "--prune=30")),
)


def _is_covered(path: str, roots: set[str]) -> bool:
    real = os.path.realpath(path)
    return any(real == r or real.startswith(r + os.sep) for r in roots)


def _is_sacred(policy: Any, path: str) -> bool:
    classify = getattr(policy, "classify", None)
    if callable(classify):
        try:
            level, _ = classify(path)
            return level == "L0"
        except Exception:
            return True
    return False


def _is_excluded_tmp_name(name: str) -> bool:
    low = name.lower()
    return any(low.startswith(p) for p in EXCLUDED_TMP_PREFIXES) or "rescue" in low


def _existing_tmp_patterns(policy: Any) -> set[str]:
    pats: set[str] = set()
    for _, items in getattr(policy, "tmp_classes", ()) or ():
        for pat in items:
            pats.add(str(pat))
    return pats


def _tmp_prefix_covered(prefix: str, existing: set[str]) -> bool:
    sample = f"{prefix}sample"
    return any(
        prefix == p or p == f"{prefix}*" or fnmatch.fnmatch(sample, p) or sample.startswith(p)
        for p in existing
    )


def _scan_uncovered_dirs(
    policy: Any,
    root_home: str,
    deadline: float,
) -> tuple[list[dict[str, Any]], dict[str, Any], bool, list[str]]:
    proposals: list[dict[str, Any]] = []
    preview: dict[str, Any] = {}
    truncated = False
    warnings: list[str] = []

    covered_caches = {
        os.path.realpath(os.path.expanduser(p))
        for p in (getattr(policy, "cache_paths", ()) or ())
        if isinstance(p, str) and p.strip()
    }
    covered_tmp_roots = {
        os.path.realpath(os.path.expanduser(p))
        for p in (getattr(policy, "tmp_roots", ()) or ())
        if isinstance(p, str) and p.strip()
    }
    covered_pins: set[str] = set()
    raw_pins = getattr(policy, "cache_pin", ()) or ()
    pin_items = raw_pins.keys() if isinstance(raw_pins, dict) else raw_pins
    for item in pin_items:
        pin_path: str | None = None
        if isinstance(item, str) and item.strip():
            pin_path = item
        elif isinstance(item, dict):
            cand = item.get("path") or item.get("root")
            if isinstance(cand, str) and cand.strip():
                pin_path = cand
        elif isinstance(item, (tuple, list)) and item and isinstance(item[0], str) and item[0].strip():
            pin_path = item[0]
        if pin_path is not None:
            covered_pins.add(os.path.realpath(os.path.expanduser(pin_path)))
    covered_all = covered_caches | covered_tmp_roots | covered_pins
    existing_keep = set()
    for entry in getattr(policy, "cache_keep_latest", ()) or ():
        if isinstance(entry, dict) and isinstance(entry.get("root"), str):
            existing_keep.add(os.path.realpath(os.path.expanduser(entry["root"])))

    own_state = os.path.realpath(os.path.join(root_home, ".local", "state", "siso-disk"))
    for rel in (".cache", os.path.join(".local", "state")):
        base = os.path.join(root_home, rel)
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        try:
            names = sorted(os.listdir(base))
        except OSError as exc:
            warnings.append(f"could not list {base}: {exc}")
            continue
        for name in names:
            if time.monotonic() >= deadline:
                truncated = True
                warnings.append(f"scan budget ({SCAN_BUDGET_S:.1f}s) reached; results truncated")
                return proposals, preview, truncated, warnings
            child = os.path.join(base, name)
            if os.path.islink(child) or not os.path.isdir(child):
                continue
            real_child = os.path.realpath(child)
            if real_child == own_state or real_child.startswith(own_state + os.sep):
                continue
            if _is_sacred(policy, child):
                continue
            if _is_covered(real_child, covered_all):
                continue

            # Detect versioned build caches (direct subdirs matching hex SHA or semver-like names).
            versioned_matches: list[str] = []
            try:
                subnames = sorted(os.listdir(child))
            except OSError:
                subnames = []
            for sub in subnames:
                subp = os.path.join(child, sub)
                if not os.path.islink(subp) and os.path.isdir(subp) and _VERSIONED_NAME_RE.match(sub):
                    versioned_matches.append(sub)

            size_bytes, _, child_trunc = _bounded_tree_size(child, deadline)
            if child_trunc:
                truncated = True

            if len(versioned_matches) >= VERSIONED_MIN_CHILDREN and real_child not in existing_keep:
                rule = {"root": child, "keep": VERSIONED_KEEP, "skip_open": True}
                proposals.append({
                    "kind": "cache_keep_latest",
                    "key": "cache_keep_latest",
                    "value": rule,
                    "bytes": size_bytes,
                    "truncated": child_trunc,
                    "matched_children": len(versioned_matches),
                    "samples": versioned_matches[:5],
                    "reason": f"{len(versioned_matches)} versioned child dirs detected under {child}",
                    "review_required": True,
                })
                preview.setdefault("cache_keep_latest", []).append(rule)
                continue

            if size_bytes >= UNCOVERED_MIN_BYTES:
                proposals.append({
                    "kind": "cache_paths",
                    "key": "cache_paths",
                    "value": child,
                    "bytes": size_bytes,
                    "truncated": child_trunc,
                    "reason": f"uncovered directory >= 512 MiB ({size_bytes / (1024**3):.2f} GiB)",
                    "review_required": True,
                })
                preview.setdefault("cache_paths", []).append(child)

    return proposals, preview, truncated, warnings


def _group_held_tmp(policy: Any, tmp_report: dict[str, Any] | None) -> tuple[list[dict[str, Any]], list[str]]:
    held = (tmp_report or {}).get("held") if isinstance(tmp_report, dict) else None
    if not isinstance(held, list) or not held:
        return [], []
    existing_pats = _existing_tmp_patterns(policy)
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in held:
        if not isinstance(entry, dict):
            continue
        raw_path = str(entry.get("path") or "")
        name = os.path.basename(raw_path.rstrip("/"))
        if not name or _is_excluded_tmp_name(name):
            continue
        match = _TMP_PREFIX_RE.match(name)
        if not match:
            continue
        prefix = match.group(1)
        if _is_excluded_tmp_name(prefix) or _tmp_prefix_covered(prefix, existing_pats):
            continue
        groups[prefix].append({"name": name, "bytes": int(entry.get("bytes") or 0)})

    proposals: list[dict[str, Any]] = []
    preview_items: list[str] = []
    for prefix in sorted(groups):
        items = groups[prefix]
        if len(items) < TMP_PREFIX_MIN_COUNT:
            continue
        total_bytes = sum(i["bytes"] for i in items)
        proposals.append({
            "kind": "tmp_classes",
            "key": "tmp_classes.fixture",
            "value": prefix,
            "count": len(items),
            "bytes": total_bytes,
            "samples": sorted({i["name"] for i in items})[:5],
            "reason": f"{len(items)} held tmp entries share prefix {prefix!r}",
            "review_required": True,
        })
        preview_items.append(prefix)
    return proposals, preview_items


def _analyze_issues(
    policy: Any,
    issues: list[dict[str, Any]] | None,
    root_home: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not issues:
        return [], {}
    proposals: list[dict[str, Any]] = []
    preview: dict[str, Any] = {}

    owned = {
        os.path.realpath(os.path.expanduser(p))
        for p, _ in (getattr(policy, "owners", ()) or ())
    }
    existing_prunes = {tuple(cmd) for cmd in (getattr(policy, "native_prunes", ()) or ())}

    unowned_counts: dict[str, int] = defaultdict(int)
    saw_cache_pattern = False
    spotlight_hits = 0

    for issue in issues:
        if not isinstance(issue, dict):
            continue
        if issue.get("status") not in (None, "open", "solved"):
            continue
        weight = max(1, int(issue.get("seen_count") or 1))
        blob = " ".join(
            str(issue.get(k) or "")
            for k in ("fingerprint", "category", "title", "detail", "recommended_fix")
        ).lower()
        if "external-spotlight" in blob or ("external" in blob and "spotlight" in blob):
            spotlight_hits += weight
        if "cache" in blob or "native_prune" in blob or "native-prune" in blob or "native_prunes" in blob:
            saw_cache_pattern = True
        if issue.get("reason_code") == "unowned" or "unowned" in blob or "has no owner" in blob:
            # Folder issues preserve the full path (including spaces) in their fingerprint.
            fingerprint = str(issue.get("fingerprint") or "")
            path = issue.get("path") or (fingerprint[7:] if fingerprint.startswith("folder:") else "")
            if isinstance(path, str) and path.startswith(("/", "~/")):
                found = {path}
            else:
                raw_text = " ".join(str(issue.get(k) or "") for k in ("title", "detail"))
                found = {m.group(0) for m in _PATH_TOKEN_RE.finditer(raw_text)}
            for p in sorted(found):
                real = os.path.realpath(os.path.expanduser(p))
                if _is_covered(real, owned):
                    continue
                unowned_counts[p] += weight

    for path in sorted(unowned_counts):
        if unowned_counts[path] < 2:
            continue
        proposals.append({
            "kind": "owners",
            "key": "owners",
            "value": {path: "<owner>"},
            "count": unowned_counts[path],
            "reason": f"repeated unowned directory across issues (weight {unowned_counts[path]})",
            "review_required": True,
        })
        preview.setdefault("owners", {})[path] = "<owner>"

    if saw_cache_pattern:
        added_cmds: set[tuple[str, ...]] = set()
        for rel_dir, cmd in _SAFE_NATIVE_PRUNES:
            target = os.path.join(root_home, rel_dir)
            if os.path.isdir(target) and cmd not in existing_prunes and cmd not in added_cmds:
                added_cmds.add(cmd)
                proposals.append({
                    "kind": "emergency_native_prunes",
                    "key": "emergency_native_prunes",
                    "value": list(cmd),
                    "cache_dir": target,
                    "reason": f"cache/native_prunes issue pattern seen and {target} exists",
                    "review_required": True,
                })
                preview.setdefault("emergency_native_prunes", []).append(list(cmd))

    if spotlight_hits > 0:
        proposals.append({
            "kind": "review",
            "key": "external-spotlight",
            "value": "Review external volume Spotlight indexing exclusions for build and worktree directories",
            "count": spotlight_hits,
            "reason": f"external-spotlight pattern seen in issues (weight {spotlight_hits})",
            "review_required": True,
        })

    return proposals, preview


def propose_policy(
    policy: Any,
    issues: list[dict[str, Any]] | None = None,
    tmp_report: dict[str, Any] | None = None,
    idle_ram_findings: list[dict[str, Any]] | None = None,
    home: str | None = None,
) -> dict[str, Any]:
    """Generate read-only policy proposals from local caches, held tmp entries, issues, and RAM advisories."""
    root_home = os.path.realpath(os.path.expanduser(home or "~"))
    deadline = time.monotonic() + SCAN_BUDGET_S

    proposals: list[dict[str, Any]] = []
    patch_preview: dict[str, Any] = {}

    dir_props, dir_prev, truncated, warnings = _scan_uncovered_dirs(policy, root_home, deadline)
    proposals.extend(dir_props)
    patch_preview.update(dir_prev)

    tmp_props, tmp_prev = _group_held_tmp(policy, tmp_report)
    proposals.extend(tmp_props)
    if tmp_prev:
        patch_preview["tmp_classes"] = {"fixture": tmp_prev}

    iss_props, iss_prev = _analyze_issues(policy, issues, root_home)
    proposals.extend(iss_props)
    for k, v in iss_prev.items():
        if isinstance(v, dict):
            patch_preview.setdefault(k, {}).update(v)
        elif isinstance(v, list):
            patch_preview.setdefault(k, []).extend(v)

    for finding in idle_ram_findings or []:
        if not isinstance(finding, dict):
            continue
        proposals.append({
            "kind": "advisory",
            "key": "idle_ram",
            "action": "review-only",
            "auto_kill": False,
            "value": dict(finding),
            "reason": str(finding.get("reason") or finding.get("summary") or "idle RAM finding; manual review only"),
            "review_required": True,
        })

    # Enforce invariant: every proposal requires explicit human review.
    for prop in proposals:
        prop["review_required"] = True

    return {
        "proposals": proposals,
        "patch_preview": patch_preview,
        "truncated": truncated,
        "warnings": warnings,
        "read_only": True,
    }


def format_proposals(data: dict[str, Any]) -> str:
    """Render a crisp plain-text summary of read-only policy proposals."""
    proposals = list(data.get("proposals") or [])
    lines = [
        f"POLICY PROPOSALS ({len(proposals)} total, read-only; policy.json untouched)",
    ]
    if data.get("truncated"):
        lines.append("  [TRUNCATED] Directory scan hit its time budget; some dirs may be omitted.")
    for warn in data.get("warnings") or []:
        lines.append(f"  [WARN] {warn}")
    if not proposals:
        lines.append("  No proposals.")
        return "\n".join(lines)
    for prop in proposals:
        kind = prop.get("kind", "review")
        reason = prop.get("reason", "")
        val = prop.get("value")
        lines.append(f"  [REVIEW REQUIRED] {kind}: {val} — {reason}")
    return "\n".join(lines)
