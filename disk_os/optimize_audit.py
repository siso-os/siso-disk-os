"""Read-only audit: git repos that can churn packs because background `git gc --auto` is still enabled.

Root cause of multi-GiB/hour disk leaks on CI hosts: bare CI mirrors (`*.git`) and large partial-clone repos
(many packs) that do not set `gc.auto=0` / `maintenance.auto=false` let every fetch spawn a background
`git gc --auto` -> `git repack`. When the runner kills that process mid-flight it leaves `tmp_pack_*` files and
duplicate packs behind. This check only reads: directory listings, file sizes and `git config --get`.
It never writes config, never repacks and never deletes. The fix it recommends is a one-line config change.
"""
from __future__ import annotations

import os
import shlex
import subprocess
import time
from typing import Any

from disk_os.policy import Policy
from disk_os.reapers import discover_git_dirs, git_temp_name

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


def git_pack_churn_findings(policy: Policy, pack_threshold: int = PACK_COUNT_THRESHOLD) -> list[dict[str, Any]]:
    """Findings for repos with pack_count > threshold or tmp_pack_* present AND background gc/maintenance enabled."""
    deadline = time.monotonic() + BUDGET_S
    flagged: list[dict[str, Any]] = []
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
    flagged.sort(key=lambda f: (-f["estimated_reclaim_bytes"], f["fingerprint"]))
    return flagged[:MAX_FINDINGS]
