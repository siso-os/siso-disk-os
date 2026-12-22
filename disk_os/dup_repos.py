"""Lists what makes a machine's code folders confusing. It never removes a working copy: `disk_os.finished` does that.

- Two separate clones of the same remote.
- A linked copy made directly in a `primary_repo_roots` folder, where whole clones belong.
- An empty folder under `worktree_roots`. `--apply` removes those, and nothing else.
"""
from __future__ import annotations

import os
import re
import subprocess
from typing import Any

from disk_os.policy import Policy

_GIT_TIMEOUT_S = 15.0
_REMOTE_SUFFIX_RE = re.compile(r"\.git/?$")


def normalize_remote_url(url: str) -> str:
    """Normalize ssh/https GitHub or Git URLs into a canonical host/org/repo identity."""
    u = url.strip()
    if not u:
        return ""
    m = re.match(r"^(?:ssh://)?git@([^:/]+)[:/](.+)$", u)
    if m:
        host, path = m.group(1).lower(), m.group(2).strip("/")
        return f"{host}/{_REMOTE_SUFFIX_RE.sub('', path)}".lower()
    m = re.match(r"^https?://(?:[^@]+@)?([^/]+)/(.+)$", u)
    if m:
        host, path = m.group(1).lower(), m.group(2).strip("/")
        return f"{host}/{_REMOTE_SUFFIX_RE.sub('', path)}".lower()
    return _REMOTE_SUFFIX_RE.sub("", u).lower()


def _git(repo: str, *args: str) -> tuple[int, str]:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    try:
        r = subprocess.run(
            ["git", "-C", repo, *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=_GIT_TIMEOUT_S,
            check=False,
        )
        return r.returncode, r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def _folders(root: str) -> list[str]:
    try:
        return sorted(e.path for e in os.scandir(root) if not e.name.startswith(".") and e.is_dir(follow_symlinks=False))
    except OSError:
        return []


def audit_duplicate_repos(policy: Policy, *, apply: bool = False) -> dict[str, Any]:
    by_remote: dict[str, dict[str, dict[str, Any]]] = {}
    misplaced: list[str] = []
    empty: list[str] = []

    def clone(path: str) -> bool:
        real = os.path.realpath(path)
        if not os.path.isdir(os.path.join(real, ".git")):
            return False
        rc, url = _git(real, "remote", "get-url", "origin")
        remote = normalize_remote_url(url) if rc == 0 else ""
        if remote and real not in by_remote.setdefault(remote, {}):
            by_remote[remote][real] = {"path": path, "real_path": real, "branch": _git(real, "rev-parse", "--abbrev-ref", "HEAD")[1]}
        return True

    for root in map(os.path.realpath, map(os.path.expanduser, policy.primary_repo_roots)):
        links = [e.path for e in os.scandir(root) if e.is_symlink() and e.is_dir()] if os.path.isdir(root) else []
        for path in sorted(links + _folders(root)):
            if not clone(path) and path not in links and os.path.isfile(os.path.join(path, ".git")):
                misplaced.append(path)

    kept = [os.path.realpath(os.path.expanduser(path)) for path in policy.sacred_paths]
    for root in map(os.path.realpath, map(os.path.expanduser, policy.worktree_roots)):
        for path in _folders(root):  # either a copy, or a folder of copies of one repository
            if clone(path) or os.path.isfile(os.path.join(path, ".git")):
                continue
            for inner in _folders(path):
                clone(inner)
            if not os.listdir(path) and not any(path == k or path.startswith(k + os.sep) for k in kept):
                empty.append(path)

    removed, errors = [], []
    for path in empty if apply else ():
        try:
            os.rmdir(path)
            removed.append(path)
        except OSError as exc:
            errors.append({"path": path, "error": str(exc)[:160]})
    return {
        "mode": "apply" if apply else "check",
        "duplicate_clones": [
            {
                "remote": remote,
                "count": len(clones),
                "clones": list(clones.values()),
                "recommended_fix": (
                    "Preserve/push any unique branches or dirty edits from the secondary clone, "
                    "then replace it with a symlink to the canonical checkout so existing paths keep working."
                ),
            }
            for remote, clones in sorted(by_remote.items())
            if len(clones) > 1
        ],
        "rogue_primary_worktrees": misplaced,
        "empty_worktree_dirs": empty,
        "pruned_empty_dirs": removed,
        "errors": errors,
    }
