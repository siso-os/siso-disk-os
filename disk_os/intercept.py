"""Read-only storage preflights for the agent PATH shims. Never log a remote URL."""
from __future__ import annotations

import configparser
import math
import os
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from disk_os.dup_repos import normalize_remote_url
from disk_os.policy import Policy


def check_floor(target: Path) -> None:
    if os.environ.get("SISO_DISK_ALLOW_LOW_DISK") == "1":
        return
    value = os.environ.get("SISO_DISK_FLOOR_GIB")
    if value is None:
        from disk_os.fleet import GUARD_FLOOR_GIB, installed_profile
        floor = GUARD_FLOOR_GIB[installed_profile()]
    else:
        floor = float(value)
    if not math.isfinite(floor) or floor < 0:
        raise ValueError("invalid free-space floor")
    target = target.resolve()
    while not target.exists():
        target = target.parent
    stat = os.statvfs(target)
    if stat.f_bavail * stat.f_frsize < floor * 1024**3:
        raise ValueError(f"below the {floor:g} GiB free-space floor. Free space first or set SISO_DISK_ALLOW_LOW_DISK=1.")


def _origins(root: Path, depth: int = 2):
    """Inspect the configured root, its checkouts and one grouping level. No Git hooks or network."""
    if root.is_symlink() or not root.is_dir():
        return
    dot = root / ".git"
    if dot.exists():
        config = dot / "config"
        if not dot.is_symlink() and not config.is_symlink() and config.is_file():
            parser = configparser.RawConfigParser(strict=False, allow_no_value=True)
            try:
                parser.read(config, encoding="utf-8")
                url = parser.get('remote "origin"', "url", fallback=None)
            except (configparser.Error, UnicodeError):
                return
            if url:
                yield normalize_remote_url(url.strip('"'))
        return
    if depth:
        for child in root.iterdir():
            if not child.name.startswith("."):
                yield from _origins(child, depth - 1)


def check_duplicate(remote: str) -> None:
    if os.environ.get("SISO_DISK_ALLOW_DUP_CLONE") == "1":
        return
    policy = Policy.load()
    roots = set(policy.primary_repo_roots + policy.worktree_roots)
    if policy.policy_source != "builtin-default":
        roots.update(r for r in policy.scan_roots if r not in (str(Path.home()), "/"))
    roots.update(filter(None, os.environ.get("SISO_DISK_WORKSPACE_ROOTS", "").split(os.pathsep)))
    wanted = normalize_remote_url(remote)
    for root in roots:
        if wanted in _origins(Path(root).expanduser()):
            raise ValueError("duplicate clone. Use git worktree add in the existing checkout, "
                             "or set SISO_DISK_ALLOW_DUP_CLONE=1.")


# Flags taking a separate value. Equals forms and attached short values consume one token.
_VALUES = {"-b", "--branch", "-o", "--origin", "-c", "--config", "-u", "--upload-pack",
           "--template", "--depth", "--shallow-since", "--shallow-exclude", "--filter",
           "--separate-git-dir", "--jobs", "-j", "--server-option", "--bundle-uri",
           "--revision", "--ref-format", "-B", "--reason", "--orphan"}


def preflight(cwd: Path, command: str, *args: str) -> None:
    if command == "docker":
        check_floor(cwd)
        return
    clone = command == "clone"
    tokens = iter(args if clone else args[1:])
    operands = []
    for arg in tokens:
        if arg == "--":
            operands.extend(tokens)
            break
        if clone and (arg == "--shared" or arg.startswith("--reference") or
                      (arg.startswith("-") and not arg.startswith("--") and "s" in arg[1:]
                       and set(arg[1:]) <= set("vqlsn"))):
            raise ValueError("unsafe --shared/--reference clone. Omit alternates for an independent checkout.")
        if arg in _VALUES:
            next(tokens, None)
        elif not arg.startswith("-"):
            operands.append(arg)
    if clone and operands:
        check_duplicate(operands[0])
    destination = operands[1:2] if clone else operands[:1]
    check_floor(cwd / (destination[0] if destination else "."))


if __name__ == "__main__":
    try:
        preflight(Path(sys.argv[1]), *sys.argv[2:])
    except (OSError, ValueError) as exc:
        print(f"siso-disk: refused: {exc}", file=sys.stderr)
        sys.exit(3)
