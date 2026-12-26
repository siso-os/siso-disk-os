"""Agent storage layout. Only the first shell in a new session/workspace needs provisioning."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from disk_os.policy import Policy


def check_path(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts or "\n" in str(path) or "\r" in str(path):
        raise ValueError("expected an absolute path without traversal or newlines")
    for part in (*reversed(path.parents), path):
        if part.is_symlink():
            raise ValueError("symlink in managed path")


def _safe(path: Path, policy: Policy) -> None:
    check_path(path)
    level, why = policy.classify(str(path))
    if level == "L0" or why == "cache-pin":
        raise ValueError("protected zone path")


def _device(path: Path) -> int:
    while not path.exists():
        path = path.parent
    return path.stat().st_dev


def layout(session: str, workspace: str | Path, *, tenant: str | None = None, toolchain: str = "default",
           root: str | Path | None = None, policy: Policy | None = None) -> dict[str, str]:
    """Plan without writing. Package stores are shared only within a tenant and device."""
    policy = policy or Policy.load()
    tenant = policy.tenant if tenant is None else tenant
    for key in (session, tenant, toolchain):
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", key) or key in (".", ".."):
            raise ValueError("invalid zone identifier")
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    base = Path(root or os.environ.get("SISO_DISK_ZONE_ROOT") or state / "siso-disk/zones") / tenant
    _safe(base, policy)
    project = Path(workspace).resolve(strict=True)
    device = project.stat().st_dev
    stores = base
    if _device(base) != device:
        # Use a private sibling on the same volume, never a cache in the checkout.
        for parent in project.parents:
            if parent.stat().st_dev != device:
                break
            if os.access(parent, os.W_OK) and parent.stat().st_uid == os.getuid():
                candidate = parent / ".siso-disk" / tenant
                _safe(candidate, policy)
                stores = candidate
                break
    packages = stores / "stores" / str(device)
    key = hashlib.sha256(os.fsencode(project)).hexdigest()[:24]
    build = base / "build" / key / toolchain
    scratch = base / "sessions" / session
    paths = dict(TMPDIR=scratch / "tmp", XDG_CACHE_HOME=scratch / "cache",
                 PNPM_STORE_DIR=packages / "pnpm", UV_CACHE_DIR=packages / "uv",
                 CARGO_TARGET_DIR=build / "cargo", NODE_COMPILE_CACHE=build / "node")
    for path in paths.values():
        _safe(path, policy)
    return {name: str(path) for name, path in paths.items()}


def shell_exports(env: dict[str, str]) -> str:
    return "".join(f"export {name}={shlex.quote(value)}\n" for name, value in env.items())


def manifest(env: dict[str, str]) -> str:
    return json.dumps(env, sort_keys=True)


def _provision(root: Path, tenant: str, session: str, workspace: str, toolchain: str) -> None:
    # A data file, never eval'd. Publish it only after all six paths are ready.
    policy = Policy.load()
    env = layout(session, workspace, root=root, tenant=tenant, toolchain=toolchain, policy=policy)
    record = root / tenant / "sessions" / session / "layouts" / workspace.lstrip("/") / (toolchain + ".paths")
    _safe(record, policy)
    os.umask(0o077)
    for path in [*map(Path, env.values()), record.parent]:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        check_path(path)
        if path.stat().st_uid != os.getuid():
            raise ValueError("unowned agent directory")
    with tempfile.NamedTemporaryFile("w", dir=record.parent, delete=False) as out:
        out.write("\n".join(env.values()) + "\n")
    os.replace(out.name, record)


if __name__ == "__main__":
    try:
        _provision(Path(sys.argv[1]), *sys.argv[2:])
    except (ValueError, OSError) as exc:
        sys.exit(f"siso-disk: cannot prepare agent storage ({exc})")
