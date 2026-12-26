"""Agent storage layout. Only the first shell in a new session/workspace needs provisioning."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys
import tempfile
import time

def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True


def _tree_stats(path: Path, max_entries: int = 20000) -> tuple[int, float]:
    """Return (logical_bytes, newest_mtime) without following symlinks."""
    total = 0
    try:
        newest = path.lstat().st_mtime
    except OSError:
        return 0, time.time()
    stack = [path]
    seen = 0
    while stack and seen < max_entries:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for ent in it:
                    seen += 1
                    try:
                        st = ent.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if st.st_mtime > newest:
                        newest = st.st_mtime
                    if ent.is_dir(follow_symlinks=False):
                        stack.append(Path(ent.path))
                    elif ent.is_file(follow_symlinks=False):
                        total += st.st_size
                    if seen >= max_entries:
                        break
        except OSError:
            continue
    return total, newest


def reap_zones(root: str | Path | None = None, *, max_age_s: float = 6 * 3600.0,
               apply: bool = False, live_paths: set[str] | None = None) -> dict:
    """Safely reap dead legacy `shell-<pid>` and stale idle session dirs under Disk OS zones.

    Never touches active/held sessions or symlinks; strictly read-only unless `apply=True`.
    """
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    zone_root = Path(root or os.environ.get("SISO_DISK_ZONE_ROOT") or state / "siso-disk/zones")
    result: dict = {
        "root": str(zone_root),
        "apply": bool(apply),
        "reaped_count": 0,
        "reaped_bytes": 0,
        "reaped": [],
        "held_count": 0,
        "held": [],
    }
    if not zone_root.exists() or zone_root.is_symlink() or not zone_root.is_dir():
        return result
    uid = os.getuid()
    if live_paths is None:
        try:
            from disk_os.scanner import discover_live_proc_paths
            live = set(discover_live_proc_paths())
        except Exception:
            live = set()
    else:
        live = set(live_paths)
    live_real = {os.path.realpath(p) for p in live}

    def _is_held(candidate: Path) -> bool:
        raw = str(candidate)
        real = os.path.realpath(raw)
        prefix_raw = raw.rstrip(os.sep) + os.sep
        prefix_real = real.rstrip(os.sep) + os.sep
        return any(
            p == raw or p.startswith(prefix_raw) or p == real or p.startswith(prefix_real)
            for p in live | live_real
        )

    now = time.time()
    shell_re = re.compile(r"^shell-(\d+)$")
    try:
        tenants = sorted(zone_root.iterdir())
    except OSError:
        return result
    for tenant_dir in tenants:
        if tenant_dir.is_symlink() or not tenant_dir.is_dir():
            continue
        sessions_dir = tenant_dir / "sessions"
        if not sessions_dir.exists() or sessions_dir.is_symlink() or not sessions_dir.is_dir():
            continue
        try:
            entries = sorted(sessions_dir.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink() or not entry.is_dir():
                continue
            try:
                if entry.lstat().st_uid != uid:
                    result["held"].append({"path": str(entry), "reason": "unowned"})
                    continue
            except OSError:
                continue
            if _is_held(entry):
                result["held"].append({"path": str(entry), "reason": "open-process"})
                continue
            match = shell_re.match(entry.name)
            if match:
                pid = int(match.group(1))
                if _pid_alive(pid):
                    result["held"].append({"path": str(entry), "reason": "live-pid"})
                    continue
                size_bytes, _ = _tree_stats(entry)
                reason = "dead-shell-pid"
            else:
                size_bytes, newest = _tree_stats(entry)
                if now - newest < max_age_s:
                    result["held"].append({"path": str(entry), "reason": "recent"})
                    continue
                reason = "idle-session"
            if apply:
                if entry.is_symlink():
                    continue
                try:
                    shutil.rmtree(entry)
                except OSError as exc:
                    result["held"].append({"path": str(entry), "reason": f"error:{exc}"})
                    continue
            result["reaped"].append({"path": str(entry), "bytes": size_bytes, "reason": reason})
            result["reaped_count"] += 1
            result["reaped_bytes"] += size_bytes
    result["held_count"] = len(result["held"])
    return result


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
    paths = dict(TMPDIR=scratch / "tmp", XDG_CACHE_HOME=base / "cache",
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


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True


def _tree_stats(path: Path, max_entries: int = 20000) -> tuple[int, float]:
    """Return (logical_bytes, newest_mtime) without following symlinks."""
    total = 0
    try:
        newest = path.lstat().st_mtime
    except OSError:
        return 0, time.time()
    stack = [path]
    seen = 0
    while stack and seen < max_entries:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for ent in it:
                    seen += 1
                    try:
                        st = ent.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if st.st_mtime > newest:
                        newest = st.st_mtime
                    if ent.is_dir(follow_symlinks=False):
                        stack.append(Path(ent.path))
                    elif ent.is_file(follow_symlinks=False):
                        total += st.st_size
                    if seen >= max_entries:
                        break
        except OSError:
            continue
    return total, newest


def reap_zones(root: str | Path | None = None, *, max_age_s: float = 6 * 3600.0,
               apply: bool = False, live_paths: set[str] | None = None) -> dict:
    """Safely reap dead legacy `shell-<pid>` and stale idle session dirs under Disk OS zones.

    Never touches active/held sessions or symlinks; strictly read-only unless `apply=True`.
    """
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    zone_root = Path(root or os.environ.get("SISO_DISK_ZONE_ROOT") or state / "siso-disk/zones")
    result: dict = {
        "root": str(zone_root),
        "apply": bool(apply),
        "reaped_count": 0,
        "reaped_bytes": 0,
        "reaped": [],
        "held_count": 0,
        "held": [],
    }
    if not zone_root.exists() or zone_root.is_symlink() or not zone_root.is_dir():
        return result
    uid = os.getuid()
    if live_paths is None:
        try:
            from disk_os.scanner import discover_live_proc_paths
            live = set(discover_live_proc_paths())
        except Exception:
            live = set()
    else:
        live = set(live_paths)
    live_real = {os.path.realpath(p) for p in live}

    def _is_held(candidate: Path) -> bool:
        raw = str(candidate)
        real = os.path.realpath(raw)
        prefix_raw = raw.rstrip(os.sep) + os.sep
        prefix_real = real.rstrip(os.sep) + os.sep
        return any(
            p == raw or p.startswith(prefix_raw) or p == real or p.startswith(prefix_real)
            for p in live | live_real
        )

    now = time.time()
    shell_re = re.compile(r"^shell-(\d+)$")
    try:
        tenants = sorted(zone_root.iterdir())
    except OSError:
        return result
    for tenant_dir in tenants:
        if tenant_dir.is_symlink() or not tenant_dir.is_dir():
            continue
        sessions_dir = tenant_dir / "sessions"
        if not sessions_dir.exists() or sessions_dir.is_symlink() or not sessions_dir.is_dir():
            continue
        try:
            entries = sorted(sessions_dir.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink() or not entry.is_dir():
                continue
            try:
                if entry.lstat().st_uid != uid:
                    result["held"].append({"path": str(entry), "reason": "unowned"})
                    continue
            except OSError:
                continue
            if _is_held(entry):
                result["held"].append({"path": str(entry), "reason": "open-process"})
                continue
            match = shell_re.match(entry.name)
            if match:
                pid = int(match.group(1))
                if _pid_alive(pid):
                    result["held"].append({"path": str(entry), "reason": "live-pid"})
                    continue
                size_bytes, _ = _tree_stats(entry)
                reason = "dead-shell-pid"
            else:
                size_bytes, newest = _tree_stats(entry)
                if now - newest < max_age_s:
                    result["held"].append({"path": str(entry), "reason": "recent"})
                    continue
                reason = "idle-session"
            if apply:
                if entry.is_symlink():
                    continue
                try:
                    shutil.rmtree(entry)
                except OSError as exc:
                    result["held"].append({"path": str(entry), "reason": f"error:{exc}"})
                    continue
            result["reaped"].append({"path": str(entry), "bytes": size_bytes, "reason": reason})
            result["reaped_count"] += 1
            result["reaped_bytes"] += size_bytes
    result["held_count"] = len(result["held"])
    return result


if __name__ == "__main__":
    try:
        _provision(Path(sys.argv[1]), *sys.argv[2:])
    except (ValueError, OSError) as exc:
        sys.exit(f"siso-disk: cannot prepare agent storage ({exc})")
