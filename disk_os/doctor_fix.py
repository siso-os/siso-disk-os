"""Closed set of local repairs. No command, SQL or destination comes from a finding."""
from __future__ import annotations

from contextlib import closing, suppress
import fnmatch
from itertools import islice
import json
import math
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import stat
import tempfile
import time

from disk_os import fleet, tmpwatch
from disk_os.fs_ops import run_lock
from disk_os.kernels import _open_holders_for_sqlite
from disk_os.leases import LeaseStore, default_lease_db
from disk_os.policy import Policy
from disk_os.scanner import default_state_db, discover_service_referenced_paths

GIB = 1024**3
MAX_FILES = 8


def _item(kind, status, detail, **metrics):
    return dict(kind=kind, status=status, detail=detail, **metrics)


def _owned(path: Path) -> bool:
    st = path.lstat()
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
            and not st.st_mode & 0o022 and path.resolve() == path)


def _units(policy: Policy, apply: bool):
    home = Path.home()
    meta = Path(default_lease_db()).with_name("machine.json")
    if not meta.exists():
        meta = home / ".local/state/siso-disk/machine.json"
    if not meta.exists() or not _owned(meta) or meta.stat().st_size > 65536:
        return
    info = json.loads(meta.read_bytes())
    profile = info.get("profile") if isinstance(info, dict) else None
    system = platform.system()
    binary = str(home / ".local/bin/siso-disk")
    if (not isinstance(profile, str) or profile not in fleet.GUARD_FLOOR_GIB or info.get("bin_path", binary) != binary
            or profile.startswith("mac-") != (system == "Darwin")):
        yield _item("scheduler", "held", "Unrecognized installation or profile")
        return
    if system == "Darwin":
        folder = home / "Library/LaunchAgents"
        units = fleet._render_launchagents(binary, str(home), profile=profile)
    else:
        folder = home / ".config/systemd/user"
        units = fleet._render_systemd_units(binary, profile=profile)

    changed = []
    for name, content in sorted(units.items()):
        path = folder / name
        if not path.exists() or not _owned(path) or policy.classify(str(path))[0] == "L0":
            continue
        expected = content.encode()
        with path.open("rb") as f:
            if f.read(len(expected) + 1) == expected:
                continue
        if not fleet._scheduler_enabled(name, system):
            yield _item("scheduler", "held", f"{name} disabled or unavailable")
            continue
        if apply:
            tmp = tempfile.NamedTemporaryFile(dir=folder, delete=False)
            try:
                with tmp:
                    tmp.write(expected)
                os.replace(tmp.name, path)
            finally:
                Path(tmp.name).unlink(missing_ok=True)
            changed.append(name)
        yield _item("scheduler", "replaced" if apply else "would replace", name)
    if changed:
        active = fleet._activate(changed, str(folder), system, restart=set(changed), refresh_only=True)
        for name in changed:
            if not name.endswith(".service") and name not in active:
                yield _item("scheduler", "held", f"{name} not reloaded, check scheduler state")


def _safe_state(path: Path, policy: Policy) -> bool:
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = Path(str(path) + suffix)
        if p.resolve() != p or policy.classify(str(p))[0] == "L0" or (os.path.lexists(p) and not _owned(p)):
            return False
    return True


def _database(path: Path, tables: set[str], policy: Policy, apply: bool):
    if not path.exists():
        return
    if not _safe_state(path, policy):
        yield _item("sqlite", "held", f"{path.name} unsafe database or sidecar")
        return
    wal = Path(str(path) + "-wal")
    size = wal.stat().st_size if wal.exists() else 0
    # immutable avoids creating WAL/SHM on preview. It sees only the last checkpoint.
    # An existing live WAL and SHM allow a normal read-only view of pending commits.
    live = size and Path(str(path) + "-shm").exists()
    uri = path.as_uri()
    with closing(sqlite3.connect(uri + ("?mode=ro" if live else "?immutable=1"), uri=True, timeout=0)) as db:
        if not tables.issubset(row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")):
            yield _item("sqlite", "held", f"{path.name} unrecognized schema")
            return
        free = db.execute("PRAGMA freelist_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0]
    status = "report"
    metrics = dict(wal_bytes=size, freelist_bytes=free)
    if size and not live:
        status = "held"
    elif live:
        status = "would checkpoint"
        if apply:
            with closing(sqlite3.connect(uri + "?mode=rw", uri=True, timeout=0)) as db:
                busy, pages, done = db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            status = "deferred" if busy or pages != done or pages < 0 else "checkpointed"
            metrics.update(wal_pages=pages, checkpointed_pages=done)
    yield _item("sqlite", status, f"{path.name} WAL {size} B, freelist {free} B", **metrics)


def _open_here(st: os.stat_result) -> bool:
    # The cross-process SQLite holder probe intentionally excludes its own PID.
    for name in os.listdir("/dev/fd"):
        if name.isdigit():
            with suppress(OSError):  # the descriptor used by listdir is already closed
                if os.path.samestat(st, os.fstat(int(name))):
                    return True
    return False


def _temporary(policy: Policy, apply: bool):
    # A tmp root is not blanket permission. Only disposable cache files, never
    # trees, unknown blobs or spool files (those need the full tmp rescue flow).
    if not policy.tmp_roots or not policy.tmp_class_patterns("cache"):
        return
    state = Path(default_lease_db())
    if not _safe_state(state, policy) or (state.parent / "ledger").is_symlink():
        yield _item("tmp", "held", "Unsafe lease store")
        return
    leased = set()
    if state.exists():
        # Do not initialize a new store for a preview, or migrate an unrelated file.
        with closing(sqlite3.connect(state.as_uri() + "?mode=ro", uri=True, timeout=0)) as db:
            leased = {row[0] for row in db.execute(
                "SELECT w.path FROM workspaces w JOIN leases l USING(workspace_id) WHERE l.active=1"
            )}
    cutoff = time.time() - tmpwatch.PERSISTENT_GATE_H * 3600
    services = discover_service_referenced_paths(strict=True)
    count = 0
    mapped = tmpwatch._proc_maps_paths(tuple(r + os.sep for r in policy.tmp_roots[:8]))
    if mapped is None:
        yield _item("tmp", "held", "Mapping probe unavailable")
        return
    for root in sorted(set(policy.tmp_roots[:8])):
        if not os.path.isabs(root) or os.path.realpath(root) != root or root == "/" or not os.path.isdir(root):
            continue
        with os.scandir(root) as entries:
            names = sorted(entry.name for entry in islice(entries, 2049))
        if len(names) > 2048:
            yield _item("tmp", "held", f"{root} exceeds doctor limit, review with siso-disk tmp")
            continue
        fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            for name in names:
                if count >= MAX_FILES:
                    return
                if (name.startswith(".") or tmpwatch.classify_entry(name, policy) != "cache"
                        or tmpwatch.is_sensitive_filename(name)
                        or any(fnmatch.fnmatchcase(name, pat) for pat in tmpwatch.SKIP_GLOBS + tmpwatch.SESSIONS)):
                    continue
                path = Path(root, name)
                st = os.lstat(name, dir_fd=fd)
                level, reason = policy.classify(str(path))
                if (st.st_mtime >= cutoff or st.st_dev != os.fstat(fd).st_dev or not _owned(path)
                        or level == "L0" or reason == "cache-pin"
                        or str(path) in services):
                    continue
                count += 1
                if any(path.is_relative_to(p) for p in leased):
                    yield _item("tmp", "held", f"{path} leased")
                    continue
                clear, _ = _open_holders_for_sqlite(str(path), st)
                if not clear or str(path) in mapped or _open_here(st):
                    yield _item("tmp", "held", f"{path} open or holder check unavailable")
                    continue
                if not apply:
                    yield _item("tmp", "would remove", str(path))
                    continue
                with run_lock(str(state.with_name("run.lock")), wait=False):
                    store = LeaseStore()
                    if any(path.is_relative_to(p) for p in store.active_paths()):
                        yield _item("tmp", "held", f"{path} leased")
                        continue
                    current = os.lstat(name, dir_fd=fd)
                    if not os.path.samestat(current, st) or current.st_ctime_ns != st.st_ctime_ns:
                        yield _item("tmp", "held", f"{path} changed")
                        continue
                    os.unlink(name, dir_fd=fd)
                    store.record_receipt(policy.tenant, "SWEEP_TMP", "L1", str(path),
                                         proofs=[{"check": "owned-stale-cache-no-lease-fd-or-map"}])
                yield _item("tmp", "removed", str(path))
        finally:
            os.close(fd)


def _layout(policy: Policy):
    floor = fleet.GUARD_FLOOR_GIB.get(policy.profile or fleet.installed_profile(), 30)
    workspaces = policy.worktree_roots or policy.scan_roots or (str(Path.home()),)
    caches = policy.cache_paths or (str(Path.home() / ".cache"),)
    for workspace in workspaces[:4]:
        if not os.path.isdir(workspace):
            continue
        free = shutil.disk_usage(workspace).free / GIB
        detail = f"{workspace} has {free:.1f} GiB free, floor {floor:g} GiB"
        if free < floor:
            detail += f". Recover at least {math.ceil((floor - free) * 1024)} MiB. Run siso-disk plan before starting another build."
        yield _item("layout", "below floor" if free < floor else "ok", detail)
        for cache in caches[:4]:
            if os.path.isdir(cache) and os.stat(workspace).st_dev != os.stat(cache).st_dev:
                yield _item("layout", "split", f"Set the build cache directory on the same volume as {workspace} "
                            f"instead of {cache} to allow clones.")


def repair(policy: Policy, *, apply: bool = False) -> dict:
    actions = []
    checks = (
        ("layout", _layout(policy)),
        ("scheduler", _units(policy, apply)),
        ("sqlite", _database(Path(default_state_db()), {"snapshots", "worktrees"}, policy, apply)),
        ("sqlite", _database(Path(default_lease_db()), {"leases", "intents"}, policy, apply)),
        ("tmp", _temporary(policy, apply)),
    )
    for kind, check in checks:
        try:
            actions.extend(check)
        except (OSError, ValueError, sqlite3.Error) as exc:
            actions.append(_item(kind, "held", str(exc)))
    return {"dry_run": not apply, "actions": actions}
