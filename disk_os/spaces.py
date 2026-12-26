"""Disposable command workspaces. Only ledger-owned directories can be retired."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid

from disk_os import kernels
from disk_os.fs_ops import run_lock, safe_rmdir_tree
from disk_os.leases import current_boot_id, default_lease_db, pid_start_ticks
from disk_os.policy import Policy
from disk_os.scanner import _is_sensitive_ignored

DAY = 86400
_SCHEMA = """
CREATE TABLE IF NOT EXISTS spaces (
    space_id TEXT PRIMARY KEY, root TEXT NOT NULL, label TEXT, repo_root TEXT,
    space_dir TEXT, work_dir TEXT, tmp_dir TEXT, cache_dir TEXT, build_dir TEXT,
    owner_pid INTEGER, owner_start_ts TEXT, slice_name TEXT, created_at REAL, updated_at REAL,
    state TEXT CHECK(state IN ('active','rescued','quarantined','destroyed','restored')),
    rescue_dir TEXT, rescue_summary_json TEXT, quarantine_dir TEXT, quarantine_expires_at REAL,
    bytes_reclaimed INTEGER DEFAULT 0, identity TEXT, subvolume INTEGER, seed_head TEXT,
    child_pid INTEGER, child_start TEXT, intent TEXT
);
CREATE INDEX IF NOT EXISTS by_state ON spaces(root,state,quarantine_expires_at);
CREATE INDEX IF NOT EXISTS pending_undo ON spaces(root,quarantine_expires_at) WHERE intent='undo';
"""


def _paths(spaces_root, state_db):
    db = Path(state_db or default_lease_db()).expanduser().resolve().with_name("spaces.db")
    root = Path(spaces_root or db.parent / "spaces").expanduser()
    if root.is_symlink() or db.is_symlink():
        raise ValueError("refused symlinked space root or ledger")
    root = root.resolve()
    if db.is_relative_to(root):
        raise ValueError("spaces.db must be outside the spaces root")
    return root, db


def _private(path: Path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError(f"unsafe space directory: {path}")


@contextlib.contextmanager
def _ledger(db: Path, *, write=False):
    if write:
        db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with contextlib.closing(sqlite3.connect(db if write else db.as_uri() + "?mode=ro",
                                           uri=not write, timeout=10)) as con:
        con.row_factory = sqlite3.Row
        if write:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(_SCHEMA)
        yield con


def _get(con, root, sid):
    row = con.execute("SELECT * FROM spaces WHERE root=? AND space_id=?", (str(root), sid)).fetchone()
    if not row:
        raise ValueError(f"unknown space: {sid}")
    return dict(row)


def _update(con, row, **fields):
    fields["updated_at"] = time.time()
    with con:
        con.execute("UPDATE spaces SET " + ",".join(f"{k}=?" for k in fields) + " WHERE space_id=?",
                    (*fields.values(), row["space_id"]))
    row.update(fields)


def list_spaces(spaces_root=None, *, state_db=None, all=False):
    """Index lookup plus the returned rows. No probes of space directories."""
    root, db = _paths(spaces_root, state_db)
    if not db.exists():
        return []
    query = "SELECT * FROM spaces WHERE root=?"
    if not all:
        query += " AND state IN ('active','rescued','restored')"
    with _ledger(db) as con:
        return [dict(row) for row in con.execute(query, (str(root),))]


def _start(pid):
    if sys.platform == "linux":
        ticks = pid_start_ticks(pid)
        return f"{current_boot_id()}:{ticks}" if ticks is not None else None
    result = subprocess.run(["ps", "-p", str(pid), "-o", "lstart="], capture_output=True,
                            env={**os.environ, "LC_ALL": "C", "TZ": "UTC"})
    return result.stdout.decode().strip() or None


def _alive(pid, start):
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    actual = _start(pid)
    return not start or not actual or actual == start


def _identity(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or path.resolve() != path:
        raise ValueError(f"expected a real space directory: {path}")
    return f"{info.st_dev}:{info.st_ino}"


def _allocate(path):
    if sys.platform == "linux" and shutil.which("btrfs"):
        probe = subprocess.run(["stat", "-f", "-c", "%T", path.parent], capture_output=True)
        if probe.stdout.strip() == b"btrfs":
            result = subprocess.run(["btrfs", "subvolume", "create", path], capture_output=True)
            if not result.returncode:
                path.chmod(0o700)
                return True
    path.mkdir(mode=0o700)
    return False


def _seed(source, work):
    if not source:
        work.mkdir()
        return
    # Never let an inherited linked-worktree pointer write the original index.
    if os.path.lexists(source / ".git") and ((source / ".git").is_symlink() or not (source / ".git").is_dir()):
        raise ValueError("seed must be an independent checkout or a plain directory")
    try:
        if sys.platform == "darwin":
            kernels._macos_clonefile(str(source), str(work))
        else:
            kernels._linux_reflink_clone(str(source), str(work))
    except kernels.SafetyRefusal:
        # GNU cp can leave an incomplete tree when the mount has no reflinks.
        if work.exists():
            shutil.rmtree(work)
        shutil.copytree(source, work, symlinks=True)


def _git(repo, *args, output=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(["git", "--no-optional-locks", "-C", repo, *args], check=True,
                          env={**env, "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1"},
                          stdout=output or subprocess.PIPE, stderr=subprocess.PIPE).stdout


def _head(repo):
    if not os.path.lexists(repo / ".git"):
        return None
    top = _git(repo, "rev-parse", "--show-toplevel").removesuffix(b"\n")
    if (repo / ".git").is_symlink() or Path(os.fsdecode(top)).resolve() != repo:
        raise ValueError("invalid space checkout")
    # An unborn branch has no HEAD commit, but can still have an index.
    return _git(repo, "rev-parse", "--revs-only", "HEAD").decode().strip() or None


def create_space(spaces_root=None, *, state_db=None, label="", seed_from=None, repo=None, policy=None):
    root, db = _paths(spaces_root, state_db)
    policy = policy or Policy.load()
    if policy.classify(str(root))[0] == "L0":
        raise ValueError("sacred spaces root")
    source = Path(seed_from).expanduser().resolve(strict=True) if seed_from else None
    if source and (not source.is_dir() or root.is_relative_to(source) or policy.classify(str(source))[0] == "L0"):
        raise ValueError("unsafe or recursive seed directory")
    sid = uuid.uuid4().hex
    path = root / sid
    work = path / "work"
    checkout = Path(repo).expanduser().resolve(strict=True) if repo else work
    if repo and not checkout.is_dir():
        raise ValueError("expected a repository directory")
    now = time.time()
    fields = dict(space_id=sid, root=str(root), label=label, repo_root=str(checkout), space_dir=str(path),
                  work_dir=str(work), tmp_dir=str(path / "tmp"), cache_dir=str(path / "cache"),
                  build_dir=str(path / "build"), owner_pid=os.getpid(), owner_start_ts=_start(os.getpid()),
                  created_at=now, updated_at=now, state="active", intent="create")
    _private(root)
    with _ledger(db, write=True) as con:
        with con:
            con.execute(f"INSERT INTO spaces ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)})",
                        tuple(fields.values()))
        subvolume = _allocate(path)
        _update(con, fields, identity=_identity(path), subvolume=subvolume)
        try:
            for name in ("tmp", "cache", "build"):
                (path / name).mkdir()
            _seed(source, work)
            _update(con, fields, seed_head=_head(checkout), intent=None)
        except BaseException:
            # No child has run yet. Keep even a partial seed available for undo.
            _quarantine(con, fields, DAY)
            raise
        return _get(con, root, sid)


def _digest(path):
    with path.open("rb") as stream:
        os.fsync(stream.fileno())
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _verify(directory, summary):
    manifest = directory / "rescue.json"
    if manifest.is_symlink() or json.loads(manifest.read_bytes()) != summary:
        raise ValueError("invalid rescue manifest")
    for name, expected in summary["sha256"].items():
        artifact = directory / name
        if artifact.is_symlink() or _digest(artifact) != expected:
            raise ValueError(f"rescue checksum mismatch: {name}")


_PATCHES = {"staged.patch": ["--cached"], "unstaged.patch": []}


def _diff(repo, flags, stream):
    _git(repo, "diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv", "--no-color",
         "--src-prefix=a/", "--dst-prefix=b/", *flags, "--", output=stream)


def _untracked(repo):
    return [os.fsdecode(n) for n in _git(repo, "ls-files", "-z", "--others", "--exclude-standard").split(b"\0")[:-1]]


def _verify_checkout(repo, directory, summary):
    """Do not purge newer edits using a stale rescue, even when porcelain flags match."""
    if _head(repo) != summary["head"]:
        raise ValueError("HEAD changed after rescue")
    for name, flags in _PATCHES.items():
        with tempfile.TemporaryFile(dir=directory) as stream:
            _diff(repo, flags, stream)
            stream.seek(0)
            if hashlib.file_digest(stream, "sha256").hexdigest() != summary["sha256"][name]:
                raise ValueError("tracked changes differ from rescue")
    names = _untracked(repo)
    with tarfile.open(directory / "untracked.tar.gz") as archive:
        if archive.getnames() != names:
            raise ValueError("untracked paths differ from rescue")
        for member in archive:
            source = repo / member.name
            if source.is_symlink():
                if member.issym() and os.readlink(source) == member.linkname:
                    continue
            elif member.isfile() or member.islnk():
                with archive.extractfile(member) as saved, source.open("rb") as current:
                    if hashlib.file_digest(saved, "sha256").digest() == hashlib.file_digest(current, "sha256").digest():
                        continue
            raise ValueError("untracked contents differ from rescue")


def _rescue(con, row, repo):
    head = _head(repo)
    if not os.path.lexists(repo / ".git"):
        if row["seed_head"]:
            raise ValueError("checkout disappeared before rescue")
        return False
    status = _git(repo, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    changed_head = head and head != row["seed_head"] and row["repo_root"] == row["work_dir"]
    if not status and not changed_head:
        return False
    if _git(repo, "ls-files", "-u", "-z"):
        raise ValueError("cannot retire an unmerged index")
    parent = Path(row["root"]) / "_rescued"
    _private(parent)
    dest = parent / row["space_id"]
    with tempfile.TemporaryDirectory(dir=parent) as staging:
        tmp = Path(staging)
        names = _untracked(repo)
        for name, flags in _PATCHES.items():
            with (tmp / name).open("wb") as stream:
                _diff(repo, flags, stream)
        with tarfile.open(tmp / "untracked.tar.gz", "w:gz", dereference=False) as archive:
            for rel in names:
                source = repo / rel
                if source.parent.resolve() != source.parent or not source.is_relative_to(repo) or ".." in source.parts:
                    raise ValueError("unsafe untracked path")
                mode = source.lstat().st_mode
                if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                    raise ValueError("nested checkout or special untracked file")
                archive.add(source, arcname=rel, recursive=False)
        if changed_head:
            # Save the base needed to replay patches made on a new local commit.
            _git(repo, "bundle", "create", tmp / "commits.bundle", "HEAD", "--all")
            _git(repo, "bundle", "verify", tmp / "commits.bundle")
        summary = {"head": head, "branch": os.fsdecode(_git(repo, "branch", "--show-current").strip()),
                   "untracked": len(names), "sha256": {p.name: _digest(p) for p in tmp.iterdir()}}
        manifest = tmp / "rescue.json"
        manifest.write_text(json.dumps(summary, sort_keys=True))
        _digest(manifest)
        _verify(tmp, summary)
        _verify_checkout(repo, tmp, summary)
        # A crash after publication must never overwrite an earlier rescue.
        if os.path.lexists(dest):
            _identity(dest)
            dest = dest / uuid.uuid4().hex
        os.replace(tmp, dest)
    _verify(dest, summary)
    _update(con, row, state="rescued", rescue_dir=str(dest), rescue_summary_json=json.dumps(summary))
    return True


def _check(row, path):
    if _identity(path) != row["identity"]:
        raise ValueError("space identity changed")


def _move(row, source, target):
    _check(row, source)
    if os.path.lexists(target):
        raise FileExistsError(f"space destination occupied: {target}")
    os.replace(source, target)
    _check(row, target)


def _quarantine(con, row, hold):
    path = Path(row["space_dir"])
    dest = path.parent / "_quarantine" / row["space_id"]
    _private(dest.parent)
    _update(con, row, quarantine_dir=str(dest), quarantine_expires_at=time.time() + hold, intent="quarantine")
    _move(row, path, dest)
    _update(con, row, state="quarantined", intent=None)


def _purge(con, row):
    path = Path(row["quarantine_dir"])
    _check(row, path)
    if row["rescue_dir"]:
        _identity(Path(row["rescue_dir"]))
        _verify(Path(row["rescue_dir"]), json.loads(row["rescue_summary_json"]))
    work = path / "work"
    if row["intent"] != "purge" and work.exists():
        _identity(work)
        if os.path.lexists(work / ".git"):
            if row["rescue_dir"] and row["repo_root"] == row["work_dir"]:
                _verify_checkout(work, Path(row["rescue_dir"]), json.loads(row["rescue_summary_json"]))
            elif _head(work) != row["seed_head"] or _git(work, "status", "--porcelain", "-z"):
                raise ValueError("checkout changed in quarantine")
            ignored = _git(work, "ls-files", "-z", "--others", "--ignored", "--exclude-standard")
            if any(_is_sensitive_ignored(os.fsdecode(n)) for n in ignored.split(b"\0")):
                raise ValueError("sensitive ignored file in quarantine")
    _update(con, row, intent="purge")
    before = shutil.disk_usage(path.parent).free
    if row["subvolume"]:
        subprocess.run(["btrfs", "subvolume", "delete", path], check=True, capture_output=True)
    else:
        dev, ino = map(int, row["identity"].split(":"))
        safe_rmdir_tree(str(path.parent), path.name, dev, ino)
    delta = shutil.disk_usage(path.parent).free - before
    _update(con, row, state="destroyed", bytes_reclaimed=delta, intent=None)


def _finish(con, row, hold=DAY, immediate=False):
    path = Path(row["space_dir"])
    _check(row, path)
    work = path / "work"
    if row["intent"] == "create":
        _quarantine(con, row, DAY)
        return
    _identity(work)
    checkout = Path(row["repo_root"])
    if checkout != work and os.path.lexists(work / ".git"):
        # Never discard a checkout made inside work in favour of an external repo.
        raise ValueError("two checkouts in one session, keeping both in place")
    rescued = _rescue(con, row, checkout)
    destroy = (immediate or hold == 0) and not rescued
    _quarantine(con, row, 0 if destroy else hold or DAY)
    if destroy:
        _purge(con, row)


def _recover(con, row):
    """Complete an interrupted move before interpreting either path as disposable."""
    path = Path(row["space_dir"])
    dest = path.parent / "_quarantine" / path.name
    if row["intent"] == "undo":
        if not os.path.lexists(path):
            _move(row, dest, path)
        elif os.path.lexists(dest):
            raise ValueError("ambiguous undo")
        _check(row, path)
        _update(con, row, state="restored", intent=None, quarantine_dir=None, quarantine_expires_at=None)
    elif row["intent"] == "quarantine":
        if not os.path.lexists(dest):
            _move(row, path, dest)
        elif os.path.lexists(path):
            raise ValueError("ambiguous quarantine")
        _check(row, dest)
        _update(con, row, state="quarantined", intent=None)
    elif row["intent"] == "purge" and not os.path.lexists(dest):
        _update(con, row, state="destroyed", intent=None)
    elif row["state"] == "quarantined":
        _purge(con, row)
    elif row["intent"] == "create":
        if not os.path.lexists(path):
            _update(con, row, state="destroyed", intent=None)
        else:
            _quarantine(con, row, DAY)
    else:
        _sweep(row)
        _finish(con, row)


def undo_space(space_id, spaces_root=None, *, state_db=None, policy=None):
    root, db = _paths(spaces_root, state_db)
    if not db.exists() or (policy or Policy.load()).classify(str(root))[0] == "L0":
        raise ValueError("unknown or protected space root")
    with run_lock(str(db.with_suffix(".lock"))), _ledger(db, write=True) as con:
        row = _get(con, root, space_id)
        if row["state"] != "quarantined" or row["intent"]:
            raise ValueError("space is not available for undo")
        if os.path.lexists(row["space_dir"]):
            raise FileExistsError("space destination occupied")
        _check(row, Path(row["quarantine_dir"]))
        _update(con, row, intent="undo")
        _recover(con, row)
        return row


def reconcile_spaces(spaces_root=None, *, state_db=None, apply=False, policy=None):
    root, db = _paths(spaces_root, state_db)
    if not db.exists():
        return []
    if apply and (policy or Policy.load()).classify(str(root))[0] == "L0":
        raise ValueError("protected space root")
    actions = []
    lock = run_lock(str(db.with_suffix(".lock"))) if apply else contextlib.nullcontext()
    with lock, _ledger(db, write=apply) as con:
        now = time.time()
        candidates = con.execute("""
            SELECT * FROM spaces WHERE root=? AND state IN ('active','rescued')
            UNION ALL SELECT * FROM spaces WHERE root=? AND state='quarantined' AND quarantine_expires_at<=?
            UNION ALL SELECT * FROM spaces INDEXED BY pending_undo WHERE root=? AND intent='undo'
                AND quarantine_expires_at>?
        """, (str(root), str(root), now, str(root), now)).fetchall()
        for item in candidates:
            row = dict(item)
            if row["state"] != "quarantined" and _alive(row["owner_pid"], row["owner_start_ts"]):
                continue
            action = row["intent"] or ("purge" if row["state"] == "quarantined" else "quarantine")
            if apply:
                _recover(con, row)
            actions.append(dict(row, action=action))
    return actions


def _scope(sid, mem_max):
    if sys.platform != "linux" or not shutil.which("systemd-run") or not shutil.which("systemctl"):
        return None, []
    flags = ["systemd-run", "--user", "--collect", "--scope", "--quiet"]
    if mem_max:
        flags.append(f"--property=MemoryMax={mem_max}")
    # Probe separately. Retrying the real command could run it twice.
    try:
        if subprocess.run([*flags, "--", "true"], capture_output=True, timeout=3).returncode:
            return None, []
    except (OSError, subprocess.TimeoutExpired):
        return None, []
    name = f"siso-space-{sid}.slice"
    return name, [*flags, f"--slice={name}", "--"]


def _signal_members(row, sig):
    """Catch Linux descendants that started a new session. Pin before checking membership."""
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return
    tag = os.fsencode("SISO_DISK_SPACE_ID=" + row["space_id"])
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            if entry.stat().st_uid != os.getuid():
                continue
            fd = os.pidfd_open(int(entry.name))
            try:
                if tag in (entry / "environ").read_bytes().split(b"\0"):
                    signal.pidfd_send_signal(fd, sig)
            finally:
                os.close(fd)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue


def _sweep(row, child=None):
    # waitid(WNOWAIT) leaves our leader unreaped, pinning the PGID until the sweep ends.
    pid = row.get("child_pid")
    group = child is not None
    if not group and pid and row["child_start"] and _start(pid) == row["child_start"]:
        with contextlib.suppress(ProcessLookupError):
            group = os.getpgid(pid) == pid
    if group or sys.platform == "linux":
        for sig in (signal.SIGTERM, signal.SIGKILL):
            if group:
                try:
                    os.killpg(pid, sig)
                except ProcessLookupError:
                    group = False
                except PermissionError:
                    # Darwin reports EPERM when only the unreaped leader remains.
                    if sys.platform != "darwin":
                        raise
                    members = subprocess.check_output(["ps", "-axo", "pgid=,state="], text=True)
                    if any(g == str(pid) and not state.startswith("Z")
                           for g, state in map(str.split, members.splitlines())):
                        raise
                    return
            _signal_members(row, sig)
            if sig == signal.SIGTERM:
                time.sleep(.2)
    if row["slice_name"]:
        subprocess.run(["systemctl", "--user", "stop", row["slice_name"]], capture_output=True, timeout=10)


def run_space(command, spaces_root=None, *, state_db=None, label="", seed_from=None, repo=None,
              hold_seconds=DAY, immediate=False, slice=False, mem_max=None, policy=None, json_output=False):
    if not command or hold_seconds < 0:
        raise ValueError("provide a command and a nonnegative hold")
    root, db = _paths(spaces_root, state_db)
    handlers = {}
    interrupted = 0

    def stop(sig, frame):
        nonlocal interrupted
        interrupted = sig

    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            handlers[sig] = signal.signal(sig, stop)
    try:
        row = create_space(root, state_db=db, label=label, seed_from=seed_from, repo=repo, policy=policy)
        child = None
        try:
            sid = row["space_id"]
            prefix = []
            if slice or mem_max:
                row["slice_name"], prefix = _scope(sid, mem_max)
            env = dict(os.environ, SISO_DISK_SPACE_ID=sid, SISO_DISK_SPACE_DIR=row["space_dir"],
                       TMPDIR=row["tmp_dir"], TEMP=row["tmp_dir"], TMP=row["tmp_dir"],
                       XDG_CACHE_HOME=row["cache_dir"], CARGO_TARGET_DIR=row["build_dir"] + "/cargo",
                       NODE_COMPILE_CACHE=row["cache_dir"] + "/node-compile")
            for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"):
                env.pop(key, None)
            child = subprocess.Popen([*prefix, *command], env=env, cwd=row["work_dir"],
                                     start_new_session=True, stdout=sys.stderr if json_output else None)
            row["child_pid"] = child.pid
            with _ledger(db, write=True) as con:
                _update(con, row, child_pid=child.pid, child_start=_start(child.pid), slice_name=row["slice_name"])
            if sys.platform == "darwin":
                from disk_os.gate import ending
                ended = ending(child.pid)
                while not interrupted and not ended(.1):
                    pass
            else:
                while not interrupted and not os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                    time.sleep(.03)
        finally:
            if child is not None:
                try:
                    _sweep(row, child)
                finally:
                    child.wait()
            with run_lock(str(db.with_suffix(".lock"))), _ledger(db, write=True) as con:
                _finish(con, row, hold_seconds, immediate)
        code = child.returncode
        return dict(row, exit_code=128 + interrupted if interrupted else (code if code >= 0 else 128 - code))
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
