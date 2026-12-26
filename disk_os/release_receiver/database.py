"""SQLite copies that are safe while the app runs (WAL included), and the proof that nobody wrote since.

A live file is never copied as a file: SQLite's own online backup reads it and writes it. Writing back is one
transaction, so a power cut leaves the old content or the new content and nothing in between.
"""
from __future__ import annotations

import contextlib
import hashlib
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterator, Tuple
from urllib.parse import quote

from .disk import Disk, sha256_file
from .errors import Refused

ABSENT = "absent"
_SIDES = ("-wal", "-shm", "-journal")
# Header bytes that a copy changes by itself: journal mode, change counter, schema cookie, and the writer's version.
_VOLATILE = ((18, 20), (24, 28), (40, 44), (92, 100))


def sides(path: Path) -> Tuple[Path, ...]:
    return (path, *(path.with_name(path.name + end) for end in _SIDES))


def size(path: Path) -> int:
    return sum(part.stat().st_size for part in sides(path) if part.exists())


def connect(path: Path, options: str = "mode=rw", timeout: float = 30.0) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{quote(str(path))}?{options}", uri=True, timeout=timeout, isolation_level=None)


def _content(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        head = bytearray(handle.read(100))
        for start, end in _VOLATILE:
            head[start:end] = bytes(len(head[start:end]))
        digest.update(head)
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def copy_to(source: sqlite3.Connection, target: Path) -> None:
    """SQLite's online backup into a new file, WAL content included. A caller that keeps the file must sync it."""
    target.unlink(missing_ok=True)
    with contextlib.closing(connect(target, "mode=rwc")) as copy:
        copy.execute("PRAGMA synchronous=OFF")
        source.backup(copy)


def fingerprint(source: sqlite3.Connection, scratch: Path) -> str:
    """A hash of every page as one reader sees it, with what is still in the WAL."""
    try:
        copy_to(source, scratch)
        return _content(scratch)
    finally:
        for part in sides(scratch):
            part.unlink(missing_ok=True)


def read_fingerprint(path: Path, scratch: Path) -> str:
    if not path.exists():
        return ABSENT
    with contextlib.closing(connect(path)) as live:
        return fingerprint(live, scratch)


def snapshot(path: Path, target: Path, disk: Disk) -> Dict[str, Any]:
    """Copy the live database to `target` and say what was copied."""
    if not path.exists():
        return {"content": ABSENT, "pre_flip_db_sha256": None, "pre_flip_mtime_ns": None, "data_version": None, "user_version": None}
    with contextlib.closing(connect(path)) as live:
        facts = {"pre_flip_mtime_ns": path.stat().st_mtime_ns,
                 "data_version": live.execute("PRAGMA data_version").fetchone()[0],
                 "user_version": live.execute("PRAGMA user_version").fetchone()[0]}
        copy_to(live, target)
    os.chmod(target, 0o600)
    with contextlib.closing(connect(target, "mode=ro&immutable=1")) as copy:
        if copy.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
            raise Refused("database_already_damaged")
    disk.sync_path(target)
    return {"content": _content(target), "pre_flip_db_sha256": sha256_file(target), **facts}


@contextlib.contextmanager
def hold(path: Path, timeout: float = 5.0) -> Iterator[sqlite3.Connection]:
    """Nobody else can read or write until this ends. In WAL mode it also refuses while anyone else has the file open."""
    live = connect(path, timeout=timeout)
    try:
        try:
            live.execute("PRAGMA locking_mode=EXCLUSIVE")
            live.execute("PRAGMA synchronous=FULL")
            live.execute("PRAGMA fullfsync=1")
            live.execute("BEGIN EXCLUSIVE")
            live.execute("COMMIT")
        except sqlite3.OperationalError:
            raise Refused("database_in_use") from None
        yield live
    finally:
        live.close()


def overwrite(live: sqlite3.Connection, source: Path, want: str, scratch: Path, disk: Disk) -> None:
    """Replace what a held connection sees with `source`, then read it back."""
    disk.tick("before database overwrite")
    with contextlib.closing(connect(source)) as copy:
        copy.backup(live)
    disk.tick("after database overwrite")
    if fingerprint(live, scratch) != want:
        raise Refused("database_readback_differs")


def create(path: Path, source: Path, temp: Path, disk: Disk) -> None:
    """Put a first database in place. Fails when one appeared meanwhile."""
    with contextlib.closing(connect(source)) as copy:
        copy_to(copy, temp)
    disk.sync_path(temp)
    disk.tick("before database create")
    try:
        os.link(temp, path)
    except FileExistsError:
        raise Refused("database_changed_during_migration") from None
    disk.unlink(temp)


def set_aside(live: sqlite3.Connection, path: Path, target: Path, disk: Disk) -> None:
    """Undo `create` on a held database without deleting it."""
    live.execute("PRAGMA journal_mode=DELETE")  # folds the WAL in, so the one file is all of it
    disk.rename(path, target)
