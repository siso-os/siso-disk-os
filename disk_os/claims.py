"""Per-account, cooperative peak budgets. A live kernel lock is the only proof of a claim."""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
import fcntl
import os
import stat
import struct
import time
from typing import Iterator

from disk_os.leases import default_lease_db

# Files stay in place. No PID reuse, stale expiration, command names or cleanup sweeper.
LIMIT = 128
_NAMES = frozenset(map(str, range(LIMIT)))
_RECORD = struct.Struct("!4sQQQQ")
_MAGIC = b"DSK1"
# Every installed version reads these files, and an older one refuses all work when it meets a record of another
# size. So the processors of a claim, in thousandths, are its file's modified time in seconds: all below a date no
# clock shows (2001). Any version that writes the slot again sets the time to now, which means "did not say".
_CLOCK = 10**9
_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK


@dataclass(frozen=True)
class Claims:
    batches: int = 0
    jobs: int = 0
    disk: int = 0
    ram: int = 0
    floor: int = 0
    millicores: int = 0


def _check(fd: int, directory: bool = False) -> None:
    s = os.fstat(fd)
    right_type = stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    if not right_type or s.st_uid != os.geteuid() or s.st_mode & 0o077:
        raise OSError("unsafe claim storage")


def _acquire(fd: int, op: int) -> None:
    end = time.monotonic() + 1.0
    while True:
        try:
            fcntl.flock(fd, op | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= end:
                raise
            time.sleep(0.005)


@dataclass
class Pool:
    total: Claims = Claims()
    directory: int | None = None
    slot: int | None = None

    def claim(self, jobs: int, disk: int, ram: int, floor: int, millicores: int = 0) -> int:
        """Publish under the admission lock. The returned fd must survive exec."""
        if self.directory is None or self.slot is None:
            raise OSError("claim pool full or read-only")
        if not 0 <= millicores < _CLOCK:
            raise OSError("processor claim out of range")
        fd = os.open(str(self.slot), os.O_RDWR | os.O_CREAT | _FLAGS, 0o600, dir_fd=self.directory)
        try:
            # A daemon may have closed stdin/stdout/stderr. Never expose a claim as a standard stream.
            if fd < 3:
                high = fcntl.fcntl(fd, fcntl.F_DUPFD, 3)
                os.close(fd)
                fd = high
            _check(fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if not _reusable(fd):
                raise OSError("unexpected claim record")
            _write(fd, jobs, disk, ram, floor, millicores)
            return fd
        except BaseException:
            os.close(fd)
            raise


def _write(fd: int, jobs: int, disk: int, ram: int, floor: int, millicores: int) -> None:
    data = _RECORD.pack(_MAGIC, jobs, disk, ram, floor)
    if os.pwrite(fd, data, 0) != len(data):
        raise OSError("incomplete claim")
    os.ftruncate(fd, len(data))
    if millicores:
        os.utime(fd, ns=(time.time_ns(), millicores * 10**9))


def update(fd: int, jobs: int, disk: int, ram: int, floor: int, millicores: int) -> None:
    """Rewrite a live claim, never while somebody decides on it."""
    root = folder("claims-v1")
    try:
        _acquire(root, fcntl.LOCK_EX)
        _write(fd, jobs, disk, ram, floor, millicores)
    finally:
        os.close(root)


def settle(fd: int) -> None:
    """The job has ended. What it left running may keep the claim open, and shows in the machine's own readings."""
    _write(fd, 1, 1, 1, 0, 0)


def _reusable(fd: int) -> bool:
    size = os.fstat(fd).st_size
    return size == 0 or (size == _RECORD.size and os.pread(fd, 4, 0) == _MAGIC)


def _inspect(root: int) -> Pool:
    # Btrfs lists a folder as it was when it was opened, which was before the wait for the lock. So open it again: a slot
    # that somebody made in between would look free.
    now = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=root)
    try:
        # Bound directory work even if a broken install contains unexpected entries.
        with os.scandir(now) as entries:
            slots = set()
            for entry in entries:
                if entry.name not in _NAMES:
                    raise OSError("unexpected claim entry")
                slots.add(int(entry.name))
    finally:
        os.close(now)
    busy = set()
    damaged = set()
    jobs = disk = ram = floor = millicores = 0
    for i in slots:
        fd = os.open(str(i), os.O_RDONLY | _FLAGS, dir_fd=root)
        try:
            _check(fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                if not _reusable(fd):
                    damaged.add(i)
                continue  # Stale bytes after an exit, including a crash, have zero weight.
            except BlockingIOError:
                pass
            raw = os.read(fd, _RECORD.size + 1)
            if len(raw) != _RECORD.size:
                raise OSError("incomplete live claim")
            magic, count, space, memory, reserve = _RECORD.unpack(raw)
            if magic != _MAGIC or not 1 <= count <= 65536 or min(space, memory) == 0 or max(space, memory, reserve) >= 2**63:
                raise OSError("invalid live claim")
            busy.add(i)
            jobs += count
            disk += space
            ram += memory
            floor = max(floor, reserve)
            stamp = os.fstat(fd).st_mtime_ns // 10**9
            millicores += stamp if 0 < stamp < _CLOCK else 0
        finally:
            os.close(fd)
    slot = next((i for i in range(LIMIT) if i not in busy and i not in damaged), None)
    if slot is None and damaged:
        raise OSError("no intact claim slots")
    return Pool(Claims(len(busy), jobs, disk, ram, floor, millicores), root, slot)


def folder(name: str, create: bool = False) -> int:
    """Open a private folder beside the lease database. Its lock is what callers share."""
    path = os.path.join(os.path.dirname(default_lease_db()), name)
    if create:
        os.makedirs(path, mode=0o700, exist_ok=True)
    root = os.open(path, os.O_RDONLY | os.O_DIRECTORY | _FLAGS)
    try:
        _check(root, directory=True)
    except BaseException:
        os.close(root)
        raise
    return root


@contextlib.contextmanager
def pool(*, write: bool = False) -> Iterator[Pool]:
    """Serialize snapshot + decision + publication. Inspection never creates files."""
    try:
        root = folder("claims-v1", create=write)
    except FileNotFoundError:
        if write:
            raise
        yield Pool()
        return
    try:
        _acquire(root, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        current = _inspect(root)
        if not write:
            current.directory = None
        yield current
    finally:
        os.close(root)
