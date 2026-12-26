"""Writes that survive a power cut. Every step that changes the disk calls `tick`, so a test can cut the power there."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
from typing import Any, Callable, Dict, Optional


def _nothing(step: str) -> None:
    return None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class Disk:
    def __init__(self, tick: Optional[Callable[[str], None]] = None, full_sync: bool = True) -> None:
        self.tick = tick or _nothing
        self._full = getattr(fcntl, "F_FULLFSYNC", None) if full_sync else None

    def sync_fd(self, fd: int) -> None:
        if self._full is not None:  # on a Mac, fsync alone may leave the bytes in the drive's own cache
            try:
                fcntl.fcntl(fd, self._full)
                return
            except OSError:
                pass
        os.fsync(fd)

    def sync_path(self, path: Path) -> None:
        fd = os.open(path, os.O_RDONLY)
        try:
            self.sync_fd(fd)
        finally:
            os.close(fd)

    def mkdir(self, path: Path, mode: int = 0o755) -> None:
        if not path.is_dir():
            path.mkdir(mode=mode, parents=True, exist_ok=True)
            self.sync_path(path.parent)

    def write_json(self, path: Path, data: Dict[str, Any]) -> None:
        self.tick(f"before write {path.name}")
        temp = path.with_name(f".{path.name}.new")
        with open(temp, "w", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o600)) as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            self.sync_fd(handle.fileno())
        self.tick(f"mid write {path.name}")
        os.replace(temp, path)
        self.sync_path(path.parent)
        self.tick(f"after write {path.name}")

    def append_line(self, path: Path, data: Dict[str, Any]) -> None:
        self.tick(f"before append {path.name}")
        line = json.dumps(data, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            size = os.fstat(fd).st_size
            if size and os.pread(fd, 1, size - 1) != b"\n":  # a power cut tore the last line
                line = b"\n" + line
            view = memoryview(line)
            while view:
                view = view[os.write(fd, view):]
            self.sync_fd(fd)
        finally:
            os.close(fd)
        if not size:
            self.sync_path(path.parent)
        self.tick(f"after append {path.name}")

    def link(self, path: Path, target: Optional[str]) -> None:
        """Point `path` at `target` in one step, or take it away."""
        self.tick(f"before link {path.name}")
        if target is None:
            path.unlink(missing_ok=True)
        else:
            temp = path.with_name(f".{path.name}.new")
            temp.unlink(missing_ok=True)
            os.symlink(target, temp)
            os.replace(temp, path)
        self.sync_path(path.parent)
        self.tick(f"after link {path.name}")

    def rename(self, source: Path, target: Path) -> None:
        self.tick(f"before rename to {target.parent.name}")
        os.rename(source, target)
        self.sync_path(target.parent)
        if source.parent != target.parent:
            self.sync_path(source.parent)
        self.tick(f"after rename to {target.parent.name}")

    def unlink(self, path: Path) -> None:
        self.tick(f"before unlink {path.name}")
        path.unlink(missing_ok=True)
        self.sync_path(path.parent)
        self.tick(f"after unlink {path.name}")

    def discard(self, path: Path) -> None:
        """Delete an unfinished copy this program made itself."""
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)

    def copy_file(self, source: Path, target: Path) -> None:
        """Bytes, mode, times and (as root) owner, through a temporary name in the same folder."""
        temp = target.with_name(TEMP_NAME)
        temp.unlink(missing_ok=True)
        shutil.copy2(source, temp, follow_symlinks=False)
        if os.geteuid() == 0:
            info = source.lstat()
            os.chown(temp, info.st_uid, info.st_gid, follow_symlinks=False)
        if not temp.is_symlink():
            self.sync_path(temp)
        os.replace(temp, target)


TEMP_NAME = ".siso-release-receive.tmp"
