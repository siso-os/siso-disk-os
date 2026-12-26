"""Unpack a release: plain files and folders only, nothing outside its own folder."""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import tarfile
from typing import Dict
import zlib

from .disk import Disk
from .errors import Refused

META_NAME = ".bedrock-release.json"
MAX_MEMBERS = 200_000


def _name(member: tarfile.TarInfo) -> str:
    name = member.name[2:] if member.name.startswith("./") else member.name
    parts = PurePosixPath(name).parts
    if member.isdir() and name in (".", ""):
        return ""
    if (not (member.isreg() or member.isdir()) or not parts or name.startswith("/") or ".." in parts
            or "\\" in name or any(ord(c) < 32 for c in name) or parts[0] == META_NAME):
        raise Refused("archive_unsafe")
    return "/".join(parts)


def inspect(path: Path) -> Dict[str, int]:
    """Read every header before a byte is unpacked. Returns the regular files and their sizes."""
    files: Dict[str, int] = {}
    seen = set()
    try:
        with tarfile.open(path, "r:gz") as archive:
            for count, member in enumerate(archive):
                name = _name(member)
                if count >= MAX_MEMBERS or name in seen:
                    raise Refused("archive_unsafe")
                if name:
                    seen.add(name)
                if member.isreg():
                    files[name] = member.size
    except (tarfile.TarError, OSError, EOFError, ValueError, zlib.error):
        raise Refused("archive_unreadable") from None
    if not files:
        raise Refused("archive_empty")
    return files


def unpack(path: Path, target: Path, disk: Disk) -> None:
    folders = {target}
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            name = _name(member)
            if not name:
                continue
            place = target / name
            folder = place if member.isdir() else place.parent
            folder.mkdir(parents=True, exist_ok=True)
            while folder != target:
                folders.add(folder)
                folder = folder.parent
            if member.isdir():
                continue
            source = archive.extractfile(member)
            assert source is not None  # inspect() let only regular files through
            with open(place, "xb") as out:  # "x": two names that are one on this disk do not overwrite each other
                for chunk in iter(lambda: source.read(1 << 20), b""):
                    out.write(chunk)
                out.flush()
                os.fchmod(out.fileno(), 0o755 if member.mode & 0o111 else 0o644)
                os.fsync(out.fileno())
    for folder in folders:
        disk.sync_path(folder)
