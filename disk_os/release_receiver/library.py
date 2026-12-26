"""The folder of files that belongs with the database: list it, copy it, put it back."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Dict, FrozenSet

from .disk import TEMP_NAME, Disk, sha256_file
from .errors import Refused

Tree = Dict[str, str]


def scan(root: Path, skip: FrozenSet[Path] = frozenset()) -> Tree:
    """Relative path to kind, mode and content. A missing folder reads as an empty one."""
    tree: Tree = {}
    if not root.is_dir():
        return tree

    def fail(error: OSError) -> None:
        raise error  # an unreadable folder must never look like an empty one

    for folder, names, files in os.walk(root, onerror=fail):
        for name in names + files:
            path = Path(folder) / name
            if name == TEMP_NAME or path in skip:
                continue
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                entry = "link " + os.readlink(path)
            elif stat.S_ISDIR(mode):
                entry = f"dir {stat.S_IMODE(mode):o}"
            elif stat.S_ISREG(mode):
                entry = f"file {stat.S_IMODE(mode):o} {sha256_file(path)}"
            else:
                raise Refused("library_has_special_file")
            tree[path.relative_to(root).as_posix()] = entry
    return tree


def digest(tree: Tree) -> str:
    return hashlib.sha256(json.dumps(tree, sort_keys=True).encode()).hexdigest()


def between(live: Tree, one: Tree, two: Tree) -> bool:
    """True when every entry is exactly as in `one` or `two`: a copy cut short, with nobody else's work in it."""
    return all(live.get(path) in (one.get(path), two.get(path)) for path in {*live, *one, *two})


def mirror(source: Path, target: Path, want: Tree, disk: Disk, skip: FrozenSet[Path] = frozenset()) -> None:
    """Make `target` equal `want`, whose files are in `source`. Safe to run again after it was cut short."""
    disk.mkdir(target)
    have = scan(target, skip)
    folders = {target}
    for path in sorted(have, reverse=True):  # children before their folder
        if path in want and want[path].split()[0] == have[path].split()[0]:
            continue
        disk.tick("library remove")
        old = target / path
        folders.add(old.parent)
        if have[path].startswith("dir "):
            try:
                old.rmdir()
            except OSError:  # it still holds a file we skip, such as the database
                pass
        else:
            old.unlink()
    for path, entry in sorted(want.items()):
        if have.get(path) == entry:
            continue
        disk.tick("library write")
        new = target / path
        if entry.startswith("dir "):
            new.mkdir(exist_ok=True)
            new.chmod(int(entry.split()[1], 8) | 0o700)
            if os.geteuid() == 0:
                owner = (source / path).stat()
                os.chown(new, owner.st_uid, owner.st_gid)
        else:
            disk.copy_file(source / path, new)
        folders.add(new.parent)
    for path, entry in sorted(want.items(), reverse=True):  # exact folder modes last: one may be read-only
        if entry.startswith("dir "):
            (target / path).chmod(int(entry.split()[1], 8))
    for folder in folders:
        if folder.is_dir():
            disk.sync_path(folder)
