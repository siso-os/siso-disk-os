"""A source file that many working copies hold is stored once (INV-41).

`git worktree add` writes every file again. 24 Dec, one Mac: 127 working copies held 10.3 GiB of tracked files of 16 KiB
or more, and 7.7 GiB of that was the same files again. In 34 hours that Mac wrote and removed about 220 GiB, three
quarters of it such copies and temporary folders. Clearing afterwards never caught up, so a copy now starts small.

The Git object name says which files are probably the same, and a small book remembers one path for each. The bytes are
always compared before anything is shared. On Btrfs the kernel shares in place (INV-16). On APFS, and on Btrfs for a file
that Git wrote a moment ago, a clone takes the file's place. A copy keeps its own files. A later change to one never shows in another.

Packages and build output are the same story: two web builds of one project were 88% the same bytes (24 Dec). Git has no
name for those files, so their place in the copy and their size say which are probably the same. `built` in the policy's
`share` names the folders. A folder with a PostgreSQL database in it is never entered.

Two moments: `born` runs from Git's post-checkout hook, before the command that made the copy returns, and `sweep`
goes over the copies that were there already.

Naming folders never ends, though. With all of that on, the same Mac still held 7.1 GiB of large files twice or more: in
scratch and temporary folders, copied Git packs, one film five times in one build. `anywhere` asks for no name and no
place. Any two large files under the policy's `share.folders` with the same bytes are stored once.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import os
import random
import sqlite3
import stat
import subprocess
import time
import uuid
from collections.abc import Sequence
from typing import Any, NamedTuple

from disk_os.dedupe import (
    TEMP_PREFIX, _SYSTEM, _alloc, _fence, _has_acl, _open_ro, _replace_darwin, _replace_linux, _same_bytes, _Skip, _xattrs,
)
from disk_os.clones import physical_key_fd
from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.scanner import _is_sensitive_ignored
from disk_os.scratch import _git_env, git_run

MIN_BYTES = 4 * 1024  # a smaller file fills one block, and the name and inode it needs anyway cost nearly as much
BUILT_MIN_BYTES = 16 * 1024  # packages are mostly tiny files, and each swap has its price
LARGE_BYTES = 64 * 1024  # `anywhere` reads a little of each file, and this size and up holds nearly all of the bytes
PEEK = 16 * 1024  # from the start and from the end
HELD_S = 60.0  # how long a list of open files counts as true
SETTLE_S = 1800.0  # `sweep` leaves a file alone that changed this recently
BORN_S = 10.0  # a new copy never makes its owner wait longer than this. Large files go first, and `sweep` does the rest
# A program that has one of these open would go on writing to the file that was swapped out.
DATABASES = (".sqlite", ".sqlite3", ".db", ".duckdb", ".mdb", "-wal", "-shm", "-journal")
HOOK = "siso-disk-share"
FICLONE = 0x40049409  # <linux/fs.h>


def roots(policy: Policy) -> tuple[str, ...]:
    return tuple(os.path.realpath(os.path.expanduser(root)) for root in policy.share.get("roots", ()))


class Book:
    """Where each file was last seen, and which copies were done. Only a hint: losing it costs one slower round."""

    def __init__(self, store: LeaseStore) -> None:
        self.new: dict[str, str] = {}  # what this run found, so that a preview, which writes nothing, still tells the truth
        self.db = sqlite3.connect(os.path.join(os.path.dirname(store.db_path), "share.sqlite"), timeout=10.0)
        self.db.execute("CREATE TABLE IF NOT EXISTS seen (oid TEXT PRIMARY KEY, path TEXT NOT NULL) WITHOUT ROWID")
        self.db.execute("CREATE TABLE IF NOT EXISTS done (copy TEXT PRIMARY KEY, stamp TEXT NOT NULL) WITHOUT ROWID")

        self.db.execute("CREATE TABLE IF NOT EXISTS births (ts INTEGER, copy TEXT, files INTEGER, shared INTEGER, bytes INTEGER, seconds REAL)")

    def where(self, oid: str) -> str | None:
        if oid in self.new:
            return self.new[oid]
        row = self.db.execute("SELECT path FROM seen WHERE oid = ?", (oid,)).fetchone()
        return os.fsdecode(bytes.fromhex(row[0])) if row else None

    def learn(self, found: dict[str, str], keep: bool) -> None:
        self.new.update(found)
        if not keep:
            return
        with self.db:
            self.db.executemany("INSERT OR REPLACE INTO seen VALUES (?, ?)",
                                [(oid, os.fsencode(path).hex()) for oid, path in found.items()])

    def forget(self) -> None:
        """Build output gets new names at every build, so places that are gone would pile up."""
        gone = [(oid,) for oid, path in self.db.execute("SELECT oid, path FROM seen").fetchall()
                if not os.path.lexists(os.fsdecode(bytes.fromhex(path)))]
        with self.db:
            self.db.executemany("DELETE FROM seen WHERE oid = ?", gone)

    def stamp(self, copy: str) -> str | None:
        row = self.db.execute("SELECT stamp FROM done WHERE copy = ?", (os.fsencode(copy).hex(),)).fetchone()
        return row[0] if row else None

    def finish(self, copy: str, stamp: str) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO done VALUES (?, ?)", (os.fsencode(copy).hex(), stamp))


def _index(copy: str) -> str:
    rc, out, err = git_run(copy, ["rev-parse", "--path-format=absolute", "--git-path", "index"])
    if rc:
        raise OSError(f"git-cannot-say:{err.strip()[:120]}")
    return os.fsdecode(out).rstrip("\n")


def _stamp(index: str, built: Sequence[str] = ()) -> str:
    st = os.stat(index)
    out = f"{st.st_mtime_ns}:{st.st_size}"
    for folder in built:
        with contextlib.suppress(OSError):  # a build or an install adds or replaces something at the top of its folder
            newest = max([os.stat(folder).st_mtime_ns, *(one.stat(follow_symlinks=False).st_mtime_ns for one in os.scandir(folder))])
            out += f"|{newest}"
    return out


def _built(copy: str, policy: Policy) -> list[str]:
    """The folders in this copy that Git ignores whole and the policy's `built` names."""
    names = set(policy.share.get("built", ()))
    if not names:
        return []
    rc, out, err = git_run(copy, ["ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"])
    if rc:
        raise OSError(f"git-cannot-say:{err.strip()[:120]}")
    rows = [os.fsdecode(row).rstrip("/") for row in out.split(b"\0") if row.endswith(b"/")]
    return sorted(os.path.join(copy, row) for row in rows if os.path.basename(row) in names)


def _built_files(copy: str, folders: Sequence[str]) -> list[tuple[str, str, os.stat_result]]:
    found, todo = [], list(folders)
    while todo:
        with contextlib.suppress(OSError):
            entries = list(os.scandir(todo.pop()))
            if any(one.name in ("PG_VERSION", ".git") for one in entries):
                continue
            for one in entries:
                if one.is_dir(follow_symlinks=False):
                    todo.append(one.path)
                elif one.is_file(follow_symlinks=False) and not _is_sensitive_ignored(one.name):
                    st = one.stat(follow_symlinks=False)
                    if st.st_size >= BUILT_MIN_BYTES:
                        found.append((f"{st.st_size}:{os.path.relpath(one.path, copy)}", one.path, st))
    return sorted(found, key=lambda one: -one[2].st_size)


def _know_again(copy: str) -> None:
    """A clone has another inode, so Git would read each swapped file again at every look. Let it look once, and put the
    index's time back: that time tells Disk OS when somebody last worked here."""
    index = _index(copy)
    before = os.stat(index)
    env = {key: value for key, value in _git_env().items() if key != "GIT_OPTIONAL_LOCKS"}
    subprocess.run(["git", "-C", copy, "status", "--porcelain", "-uno"], env=env, capture_output=True, timeout=120, check=False)
    os.utime(index, ns=(before.st_atime_ns, before.st_mtime_ns))


def _clone_over(src: int, folder: str, name: str, st: os.stat_result) -> None:
    """Linux, for a file that was only just written. The kernel's own sharing first writes such a file out and waits, 23 ms
    each on a busy disk (24 Dec: 1,291 files in 30 s). A clone put in its place means it is never written at all."""
    tmp = f"{TEMP_PREFIX}{uuid.uuid4().hex[:12]}"
    dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    made = False
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        made = True
        try:
            fresh = os.fstat(fd)
            if (fresh.st_uid, fresh.st_gid) != (st.st_uid, st.st_gid):
                raise _Skip("owner-differs")
            fcntl.ioctl(fd, FICLONE, src)
            os.fchmod(fd, stat.S_IMODE(st.st_mode))
            os.utime(fd, ns=(st.st_atime_ns, st.st_mtime_ns))
        finally:
            os.close(fd)
        if _fence(os.stat(name, dir_fd=dfd, follow_symlinks=False)) != _fence(st):
            raise _Skip("target-changed")
        os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        made = False
    finally:
        if made:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=dfd)
        os.close(dfd)


def _one(source: str, path: str, st: os.stat_result, apply: bool, new: bool = False) -> bool:
    """True when `path` now shares (or, in a preview, could share) what `source` holds. False when it does already."""
    with contextlib.ExitStack() as after:
        src = _open_ro(source)
        after.callback(os.close, src)
        tgt = _open_ro(path)
        after.callback(os.close, tgt)
        src_st = os.fstat(src)
        if not stat.S_ISREG(src_st.st_mode) or src_st.st_size != st.st_size or src_st.st_dev != st.st_dev:
            raise _Skip("source-moved-on")
        key = physical_key_fd(src)
        if key is not None and key == physical_key_fd(tgt):
            return False
        in_place = _SYSTEM == "Linux" and not new
        if not in_place:  # a clone brings the source's tags and access list along, so they must match
            if getattr(src_st, "st_flags", 0):
                raise _Skip("source-moved-on")
            if st.st_uid != os.getuid():
                raise _Skip("owner-differs")
            tags = _xattrs(src)
            if tags is None or tags != _xattrs(tgt):
                raise _Skip("xattrs-differ")
            if _SYSTEM == "Darwin" and (_has_acl(src) is not False or _has_acl(tgt) is not False):
                raise _Skip("acl-present")
        if not (in_place and apply) and not _same_bytes(src, tgt, st.st_size):  # in place, the kernel compares
            raise _Skip("source-moved-on")
        if _fence(os.fstat(tgt)) != _fence(st):
            raise _Skip("target-changed")
        if not apply:
            return True
        if in_place:
            _replace_linux(src, tgt, st.st_size)
            return True
        if _SYSTEM not in ("Darwin", "Linux"):
            raise _Skip("unsupported-os")
        folder, name = os.path.split(path)
        before = os.stat(folder)
        try:
            if _SYSTEM == "Darwin":
                _replace_darwin(src, _fence(src_st), folder, name, st)
            else:
                _clone_over(src, folder, name, st)
        finally:  # the swap is not somebody at work in this folder
            with contextlib.suppress(OSError):
                os.utime(folder, ns=(before.st_atime_ns, before.st_mtime_ns))
        return True


def _large_first(copy: str, listed: bytes, smallest: int) -> list[tuple[str, str, os.stat_result]]:
    found = []
    for row in listed.split(b"\0"):
        meta, _, name = row.partition(b"\t")
        if not meta.startswith(b"100"):
            continue
        path = os.path.join(copy, os.fsdecode(name))
        with contextlib.suppress(OSError):  # outside the sparse checkout, or deleted
            st = os.lstat(path)
            if stat.S_ISREG(st.st_mode) and st.st_size >= smallest:
                found.append((meta.split()[1].decode(), path, st))
    return sorted(found, key=lambda one: -one[2].st_size)


def share_copy(copy: str, book: Book, policy: Policy, apply: bool, new: bool = False, held: frozenset[str] = frozenset(),
               deadline: float | None = None, built: Sequence[str] = ()) -> dict[str, Any]:
    """Share one working copy's files with those the book knows. An L0 copy only lends its files."""
    out: dict[str, Any] = {"copy": copy, "files": 0, "shared": 0, "shared_bytes": 0, "already": 0, "skipped": {}, "later": False}
    lends_only = policy.classify(copy)[0] == "L0"
    rc, listed, err = git_run(copy, ["ls-files", "-s", "-z"])
    if rc:
        raise OSError(f"git-cannot-say:{err.strip()[:120]}")
    learned: dict[str, str] = {}
    smallest = int(policy.share.get("min_kib", MIN_BYTES // 1024)) * 1024
    recent = time.time() - SETTLE_S
    tracked = _large_first(copy, listed, smallest)
    git_should_look = False

    def skip(why: str) -> None:
        why = why.split(":", 1)[0] if not why.startswith("RACE") else why
        out["skipped"][why] = out["skipped"].get(why, 0) + 1

    try:
        for at, (oid, path, st) in enumerate(tracked + _built_files(copy, built)):
            if deadline is not None and time.monotonic() > deadline:
                out["later"] = True
                break
            out["files"] += 1
            if st.st_nlink != 1 or getattr(st, "st_flags", 0):
                skip("hardlink-or-flags")
                continue
            source = learned.get(oid) or book.where(oid)
            if source is None or source == path or not os.path.lexists(source):
                learned[oid] = path
                continue
            if lends_only:
                continue
            if not new and _SYSTEM == "Darwin":  # on Linux the kernel shares in place, whoever has the file open
                if st.st_mtime > recent or at >= len(tracked) and st.st_ctime > recent:  # a package brings an old time along
                    skip("just-changed")
                    out["later"] = True
                    continue
                if path in held or path.lower().endswith(DATABASES):
                    skip("may-be-open")
                    continue
            try:
                if _one(source, path, st, apply, new):
                    out["shared"] += 1
                    out["shared_bytes"] += _alloc(st)
                    git_should_look |= at < len(tracked)
                else:
                    out["already"] += 1
            except _Skip as exc:
                if str(exc) in ("source-moved-on", "kernel-says-differs"):
                    learned[oid] = path
                skip(str(exc))
            except OSError as exc:
                if exc.errno in (errno.ENOSPC, errno.EROFS):
                    raise
                skip(f"oserror-{errno.errorcode.get(exc.errno or 0, exc.errno)}")
            except UnicodeEncodeError:
                skip("name-not-utf8")
    finally:
        book.learn(learned, keep=apply)
        if apply and git_should_look and (new or _SYSTEM == "Darwin"):
            _know_again(copy)
    return out


def sweep(policy: Policy, store: LeaseStore, apply: bool = False, only: list[str] | None = None, budget_s: float = 120.0) -> dict[str, Any]:
    """Every copy under the policy's `share.roots` that changed since it was last done."""
    from disk_os.finished import _copies, in_use

    where = roots(policy)
    out: dict[str, Any] = {"mode": "apply" if apply else "dry-run", "copies": 0, "unchanged": 0, "shared": 0, "shared_bytes": 0,
                           "already": 0, "skipped": {}, "errors": [], "stopped": False, "most": []}
    if not where:
        return {**out, "off": True}
    deadline = time.monotonic() + budget_s
    held = frozenset(in_use()) if apply and _SYSTEM == "Darwin" else frozenset()
    book = Book(store)
    with contextlib.closing(book.db):
        copies = [os.path.realpath(path) for path in only or _copies(where)]
        random.shuffle(copies)  # a copy that never rests must not use up the time of those after it, run after run
        for copy in copies:
            if ".siso-quarantine" in copy or not any(copy.startswith(root + os.sep) for root in where):
                continue
            if time.monotonic() > deadline:
                out["stopped"] = True
                break
            try:
                index, built = _index(copy), _built(copy, policy)
                if not only and book.stamp(copy) == _stamp(index, built):
                    out["unchanged"] += 1
                    continue
                one = share_copy(copy, book, policy, apply, held=held, deadline=deadline, built=built)
                if apply and not one["later"]:
                    book.finish(copy, _stamp(index, built))
            except (OSError, subprocess.SubprocessError) as exc:
                if getattr(exc, "errno", None) == errno.ENOSPC:
                    raise
                out["errors"].append({"copy": copy, "why": str(exc)[:160]})
                continue
            out["copies"] += 1
            for key in ("shared", "shared_bytes", "already"):
                out[key] += one[key]
            for why, count in one["skipped"].items():
                out["skipped"][why] = out["skipped"].get(why, 0) + count
            if one["shared"]:
                out["most"].append({"copy": copy, "bytes": one["shared_bytes"], "files": one["shared"]})
        if apply and not out["stopped"]:
            book.forget()
    out["most"] = sorted(out["most"], key=lambda one: -one["bytes"])[:20]
    return out


class Large(NamedTuple):
    path: str
    area: str  # the folder right under one of `share.folders`: a scratch folder, or a repository's copies
    copy: str  # the Git copy it lies in, or ""
    st: os.stat_result


def _large_files(policy: Policy, deadline: float) -> tuple[list[list[Large]], bool]:
    """Files that have another of their size, the largest gain first, and whether the walk saw everything."""
    found: dict[tuple[int, int], list[Large]] = {}
    todo: list[tuple[str, str, str, int]] = []
    for root in {os.path.realpath(os.path.expanduser(folder)) for folder in policy.share.get("folders", ())}:
        with contextlib.suppress(OSError):
            todo += [(one.path, one.path, "", one.stat(follow_symlinks=False).st_dev) for one in os.scandir(root)
                     if one.is_dir(follow_symlinks=False)]
    random.shuffle(todo)  # when time runs out, the next run meets the others
    while todo and time.monotonic() < deadline:
        folder, area, copy, dev = todo.pop()
        if os.path.basename(folder) in (".git", ".siso-quarantine") or policy.classify(folder)[0] == "L0":
            continue
        with contextlib.suppress(OSError):
            entries = list(os.scandir(folder))
            names = {one.name for one in entries}
            if "PG_VERSION" in names:
                continue
            copy = folder if ".git" in names else copy
            for one in entries:
                with contextlib.suppress(FileNotFoundError):
                    st = one.stat(follow_symlinks=False)
                    if st.st_dev != dev:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        todo.append((one.path, area, copy, dev))
                    elif (stat.S_ISREG(st.st_mode) and st.st_size >= LARGE_BYTES and st.st_blocks and st.st_nlink == 1
                          and st.st_uid == os.getuid() and not getattr(st, "st_flags", 0) and not one.name.startswith(TEMP_PREFIX)
                          and not one.name.lower().endswith(DATABASES) and not _is_sensitive_ignored(one.name)):
                        found.setdefault((dev, st.st_size), []).append(Large(one.path, area, copy, st))
    alike = [files for files in found.values() if len(files) > 1]
    return sorted(alike, key=lambda files: -files[0].st.st_size * (len(files) - 1)), not todo


def _same_ends(files: list[Large]) -> list[list[list[Large]]]:
    """Groups that start and end the same. In each, the files that share their blocks already lie together, most first."""
    looks: dict[bytes, dict[Any, list[Large]]] = {}
    for one in files:
        with contextlib.suppress(OSError, _Skip):
            fd = _open_ro(one.path)
            try:
                look = hashlib.blake2b(os.pread(fd, PEEK, 0) + os.pread(fd, PEEK, one.st.st_size - PEEK)).digest()
                looks.setdefault(look, {}).setdefault(physical_key_fd(fd) or one.path, []).append(one)
            finally:
                os.close(fd)
    return [sorted(blocks.values(), key=len, reverse=True) for blocks in looks.values()]


def _shared(sources: list[str], one: Large, held: set[str], recent: float, apply: bool) -> str:
    """"" when the file now shares (or could share) what one of the sources holds, else the reason why not."""
    if _SYSTEM == "Darwin":  # on Linux the kernel shares in place, whoever has the file open
        if max(one.st.st_mtime, one.st.st_ctime) > recent:
            return "just-changed"
        if one.path in held:
            return "may-be-open"
    for source in sources:
        try:
            _one(source, one.path, one.st, apply)
            return ""
        except _Skip as exc:
            why = str(exc)
            if why not in ("source-moved-on", "kernel-says-differs"):
                return why if why.startswith("RACE") else why.split(":", 1)[0]
        except (OSError, UnicodeEncodeError) as exc:
            if getattr(exc, "errno", None) in (errno.ENOSPC, errno.EROFS):
                raise
            return type(exc).__name__
    return "differs"


def anywhere(policy: Policy, apply: bool = False, budget_s: float = 300.0) -> dict[str, Any]:
    """Every large file under the policy's `share.folders` that is stored more than once. It says what came free, not
    what was swapped: blocks come free when the last file that had them has let go."""
    from disk_os.finished import in_use

    out: dict[str, Any] = {"mode": "apply" if apply else "dry-run", "files": 0, "shared": 0, "shared_bytes": 0, "already": 0,
                           "skipped": {}, "stopped": False, "most": []}
    if not policy.share.get("folders"):
        return {**out, "off": True}
    deadline = time.monotonic() + budget_s
    alike, saw_all = _large_files(policy, deadline - budget_s * 0.4)
    out["stopped"] = not saw_all
    recent = time.time() - SETTLE_S
    held: set[str] = set()
    asked = -HELD_S
    most: dict[str, int] = {}
    swapped: dict[str, list[str]] = {}
    try:
        for files in alike:
            if time.monotonic() > deadline:
                out["stopped"] = True
                break
            if apply and _SYSTEM == "Darwin" and time.monotonic() - asked > HELD_S:
                held, asked = in_use(), time.monotonic()
            out["files"] += len(files)
            for first, *others in _same_ends(files):
                out["already"] += len(first) - 1
                sources = [first[0].path]
                for block in others:
                    why = [_shared(sources, one, held, recent, apply) for one in block]
                    assert len(block) == len(why)
                    for one, reason in zip(block, why):
                        if reason:
                            out["skipped"][reason] = out["skipped"].get(reason, 0) + 1
                        else:
                            out["shared"] += 1
                            swapped.setdefault(one.copy, []).append(one.path)
                    if "differs" in why and len(sources) < 8:  # it only starts and ends the same: others may be like this one
                        sources.append(block[why.index("differs")].path)
                    if not any(why):
                        size = _alloc(block[0].st)
                        out["shared_bytes"] += size
                        most[block[0].area] = most.get(block[0].area, 0) + size
    finally:
        for copy, paths in swapped.items() if apply and _SYSTEM == "Darwin" else ():
            if time.monotonic() > deadline + 30:  # Git reads the rest again by itself, once, when somebody asks it
                break
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                if copy and git_run(copy, ["ls-files", "-z", "--", *paths[:1000]])[1]:
                    _know_again(copy)
    out["most"] = [{"folder": area, "bytes": size} for area, size in sorted(most.items(), key=lambda row: -row[1])[:20]]
    return out


def born(copy: str, policy: Policy, store: LeaseStore) -> dict[str, Any]:
    """For a copy Git has just written. Outside the policy's roots nothing happens."""
    copy = os.path.realpath(copy)
    if not any(copy.startswith(root + os.sep) for root in roots(policy)):
        return {"off": True}
    book = Book(store)
    start = time.monotonic()
    with contextlib.closing(book.db):
        done = share_copy(copy, book, policy, apply=True, new=True, deadline=start + BORN_S)
        done["seconds"] = round(time.monotonic() - start, 2)
        with book.db:
            book.db.execute("DELETE FROM births WHERE ts < ?", (int(time.time()) - 30 * 86400,))
            book.db.execute("INSERT INTO births VALUES (?, ?, ?, ?, ?, ?)", (
                int(time.time()), os.fsencode(copy).hex(), done["files"], done["shared"], done["shared_bytes"], done["seconds"]))
    return done


def at_birth() -> int:
    policy = Policy.load()
    if policy.share:
        born(os.getcwd(), policy, LeaseStore())
    return 0


def _script() -> str:
    """The hook by the name that outlives an update: every release has a folder of its own, and old ones are removed."""
    here = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "bin", "born")
    lasting = os.path.expanduser("~/.local/share/siso-disk/bin/born")
    return lasting if os.path.realpath(lasting) == here else here


def hook(on: bool, script: str = "") -> str:
    """Git 2.54 and later read hooks from the settings, beside a repository's own. The last word is `:`, to which Git adds
    its arguments, so making a copy never fails because of this, not even while Disk OS itself is being replaced."""
    script = script or _script()
    if on:
        for key, value in (("command", f'f="{script}"; [ -x "$f" ] && "$f" "$@"; :'), ("event", "post-checkout")):
            subprocess.run(["git", "config", "--global", "--replace-all", f"hook.{HOOK}.{key}", value], check=True, timeout=15)
    else:
        subprocess.run(["git", "config", "--global", "--remove-section", f"hook.{HOOK}"], check=False, capture_output=True, timeout=15)
    return subprocess.run(["git", "hook", "list", "post-checkout"], capture_output=True, text=True, check=False, timeout=15).stdout.strip()
