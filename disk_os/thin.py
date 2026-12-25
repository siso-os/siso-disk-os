"""Take old, large files out of a partial clone's packs (INV-37).

A partial clone (`git clone --filter=blob:none`) downloads a file's contents when they are first asked for, and keeps them
for ever. 23 Dec: two such stores held 27,000 files of 100 KB or more that nothing here used any more, 3.7 GiB.

A file goes only when all of this is true: it was downloaded (`.promisor` packs); the remote, asked now, lists a commit that
contains it; and no ref that is only ours, working copy, index or commit of the last 14 days does. Git downloads it again
when asked. Commits and folders stay, so the history still reads offline.
"""
from __future__ import annotations

import contextlib
import glob
import heapq
import itertools
import os
import re
import signal
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any, Iterable, Iterator

from disk_os.leases import LeaseStore
from disk_os.packs import SPARE
from disk_os.policy import Policy
from disk_os.reapers import discover_git_dirs
from disk_os.scratch import _git_env, git_run

LARGE = 100 * 1024
DAYS = 14
WORTH = 256 * 1024**2  # less than this is not worth rewriting a store for
SUBPROCESS_TIMEOUT_S = 300.0


def _lines(repo: str, *args: str, feed: Iterable[bytes] = (), timeout_s: float = SUBPROCESS_TIMEOUT_S) -> Iterator[bytes]:
    """What git prints, a line at a time: a store can hold a million objects. Read it to the end, or a failure stays unseen."""
    with tempfile.TemporaryFile() as sent, tempfile.TemporaryFile() as err:
        sent.writelines(line + b"\n" for line in feed)
        sent.seek(0)
        with subprocess.Popen(
            ["git", "-C", repo, "--no-replace-objects", *args],
            stdin=sent,
            stdout=subprocess.PIPE,
            stderr=err,
            env=_git_env(),
            start_new_session=True,
        ) as proc:
            timed_out = threading.Event()

            def _kill() -> None:
                if proc.poll() is None:
                    timed_out.set()
                    with contextlib.suppress(OSError):
                        os.killpg(proc.pid, signal.SIGKILL)
                    with contextlib.suppress(OSError):
                        proc.kill()

            timer = threading.Timer(timeout_s, _kill)
            timer.daemon = True
            timer.start()
            try:
                assert proc.stdout is not None
                for line in proc.stdout:
                    if timed_out.is_set():
                        break
                    yield line.rstrip(b"\n")
            finally:
                timer.cancel()
                if timed_out.is_set():
                    with contextlib.suppress(OSError):
                        os.killpg(proc.pid, signal.SIGKILL)
                    with contextlib.suppress(OSError):
                        proc.kill()
        if timed_out.is_set():
            raise TimeoutError(f"git {' '.join(args)[:80]} timed out after {timeout_s:.1f}s")
        if proc.returncode:
            err.seek(0)
            raise OSError(f"git {' '.join(args)[:80]}: {err.read()[-200:].decode('utf-8', 'replace').strip()}")


def _names(packs: Iterable[str]) -> Iterator[bytes]:
    """Every object in these packs once, in order, as git's own `.idx` files list them."""
    def one(pack: str) -> Iterator[bytes]:
        with open(pack + ".idx", "rb") as fh:
            data = fh.read()
        if data[:8] != b"\xfftOc\x00\x00\x00\x02":
            raise OSError(f"not an index this code can read: {pack}.idx")
        count = struct.unpack(">I", data[1028:1032])[0]
        return (data[i:i + 20].hex().encode() for i in range(1032, 1032 + 20 * count, 20))
    return (name for name, _ in itertools.groupby(heapq.merge(*map(one, packs))))


def _reached(repo: str, large: dict[bytes, int], tips: Iterable[bytes], *how: str) -> set[bytes]:
    found = _lines(repo, "rev-list", "--objects", "--missing=allow-any", *how, "--stdin", feed=tips)
    return {line[:40] for line in found if line[:40] in large}


def _can_go(repo: str, remote: str, packs: list[str]) -> dict[bytes, int]:
    """name -> bytes on disk of the files that can go."""
    large: dict[bytes, int] = {}
    for line in _lines(repo, "cat-file", "--batch-check=%(objecttype) %(objectsize) %(objectsize:disk) %(objectname)",
                       feed=_names(packs)):
        if line.startswith(b"blob "):
            _, size, disk, name = line.split()
            if int(size) >= LARGE:
                large[name] = int(disk)
    listed = {line.split()[0] for line in _lines(repo, "ls-remote", remote)}
    known = (line.split() for line in _lines(repo, "cat-file", "--batch-check=%(objectname) %(objecttype)", feed=sorted(listed)))
    theirs = [name for name, kind, *_ in known if kind in (b"commit", b"tag")]
    if not large or not theirs:
        return {}
    ours = {line[5:] for line in _lines(repo, "worktree", "list", "--porcelain") if line.startswith(b"HEAD ")} - {b"0" * 40}
    for line in _lines(repo, "for-each-ref", "--format=%(refname) %(objectname) %(creatordate:unix)"):
        ref, name, *when = line.split()
        if not ref.startswith((b"refs/remotes/", b"refs/tags/")) or when and time.time() - int(when[0]) < DAYS * 86400:
            ours.add(name)
    used = _reached(repo, large, ours, "--no-walk", "--indexed-objects") | _reached(
        repo, large, ours, f"--since={DAYS}.days.ago")
    return {name: large[name] for name in _reached(repo, large, theirs) - used}


def _swap(repo: str, folder: str, packs: list[str], drop: dict[bytes, int]) -> None:
    """One new pack in the place of `packs`, without `drop`. Git's own order: the new one in, then the old ones out."""
    def stay() -> Iterator[bytes]:
        return (name for name in _names(packs) if name not in drop)
    made = os.path.join(folder, "tmp_pack_thin")  # `git-garbage` sweeps `tmp_pack_*` if this is cut off
    try:
        (mark,) = _lines(repo, "-c", "pack.threads=2", "-c", "pack.windowMemory=128m", "pack-objects", "-q",
                         "--delta-base-offset", made, feed=stay())
        new, final = f"{made}-{mark.decode()}", os.path.join(folder, f"pack-{mark.decode()}")
        with open(new + ".promisor", "w", encoding="utf-8"):
            pass
        if any(a != b for a, b in itertools.zip_longest(_names([new]), stay())):
            raise OSError("the new pack does not hold exactly what stays")
        for _ in _lines(repo, "verify-pack", new + ".idx"):
            pass
        if not all(os.path.exists(pack + ".pack") for pack in packs):
            raise OSError("the packs changed meanwhile")
        for end in ("promisor", "rev", "pack", "idx"):
            with contextlib.suppress(FileNotFoundError):
                os.rename(f"{new}.{end}", f"{final}.{end}")
    finally:
        for left in glob.glob(glob.escape(made) + "-*"):
            os.unlink(left)
    old = [pack for pack in packs if pack != final]
    if os.path.exists(os.path.join(folder, "multi-pack-index")):
        gone = {os.path.basename(pack) + ".idx" for pack in old}
        left_in = sorted(n.encode() for n in os.listdir(folder) if n.startswith("pack-") and n.endswith(".idx") and n not in gone)
        for _ in _lines(repo, "multi-pack-index", "write", "--stdin-packs", feed=left_in):
            pass
    for pack in old:
        for end in ("idx", "rev", "bitmap", "promisor", "pack"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(f"{pack}.{end}")
    lost = sum(line.endswith(b" missing") for line in _lines(repo, "cat-file", "--batch-check", feed=_names([final])))
    if lost:
        raise OSError(f"{lost} objects that should have stayed are missing; `git fetch --refetch` brings them back")


def _borrowers(policy: Policy, objects: str) -> list[str]:
    """Clones that read this store's objects as their own (`git clone --shared`). They would not know to download."""
    found = []
    for git_dir in discover_git_dirs(policy.git_garbage_roots):
        theirs = os.path.join(git_dir, "objects")
        with contextlib.suppress(OSError), open(os.path.join(theirs, "info", "alternates"), encoding="utf-8") as fh:
            if any(os.path.realpath(os.path.join(theirs, line.strip())) == objects for line in fh if line.strip()):
                found.append(git_dir)
    return found


def _thin(repo: str, policy: Policy, dry_run: bool) -> dict[str, Any]:
    def ask(*args: str) -> str:
        return git_run(repo, list(args))[1].decode("utf-8", "replace").strip()
    objects = os.path.realpath(os.path.join(ask("rev-parse", "--path-format=absolute", "--git-common-dir"), "objects"))
    folder = os.path.join(objects, "pack")
    remotes = re.findall(r"^remote\.(.+)\.partialclonefilter blob:none$", ask("config", "--get-regexp", r"^remote\..*\.partialclonefilter$"), re.M)
    if len(remotes) != 1 or ask("config", "--type=bool", f"remote.{remotes[0]}.promisor") != "true":
        return {"held": "not a `blob:none` clone of one remote"}
    if ask("rev-parse", "--show-object-format") != "sha1" or os.path.exists(os.path.join(folder, "multi-pack-index.d")):
        return {"held": "a kind of store this code cannot rewrite"}
    borrowers = _borrowers(policy, objects)
    if borrowers:
        return {"held": f"{borrowers[0]} borrows its objects"}
    packs = [p[:-9] for p in glob.glob(glob.escape(folder) + "/pack-*.promisor") if not os.path.exists(p[:-9] + ".keep")]
    drop = _can_go(repo, remotes[0], packs) if packs else {}
    size, less = sum(os.path.getsize(p + ".pack") for p in packs), sum(drop.values())
    row: dict[str, Any] = {"remote": remotes[0], "files": len(drop), "bytes": less, "store_bytes": size}
    if less < WORTH:
        return {**row, "held": "too little to gain"}
    disk = os.statvfs(folder)
    if disk.f_bavail * disk.f_frsize < size - less + SPARE:
        return {**row, "held": "too little free space to write the new pack"}
    if not dry_run:
        _swap(repo, folder, packs, drop)
        row["freed_bytes"] = size - sum(os.path.getsize(p[:-9] + ".pack") for p in glob.glob(glob.escape(folder) + "/pack-*.promisor"))
    return row


def thin_clones(policy: Policy, store: LeaseStore, dry_run: bool = True) -> dict[str, Any]:
    """The policy's `thin_clones`, one after the other. A store that cannot be read or proven stays as it is."""
    repos: list[dict[str, Any]] = []
    for repo in policy.thin_clones:
        row: dict[str, Any] = {"path": repo}
        try:
            row.update(_thin(repo, policy, dry_run))
        except (OSError, ValueError) as exc:
            row["error"] = str(exc)[:300]
        repos.append(row)
        if "freed_bytes" in row:
            store.record_receipt(tenant="local", action="THIN_CLONE", level="L1", path=repo, dest_kind="remote",
                                 dest_ref=row["remote"], proofs=[{"check": "remote-lists-a-commit-with-each-file", **row}])
    return {"dry_run": dry_run, "repos": repos, "freed_bytes": sum(r.get("freed_bytes", 0) for r in repos)}
