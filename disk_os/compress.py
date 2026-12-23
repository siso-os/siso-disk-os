"""Store installed programs compressed (INV-36, macOS).

`ditto --hfsCompression` writes a file the way macOS stores its own programs: same path, bytes, mode and times, on
about a third of the disk. 23 Dec: 40,000 files of installed programs gave 7 GiB back and ran as before. An update
writes a program in full again, so each clean-up looks at the files that are new since the last one.

Nothing is deleted. Each copy is compared with the file byte for byte, then takes its place in one rename.
"""
from __future__ import annotations

import contextlib
import ctypes
import filecmp
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

from disk_os.finished import in_use
from disk_os.leases import LeaseStore
from disk_os.policy import Policy

SMALLEST = 16 * 1024
WAIT = 24 * 3600.0  # a file changed within a day may still be in the making
COMPRESSED = 0x20  # UF_COMPRESSED
BOOK = "compressed-folders.json"  # folder -> when its last complete look began


class _Ask(ctypes.Structure):  # struct attrlist
    _fields_ = [("count", ctypes.c_ushort), ("reserved", ctypes.c_ushort)] + [
        (kind, ctypes.c_uint) for kind in ("common", "volume", "folder", "file", "extended")]


def own_bytes(path: str) -> int:
    """What deleting the file would give back. Bytes it shares with a clone do not count. 0 when macOS cannot say."""
    ask, answer = _Ask(5, 0, 0, 0, 0, 0, 0x8), ctypes.create_string_buffer(64)  # ATTR_CMNEXT_PRIVATESIZE
    options = 0x20 | 0x1  # FSOPT_ATTR_CMN_EXTENDED, FSOPT_NOFOLLOW
    failed = ctypes.CDLL(None).getattrlist(os.fsencode(path), ctypes.byref(ask), answer, ctypes.c_size_t(64), options)
    return 0 if failed else struct.unpack_from("<q", answer.raw, 4)[0]


def _in_full(path: str, s: os.stat_result, since: float, until: float) -> bool:
    """One of our own plain files, changed in that time. Compressing a clone would cost space instead of saving it."""
    return (stat.S_ISREG(s.st_mode) and s.st_size >= SMALLEST and s.st_nlink == 1 and not getattr(s, "st_flags", 0)
            and s.st_uid == os.getuid() and not s.st_mode & (stat.S_ISUID | stat.S_ISGID)
            and since <= s.st_ctime < until and own_bytes(path) >= max(SMALLEST, 0.9 * s.st_blocks * 512))


def _store(path: str, s: os.stat_result, copy: str) -> int:
    """Bytes saved, or 0 where the file stays as it was: no smaller, changed meanwhile, or macOS refuses."""
    try:
        subprocess.run(["/usr/bin/ditto", "--hfsCompression", path, copy], capture_output=True, timeout=600, check=True)
        new = os.lstat(copy)
        if not new.st_flags & COMPRESSED or new.st_blocks > 0.9 * s.st_blocks:
            return 0
        if any(getattr(new, k) != getattr(s, k) for k in ("st_size", "st_mode", "st_uid", "st_gid", "st_dev")):
            return 0
        if new.st_mtime_ns // 1000 != s.st_mtime_ns // 1000 or not filecmp.cmp(path, copy, shallow=False):
            return 0
        folder = os.path.dirname(path)
        before, now = os.lstat(folder), os.lstat(path)
        if (now.st_ino, now.st_ctime_ns) != (s.st_ino, s.st_ctime_ns) or os.path.realpath(folder) != folder:
            return 0
        os.rename(copy, path)
        os.utime(folder, ns=(before.st_atime_ns, before.st_mtime_ns))
        return (s.st_blocks - new.st_blocks) * 512
    except (OSError, subprocess.SubprocessError):
        return 0
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(copy)


def compress_folders(policy: Policy, store: LeaseStore, dry_run: bool = True, budget_s: float = 600.0) -> dict[str, Any]:
    """The policy's `compress_folders`. A preview counts the files that lie in full. A round that runs out of time
    starts that folder again next time, where the files already done cost nothing."""
    out: dict[str, Any] = {"dry_run": dry_run, "folders": [], "freed_bytes": 0}
    if sys.platform != "darwin" or not policy.compress_folders:
        return out
    end, state = time.monotonic() + budget_s, os.path.dirname(store.db_path)
    book: dict[str, float] = {}
    with contextlib.suppress(OSError, ValueError), open(os.path.join(state, BOOK), encoding="utf-8") as fh:
        book = json.load(fh)
    busy = in_use()  # a program may write to a file it has open, and would then write to the old one
    with tempfile.TemporaryDirectory(prefix="compress-", dir=state) as stage:
        for folder in policy.compress_folders:
            row: dict[str, Any] = {"path": folder, "files": 0, "bytes": 0, "freed_bytes": 0}
            out["folders"].append(row)
            if not os.path.isdir(folder) or os.path.realpath(folder) != folder or policy.classify(folder)[0] == "L0":
                row["skipped"] = "missing, a link, or protected"
                continue
            began = time.time()
            for top, folders, files in os.walk(folder):
                folders[:] = [d for d in folders if d != ".git" and not d.endswith(".app")  # macOS guards its apps
                              and policy.classify(os.path.join(top, d))[0] != "L0"]
                for path in (os.path.join(top, name) for name in files):
                    try:
                        s = os.lstat(path)
                    except OSError:
                        continue
                    if path in busy or not _in_full(path, s, book.get(folder, 0.0) - WAIT, began - WAIT):
                        continue
                    saved = 0 if dry_run else _store(path, s, os.path.join(stage, "copy"))
                    if dry_run or saved:
                        row["files"] += 1
                        row["bytes"] += s.st_blocks * 512
                        row["freed_bytes"] += saved
                    if time.monotonic() > end:
                        break
                if time.monotonic() > end:
                    row["stopped"] = "out of time; the next round goes on"
                    break
            if dry_run:
                continue
            if "stopped" not in row:
                book[folder] = began
            if row["files"]:
                store.record_receipt(tenant="local", action="COMPRESS_FOLDER", level="L1", path=folder, dest_kind="same-place",
                                     dest_ref=folder, proofs=[{"check": "same-bytes-mode-times", **row}])
            if "stopped" in row:
                break
        if not dry_run:
            new = os.path.join(stage, BOOK)
            with open(new, "w", encoding="utf-8") as fh:
                json.dump({k: v for k, v in book.items() if k in policy.compress_folders}, fh)
            os.replace(new, os.path.join(state, BOOK))
    out["freed_bytes"] = sum(r["freed_bytes"] for r in out["folders"])
    return out
