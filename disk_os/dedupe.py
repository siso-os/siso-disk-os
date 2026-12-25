"""Content-verified dedupe of dependency trees across sibling worktrees (INV-16).

Lanes of one repo carry near-identical `node_modules`. When a lane is installed with `npm ci` instead of cloned from
a deps store, every byte is a private copy (11 Dec: three lanes held ~1.9 GiB each that 27 sibling lanes
shared as one APFS clone). This module turns byte-identical files into clones of one physical file:

- macOS APFS: `fclonefileat(2)` from an open, fenced source fd into a temp name beside the target, copy the target's
  mode and times onto the clone, then `renameatx_np(RENAME_SWAP)` and verify the swapped-out file is still the
  target we compared (same inode, size, mtime); otherwise swap back. Contents never change.
- Linux Btrfs/XFS: `FIDEDUPERANGE`, where the kernel compares the bytes under lock and shares extents in place.

Per relative path the source is the physical copy most members already share (majority first-extent key), so files
that are already clones of each other are never read and never churned. A file is skipped on any doubt: different
size, mode, xattrs (bar the kernel's provenance tag) or flags, hardlinked, changed during the run, or a target lane that is L0 or still installing.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import fcntl
import glob
import os
import platform
import stat as stat_mod
import struct
import time
import uuid
from typing import Any

from disk_os.clones import physical_key_fd
from disk_os.policy import Policy

_SYSTEM = platform.system()
CHUNK = 1 << 20
TEMP_PREFIX = ".siso-dd-"  # never deduped, never deleted by the walk; a crash can leave one (identical bytes)
SETTLE_SECONDS = 1800  # a lane whose dependency dir changed this recently may still be installing
RENAME_SWAP = 0x00000002
FIDEDUPERANGE = 0xC0189436
_FDR_HDR = struct.Struct("=QQHHI")
_FDR_INFO = struct.Struct("=qQQiI")
FILE_DEDUPE_RANGE_SAME = 0
DEDUPE_MAX_LEN = 16 * 1024 * 1024

_libc: Any = None


def _darwin_libc() -> Any:
    global _libc
    if _libc is None:
        lib = ctypes.CDLL(ctypes.util.find_library("System") or "/usr/lib/libSystem.B.dylib", use_errno=True)
        lib.fclonefileat.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        lib.fclonefileat.restype = ctypes.c_int
        lib.renameatx_np.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        lib.renameatx_np.restype = ctypes.c_int
        lib.flistxattr.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
        lib.flistxattr.restype = ctypes.c_ssize_t
        lib.fgetxattr.argtypes = [
            ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int
        ]
        lib.fgetxattr.restype = ctypes.c_ssize_t
        lib.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
        lib.acl_get_fd_np.restype = ctypes.c_void_p
        lib.acl_free.argtypes = [ctypes.c_void_p]
        lib.acl_free.restype = ctypes.c_int
        _libc = lib
    return _libc


# Kernel-stamped tags that say which app wrote a file, not what the file is. macOS 13+ puts
# `com.apple.provenance` on every file a process writes, with a per-app value, and refuses to let it be set or
# removed. Two lanes installed by different processes therefore always differ here (11 Dec: 17,858
# byte-identical dependency files skipped as "xattrs-differ"). A clone takes the source's tag, which is
# harmless for dependency files; every other xattr must still match exactly.
IGNORED_XATTRS = frozenset({b"com.apple.provenance"})


def _comparable(attrs: dict[bytes, bytes]) -> dict[bytes, bytes]:
    return {k: v for k, v in attrs.items() if k not in IGNORED_XATTRS}


def _xattrs(fd: int) -> dict[bytes, bytes] | None:
    """Extended attributes that must match for a clone swap (minus IGNORED_XATTRS), or None if unreadable."""
    if _SYSTEM == "Linux":
        try:
            return _comparable({n.encode(): os.getxattr(fd, n) for n in os.listxattr(fd)})
        except OSError:
            return None
    if _SYSTEM != "Darwin":
        return {}
    lib = _darwin_libc()
    size = lib.flistxattr(fd, None, 0, 0)
    if size < 0:
        return None
    if size == 0:
        return {}
    buf = ctypes.create_string_buffer(size)
    if lib.flistxattr(fd, buf, size, 0) < 0:
        return None
    out: dict[bytes, bytes] = {}
    for name in buf.raw[:size].split(b"\0"):
        if not name:
            continue
        vlen = lib.fgetxattr(fd, name, None, 0, 0, 0)
        if vlen < 0:
            return None
        vbuf = ctypes.create_string_buffer(max(vlen, 1))
        if lib.fgetxattr(fd, name, vbuf, vlen, 0, 0) < 0:
            return None
        out[name] = vbuf.raw[:vlen]
    return _comparable(out)


ACL_TYPE_EXTENDED = 0x00000100


def _has_acl(fd: int) -> bool | None:
    """macOS: True when the file carries an extended ACL (clones take the source's ACL, so any ACL skips)."""
    if _SYSTEM != "Darwin":
        return False
    lib = _darwin_libc()
    acl = lib.acl_get_fd_np(fd, ACL_TYPE_EXTENDED)
    if not acl:
        err = ctypes.get_errno()
        return False if err in (errno.ENOENT, 0) else None
    lib.acl_free(acl)
    return True


def _same_bytes(fd_a: int, fd_b: int, size: int) -> bool:
    os.lseek(fd_a, 0, os.SEEK_SET)
    os.lseek(fd_b, 0, os.SEEK_SET)
    left = size
    while left > 0:
        a = os.read(fd_a, min(CHUNK, left))
        b = os.read(fd_b, min(CHUNK, left))
        if not a or a != b:
            return False
        left -= len(a)
    return os.read(fd_a, 1) == b"" and os.read(fd_b, 1) == b""


def _alloc(st: os.stat_result) -> int:
    blocks = getattr(st, "st_blocks", None)
    return int(blocks) * 512 if blocks is not None else int(st.st_size)


def _fence(st: os.stat_result) -> tuple[int, int, int, int]:
    return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class _Skip(Exception):
    pass


def _holds(src_fd: int, dfd: int, name: str, size: int) -> bool:
    """True only when `name` in `dfd` holds exactly the bytes of `src_fd`. Any error reads as different."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
    except OSError:
        return False
    try:
        return _same_bytes(src_fd, fd, size)
    except OSError:
        return False
    finally:
        os.close(fd)


def _replace_darwin(src_fd: int, src_fence: tuple[int, int, int, int], tgt_dir: str, name: str,
                    tgt_st: os.stat_result) -> None:
    lib = _darwin_libc()
    dfd = os.open(tgt_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    tmp = f"{TEMP_PREFIX}{uuid.uuid4().hex[:12]}"
    tmp_b = tmp.encode()
    created = False
    try:
        if lib.fclonefileat(src_fd, dfd, tmp_b, 0) != 0:
            err = ctypes.get_errno()
            raise _Skip(f"fclonefileat:{errno.errorcode.get(err, err)}")
        created = True
        if _fence(os.fstat(src_fd)) != src_fence:
            raise _Skip("source-changed")
        made = os.lstat(tmp, dir_fd=dfd)  # a clone belongs to whoever made it, and to its folder's group
        if (made.st_uid, made.st_gid) != (tgt_st.st_uid, tgt_st.st_gid):
            raise _Skip("owner-differs")
        os.chmod(tmp, stat_mod.S_IMODE(tgt_st.st_mode), dir_fd=dfd, follow_symlinks=False)
        os.utime(tmp, ns=(tgt_st.st_atime_ns, tgt_st.st_mtime_ns), dir_fd=dfd, follow_symlinks=False)
        if lib.renameatx_np(dfd, tmp_b, dfd, name.encode(), RENAME_SWAP) != 0:
            err = ctypes.get_errno()
            raise _Skip(f"renameatx_np:{errno.errorcode.get(err, err)}")
        # `tmp` now holds whatever sat at `name` a moment ago. It must be the exact file we compared.
        old = os.lstat(tmp, dir_fd=dfd)
        # A change time that moved alone (the swap itself, or macOS adding an attribute, can move it) is accepted only when
        # the file we took out holds exactly the bytes we put in; anything else goes back.
        moved = _fence(old) != _fence(tgt_st)
        if moved and (_fence(old)[:3] != _fence(tgt_st)[:3] or not _holds(src_fd, dfd, tmp, old.st_size)):
            if lib.renameatx_np(dfd, tmp_b, dfd, name.encode(), RENAME_SWAP) != 0:
                # Could not swap back: leave both files, report loudly, never delete either.
                created = False
                raise _Skip(f"RACE-UNRESOLVED:{os.path.join(tgt_dir, tmp)}")
            raise _Skip("target-changed-swapped-back")
        os.unlink(tmp, dir_fd=dfd)
        created = False
    finally:
        if created:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
        os.close(dfd)


def _replace_linux(src_fd: int, tgt_fd: int, size: int) -> None:
    off = 0
    while off < size:
        length = min(DEDUPE_MAX_LEN, size - off)
        buf = bytearray(_FDR_HDR.size + _FDR_INFO.size)
        _FDR_HDR.pack_into(buf, 0, off, length, 1, 0, 0)
        _FDR_INFO.pack_into(buf, _FDR_HDR.size, tgt_fd, off, 0, 0, 0)
        try:
            fcntl.ioctl(src_fd, FIDEDUPERANGE, buf, True)
        except OSError as exc:
            raise _Skip(f"FIDEDUPERANGE:{errno.errorcode.get(exc.errno, exc.errno)}")
        _fd, _doff, done, status, _r = _FDR_INFO.unpack_from(buf, _FDR_HDR.size)
        if status != FILE_DEDUPE_RANGE_SAME:
            raise _Skip("kernel-says-differs" if status == 1 else f"dedupe-status:{status}")
        if done <= 0:
            raise _Skip("dedupe-no-progress")
        off += done


def _open_ro(path: str) -> int:
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))


def _expand_members(patterns: list[str]) -> list[str]:
    out: list[str] = []
    for pat in patterns:
        for p in sorted(glob.glob(os.path.expanduser(pat))):
            if os.path.isdir(p) and not os.path.islink(p):
                out.append(os.path.realpath(p))
    return list(dict.fromkeys(out))


def _find_dep_dirs(member: str, names: set[str], max_depth: int = 4) -> list[str]:
    """Relative paths of dependency dirs inside a member (not descending into them, .git or nested repos)."""
    found: list[str] = []
    stack = [(member, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    if not e.is_dir(follow_symlinks=False) or e.name == ".git":
                        continue
                    if e.name in names:
                        found.append(os.path.relpath(e.path, member))
                    elif depth < max_depth and not os.path.exists(os.path.join(e.path, ".git")):
                        stack.append((e.path, depth + 1))
        except OSError:
            continue
    return found


def _walk_files(base: str, deadline: float | None = None) -> dict[str, os.stat_result]:
    files: dict[str, os.stat_result] = {}
    stack = [base]
    try:
        root_dev = os.lstat(base).st_dev
    except OSError:
        return files
    while stack:
        if deadline is not None and time.monotonic() > deadline:
            return files
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat_mod.S_ISDIR(st.st_mode):
                        if st.st_dev == root_dev:
                            stack.append(e.path)
                    elif stat_mod.S_ISREG(st.st_mode) and not e.name.startswith(TEMP_PREFIX):
                        files[os.path.relpath(e.path, base)] = st
        except OSError:
            continue
    return files


def dedupe_group(
    members: list[str],
    policy: Policy,
    dep_dirs: tuple[str, ...] = ("node_modules",),
    apply: bool = False,
    min_bytes: int = 4096,
    budget_s: float = 600.0,
    max_rounds: int = 3,
) -> dict[str, Any]:
    """Dedupe identical files at the same relative path across `members` (globs or dirs). Dry-run unless apply."""
    deadline = time.monotonic() + budget_s
    lanes = _expand_members(members)
    now = time.time()
    l0_reason: dict[str, str] = {}
    held: list[dict[str, str]] = []
    for lane in lanes:
        lvl, why = policy.classify(lane)
        l0_reason[lane] = "" if lvl != "L0" else f"L0:{why}"
    stats = {
        "files_seen": 0, "already_shared": 0, "compared": 0, "identical": 0, "differs": 0,
        "deduped": 0, "deduped_bytes": 0, "candidate_bytes": 0, "skipped": 0,
    }
    skip_reasons: dict[str, int] = {}
    races: list[str] = []
    truncated = False

    def _skip(reason: str) -> None:
        stats["skipped"] += 1
        key = reason.split(":", 1)[0] if not reason.startswith("RACE") else "RACE-UNRESOLVED"
        skip_reasons[key] = skip_reasons.get(key, 0) + 1
        if reason.startswith("RACE"):
            races.append(reason)

    names = set(dep_dirs)
    rel_dirs: dict[str, list[str]] = {}
    for lane in lanes:
        for rel in _find_dep_dirs(lane, names):
            rel_dirs.setdefault(rel, []).append(lane)

    for rel, owners in sorted(rel_dirs.items()):
        if len(owners) < 2:
            continue
        # Settle window: a dependency dir that changed recently may be mid-install; use it as a source only.
        settled: dict[str, bool] = {}
        for lane in owners:
            base = os.path.join(lane, rel)
            try:
                newest = max(os.lstat(base).st_mtime,
                             os.lstat(os.path.join(base, ".package-lock.json")).st_mtime
                             if os.path.exists(os.path.join(base, ".package-lock.json")) else 0)
            except OSError:
                newest = now
            settled[lane] = (now - newest) >= SETTLE_SECONDS
            if l0_reason[lane] == "" and not settled[lane]:
                held.append({"path": base, "reason": "settling-recent-install"})
        # Walk package by package to bound memory.
        packages: set[str] = set()
        for lane in owners:
            base = os.path.join(lane, rel)
            try:
                tops = os.listdir(base)
            except OSError:
                continue
            for top in tops:
                sub = os.path.join(base, top)
                if (top.startswith("@") or top in (".pnpm", ".bin")) and os.path.isdir(sub) and not os.path.islink(sub):
                    try:
                        packages.update(os.path.join(top, child) for child in os.listdir(sub))
                    except OSError:
                        pass
                else:
                    packages.add(top)
        for pkg in sorted(packages):
            if time.monotonic() > deadline:
                truncated = True
                break
            by_rel: dict[str, list[tuple[str, os.stat_result]]] = {}
            for lane in owners:
                if time.monotonic() > deadline:
                    truncated = True
                    break
                pbase = os.path.join(lane, rel, pkg)
                try:
                    pst = os.lstat(pbase)
                except OSError:
                    continue
                if stat_mod.S_ISREG(pst.st_mode):
                    by_rel.setdefault(pkg, []).append((lane, pst))
                elif stat_mod.S_ISDIR(pst.st_mode):
                    for frel, fst in _walk_files(pbase, deadline=deadline).items():
                        by_rel.setdefault(os.path.join(pkg, frel), []).append((lane, fst))
                    if time.monotonic() > deadline:
                        truncated = True
                        break
            if truncated:
                break
            for frel, entries in by_rel.items():
                if time.monotonic() > deadline:
                    truncated = True
                    break
                if len(entries) < 2:
                    continue
                stats["files_seen"] += len(entries)
                _dedupe_one_path(rel, frel, entries, l0_reason, settled, apply, min_bytes, max_rounds, stats, _skip)
            if truncated:
                break
        if truncated:
            break

    return {
        "mode": "apply" if apply else "dry-run",
        "engine": _SYSTEM,
        "members": len(lanes),
        "source_only_members": sorted(lane for lane, why in l0_reason.items() if why),
        "dep_dirs": sorted(rel_dirs),
        "truncated": truncated,
        **stats,
        "skip_reasons": skip_reasons,
        "held": held[:40],
        "races": races[:20],
    }


def _dedupe_one_path(rel: str, frel: str, entries: list[tuple[str, os.stat_result]], l0_reason: dict[str, str],
                     settled: dict[str, bool], apply: bool, min_bytes: int, max_rounds: int,
                     stats: dict[str, int], skip: Any) -> None:
    # Only plain, single-link, unflagged files of one size are candidates.
    by_size: dict[int, list[tuple[str, os.stat_result]]] = {}
    for lane, st in entries:
        if st.st_size < min_bytes:
            continue
        if st.st_nlink != 1 or getattr(st, "st_flags", 0):
            skip("hardlink-or-flags")
            continue
        by_size.setdefault(st.st_size, []).append((lane, st))
    for size, group in by_size.items():
        if len(group) < 2:
            continue
        fds: dict[str, int] = {}
        try:
            keyed: list[tuple[str, os.stat_result, int | None]] = []
            for lane, st in group:
                path = os.path.join(lane, rel, frel)
                try:
                    fd = _open_ro(path)
                except OSError:
                    skip("open-failed")
                    continue
                fds[lane] = fd
                keyed.append((lane, st, physical_key_fd(fd)))
            remaining = keyed
            for _round in range(max_rounds):
                if len(remaining) < 2:
                    break
                counts: dict[int, int] = {}
                for _lane, _st, k in remaining:
                    if k is not None:
                        counts[k] = counts.get(k, 0) + 1
                # Majority physical copy is the source; prefer a source-only (L0) member on ties.
                def _rank(item: tuple[str, os.stat_result, int | None]) -> tuple[int, int]:
                    k = item[2]
                    return (counts.get(k, 0) if k is not None else 0, 1 if l0_reason[item[0]] else 0)
                src_lane, _walk_src_st, src_key = max(remaining, key=_rank)
                src_fd = fds[src_lane]
                try:
                    src_st = os.fstat(src_fd)
                except OSError:
                    skip("source-stat-failed")
                    break
                src_fence = _fence(src_st)
                src_x = _xattrs(src_fd) if _SYSTEM == "Darwin" else {}
                src_acl = _has_acl(src_fd)
                nxt: list[tuple[str, os.stat_result, int | None]] = []
                for lane, st, k in remaining:
                    if lane == src_lane:
                        continue
                    if src_key is not None and k == src_key and st.st_dev == src_st.st_dev:
                        stats["already_shared"] += 1
                        continue
                    tgt_fd = fds[lane]
                    try:
                        stats["compared"] += 1
                        if not _same_bytes(src_fd, tgt_fd, size):
                            stats["differs"] += 1
                            nxt.append((lane, st, k))
                            continue
                        stats["identical"] += 1
                        if l0_reason[lane]:
                            continue  # L0 member: read-only source, never a target
                        if not settled.get(lane, False):
                            skip("settling")
                            continue
                        if _SYSTEM == "Darwin":
                            # APFS clones carry the source's owner, xattrs and ACL, so all must already match.
                            if (st.st_uid, st.st_gid) != (src_st.st_uid, src_st.st_gid):
                                skip("owner-differs")
                                continue
                            if src_x is None or _xattrs(tgt_fd) != src_x:
                                skip("xattrs-differ")
                                continue
                            if src_acl is not False or _has_acl(tgt_fd) is not False:
                                skip("acl-present")
                                continue
                        stats["candidate_bytes"] += _alloc(st)
                        if not apply:
                            continue
                        cur = os.fstat(tgt_fd)
                        if _fence(cur) != _fence(st):
                            raise _Skip("target-changed")
                        if _SYSTEM == "Darwin":
                            path = os.path.join(lane, rel, frel)
                            _replace_darwin(src_fd, src_fence, os.path.dirname(path), os.path.basename(path), st)
                        elif _SYSTEM == "Linux":
                            _replace_linux(src_fd, tgt_fd, size)
                        else:
                            raise _Skip("unsupported-os")
                    except _Skip as exc:
                        skip(str(exc))
                        continue
                    except OSError as exc:
                        skip(f"oserror:{errno.errorcode.get(exc.errno, exc.errno)}")
                        continue
                    stats["deduped"] += 1
                    stats["deduped_bytes"] += _alloc(st)
                remaining = nxt
        finally:
            for fd in fds.values():
                os.close(fd)


def dedupe_policy_groups(policy: Policy, apply: bool = False, budget_s: float = 600.0) -> dict[str, Any]:
    """Run every `dedupe_groups` entry of the machine policy within one shared time budget."""
    deadline = time.monotonic() + budget_s
    results = []
    for grp in policy.dedupe_groups:
        left = deadline - time.monotonic()
        if left <= 1:
            results.append({"name": grp.get("name", "?"), "skipped": "budget-exhausted"})
            continue
        res = dedupe_group(
            list(grp.get("members", [])),
            policy,
            dep_dirs=tuple(grp.get("dirs", ["node_modules"])),
            apply=apply,
            budget_s=left,
        )
        res["name"] = grp.get("name", "?")
        results.append(res)
    return {
        "groups": results,
        "deduped_bytes": sum(r.get("deduped_bytes", 0) for r in results),
        "candidate_bytes": sum(r.get("candidate_bytes", 0) for r in results),
    }
