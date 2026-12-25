"""Regression tests for H7: clones speed/exactness, sight clone==0 guard, dedupe budget & fences,
ephemeral racing-delete & Darwin live-refresh throttle, share exception masking & git timeouts,
dup_repos symlink safety, and thin subprocess timeout.
"""
from __future__ import annotations

import ctypes
import errno
import os
import stat
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from disk_os import clones, dedupe, dup_repos, ephemeral, share, sight, thin
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


def _write(path: str, data: bytes) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def _bulk_record(name: str, kind: int, *, file_id: int, n_links: int = 1, alloc: int = 0, clone: int = 0, flags: int = 0) -> bytes:
    name_b = os.fsencode(name) + b"\0"
    name_at = 76 + 28 - 24  # offset from start of name_ref (byte 24) to trailing name bytes
    raw_len = 76 + 28 + len(name_b)
    length = (raw_len + 3) & ~3
    head = sight._HEAD.pack(length, 0, 0, 0, 0, 0, name_at, len(name_b), kind, 0, 0, 0, 0, file_id)
    tail = sight._TAIL.pack(n_links, alloc, clone, flags)
    return head + tail + name_b + b"\0" * (length - raw_len)


def _fake_bulk_lib(by_fd: dict[int, list[bytes]]) -> tuple[mock.Mock, dict[int, int]]:
    calls: dict[int, int] = {}

    def getattrlistbulk(fd: int, _wanted: object, buf: ctypes.Array, _room: object, _options: object) -> int:
        batches = by_fd.get(fd)
        if batches is None:
            return -1
        idx = calls.get(fd, 0)
        calls[fd] = idx + 1
        if idx >= len(batches):
            return 0
        payload = batches[idx]
        if isinstance(payload, int):
            return payload
        count, blob = payload
        ctypes.memmove(buf, blob, len(blob))
        return count

    lib = mock.Mock()
    lib.getattrlistbulk.side_effect = getattrlistbulk
    lib.setiopolicy_np.return_value = 0
    return lib, calls


class ClonesTests(unittest.TestCase):
    def test_unique_usage_skips_physical_key_for_unique_size_single_link_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            u1 = _write(os.path.join(root, "u", "only1.bin"), b"1" * 10_000)
            u2 = _write(os.path.join(root, "u", "only2.bin"), b"2" * 12_345)
            s1 = _write(os.path.join(root, "a", "same.bin"), b"a" * 16_384)
            s2 = _write(os.path.join(root, "b", "same.bin"), b"b" * 16_384)
            h1 = _write(os.path.join(root, "h", "hl1.bin"), b"h" * 14_000)
            os.link(h1, os.path.join(root, "h", "hl2.bin"))
            # Pair where hardlinked file and single-link file share size: both must be probed.
            m_hl = _write(os.path.join(root, "m", "hl1.bin"), b"m" * 18_000)
            os.link(m_hl, os.path.join(root, "m", "hl2.bin"))
            m_single = _write(os.path.join(root, "n", "single.bin"), b"m" * 18_000)

            probed: list[str] = []

            def fake_pk(path: str) -> int | None:
                probed.append(path)
                if path in (s1, s2):
                    return 1001 if path == s1 else 1002
                if path in (m_hl, os.path.join(root, "m", "hl2.bin"), m_single):
                    return 2001
                return 3001

            with mock.patch.object(clones, "_SYSTEM", "Linux"), mock.patch.object(clones, "physical_key", side_effect=fake_pk):
                res = clones.unique_usage([root], depth=1)

            self.assertNotIn(u1, probed)
            self.assertNotIn(u2, probed)
            self.assertIn(s1, probed)
            self.assertIn(s2, probed)
            self.assertIn(m_single, probed)
            self.assertTrue(any(p.endswith(("m/hl1.bin", "m/hl2.bin")) for p in probed))
            self.assertTrue(any(p.endswith(("h/hl1.bin", "h/hl2.bin")) for p in probed))
            by = {os.path.basename(r["path"]): r for r in res["regions"]}
            self.assertGreater(by["u"]["physical_bytes"], 0)
            self.assertEqual(by["m"]["physical_bytes"], 0)
            self.assertEqual(by["n"]["physical_bytes"], 0)
            self.assertGreater(by["m"]["cross_shared_bytes"], 0)
            self.assertEqual(by["m"]["cross_shared_bytes"], by["n"]["cross_shared_bytes"])

    def test_unique_usage_darwin_getattrlistbulk_zero_opens_and_clone_zero_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            for sub in ("a", "b", "c", "d"):
                os.mkdir(os.path.join(root, sub))
            real_open = os.open
            real_fstat = os.fstat
            real_close = os.close
            fd_map: dict[int, str] = {}
            by_fd: dict[int, list[tuple[int, bytes]]] = {}

            def track_open(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                fd_map[fd] = path
                if path == root:
                    recs = [_bulk_record(s, sight._FOLDER, file_id=i + 1) for i, s in enumerate(("a", "b", "c", "d"))]
                elif path.endswith("/a"):
                    recs = [
                        _bulk_record("shared", sight._FILE, file_id=10, alloc=300_000, clone=42, flags=sight._SHARES_ALL_BLOCKS),
                        _bulk_record("hl1", sight._FILE, file_id=11, n_links=2, alloc=50_000),
                        _bulk_record("hl2", sight._FILE, file_id=11, n_links=2, alloc=50_000),
                    ]
                elif path.endswith("/b"):
                    recs = [
                        _bulk_record("shared", sight._FILE, file_id=20, alloc=300_000, clone=42, flags=sight._SHARES_ALL_BLOCKS),
                        _bulk_record("plain", sight._FILE, file_id=21, alloc=100_000),
                    ]
                elif path.endswith("/c"):
                    recs = [_bulk_record("z1", sight._FILE, file_id=30, alloc=200_000, clone=0, flags=sight._SHARES_ALL_BLOCKS)]
                elif path.endswith("/d"):
                    recs = [_bulk_record("z2", sight._FILE, file_id=40, alloc=200_000, clone=0, flags=sight._SHARES_ALL_BLOCKS)]
                else:
                    recs = []
                by_fd[fd] = [(len(recs), b"".join(recs))] if recs else []
                return fd

            fake_lib, calls = _fake_bulk_lib(by_fd)

            def track_close(fd: int) -> None:
                fd_map.pop(fd, None)
                by_fd.pop(fd, None)
                calls.pop(fd, None)
                real_close(fd)
            with mock.patch.object(clones, "_SYSTEM", "Darwin"), \
                 mock.patch.object(clones.ctypes, "CDLL", return_value=fake_lib), \
                 mock.patch.object(clones.os, "open", side_effect=track_open), \
                 mock.patch.object(clones.os, "fstat", side_effect=real_fstat), \
                 mock.patch.object(clones.os, "close", side_effect=track_close), \
                 mock.patch.object(clones, "physical_key", side_effect=AssertionError("must not open files on Darwin")):
                res = clones.unique_usage([root], depth=1)

            self.assertEqual(res["mapper"], "getattrlistbulk")
            self.assertEqual(res["unmappable_files"], 2)  # z1 and z2 had clone==0 with _SHARES_ALL_BLOCKS
            by = {os.path.basename(r["path"]): r for r in res["regions"]}
            self.assertEqual(by["a"]["physical_bytes"], 50_000)  # hl1+hl2 counted once
            self.assertEqual(by["a"]["cross_shared_bytes"], 300_000)
            self.assertEqual(by["b"]["physical_bytes"], 100_000)
            self.assertEqual(by["b"]["cross_shared_bytes"], 300_000)
            # clone==0 files must never collapse to 0 bytes.
            self.assertEqual(by["c"]["physical_bytes"], 200_000)
            self.assertEqual(by["d"]["physical_bytes"], 200_000)
            self.assertEqual(res["total_logical_bytes"], 1_150_000)
            self.assertEqual(res["total_physical_bytes"], 850_000)
            self.assertEqual(res["clone_saved_bytes"], 300_000)

    def test_unique_usage_darwin_falls_back_when_getattrlistbulk_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            f1 = _write(os.path.join(root, "a", "one.bin"), b"x" * 8192)
            _write(os.path.join(root, "b", "two.bin"), b"x" * 8192)
            fake_lib = mock.Mock()
            fake_lib.getattrlistbulk.return_value = -1
            fake_lib.setiopolicy_np.return_value = 0

            with mock.patch.object(clones, "_SYSTEM", "Darwin"), \
                 mock.patch.object(clones.ctypes, "CDLL", return_value=fake_lib), \
                 mock.patch.object(clones, "physical_key", side_effect=lambda p: 777 if p == f1 else 888):
                res = clones.unique_usage([root], depth=1)

            self.assertEqual(res["mapped_files"], 2)
            self.assertEqual(res["mapper"], "getattrlistbulk")
            self.assertEqual(res["total_logical_bytes"], res["total_physical_bytes"])


class SightTests(unittest.TestCase):
    def test_walk_ignores_clone_zero_so_unrelated_files_never_collapse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            real_open = os.open
            real_close = os.close
            by_fd: dict[int, list[tuple[int, bytes]]] = {}

            def track_open(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                recs = [
                    _bulk_record("u1", sight._FILE, file_id=1, alloc=1000, clone=0, flags=sight._SHARES_ALL_BLOCKS),
                    _bulk_record("u2", sight._FILE, file_id=2, alloc=2000, clone=0, flags=sight._SHARES_ALL_BLOCKS),
                    _bulk_record("hl1", sight._FILE, file_id=99, n_links=2, alloc=4000, clone=0, flags=sight._SHARES_ALL_BLOCKS),
                    _bulk_record("hl2", sight._FILE, file_id=99, n_links=2, alloc=4000, clone=0, flags=sight._SHARES_ALL_BLOCKS),
                    _bulk_record("c1", sight._FILE, file_id=3, alloc=8000, clone=7, flags=sight._SHARES_ALL_BLOCKS),
                    _bulk_record("c2", sight._FILE, file_id=4, alloc=8000, clone=7, flags=sight._SHARES_ALL_BLOCKS),
                ]
                by_fd[fd] = [(len(recs), b"".join(recs))]
                return fd

            def track_close(fd: int) -> None:
                by_fd.pop(fd, None)
                real_close(fd)

            fake_lib, _calls = _fake_bulk_lib(by_fd)
            with mock.patch.object(sight.ctypes, "CDLL", return_value=fake_lib), \
                 mock.patch.object(sight.os, "open", side_effect=track_open), \
                 mock.patch.object(sight.os, "close", side_effect=track_close):
                sizes, unread = sight.walk(root)

            self.assertEqual(unread, [])
            # 1000 (u1) + 2000 (u2) + 4000 (hl1/hl2 once) + 8000 (c1/c2 once) = 15000
            self.assertEqual(sizes[root][0], 15_000)
            self.assertEqual(sizes[root][1], 6)


class DedupeHardeningTests(unittest.TestCase):
    def _make_lane(self, root: str, name: str, files: dict[str, bytes]) -> str:
        lane = os.path.join(root, name)
        for rel, data in files.items():
            _write(os.path.join(lane, "node_modules", rel), data)
        old = time.time() - 7200
        for cur, dirs, fs in os.walk(lane):
            for n in dirs + fs:
                os.utime(os.path.join(cur, n), (old, old))
        os.utime(os.path.join(lane, "node_modules"), (old, old))
        return lane

    def test_budget_stops_inside_inner_frel_loop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            files = {f".pnpm/mega/file{i}.js": b"z" * 8192 for i in range(6)}
            self._make_lane(root, "a", files)
            self._make_lane(root, "b", files)
            policy = Policy(policy_source="test")
            now = [0.0]
            processed = 0

            def fake_one(*args: object) -> None:
                nonlocal processed
                processed += 1
                now[0] = 999.0  # exhaust budget after the very first file inside the single package

            with mock.patch.object(dedupe.time, "monotonic", side_effect=lambda: now[0]), \
                 mock.patch.object(dedupe, "_dedupe_one_path", side_effect=fake_one):
                res = dedupe.dedupe_group([os.path.join(root, "*")], policy, apply=False, budget_s=10.0)

            self.assertTrue(res["truncated"])
            self.assertEqual(processed, 1)

    def test_walk_files_respects_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = os.path.realpath(td)
            for i in range(4):
                _write(os.path.join(base, f"sub{i}", "f.js"), b"x")
            with mock.patch.object(dedupe.time, "monotonic", return_value=200.0):
                self.assertEqual(dedupe._walk_files(base, deadline=100.0), {})

    def test_replace_darwin_swap_back_detects_ctime_change(self) -> None:
        tgt_st = SimpleNamespace(
            st_ino=100, st_size=4096, st_mtime_ns=1234, st_ctime_ns=5678,
            st_atime_ns=1234, st_uid=os.getuid(), st_gid=os.getgid(), st_mode=stat.S_IFREG | 0o644,
        )
        made_st = SimpleNamespace(st_uid=tgt_st.st_uid, st_gid=tgt_st.st_gid)
        swapped_old = SimpleNamespace(st_ino=100, st_size=4096, st_mtime_ns=1234, st_ctime_ns=9999)  # only ctime changed!

        lib = mock.Mock()
        lib.fclonefileat.return_value = 0
        lib.renameatx_np.return_value = 0
        src_fd = 10
        tgt_dir = "/tmp"
        lstat_seq = iter([made_st, swapped_old])

        with mock.patch.object(dedupe, "_darwin_libc", return_value=lib), \
             mock.patch.object(dedupe.os, "open", return_value=20), \
             mock.patch.object(dedupe.os, "close"), \
             mock.patch.object(dedupe.os, "fstat", return_value=SimpleNamespace(st_ino=1, st_size=4096, st_mtime_ns=1, st_ctime_ns=1)), \
             mock.patch.object(dedupe.os, "lstat", side_effect=lambda *_a, **_k: next(lstat_seq)), \
             mock.patch.object(dedupe.os, "chmod"), \
             mock.patch.object(dedupe.os, "utime"), \
             mock.patch.object(dedupe, "_holds", return_value=False), \
             mock.patch.object(dedupe.os, "unlink") as unlink:
            with self.assertRaises(dedupe._Skip) as ctx:
                dedupe._replace_darwin(src_fd, (1, 4096, 1, 1), tgt_dir, "x.js", tgt_st)

        self.assertEqual(str(ctx.exception), "target-changed-swapped-back")
        self.assertEqual(lib.renameatx_np.call_count, 2)
        unlink.assert_called_once()

        # The same ctime-only change with the exact bytes we compared keeps the clone (the swap moves ctime itself).
        lib.renameatx_np.reset_mock()
        lstat_seq = iter([made_st, swapped_old])
        with mock.patch.object(dedupe, "_darwin_libc", return_value=lib), \
             mock.patch.object(dedupe.os, "open", return_value=20), \
             mock.patch.object(dedupe.os, "close"), \
             mock.patch.object(dedupe.os, "fstat", return_value=SimpleNamespace(st_ino=1, st_size=4096, st_mtime_ns=1, st_ctime_ns=1)), \
             mock.patch.object(dedupe.os, "lstat", side_effect=lambda *_a, **_k: next(lstat_seq)), \
             mock.patch.object(dedupe.os, "chmod"), \
             mock.patch.object(dedupe.os, "utime"), \
             mock.patch.object(dedupe, "_holds", return_value=True) as same, \
             mock.patch.object(dedupe.os, "unlink") as unlink:
            dedupe._replace_darwin(src_fd, (1, 4096, 1, 1), tgt_dir, "x.js", tgt_st)
        same.assert_called_once()
        self.assertEqual(lib.renameatx_np.call_count, 1)
        unlink.assert_called_once()

    def test_holds_reads_both_files_to_the_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a, b = os.path.join(td, "a"), os.path.join(td, "b")
            for path, data in ((a, b"x" * 5000), (b, b"x" * 5000)):
                with open(path, "wb") as f:
                    f.write(data)
            dfd, sfd = os.open(td, os.O_RDONLY), os.open(a, os.O_RDONLY)
            try:
                self.assertTrue(dedupe._holds(sfd, dfd, "b", 5000))
                with open(b, "r+b") as f:
                    f.seek(4999); f.write(b"y")
                self.assertFalse(dedupe._holds(sfd, dfd, "b", 5000))
                self.assertFalse(dedupe._holds(sfd, dfd, "missing", 5000))
            finally:
                os.close(dfd); os.close(sfd)

    def test_dedupe_one_path_uses_fresh_fstat_of_src_fd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            data = b"q" * 8192
            pa = _write(os.path.join(root, "a", "node_modules", "p", "f.js"), data)
            pb = _write(os.path.join(root, "b", "node_modules", "p", "f.js"), data)
            real_a = os.lstat(pa)
            real_b = os.lstat(pb)
            # Stale walk stat for lane a claims same uid/dev as b; fresh fstat of src_fd shows a different uid.
            stale_a = SimpleNamespace(
                st_ino=real_a.st_ino, st_size=real_a.st_size, st_mtime_ns=real_a.st_mtime_ns, st_ctime_ns=real_a.st_ctime_ns,
                st_dev=real_b.st_dev, st_uid=real_b.st_uid, st_gid=real_b.st_gid, st_nlink=1, st_blocks=real_a.st_blocks,
            )
            fresh_a = SimpleNamespace(
                st_ino=real_a.st_ino, st_size=real_a.st_size, st_mtime_ns=real_a.st_mtime_ns, st_ctime_ns=real_a.st_ctime_ns,
                st_dev=real_b.st_dev, st_uid=real_b.st_uid + 1, st_gid=real_b.st_gid, st_nlink=1, st_blocks=real_a.st_blocks,
            )
            stats = {
                "files_seen": 0, "already_shared": 0, "compared": 0, "identical": 0, "differs": 0,
                "deduped": 0, "deduped_bytes": 0, "candidate_bytes": 0, "skipped": 0,
            }
            skips: list[str] = []
            # Make lane a win source selection by marking it L0.
            l0_reason = {os.path.join(root, "a"): "L0:test", os.path.join(root, "b"): ""}
            settled = {os.path.join(root, "a"): True, os.path.join(root, "b"): True}
            with mock.patch.object(dedupe, "_SYSTEM", "Darwin"), \
                 mock.patch.object(dedupe, "physical_key_fd", return_value=None), \
                 mock.patch.object(dedupe, "_xattrs", return_value={}), \
                 mock.patch.object(dedupe, "_has_acl", return_value=False), \
                 mock.patch.object(dedupe.os, "fstat", return_value=fresh_a):
                dedupe._dedupe_one_path(
                    "node_modules", "p/f.js",
                    [(os.path.join(root, "a"), stale_a), (os.path.join(root, "b"), real_b)],
                    l0_reason, settled, False, 4096, 1, stats, skips.append,
                )
            self.assertEqual(skips, ["owner-differs"])

            # Also verify already_shared compares st_dev against fresh fstat(src_fd), not stale walk src_st.
            skips.clear()
            stats2 = dict.fromkeys(stats, 0)
            stale_dev = SimpleNamespace(**{**stale_a.__dict__, "st_dev": real_b.st_dev})
            fresh_diff_dev = SimpleNamespace(**{**fresh_a.__dict__, "st_dev": real_b.st_dev + 99, "st_uid": real_b.st_uid})
            with mock.patch.object(dedupe, "_SYSTEM", "Darwin"), \
                 mock.patch.object(dedupe, "physical_key_fd", return_value=555), \
                 mock.patch.object(dedupe, "_xattrs", return_value={}), \
                 mock.patch.object(dedupe, "_has_acl", return_value=False), \
                 mock.patch.object(dedupe.os, "fstat", return_value=fresh_diff_dev):
                dedupe._dedupe_one_path(
                    "node_modules", "p/f.js",
                    [(os.path.join(root, "a"), stale_dev), (os.path.join(root, "b"), real_b)],
                    l0_reason, settled, False, 4096, 1, stats2, skips.append,
                )
            self.assertEqual(stats2["already_shared"], 0)
            self.assertEqual(stats2["compared"], 1)


class EphemeralHardeningTests(unittest.TestCase):
    def test_rescue_dry_run_ignores_disappearing_loose_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            session = os.path.join(root, "s1")
            kept = _write(os.path.join(session, "keep.txt"), b"x" * 100)
            gone = os.path.join(session, "vanished.txt")
            st = os.lstat(session)
            fake_found = {"hold": None, "repos": [], "bytes": 1000, "loose": [gone, kept]}
            with mock.patch("disk_os.scratch.inspect_entry", return_value=fake_found), \
                 mock.patch("disk_os.scratch.estimate_pack_bytes", return_value=100) as est:
                out = ephemeral._rescue(session, st, Policy(policy_source="test"), {}, dry_run=True)
            self.assertTrue(out["ok"])
            self.assertEqual(est.call_args.args[1], 100)

    def test_prune_ephemeral_sessions_throttles_darwin_live_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            container = os.path.join(root, "sessions")
            old = time.time() - 72 * 3600
            for name in ("s1", "s2", "s3"):
                p = _write(os.path.join(container, name, "note.txt"), b"ok")
                os.utime(p, (old, old))
                os.utime(os.path.join(container, name), (old, old))
            store = LeaseStore(os.path.join(root, "state.sqlite"), os.path.join(root, "ledgers"))
            policy = Policy(ephemeral_roots=(container,), policy_source="test")
            clock = iter([0.0, 0.2, 0.4, 1.5, 1.5, 1.5])
            with mock.patch.object(ephemeral.sys, "platform", "darwin"), \
                 mock.patch.object(ephemeral.time, "monotonic", side_effect=lambda: next(clock, 2.0)), \
                 mock.patch.object(ephemeral, "discover_service_referenced_paths", return_value=set()), \
                 mock.patch.object(ephemeral, "discover_live_proc_paths", return_value=set()) as live:
                res = ephemeral.prune_ephemeral_sessions(policy, store, dry_run=False)
            self.assertEqual(res["pruned_count"], 3)
            # 1 initial call before the loop + 1 refresh once >= 1.0s elapsed (before s3).
            self.assertEqual(live.call_count, 2)


class ShareHardeningTests(unittest.TestCase):
    def test_one_utime_error_does_not_mask_original_exception(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            src = _write(os.path.join(root, "src"), b"a" * 8192)
            tgt = _write(os.path.join(root, "tgt"), b"a" * 8192)
            st = os.lstat(tgt)
            with mock.patch.object(share, "_SYSTEM", "Linux"), \
                 mock.patch.object(share, "physical_key_fd", side_effect=[1, 2]), \
                 mock.patch.object(share, "_xattrs", return_value={}), \
                 mock.patch.object(share, "_clone_over", side_effect=share._Skip("target-changed")), \
                 mock.patch.object(share.os, "utime", side_effect=OSError(errno.EACCES, "denied")):
                with self.assertRaises(share._Skip) as ctx:
                    share._one(src, tgt, st, apply=True, new=True)
            self.assertEqual(str(ctx.exception), "target-changed")

    def test_hook_sets_timeout_on_all_git_calls(self) -> None:
        done = SimpleNamespace(stdout="ok\n")
        with mock.patch.object(share.subprocess, "run", return_value=done) as run:
            self.assertEqual(share.hook(True, "/bin/true"), "ok")
            self.assertEqual(share.hook(False), "ok")
        self.assertEqual(run.call_count, 5)  # 2 config + 1 list (on), 1 remove + 1 list (off)
        for call in run.call_args_list:
            self.assertEqual(call.kwargs.get("timeout"), 15)


class DupReposHardeningTests(unittest.TestCase):
    def test_skips_symlinks_without_statting_target_and_handles_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            origin = os.path.join(root, "origin.git")
            projects = os.path.join(root, "Projects")
            external = os.path.join(root, "External")
            os.makedirs(origin)
            os.makedirs(projects)
            os.makedirs(external)
            subprocess.run(["git", "-C", origin, "init", "--bare", "-q"], check=True)
            real_repo = os.path.join(projects, "repo")
            ext_repo = os.path.join(external, "repo-ext")
            subprocess.run(["git", "clone", "-q", origin, real_repo], check=True)
            subprocess.run(["git", "clone", "-q", origin, ext_repo], check=True)
            os.symlink(ext_repo, os.path.join(projects, "usb-link"))

            policy = Policy(primary_repo_roots=(projects, os.path.join(root, "missing")), worktree_roots=(), policy_source="test")
            real_scandir = os.scandir

            def guarded_scandir(path: str):
                it = real_scandir(path)
                entries = list(it)
                it.close()

                class _Wrap:
                    def __init__(self, e: os.DirEntry) -> None:
                        self._e = e
                        self.name = e.name
                        self.path = e.path

                    def is_symlink(self) -> bool:
                        return self._e.is_symlink()

                    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                        if self._e.is_symlink() and follow_symlinks:
                            raise AssertionError("must not follow symlink")
                        return self._e.is_dir(follow_symlinks=follow_symlinks)

                class _Ctx:
                    def __iter__(self_inner):
                        return iter([_Wrap(e) for e in entries])

                    def __enter__(self_inner):
                        return iter([_Wrap(e) for e in entries])

                    def __exit__(self_inner, *_a):
                        return False

                return _Ctx()

            with mock.patch.object(dup_repos.os, "scandir", side_effect=guarded_scandir):
                res = dup_repos.audit_duplicate_repos(policy)
            self.assertEqual(res["duplicate_clones"], [])
            self.assertEqual(res["rogue_primary_worktrees"], [])

            with mock.patch.object(dup_repos.os, "scandir", side_effect=PermissionError("denied")):
                res2 = dup_repos.audit_duplicate_repos(policy)
            self.assertEqual(res2["duplicate_clones"], [])


class ThinHardeningTests(unittest.TestCase):
    def test_lines_kills_hanging_process_and_raises_timeout_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_dir = os.path.join(td, "bin")
            os.makedirs(bin_dir)
            pid_file = os.path.join(td, "grandchild.pid")
            shim = os.path.join(bin_dir, "git")
            _write(
                shim,
                (
                    "#!/bin/sh\n"
                    f"sleep 30 &\n"
                    f"echo $! > {pid_file}\n"
                    "exec sleep 30\n"
                ).encode(),
            )
            os.chmod(shim, 0o755)
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
            start = time.monotonic()
            with mock.patch.object(thin, "_git_env", return_value=env):
                with self.assertRaises(TimeoutError):
                    list(thin._lines(td, "ls-remote", "origin", timeout_s=0.2))
            self.assertLess(time.monotonic() - start, 3.0)
            self.assertTrue(os.path.exists(pid_file))
            with open(pid_file, encoding="utf-8") as fh:
                gpid = int(fh.read().strip())
            # Give the kernel a brief moment to reap the killed grandchild.
            for _ in range(20):
                try:
                    os.kill(gpid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            else:
                self.fail(f"grandchild {gpid} survived timeout kill")


if __name__ == "__main__":
    unittest.main()
