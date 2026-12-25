"""INV-36 performance and fairness regressions: no folder starvation, cached syscalls, batched filefrag, helper guards."""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from disk_os import compress
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


def _fake_getattrlist_factory(bytes_owned: int) -> tuple[list[int], object]:
    calls = [0]

    class _Fn:
        def __call__(self, _path: object, _ask: object, answer: object, _sz: int, _opts: int) -> int:
            payload = b"\x00\x00\x00\x00" + bytes_owned.to_bytes(8, "little", signed=True)
            ctypes.memmove(answer, payload, len(payload))
            return 0

    class _Lib:
        getattrlist = _Fn()

    def fake_cdll(_name: object) -> object:
        calls[0] += 1
        return _Lib()

    return calls, fake_cdll


class CompressPerfTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.state = os.path.join(self.tmp, "state")
        self.store = LeaseStore(os.path.join(self.state, "state.sqlite"), os.path.join(self.tmp, "ledgers"))

    def _make_folder(self, name: str, files: int = 2, nested: int = 0) -> str:
        root = os.path.join(self.tmp, name)
        os.makedirs(root, exist_ok=True)
        for i in range(files):
            with open(os.path.join(root, f"f-{i}.bin"), "wb") as fh:
                fh.write(b"a" * 20480)
        for j in range(nested):
            sd = os.path.join(root, f"sub-{j}", "deep")
            os.makedirs(sd, exist_ok=True)
            with open(os.path.join(sd, "x.bin"), "wb") as fh:
                fh.write(b"b" * 20480)
        return root

    def test_oldest_first_rotation_and_no_starvation_on_timeout(self) -> None:
        f_slow = self._make_folder("slow", files=4)
        f_a = self._make_folder("a", files=1)
        f_b = self._make_folder("b", files=1)
        os.makedirs(self.state, exist_ok=True)
        # f_slow is oldest (100), f_a newer (200), f_b newest (300).
        with open(os.path.join(self.state, compress.BOOK), "w", encoding="utf-8") as fh:
            json.dump({f_slow: 100.0, f_a: 200.0, f_b: 300.0}, fh)
        policy = Policy(policy_source="test", compress_folders=(f_b, f_a, f_slow))

        clock = [0.0]

        def fake_store(path: str, _s: os.stat_result, _copy: str) -> int:
            clock[0] += 15.0 if path.startswith(f_slow + os.sep) else 0.1
            return 4096

        with mock.patch.object(compress.sys, "platform", "darwin"), \
                mock.patch.object(compress, "WAIT", -60.0), \
                mock.patch.object(compress, "in_use", return_value=set()), \
                mock.patch.object(compress, "own_bytes", return_value=32768), \
                mock.patch.object(compress.time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(compress, "_store", side_effect=fake_store):
            out = compress.compress_folders(policy, self.store, dry_run=False, budget_s=30.0)

        visited = [r["path"] for r in out["folders"]]
        self.assertEqual(visited, [f_slow, f_a, f_b])
        by_path = {r["path"]: r for r in out["folders"]}
        self.assertIn("stopped", by_path[f_slow])
        self.assertNotIn("stopped", by_path[f_a])
        self.assertNotIn("stopped", by_path[f_b])

        with open(os.path.join(self.state, compress.BOOK), encoding="utf-8") as fh:
            book = json.load(fh)
        with open(os.path.join(self.state, compress.ORDER_BOOK), encoding="utf-8") as fh:
            order = json.load(fh)
        # BOOK stays honest: stopped folder keeps its old completion timestamp.
        self.assertEqual(book[f_slow], 100.0)
        self.assertGreater(book[f_a], 300.0)
        self.assertGreater(book[f_b], 300.0)
        self.assertGreater(order[f_slow], max(book[f_a], book[f_b]))

        # Next run visits healthy folders first, giving f_slow the remaining budget at the end.
        with mock.patch.object(compress.sys, "platform", "darwin"), \
                mock.patch.object(compress, "WAIT", -60.0), \
                mock.patch.object(compress, "in_use", return_value=set()), \
                mock.patch.object(compress, "own_bytes", return_value=32768), \
                mock.patch.object(compress, "_store", return_value=4096):
            out2 = compress.compress_folders(policy, self.store, dry_run=False, budget_s=10.0)
        self.assertEqual([r["path"] for r in out2["folders"]], [f_a, f_b, f_slow])
        self.assertNotIn("stopped", out2["folders"][2])
        self.assertFalse(os.path.exists(os.path.join(self.state, compress.ORDER_BOOK)))

    def test_getattrlist_handle_cached_and_classify_fast_path_fail_closed(self) -> None:
        folder = self._make_folder("deep", files=1, nested=12)
        sacred_child = os.path.join(folder, "sub-0", "deep")
        dot_ssh = os.path.join(folder, ".ssh")
        os.makedirs(dot_ssh)
        with open(os.path.join(dot_ssh, "id_ed25519"), "wb") as fh:
            fh.write(b"k" * 20480)
        policy = Policy(policy_source="test", compress_folders=(folder,), sacred_paths=(os.path.join(self.tmp, "other"),))

        calls, fake_cdll = _fake_getattrlist_factory(32768)
        orig_classify = Policy.classify
        classify_calls = 0

        def counted_classify(self: Policy, path: str) -> tuple[str, str]:
            nonlocal classify_calls
            classify_calls += 1
            return orig_classify(self, path)

        with mock.patch.object(compress, "_GETATTRLIST", False), \
                mock.patch.object(compress.ctypes, "CDLL", fake_cdll), \
                mock.patch.object(compress.sys, "platform", "darwin"), \
                mock.patch.object(compress, "WAIT", -60.0), \
                mock.patch.object(compress, "in_use", return_value=set()), \
                mock.patch.object(Policy, "classify", counted_classify):
            out = compress.compress_folders(policy, self.store, dry_run=True, budget_s=30.0)

        # CDLL(None) bound once, classify called only for the folder root, and .ssh was skipped.
        self.assertEqual(calls[0], 1)
        self.assertEqual(classify_calls, 1)
        self.assertEqual(out["folders"][0]["files"], 13)

        # Nested sacred_paths forces fallback to Policy.classify and protects the sacred child.
        policy_nested = Policy(policy_source="test", compress_folders=(folder,), sacred_paths=(sacred_child,))
        classify_calls = 0
        with mock.patch.object(compress, "_GETATTRLIST", False), \
                mock.patch.object(compress.ctypes, "CDLL", fake_cdll), \
                mock.patch.object(compress.sys, "platform", "darwin"), \
                mock.patch.object(compress, "WAIT", -60.0), \
                mock.patch.object(compress, "in_use", return_value=set()), \
                mock.patch.object(Policy, "classify", counted_classify):
            out_nested = compress.compress_folders(policy_nested, self.store, dry_run=True, budget_s=30.0)
        self.assertGreater(classify_calls, 1)
        self.assertEqual(out_nested["folders"][0]["files"], 12)

    def test_compressed_flag_skips_own_bytes(self) -> None:
        class _FakeStat:
            st_mode = 0o100644
            st_size = 32768
            st_nlink = 1
            st_flags = compress.COMPRESSED
            st_uid = os.getuid()
            st_ctime = 100.0
            st_blocks = 64

        with mock.patch.object(compress, "own_bytes") as own:
            self.assertFalse(compress._in_full("/tmp/fake", _FakeStat(), 0.0, 200.0))  # type: ignore[arg-type]
        own.assert_not_called()

    def test_store_skips_before_ditto_on_cross_device(self) -> None:
        src = os.path.join(self.tmp, "src.bin")
        with open(src, "wb") as fh:
            fh.write(b"z" * 20480)
        s = os.lstat(src)
        stage_copy = os.path.join(self.tmp, "copy")
        fake_stage = os.stat_result((0o040700, 1, s.st_dev + 99, 1, 0, 0, 0, 0, 0, 0))
        with mock.patch.object(compress.os, "lstat", return_value=fake_stage), \
                mock.patch.object(compress.subprocess, "run") as run:
            self.assertEqual(compress._store(src, s, stage_copy), 0)
        run.assert_not_called()

    def test_largest_first_skips_files_covered_by_book_and_scans_all_folders(self) -> None:
        f_a = self._make_folder("la", files=1)
        f_b = self._make_folder("lb", files=1)
        os.makedirs(self.state, exist_ok=True)
        now = time.time()
        # Folder a completed after f_a/f-0.bin existed and older than WAIT? Set last far in the future so covered.
        with open(os.path.join(self.state, compress.BOOK), "w", encoding="utf-8") as fh:
            json.dump({f_a: now + 2 * 24 * 3600.0}, fh)
        temp_dir = os.path.join(self.tmp, "temporary")
        os.makedirs(temp_dir)
        policy = Policy(policy_source="test", compress_folders=(f_a, f_b))
        with mock.patch.object(compress.sys, "platform", "darwin"), \
                mock.patch.object(compress, "TEMPORARY", temp_dir), \
                mock.patch.object(compress, "LOW_WAIT", -60.0), \
                mock.patch.object(compress, "in_use", return_value=set()), \
                mock.patch.object(compress, "own_bytes", return_value=32768):
            out = compress.compress_folders(policy, self.store, dry_run=True, budget_s=30.0, low=True)
        by_path = {r["path"]: r for r in out["folders"]}
        self.assertEqual(by_path[f_a]["files"], 0)
        self.assertEqual(by_path[f_b]["files"], 1)

    def test_filefrag_batch_parses_mixed_states_and_falls_back_on_ambiguity(self) -> None:
        p_full = "/x/dir with space/a:colon.jsonl"
        p_enc = "/x/b.jsonl"
        p_shared = "/x/c.jsonl"
        p_inline = "/x/d.jsonl"
        p_ambig = "/x/e.jsonl"
        stdout = "\n".join([
            "Filesystem type is: 9123683e",
            f"File size of {p_full} is 192000 (47 blocks of 4096 bytes)",
            " ext:     logical_offset:        physical_offset: length:   expected: flags:",
            "   0:        0..      46:   100..  146:     47:             last,eof",
            f"{p_full}: 1 extent found",
            f"File size of {p_enc} is 192000 (47 blocks of 4096 bytes)",
            "   0:        0..      46:   200..  246:     47:             last,encoded,eof",
            f"{p_enc}: 1 extent found",
            f"File size of {p_shared} is 192000 (47 blocks of 4096 bytes)",
            "   0:        0..      46:   300..  346:     47:             last,shared,eof",
            f"{p_shared}: 1 extent found",
            f"File size of {p_inline} is 4 (1 block of 4096 bytes)",
            "   0:        0..    4095:     0.. 4095:   4096:             last,not_aligned,inline,eof",
            f"{p_inline}: 1 extent found",
        ])
        proc = subprocess.CompletedProcess(["filefrag"], 0, stdout=stdout, stderr="")
        with mock.patch.object(compress.subprocess, "run", return_value=proc) as run, \
                mock.patch.object(compress, "_lies_in_full", return_value=True) as single:
            res = compress._lies_in_full_batch([p_full, p_enc, p_shared, p_inline, p_ambig])
        self.assertEqual(run.call_count, 1)
        single.assert_called_once_with(p_ambig)
        self.assertEqual(res, {p_full: True, p_enc: False, p_shared: False, p_inline: False, p_ambig: True})

    def test_filefrag_batch_matches_single_on_real_btrfs(self) -> None:
        if sys.platform != "linux":
            self.skipTest("Linux Btrfs only")
        from disk_os.tmpwatch import _fs_type

        parent = os.path.expanduser("~/.cache")
        if not os.path.isdir(parent) or _fs_type(parent) != "btrfs":
            self.skipTest("no Btrfs folder here")
        with tempfile.TemporaryDirectory(dir=parent) as d:
            p_full = os.path.join(d, "full:1.jsonl")
            p_shared = os.path.join(d, "shared 2.jsonl")
            with open(p_full, "wb") as fh:
                for n in range(60):
                    fh.write(b'{"n": %d, "text": "%s"}\n' % (n, b"same words " * 200))
                    fh.flush()
                    os.fsync(fh.fileno())
            subprocess.run(["cp", "--reflink=always", p_full, p_shared], check=True)
            subprocess.run(["sync", "-f", d], check=True)
            paths = [p_full, p_shared]
            expected = {p: compress._lies_in_full(p) for p in paths}
            self.assertEqual(compress._lies_in_full_batch(paths), expected)

    def test_siso_fs_helper_compiles_and_rejects_bad_dev_ino(self) -> None:
        if sys.platform != "linux":
            self.skipTest("siso_fs_helper.c is Linux-only")
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cc:
            self.skipTest("no C compiler available")
        helper_src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "native", "siso_fs_helper.c")
        out_bin = os.path.join(self.tmp, "siso_fs_helper")
        build = subprocess.run([cc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", helper_src, "-o", out_bin],
                               capture_output=True, text=True, check=False)
        self.assertEqual(build.returncode, 0, build.stderr)
        for bad in ("-1", "abc", "12x", "99999999999999999999999999999"):
            proc = subprocess.run([out_bin, "safe-rmdir-beneath", self.tmp, "missing", bad, "1"],
                                  capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 2, f"expected exit 2 for dev={bad!r}, got {proc.returncode}: {proc.stderr}")

        # Verify read-only directory (0500 / missing write bit) gets chmod'd to 0700 so cleanup succeeds.
        locked = os.path.join(self.tmp, "locked-0500")
        os.mkdir(locked)
        with open(os.path.join(locked, "file.txt"), "wb") as fh:
            fh.write(b"ok")
        st = os.lstat(locked)
        os.chmod(locked, 0o500)
        self.addCleanup(lambda: os.path.exists(locked) and os.chmod(locked, 0o700))
        proc = subprocess.run([out_bin, "safe-rmdir-beneath", self.tmp, "locked-0500", str(st.st_dev), str(st.st_ino)],
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.exists(locked))


if __name__ == "__main__":
    unittest.main()
