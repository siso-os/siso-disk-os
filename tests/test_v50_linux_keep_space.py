"""INV-36 on Btrfs, and INV-25 for a temp root under `~/.cache`. Real files; the Btrfs test needs a Btrfs folder."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from disk_os import compress, tmpwatch
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


def _age(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    for cur, dirs, files in os.walk(path, topdown=False):
        for n in files + dirs:
            os.utime(os.path.join(cur, n), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts))


@unittest.skipUnless(sys.platform == "linux", "Btrfs is Linux")
class CompressInPlaceTests(unittest.TestCase):
    def setUp(self) -> None:
        for parent in (os.path.expanduser("~/.cache"), os.path.dirname(os.path.abspath(__file__)), tempfile.gettempdir()):
            if os.path.isdir(parent) and tmpwatch._fs_type(parent) == "btrfs":  # A folder set to `chattr +C` never compresses.
                break
        else:
            self.skipTest("no Btrfs folder here")
        tmp = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.logs = os.path.join(self.tmp, "logs")
        os.makedirs(self.logs)
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        # What made real ones lie in full: small pieces, each synced to the disk before the next.
        self.log = os.path.join(self.logs, "chat.jsonl")
        with open(self.log, "wb") as fh:
            for n in range(80):
                fh.write(b'{"n": %d, "text": "%s"}\n' % (n, b"the same words again " * 150))
                fh.flush()
                os.fsync(fh.fileno())
        self.assertTrue(compress._lies_in_full(self.log))

    def _run(self, folder: str, **over: object) -> dict:
        return compress.compress_folders(Policy(compress_folders=(folder,), sacred_paths=(self.logs,)), self.store, **over)

    def test_the_file_stays_the_same_file_and_is_stored_compressed(self) -> None:
        def said() -> tuple:
            s = os.stat(self.log)
            with open(self.log, "rb") as fh:
                return s.st_ino, s.st_size, s.st_mtime_ns, s.st_mode, hashlib.sha256(fh.read()).hexdigest()
        before = said()
        with mock.patch.object(compress, "LOG_WAIT", -60.0):
            self.assertEqual(self._run(self.logs)["folders"][0]["files"], 1)
            self.assertTrue(compress._lies_in_full(self.log), "a preview changes nothing")
            self.assertEqual(self._run(self.logs, dry_run=False)["folders"][0]["files"], 1)
            self.assertFalse(compress._lies_in_full(self.log))
            self.assertEqual(said(), before)
            self.assertEqual(self._run(self.logs, dry_run=False)["folders"][0]["files"], 0, "once is enough")

    def test_a_file_still_being_written_or_sharing_blocks_is_left(self) -> None:
        self.assertEqual(self._run(self.logs, dry_run=False)["folders"][0]["files"], 0, "written just now")
        subprocess.run(["cp", "--reflink=always", self.log, self.log + ".copy"], check=True)
        subprocess.run(["sync", "-f", self.logs], check=True)
        with mock.patch.object(compress, "LOG_WAIT", -60.0):
            self.assertEqual(self._run(self.logs, dry_run=False)["folders"][0]["files"], 0)


class CacheTempRootTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = os.path.realpath(tmp.name)
        self.store = LeaseStore(os.path.join(self.home, "state.sqlite"), os.path.join(self.home, "ledgers"))
        for patcher in (mock.patch.dict(os.environ, {"HOME": self.home}), mock.patch.object(tmpwatch, "NAMED_FROM", 1000),
                        mock.patch.object(tmpwatch, "root_kind", return_value="persistent"),
                        mock.patch.object(tmpwatch, "discover_service_referenced_paths", return_value=set()),
                        mock.patch.object(tmpwatch, "discover_live_proc_paths", return_value=set())):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _swept(self, root: str, short: bool) -> bool:
        path = os.path.join(self.home, root, "fan-recorder-run")
        os.makedirs(path, exist_ok=True)
        with open(os.path.join(path, "out.txt"), "wb") as fh:
            fh.write(b"x" * 4000)
        _age(path, 8.0)
        policy = Policy(tmp_roots=(os.path.dirname(path),), sacred_paths=(), tmp_rescue_house=os.path.join(self.home, "kept"))
        tmpwatch.sweep_tmp(policy, self.store, apply=True, short=short)
        return not os.path.exists(path)

    def test_only_on_a_short_disk_and_only_under_the_cache_folder(self) -> None:
        self.assertFalse(self._swept(".cache/agent-tmp", short=False))
        self.assertFalse(self._swept("tmp", short=True))
        self.assertTrue(self._swept(".cache/agent-tmp", short=True))


if __name__ == "__main__":
    unittest.main()
