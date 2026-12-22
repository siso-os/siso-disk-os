"""INV-35: macOS's file watcher is restarted when it holds gigabytes, and never otherwise."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from disk_os import reapers
from disk_os.autopilot import WATCHER_STAMP, run_guard
from disk_os.leases import LeaseStore
from disk_os.policy import Policy

GIB = 1024**3


def said(out: str = "", code: int = 0, err: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess([], code, out, err)


class FileWatcher(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        self.issues = os.path.join(self.tmp, "issues.jsonl")

    def guard(self, size: tuple[int, int] | None, limit: float = 3, apply: bool = True, failed: str = "") -> tuple[dict, int]:
        policy = Policy(policy_source="test", file_watcher_limit_gib=limit)
        with mock.patch("disk_os.autopilot.file_watcher", return_value=size), \
                mock.patch("disk_os.autopilot.reap_orphaned_headless_browsers", return_value={"detected_count": 0}), \
                mock.patch("disk_os.autopilot.restart_file_watcher", return_value=failed) as restart:
            out = run_guard(policy, self.store, floor_gib=1, apply=apply, free_bytes=1 << 40, issues_path=self.issues)
        return out.get("file_watcher", {}), restart.call_count

    def test_only_over_the_limit_only_when_switched_on_and_not_again_at_once(self) -> None:
        self.assertEqual(self.guard((9, 8 * GIB), limit=0), ({}, 0))
        self.assertEqual(self.guard((9, 2 * GIB))[0]["action"], "none")
        self.assertEqual(self.guard(None), ({"action": "not-measured"}, 0))
        looked, restarts = self.guard((9, 4 * GIB), apply=False)
        self.assertEqual((looked["action"], restarts), ("would-restart", 0))
        looked, restarts = self.guard((9, 4 * GIB))
        self.assertEqual((looked["action"], restarts), ("restarted", 1))
        looked, restarts = self.guard((9, 4 * GIB))
        self.assertEqual((looked["action"], restarts), ("restarted-lately", 0))

    def test_a_failed_restart_opens_an_issue_and_the_next_good_one_closes_it(self) -> None:
        looked, _ = self.guard((9, 4 * GIB), failed="a password is required")
        self.assertIn("a password is required", looked["action"])
        os.utime(os.path.join(self.tmp, WATCHER_STAMP), (time.time() - 4 * 3600,) * 2)
        self.guard((9, 4 * GIB))
        with open(self.issues, encoding="utf-8") as fh:
            self.assertEqual([json.loads(line)["status"] for line in fh], ["solved"])

    def test_it_reads_the_size_that_counts_compressed_memory(self) -> None:
        for shown, size in (("6635M+", 6635 * 1024**2), ("7G", 7 * GIB), ("3776K", 3776 * 1024), ("1.5G-", GIB * 3 // 2)):
            table = f"Processes: 700 total\n96 idle\n\nPID  MEM\n96   {shown}  \n"
            with mock.patch.object(reapers, "_said", side_effect=[said("96\n"), said(table)]):
                self.assertEqual(reapers.file_watcher(), (96, size), shown)
        for answers in ([said("", 1)], [said("96\n"), said("no table")], OSError("no such program")):
            with mock.patch.object(reapers, "_said", side_effect=answers):
                self.assertIsNone(reapers.file_watcher())

    def test_the_restart_is_checked(self) -> None:
        def restart(answer: subprocess.CompletedProcess, *seen: tuple[int, int] | None) -> str:
            with mock.patch.object(reapers, "_said", return_value=answer) as ran, mock.patch.object(reapers.time, "sleep"), \
                    mock.patch.object(reapers, "file_watcher", side_effect=[*seen, *[(96, GIB)] * 9999]):
                out = reapers.restart_file_watcher(96, wait_s=0.05)
            self.assertEqual(ran.call_args.args, ("/usr/bin/sudo", "-n", "/usr/bin/killall", "-TERM", "fseventsd"))
            return out

        self.assertEqual(restart(said(), (96, GIB), None, (97, 4096)), "")
        self.assertIn("did not stop", restart(said()))
        self.assertIn("password", restart(said(code=1, err="sudo: a password is required\n")))


if __name__ == "__main__":
    unittest.main()
