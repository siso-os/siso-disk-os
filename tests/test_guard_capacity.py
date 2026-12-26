"""Regression checks for low-space cleanup on a busy machine."""
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from disk_os import autopilot, compress, release, update
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


class GuardCapacityTests(unittest.TestCase):
    def test_package_version_matches_update_status(self):
        self.assertEqual(release.VERSION, update.read_version())

    def run_urgent_cycle(self, responses):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            policy = Policy(policy_source="test", alarm={"below_gib": 25},
                            compress_folders=(str(root),))
            store = LeaseStore(str(root / "state.sqlite"))
            with patch.dict(os.environ, HOME=str(root), XDG_STATE_HOME=str(root)), \
                 patch.object(autopilot.usage, "watch", return_value={}), \
                 patch.object(autopilot, "reap_orphaned_headless_browsers",
                              return_value={"detected_count": 0}), \
                 patch.object(autopilot, "compress_folders", side_effect=responses) as compress:
                result = autopilot.run_guard(
                    policy, store, apply=True, floor_gib=30, free_bytes=4 * 1024**3,
                    issues_path=str(root / "issues.jsonl"), runs_path=str(root / "runs.jsonl"))
            self.assertEqual(result["action"], "escalated-autopilot")
            return result, compress.call_args_list

    def test_urgent_cycle_does_not_scan_for_compression_twice(self):
        result, calls = self.run_urgent_cycle([{"folders": [], "freed_bytes": 0, "complete": True}] * 2)
        self.assertEqual(result["first_aid"]["freed_bytes"], 0)
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0].kwargs["low"])

    def test_failed_first_aid_still_gets_the_regular_pass(self):
        result, calls = self.run_urgent_cycle(
            [OSError("busy"), {"folders": [], "freed_bytes": 42}])
        self.assertIn("error", result["first_aid"])
        self.assertEqual(len(calls), 2)
        self.assertGreater(calls[-1].kwargs["budget_s"], 0)

    def test_incomplete_first_aid_still_gets_the_regular_pass(self):
        result, calls = self.run_urgent_cycle(
            [{"folders": [], "freed_bytes": 17, "complete": False},
             {"folders": [], "freed_bytes": 42}])
        self.assertEqual(len(calls), 2)
        self.assertEqual(result["first_aid"]["freed_bytes"], 17)
        self.assertEqual(result["autopilot"]["compressed_bytes"], 42)

    def test_urgent_scan_reports_coverage_including_unvisited_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            folder = root / "apps"
            folder.mkdir()
            store = LeaseStore(str(root / "state.sqlite"))
            policy = Policy(policy_source="test", compress_folders=(str(folder),))
            with patch.object(compress, "TEMPORARY", str(root)), patch.object(compress, "in_use", return_value=set()):
                def scan():
                    return compress._largest_first(policy, store, True, time.monotonic() + 30, {})
                self.assertTrue(scan()["complete"])
                with patch.object(compress, "_folder_deadline", side_effect=[time.monotonic() + 30, None]):
                    self.assertFalse(scan()["complete"])
                with patch.object(compress, "_folder_deadline", return_value=0):
                    self.assertFalse(scan()["complete"])
