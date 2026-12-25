"""An issue says what holds now, and closes by itself once its condition is gone.

A machine reported, in one week: "Still below the 40 GiB floor (36.2 GiB free)" seen 36 times, with a number from
its first day, and duplicate-clone and git issues that no check could ever close. Real issue files, real git
repositories and the real guard; only the browser reaper is held back, so a test never touches this machine's processes.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from disk_os import optimize_audit as packs_audit
from disk_os.autopilot import optimize_audit, run_guard
from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.tracker import auto_resolve_cleared_fingerprints, open_or_bump_issue


def git(*args: str) -> None:
    subprocess.run(["git", *args], check=True, capture_output=True)


class IssuesClose(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.issues = str(self.root / "issues.jsonl")

    def rows(self):
        return {r["fingerprint"]: r for r in map(json.loads, Path(self.issues).read_text().splitlines())}

    def test_a_bumped_issue_carries_the_numbers_of_now(self):
        for gib in (36.2, 9.4):
            open_or_bump_issue(f"Still below the 40 GiB floor ({gib} GiB free)", fingerprint="guard:x",
                               opened_by="guard", local_path=self.issues)
        row = self.rows()["guard:x"]
        self.assertEqual((row["title"], row["seen_count"]), ("Still below the 40 GiB floor (9.4 GiB free)", 2))

    def test_the_guard_closes_its_below_floor_issue_once_above_the_floor(self):
        open_or_bump_issue("Still below the floor", fingerprint="guard:below-floor-after-escalation",
                           opened_by="guard", local_path=self.issues)
        open_or_bump_issue("Somebody's own note", fingerprint="guard:below-floor-note", local_path=self.issues)
        state = self.root / "state"
        state.mkdir()
        store = LeaseStore(str(state / "state.sqlite"), str(state / "ledgers"))
        with patch("disk_os.autopilot.reap_orphaned_headless_browsers", return_value={"detected_count": 0}):
            below = run_guard(Policy(policy_source="test"), store, floor_gib=1, apply=False, free_bytes=2 * 1024**3,
                              issues_path=self.issues)
            self.assertEqual(self.rows()["guard:below-floor-after-escalation"]["status"], "open")  # a dry run writes nothing
            out = run_guard(Policy(policy_source="test"), store, floor_gib=1, apply=True, free_bytes=2 * 1024**3,
                            issues_path=self.issues)
        self.assertEqual((below["action"], out["action"]), ("none", "none"))
        rows = self.rows()
        self.assertEqual(rows["guard:below-floor-after-escalation"]["status"], "solved")
        self.assertEqual(rows["guard:below-floor-note"]["status"], "open")  # a person's issue stays

    def test_a_duplicate_clone_issue_closes_when_one_copy_is_gone(self):
        clones = self.root / "clones"
        for name in ("a", "b"):
            git("init", "-q", str(clones / name))
            git("-C", str(clones / name), "remote", "add", "origin", "https://example.com/org/repo.git")
        policy = Policy(primary_repo_roots=(str(clones),), policy_source="test")
        audit = optimize_audit(policy)
        found = {f["fingerprint"] for f in audit["findings"] if f["fingerprint"].startswith("git:duplicate-clone:")}
        self.assertEqual(len(found), 1)
        fp = found.pop()
        open_or_bump_issue("Duplicate Git clone (2x)", fingerprint=fp, opened_by="autopilot", local_path=self.issues)
        os.rename(clones / "b", self.root / "b-elsewhere")
        audit = optimize_audit(policy)
        active = {f["fingerprint"] for f in audit["findings"]}
        self.assertNotIn(fp, active)
        closed = auto_resolve_cleared_fingerprints(active, ("kernel:", *audit["closes"]), local_path=self.issues)
        self.assertEqual(len(closed), 1)
        self.assertEqual(self.rows()[fp]["status"], "solved")

    def test_a_pack_issue_closes_only_after_every_repository_was_seen(self):
        policy = Policy(git_garbage_roots=(str(self.root),), policy_source="test")
        git("init", "-q", str(self.root / "repo"))
        looked: dict[str, bool] = {}
        packs_audit.git_pack_churn_findings(policy, looked=looked)
        self.assertTrue(looked["all"])
        with patch.object(packs_audit, "BUDGET_S", -1.0):  # the budget runs out before the first repository
            packs_audit.git_pack_churn_findings(policy, looked=looked)
            self.assertFalse(looked["all"])
            self.assertNotIn("git:pack-churn-unprotected:", optimize_audit(policy)["closes"])


if __name__ == "__main__":
    unittest.main()
