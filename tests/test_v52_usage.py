"""Processors and memory by job (INV-42), and timers that keep their time through an update."""
from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from disk_os import fleet, usage
from disk_os.policy import Policy
from disk_os.tracker import list_issues

GIB = 1024**3


class Usage(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="disk-usage-")
        self.addCleanup(tmp.cleanup)
        self.folder = tmp.name
        self.issues = os.path.join(tmp.name, "issues.jsonl")
        self.policy = self.load({"lower": ["com.example.*"]})
        self.clock, self.used, self.table, self.moved = 1_000_000.0, 5000.0, {}, []
        for name, stand_in in {"_counters": lambda: (10, self.used), "processes": lambda: dict(self.table),
                               "jobs": lambda found: {pid: self.names[pid] for pid in found},
                               "scheduled": lambda job: job.endswith(("backup", "report")),
                               "lower": lambda job: self.moved.append(job) or 1}.items():
            patcher = patch.object(usage, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(usage.time, "time", lambda: self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.names = {1: "com.example.backup", 2: "com.example.backup", 3: "agents", 4: "org.other.report", 5: "com.example.site"}

    def load(self, processors: dict) -> Policy:
        path = Path(self.folder, "policy.json")
        path.write_text(json.dumps({"processors": processors}))
        return Policy.load(str(path))

    def later(self, seconds: float, busy: float, **spent: float) -> dict:
        """The machine `seconds` on: how many processors were in use, and what each process has used in all."""
        self.clock += seconds
        self.used += busy * seconds
        self.table = {int(pid[1:]): (1, total, GIB, "program") for pid, total in spent.items()}
        return usage.watch(self.policy, self.folder, True, self.issues)

    def open_issues(self) -> list[str]:
        return [i["fingerprint"] for i in list_issues("open", "local", self.issues)]

    def test_time_is_counted_since_the_last_reading_and_the_rest_is_unseen(self) -> None:
        self.assertIsNone(self.later(0, 0, p1=500.0, p3=40.0)["reading"])
        out = self.later(100, 6.0, p1=700.0, p2=50.0, p3=140.0)  # 200 + 50 new, and 100 of 600 seconds
        self.assertEqual(out["reading"], {"window_s": 100, "cores": 10, "busy": 6.0, "unseen": 2.5})
        row = usage.readings(self.folder)[-1]
        self.assertEqual(row["jobs"], {"com.example.backup": [2.5, 2.0, "program"], "agents": [1.0, 1.0, "program"]})
        self.later(100, 6.0, p1=5.0, p3=140.0)  # the number 1 belongs to a new process now
        self.assertEqual(usage.readings(self.folder)[-1]["jobs"]["com.example.backup"][0], 0.05)

    def test_an_ended_child_counts_once_through_its_parent(self) -> None:
        before = {1: (0, 100.0), 2: (1, 30.0), 3: (2, 5.0), 4: (1, 7.0), 9: (8, 50.0)}
        # 2 and its child 3 ended: their 35 seconds and 10 more are in the sum of 1. 9 ended with nobody left. 4 became a new process.
        now = {1: (0, 146.0, 0, "a"), 4: (1, 2.0, 0, "b"), 5: (1, 3.0, 0, "c")}
        self.assertEqual(usage.spent(before, now), {1: 11.0, 4: 2.0, 5: 3.0})
        self.assertEqual(usage.spent(before, {1: (0, 101.0, 0, "a")})[1], 0.0)  # 2 ended as an orphan: nothing below zero

    def test_a_scheduled_job_that_fills_the_machine_makes_room_and_is_written_down(self) -> None:
        self.later(0, 0, p1=0.0, p3=0.0, p4=0.0, p5=0.0)
        out = self.later(100, 9.9, p1=400.0, p3=300.0, p4=0.0, p5=290.0)
        self.assertEqual((self.moved, list(out["too_much"]), self.open_issues()),
                         (["com.example.backup"], ["com.example.backup"], ["processors:com.example.backup"]))
        self.moved.clear()
        self.later(100, 9.9, p1=400.0, p3=700.0, p4=100.0, p5=790.0)  # agents and services may fill it
        self.assertEqual((self.moved, len(self.open_issues())), ([], 1))
        out = self.later(100, 9.9, p1=400.0, p3=700.0, p4=500.0, p5=790.0)  # not named by the policy: said, not moved
        self.assertEqual((self.moved, out["too_much"]["org.other.report"]["moved"]), ([], 0))
        self.later(100, 6.0, p1=800.0, p3=700.0, p4=500.0, p5=790.0)  # there is room for everybody
        self.assertEqual((self.moved, len(self.open_issues())), ([], 2))

    def test_a_dry_run_moves_and_writes_nothing_down(self) -> None:
        self.later(0, 0, p1=0.0)
        self.clock, self.used, self.table = self.clock + 100, self.used + 990, {1: (1, 900.0, GIB, "program")}
        out = usage.watch(self.policy, self.folder, False, self.issues)
        self.assertEqual((out["too_much"]["com.example.backup"]["cores"], self.moved, self.open_issues()), (9.0, [], []))

    def test_a_restart_or_a_broken_file_begins_again(self) -> None:
        self.later(0, 0, p1=10.0)
        self.used = 0.0
        self.assertIsNone(self.later(100, 1.0, p1=20.0)["reading"])
        Path(self.folder, "usage-last.json").write_text("{")
        self.assertIsNone(self.later(100, 1.0, p1=20.0)["reading"])
        self.assertEqual(self.later(100, 1.0, p1=120.0)["reading"]["busy"], 1.0)

    def test_the_summary_weighs_readings_by_their_length_and_old_ones_go(self) -> None:
        self.assertEqual(usage.lines(usage.summary(self.folder, 24))[0][:15], "No readings yet")
        self.later(0, 0, p1=0.0)
        self.later(300, 9.5, p1=900.0)
        self.later(100, 1.0, p1=900.0, p3=100.0)
        found = usage.summary(self.folder, 24)
        self.assertEqual((found["busy"], found["full_pct"], found["readings"]), (7.38, 75, 2))
        self.assertEqual([(j["job"], j["cores"], j["most"]) for j in found["jobs"]], [("com.example.backup", 2.25, 3.0), ("agents", 0.25, 1.0)])
        self.assertIn("com.example.backup (program)", "\n".join(usage.lines(found)))
        self.later(usage.KEEP_S + 10, 1.0, p1=900.0)
        self.assertEqual(len(usage.readings(self.folder)), 1)

    def test_the_policy_refuses_a_pattern_for_everything(self) -> None:
        for wrong in ({"lower": ["*"]}, {"lower": "com.example.backup"}, {"most": 0}):
            with self.assertRaises(ValueError):
                self.load(wrong)


class RealMachine(unittest.TestCase):
    def test_this_process_is_found_with_its_time_and_a_job(self) -> None:
        found = usage.processes()
        parent, seconds, size, _ = found[os.getpid()]
        self.assertEqual(parent, os.getppid())
        self.assertGreater(size, 5 * 1024**2)
        self.assertLess(abs(seconds - sum(os.times()[:4])), 5)  # its own time and that of its ended children
        self.assertEqual(set(usage.jobs(found)), set(found))
        subprocess.run([sys.executable, "-c", "import time\nwhile time.process_time() < 1: pass"], check=True)
        after = usage.processes()
        self.assertGreater(usage.spent({pid: row[:2] for pid, row in found.items()}, after)[os.getpid()], 0.9)  # it ended, and still counts
        cores, used = usage._counters()
        self.assertTrue(cores >= 1 and used > 0)

    def test_ps_times(self) -> None:
        self.assertEqual([usage._seconds(t) for t in ("1-02:03:04", "02:03:04", "3:04.50")], [93784.0, 7384.0, 184.5])
        self.assertEqual([usage._family(j) for j in ("com.a.agent.53.PZQ5qb", "com.a.disk-guard", "org.b.job.7")], ["com.a.agent", "com.a.disk-guard", "org.b.job"])

    @unittest.skipUnless(platform.system() == "Darwin", "launchd and slow processors are a Mac's")
    def test_a_job_moves_to_the_slow_processors(self) -> None:
        job = subprocess.Popen(["sleep", "30"])
        self.addCleanup(job.wait)
        self.addCleanup(job.kill)
        priority = lambda: int(subprocess.run(["ps", "-o", "pri=", "-p", str(job.pid)], capture_output=True, text=True).stdout)
        before = priority()
        with patch.object(usage, "jobs", lambda found: {pid: "mine" if pid == job.pid else "other" for pid in found}):
            self.assertEqual(usage.lower("mine"), 1)
        self.assertLess(priority(), before)


class TimersKeepTheirTime(unittest.TestCase):
    def test_an_update_reloads_only_what_changed_or_is_missing(self) -> None:
        asked = []
        loaded = {"com.siso.disk-scan"}

        def launchctl(argv: list[str], **_: object) -> SimpleNamespace:
            asked.append((argv[1], os.path.basename(argv[-1])))
            return SimpleNamespace(returncode=0 if argv[1] != "print" or os.path.basename(argv[-1]) in loaded else 113)

        units = ["com.siso.disk-scan.plist", "com.siso.disk-guard.plist"]
        with patch.object(fleet.subprocess, "run", launchctl), patch.object(fleet.os, "getuid", lambda: 501):
            self.assertEqual(fleet._activate(units, "/units", "Darwin"), units)
            self.assertEqual([a for a in asked if a[0] == "bootstrap"], [("bootstrap", "com.siso.disk-guard.plist")])
            asked.clear()
            fleet._activate(units, "/units", "Darwin", restart={"com.siso.disk-scan.plist"})
            self.assertEqual([a[1] for a in asked if a[0] == "bootstrap"], units)

    def test_each_job_is_called_what_its_file_is_called(self) -> None:
        for profile in ("mac-server", "mac-client-local-only"):
            for name, text in fleet._render_launchagents("/bin/true", "/home/user", profile=profile).items():
                self.assertEqual(re.search(r"<key>Label</key><string>([^<]+)", text)[1] + ".plist", name)


if __name__ == "__main__":
    unittest.main()
