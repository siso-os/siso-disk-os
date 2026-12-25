"""INV-38: a full disk is acted on, the alarm rings again, and what Disk OS cannot solve reaches its owner."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from collections import namedtuple
from dataclasses import replace
from unittest import mock

from disk_os import autopilot, cli, compress, gate
from disk_os.autopilot import ALARM_STAMP, GUARD_STAMP, TMP_SHORT_STAMP, alarm_lines, is_urgent, run_guard, send_digest, sound_alarm
from disk_os.leases import LeaseStore
from disk_os.policy import Policy

GIB = 1024**3


class Heard(unittest.TestCase):
    def setUp(self) -> None:
        here = mock.patch.object(cli, "SURVEY_APART", False)
        here.start()
        self.addCleanup(here.stop)
        tmp = tempfile.TemporaryDirectory(prefix="disk-heard-")
        self.addCleanup(tmp.cleanup)
        self.top = os.path.realpath(tmp.name)
        self.state = os.path.join(self.top, "state")
        os.mkdir(self.state)
        self.store = LeaseStore(os.path.join(self.state, "state.sqlite"))
        self.heard, self.issues, self.runs = (os.path.join(self.top, name) for name in ("heard", "issues.jsonl", "runs.jsonl"))
        self.policy = Policy(policy_source="test", alarm={"below_gib": 25, "command": ["/bin/sh", "-c", f"cat >> '{self.heard}'"]})

    def ring(self, *free: float) -> list:
        return [sound_alarm(self.policy, self.store, int(f * GIB), "") for f in free]

    def said(self) -> str:
        if not os.path.exists(self.heard):
            return ""
        with open(self.heard, encoding="utf-8") as fh:
            return fh.read()

    def stamp(self, name: str, ago_s: float) -> None:
        path = os.path.join(self.state, name)
        with open(path, "a", encoding="utf-8"):
            pass
        os.utime(path, (time.time() - ago_s,) * 2)

    def write_rows(self, path: str, rows: list[dict]) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(row) + "\n" for row in rows)


class Alarm(Heard):
    def test_a_disk_that_was_cleared_a_little_and_filled_again_rings(self) -> None:
        # The Mac mini, 23 December: 3.9 GiB, cleared to 8.5, then 0.2 with nobody told.
        self.assertEqual(self.ring(3.9, 8.5, 4.4, 0.2), ["sent", "ready-again", "sent", "sent"])

    def test_it_does_not_ring_while_space_moves_around_a_line(self) -> None:
        self.assertEqual(self.ring(4.9, 5.1, 4.9, 5.3, 4.8), ["sent"] + ["told-already"] * 4)

    def test_there_are_lines_below_the_last_step(self) -> None:
        self.assertEqual([line // GIB for line in alarm_lines(self.policy)], [25, 20, 15, 10, 5, 2, 1])
        self.assertEqual(alarm_lines(Policy()), ())
        self.assertEqual(self.ring(4.9, 1.9, 0.9, 0.5), ["sent", "sent", "sent", "told-already"])

    def test_a_disk_that_stays_nearly_full_rings_every_six_hours(self) -> None:
        self.ring(0.5)
        self.stamp(ALARM_STAMP, 5 * 3600)
        self.assertEqual(self.ring(0.5), ["told-already"])
        self.stamp(ALARM_STAMP, 7 * 3600)
        self.assertEqual(self.ring(0.5, 0.5), ["sent", "told-already"])

    def test_above_the_last_step_time_alone_rings_nothing(self) -> None:
        self.ring(12)
        self.stamp(ALARM_STAMP, 30 * 3600)
        self.assertEqual(self.ring(12), ["told-already"])


class Guard(Heard):
    def test_urgent_is_the_alarms_first_line_or_half_the_floor(self) -> None:
        for policy, free, want in ((self.policy, 24, True), (self.policy, 25, False), (Policy(), 14, True), (Policy(), 15, False)):
            self.assertEqual(is_urgent(policy, free * GIB, 30 * GIB), want, (free, bool(policy.alarm)))

    def test_a_nearly_full_disk_does_not_wait_three_hours(self) -> None:
        big = {"summary": {"df_free_after_bytes": 40 * GIB}}
        for free, ago_h, want in ((4, 1.1, "escalated-autopilot"), (4, 0.5, "cooldown"), (27, 1.1, "cooldown"), (27, 3.1, "escalated-autopilot")):
            self.stamp(GUARD_STAMP, ago_h * 3600)
            with mock.patch.object(autopilot, "run_autopilot", return_value=big), \
                 mock.patch.object(autopilot, "reap_orphaned_headless_browsers", return_value={"detected_count": 0}):
                out = run_guard(self.policy, self.store, floor_gib=30, apply=True, free_bytes=free * GIB,
                                issues_path=self.issues, runs_path=self.runs)
            self.assertEqual(out["action"], want, (free, ago_h))

    def test_there_temporary_folders_go_every_half_hour(self) -> None:
        policy = replace(self.policy, tmp_roots=(self.top,))
        for free, ago_min, swept in ((4, 35, True), (4, 20, False), (27, 35, False), (27, 65, True)):
            self.stamp(GUARD_STAMP, 0)
            self.stamp(TMP_SHORT_STAMP, ago_min * 60)
            with mock.patch.object(autopilot, "sweep_tmp", return_value=dict.fromkeys(
                    ("reaped_count", "reaped_bytes", "rescued_count", "held_count"), 0)) as sweep, \
                 mock.patch.object(autopilot, "_guard_tmpfs", return_value=None), \
                 mock.patch.object(autopilot, "reap_orphaned_headless_browsers", return_value={"detected_count": 0}):
                run_guard(policy, self.store, floor_gib=30, apply=True, free_bytes=free * GIB, issues_path=self.issues, runs_path=self.runs)
            self.assertEqual(sweep.called, swept, (free, ago_min))


    def test_on_a_nearly_full_disk_the_survey_does_not_hold_up_the_clean_up(self) -> None:
        # 23 December: surveys of 13 to 30 minutes, one after the other, while a full disk waited for its clean-up.
        path = os.path.join(self.top, "policy.json")
        self.write_rows(path, [{"alarm": self.policy.alarm}])
        args = ["guard", "--db", f"{self.top}/i.sqlite", "--state-db", f"{self.top}/s.sqlite", "--json", "--apply", "--floor", "30",
                "--policy", path]
        for free, want in ((4, autopilot.URGENT_SURVEY_S), (27, None)):
            disk = mock.Mock(return_value=mock.Mock(fs_health=mock.Mock(return_value=mock.Mock(df_free_bytes=free * GIB))))
            with mock.patch.object(cli, "detect_engine", disk), mock.patch.object(cli, "full_speed") as faster, \
                 mock.patch.object(cli, "refresh_snapshot", return_value={"taken": False}) as took, \
                 mock.patch.object(cli, "sound_alarm", return_value=None), mock.patch.object(cli, "send_digest", return_value=None), \
                 mock.patch.object(cli, "run_guard", return_value={"free_bytes": 1, "floor_bytes": 1}), \
                 mock.patch.object(cli, "external_scan", return_value=False), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(args), 0)
            self.assertEqual((took.call_args.kwargs.get("every_s"), faster.called), (want, free == 4))

    def test_a_disk_about_to_fill_up_rings_before_the_clean_up_that_may_have_to_wait(self) -> None:
        # The guard waited 25 minutes for another clean-up to end, with 3 GiB left, and could not ring meanwhile.
        path = os.path.join(self.top, "policy.json")
        self.write_rows(path, [{"alarm": self.policy.alarm}])
        args = ["guard", "--db", f"{self.top}/i.sqlite", "--state-db", f"{self.top}/s.sqlite", "--json", "--apply", "--floor", "30",
                "--policy", path]
        for free, want in ((1, ["ring", "clean", "ring"]), (4, ["clean", "ring"])):
            order: list[str] = []
            disk = mock.Mock(return_value=mock.Mock(fs_health=mock.Mock(return_value=mock.Mock(df_free_bytes=free * GIB))))
            cleaned = {"free_bytes": 1, "floor_bytes": 1}
            with mock.patch.object(cli, "detect_engine", disk), mock.patch.object(cli, "full_speed"), \
                 mock.patch.object(cli, "refresh_snapshot", return_value={"taken": False}), \
                 mock.patch.object(cli, "sound_alarm", side_effect=lambda *_: order.append("ring")), \
                 mock.patch.object(cli, "send_digest", return_value=None) as digest, \
                 mock.patch.object(cli, "run_guard", side_effect=lambda *_, **__: order.append("clean") or dict(cleaned)), \
                 mock.patch.object(cli, "external_scan", return_value=False), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(args), 0)
            self.assertEqual(order, want)
            # A test like this one once marked the laptop's own list as told, and its owner never heard of 32 problems.
            self.assertEqual(digest.call_args.args[2:], (f"{self.top}/issues.jsonl", f"{self.top}/autopilot-runs.jsonl"))

    def test_a_second_guard_rings_and_ends_and_a_roomy_disk_is_surveyed_rarely(self) -> None:
        args = ["guard", "--db", f"{self.top}/i.sqlite", "--state-db", f"{self.top}/s.sqlite", "--json", "--apply", "--floor", "30"]
        for free, held, want in ((1, True, ("another-guard-is-at-work", 1, None)), (100, False, ("none", 1, cli.ROOMY_S)),
                                 (32, False, ("none", 1, None))):
            disk = mock.Mock(return_value=mock.Mock(fs_health=mock.Mock(return_value=mock.Mock(df_free_bytes=free * GIB))))
            said = io.StringIO()
            with mock.patch.object(cli, "detect_engine", disk), mock.patch.object(cli, "full_speed"), \
                 mock.patch.object(cli, "refresh_snapshot", return_value={"taken": False}) as took, \
                 mock.patch.object(cli, "sound_alarm", return_value=None) as rang, \
                 mock.patch.object(cli, "send_digest", return_value=None), mock.patch.object(cli, "external_scan", return_value=False), \
                 mock.patch.object(cli, "run_guard", return_value={"free_bytes": 1, "floor_bytes": 1, "action": "none"}) as cleaned, \
                 contextlib.redirect_stdout(said), \
                 cli.run_lock(f"{self.top}/guard.lock") if held else contextlib.nullcontext():
                self.assertEqual(cli.main(args), 0)
            every = took.call_args.kwargs.get("every_s") if took.called else None
            self.assertEqual((json.loads(said.getvalue())["data"]["action"], rang.call_count, every), want)
            self.assertEqual(cleaned.called, not held)

    @unittest.skipUnless(sys.platform == "darwin", "macOS throttles by a policy of the process")
    def test_the_throttle_ends(self) -> None:
        code = ("import ctypes; from disk_os.autopilot import full_speed; get = ctypes.CDLL(None).getiopolicy_np; "
                "before = get(0, 0); print(before, full_speed(), get(0, 0))")
        done = subprocess.run(["/usr/sbin/taskpolicy", "-d", "throttle", sys.executable, "-c", code], capture_output=True, text=True,
                              timeout=60, cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))), check=True)
        self.assertEqual(done.stdout.split(), ["3", "True", "4"])


class Digest(Heard):
    def issue(self, name: str, **more) -> dict:
        return {"id": f"iss_{name}", "title": f"title of {name}", "status": "open", "severity": "WARN", "seen_count": 1, **more}

    def send(self) -> str | None:
        return send_digest(self.policy, self.store, self.issues, self.runs)

    def test_what_keeps_coming_back_or_is_severe_reaches_the_owner_worst_first(self) -> None:
        self.write_rows(self.issues, [self.issue("often", seen_count=144), self.issue("once"), self.issue("severe", severity="HIGH"),
                                      self.issue("done", status="solved", seen_count=99)])
        now = int(time.time())
        run = {"trigger": "guard-below-floor", "mode": "apply", "ts": now}
        self.write_rows(self.runs, [{**run, "total_reclaimed_bytes": 0}, {**run, "total_reclaimed_bytes": 3 * GIB},
                                    {**run, "ts": now - 9 * 86400}, {**run, "trigger": "schedule"}])
        self.assertEqual(self.send(), "sent")
        text = self.said()
        self.assertLess(text.index("iss_severe"), text.index("iss_often"))
        self.assertIn("ran 2 big clean-ups below its floor, and 1 of them freed less than 0.1 GiB", text)
        self.assertIn("seen 144x", text)
        for absent in ("iss_once", "iss_done"):
            self.assertNotIn(absent, text)

    def test_an_issue_comes_once_a_week_and_the_digest_once_a_day(self) -> None:
        self.write_rows(self.issues, [self.issue("a", severity="HIGH")])
        stamp = os.path.join(self.state, autopilot.DIGEST_STAMP)
        self.assertEqual([self.send(), self.send()], ["sent", None])
        os.unlink(stamp)
        self.assertEqual(self.send(), "nothing-new")
        with open(self.issues, encoding="utf-8") as fh:
            row = json.loads(fh.readline())
        self.write_rows(self.issues, [{**row, "reported_ts": row["reported_ts"] - 8 * 86400}])
        os.unlink(stamp)
        self.assertEqual(self.send(), "sent")

    def test_one_that_was_not_sent_is_tried_again(self) -> None:
        self.write_rows(self.issues, [self.issue("a", severity="HIGH")])
        works, self.policy = self.policy, replace(self.policy, alarm={"below_gib": 25, "command": ["/bin/sh", "-c", "exit 3"]})
        self.assertTrue(self.send().startswith("not-sent: exit 3"))
        self.policy = works
        self.assertEqual(self.send(), "sent")

    def test_a_machine_without_an_owner_to_tell_sends_nothing(self) -> None:
        self.write_rows(self.issues, [self.issue("a", severity="HIGH")])
        self.assertIsNone(send_digest(Policy(policy_source="test"), self.store, self.issues, self.runs))


class Elsewhere(Heard):
    def test_a_heavy_job_is_told_that_the_disk_is_full_and_starts(self) -> None:
        usage = namedtuple("usage", "total used free")
        for free, alarm, want in ((4, 0, True), (6, 0, False), (6, 25, True), (26, 25, False)):
            err = io.StringIO()
            with mock.patch.object(gate.shutil, "disk_usage", return_value=usage(0, 0, free * GIB)), contextlib.redirect_stderr(err):
                self.assertIsNone(gate.say_when_full("/", "other-box -- <command>", alarm))
            self.assertEqual("other-box -- <command>" in err.getvalue(), want)

    def test_the_real_command_starts_the_job_whatever_the_disk_says(self) -> None:
        path = os.path.join(self.top, "policy.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"elsewhere": "other-box"}, fh)
        self.assertEqual(Policy.load(path).elsewhere, "other-box")
        done = subprocess.run([sys.executable, "-c", (
            "import sys; from disk_os import gate; gate.FULL = 1 << 62; "
            f"sys.exit(gate.main(['--pid', '{os.getpid()}', '--task-class', 't', '--policy', {path!r}, '--state-db', {self.top + '/s.sqlite'!r}]))")],
            capture_output=True, text=True, timeout=60, cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            env={**os.environ, "SISO_DISK_JOB": "", "XDG_STATE_HOME": self.state}, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("another one: other-box.", done.stderr)


class Transcripts(unittest.TestCase):
    def test_a_transcript_waits_three_hours_and_a_program_a_day(self) -> None:
        self.assertEqual([compress.quiet(p) / 3600 for p in ("/a/chat.jsonl", "/a/program")], [3, 24])


if __name__ == "__main__":
    unittest.main()
