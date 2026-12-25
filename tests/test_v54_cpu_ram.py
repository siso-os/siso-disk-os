"""Tests for Linux lower(), burst usage sampler, idle RAM hog audit, cgroup/family parsing, and memory formatting."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from disk_os import pressure, usage
from disk_os.policy import Policy
from disk_os.tracker import list_issues

GIB = 1024**3


class LinuxLowerTests(unittest.TestCase):
    def test_lower_raises_nice_only_for_owned_pids_and_respects_higher_nice(self) -> None:
        found = {
            101: (1, 5.0, GIB, "worker"),
            102: (1, 5.0, GIB, "worker"),
            103: (1, 5.0, GIB, "worker"),
            104: (1, 5.0, GIB, "worker"),
            105: (1, 5.0, GIB, "worker"),
            200: (1, 5.0, GIB, "other"),
        }
        uids = {101: 1000, 102: 2000, 103: 1000, 104: 1000, 105: 1000}
        prios = {101: 0, 103: 19, 104: 5}
        set_calls: list[tuple[int, int]] = []

        def fake_stat(path: str) -> SimpleNamespace:
            pid = int(Path(path).name)
            if pid == 105:
                raise ProcessLookupError(pid)
            return SimpleNamespace(st_uid=uids[pid])

        def fake_getpriority(which: int, who: int) -> int:
            if who == 104:
                raise PermissionError("denied")
            return prios[who]

        def fake_setpriority(which: int, who: int, prio: int) -> None:
            set_calls.append((who, prio))

        with patch.object(usage.platform, "system", return_value="Linux"), \
                patch.object(usage, "processes", return_value=found), \
                patch.object(usage, "jobs", return_value={pid: ("batch-job" if pid < 200 else "other") for pid in found}), \
                patch.object(usage, "scheduled", return_value=False), \
                patch.object(usage.os, "getuid", return_value=1000), \
                patch.object(usage.os, "stat", side_effect=fake_stat), \
                patch.object(usage.os, "getpriority", side_effect=fake_getpriority), \
                patch.object(usage.os, "setpriority", side_effect=fake_setpriority), \
                patch.object(usage.subprocess, "run") as run_mock:
            moved = usage.lower("batch-job")

        self.assertEqual(moved, 1)
        self.assertEqual(set_calls, [(101, 15)])
        run_mock.assert_not_called()

    def test_lower_sets_cpuweight_only_for_timer_triggered_valid_units(self) -> None:
        found = {101: (1, 5.0, GIB, "worker")}
        with patch.object(usage.platform, "system", return_value="Linux"), \
                patch.object(usage, "processes", return_value=found), \
                patch.object(usage, "jobs", return_value={101: "nightly-index"}), \
                patch.object(usage, "scheduled", return_value=True), \
                patch.object(usage.os, "getuid", return_value=1000), \
                patch.object(usage.os, "stat", return_value=SimpleNamespace(st_uid=1000)), \
                patch.object(usage.os, "getpriority", return_value=0), \
                patch.object(usage.os, "setpriority") as set_prio, \
                patch.object(usage.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run_mock:
            self.assertEqual(usage.lower("nightly-index"), 1)
        set_prio.assert_called_once_with(os.PRIO_PROCESS, 101, 15)
        run_mock.assert_called_once_with(
            ["systemctl", "--user", "set-property", "--runtime", "nightly-index.service", "CPUWeight=10"],
            capture_output=True, text=True, timeout=5,
        )

        # Reject invalid unit names even if scheduled() were True.
        for bad_job in ("-evil", "bad/unit"):
            with patch.object(usage.platform, "system", return_value="Linux"), \
                    patch.object(usage, "processes", return_value={}), \
                    patch.object(usage, "jobs", return_value={}), \
                    patch.object(usage, "scheduled", return_value=True), \
                    patch.object(usage.subprocess, "run") as run_mock:
                self.assertEqual(usage.lower(bad_job), 0)
            run_mock.assert_not_called()

        # Timeout or missing systemctl must not raise.
        with patch.object(usage.platform, "system", return_value="Linux"), \
                patch.object(usage, "processes", return_value=found), \
                patch.object(usage, "jobs", return_value={101: "nightly-index"}), \
                patch.object(usage, "scheduled", return_value=True), \
                patch.object(usage.os, "getuid", return_value=1000), \
                patch.object(usage.os, "stat", return_value=SimpleNamespace(st_uid=1000)), \
                patch.object(usage.os, "getpriority", return_value=0), \
                patch.object(usage.os, "setpriority"), \
                patch.object(usage.subprocess, "run", side_effect=subprocess.TimeoutExpired("systemctl", 5)):
            self.assertEqual(usage.lower("nightly-index"), 1)

    def test_lower_undo_hint_and_watch_issue_detail(self) -> None:
        with patch.object(usage.platform, "system", return_value="Darwin"):
            self.assertEqual(usage.lower_undo_hint("com.example.job"), "taskpolicy -B -p PID")
        with patch.object(usage.platform, "system", return_value="Linux"):
            self.assertEqual(
                usage.lower_undo_hint("nightly-index"),
                "renice -n 0 -p PID; systemctl --user set-property --runtime nightly-index.service CPUWeight=100",
            )
        with patch.object(usage.platform, "system", return_value="FreeBSD"):
            self.assertEqual(usage.lower_undo_hint("nightly-index"), "")

        with tempfile.TemporaryDirectory(prefix="disk-v54-watch-") as tmp:
            policy_path = Path(tmp, "policy.json")
            policy_path.write_text(json.dumps({"processors": {"lower": ["nightly-*"]}}), encoding="utf-8")
            policy = Policy.load(str(policy_path))
            issues_path = os.path.join(tmp, "issues.jsonl")
            sample = {
                "ts": 1000, "window_s": 600, "cores": 4, "busy": 3.9, "unseen": 0.1,
                "jobs": {"nightly-index": [3.5, 1.0, "indexer"]},
            }
            with patch.object(usage.platform, "system", return_value="Linux"), \
                    patch.object(usage, "take", return_value=sample), \
                    patch.object(usage, "scheduled", return_value=True), \
                    patch.object(usage, "lower", return_value=2):
                usage.watch(policy, tmp, True, issues_path)
                expected_hint = usage.lower_undo_hint("nightly-index")
            issues = list_issues("open", "local", issues_path)
            self.assertEqual(len(issues), 1)
            self.assertIn(expected_hint, issues[0]["detail"])


class BurstAndAccountingTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="disk-v54-burst-")
        self.addCleanup(tmp.cleanup)
        self.folder = tmp.name
        self.clock = 2_000_000.0
        self.used = 100.0
        self.table: dict[int, tuple[int, float, int, str]] = {}

    def _run_burst(self, dt: float, busy: float, p1_cpu: float, mem_bytes: int = GIB, min_window_s: float = usage.BURST_MIN_WINDOW_S):
        self.clock += dt
        self.used += busy * dt
        self.table = {1: (0, p1_cpu, mem_bytes, "worker")}
        with patch.object(usage.time, "time", lambda: self.clock), \
                patch.object(usage, "_counters", lambda: (4, self.used)), \
                patch.object(usage, "processes", lambda: dict(self.table)), \
                patch.object(usage, "jobs", lambda found: {pid: "com.example.worker" for pid in found}):
            return usage.take_burst(self.folder, min_window_s=min_window_s)

    def test_burst_window_cap_compact_format_and_summary_schema(self) -> None:
        self.assertEqual(usage.BURST_KEEP_ROWS, 1440)
        self.assertEqual(usage.BURST_MIN_WINDOW_S, 10.0)
        empty = usage.burst_summary(self.folder, 1.0)
        self.assertEqual(empty, {"hours": 1.0, "readings": 0, "jobs": [], "source": "burst"})

        self.assertIsNone(self._run_burst(0, 0, 10.0))
        self.assertIsNone(self._run_burst(5, 2.0, 20.0))  # below 10s
        self.assertIsNone(self._run_burst(0, 0, 20.0, min_window_s=0))  # zero window never divides by zero
        row = self._run_burst(60, 2.0, 110.0)
        self.assertIsNotNone(row)
        self.assertEqual(set(row), {"ts", "window_s", "cores", "busy", "unseen", "jobs"})
        self.assertEqual(row["jobs"]["com.example.worker"], [1.5, 1.0, "worker"])
        self.assertFalse(Path(self.folder, "usage.jsonl").exists())

        with patch.object(usage.time, "time", lambda: self.clock):
            bs = usage.burst_summary(self.folder, 1.0)
        self.assertEqual(bs["source"], "burst")
        self.assertEqual(bs["readings"], 1)
        self.assertEqual(bs["jobs"][0]["job"], "com.example.worker")
        self.assertEqual(set(bs) - {"source"}, {"hours", "readings", "cores", "busy", "unseen", "full_pct", "jobs"})

        # Seed BURST_KEEP_ROWS rows and verify cap holds strictly with compact JSON.
        burst_log = Path(self.folder, "usage-burst.jsonl")
        seed = [
            {"ts": int(self.clock) - (usage.BURST_KEEP_ROWS + 5 - i) * 60, "window_s": 60, "cores": 4, "busy": 1.0, "unseen": 0.0, "jobs": {}}
            for i in range(usage.BURST_KEEP_ROWS + 5)
        ]
        burst_log.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in seed), encoding="utf-8")
        self._run_burst(60, 1.0, 170.0)
        lines = burst_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), usage.BURST_KEEP_ROWS)
        self.assertNotIn(", ", lines[-1])
        self.assertNotIn(": ", lines[-1])
        self.assertEqual(json.loads(lines[-1])["ts"], int(self.clock))

    def test_take_supports_custom_paths_without_breaking_usage_format(self) -> None:
        custom_last = os.path.join(self.folder, "sub", "last.json")
        custom_log = os.path.join(self.folder, "sub", "log.jsonl")
        with patch.object(usage.time, "time", return_value=1000.0), \
                patch.object(usage, "_counters", return_value=(4, 10.0)), \
                patch.object(usage, "processes", return_value={1: (0, 5.0, GIB, "app")}), \
                patch.object(usage, "jobs", return_value={1: "com.example.app"}):
            self.assertIsNone(usage.take(self.folder, last_path=custom_last, record_path=custom_log))
        with patch.object(usage.time, "time", return_value=1060.0), \
                patch.object(usage, "_counters", return_value=(4, 70.0)), \
                patch.object(usage, "processes", return_value={1: (0, 65.0, GIB, "app")}), \
                patch.object(usage, "jobs", return_value={1: "com.example.app"}):
            row = usage.take(self.folder, last_path=custom_last, record_path=custom_log)
        self.assertEqual(set(row), {"ts", "window_s", "cores", "busy", "unseen", "jobs"})
        self.assertTrue(Path(custom_log).exists())
        self.assertFalse(Path(self.folder, "usage.jsonl").exists())

    def test_darwin_uint32_wraparound_and_reboot_detection(self) -> None:
        wrap = 2**32
        clk = os.sysconf("SC_CLK_TCK")
        before = [(100, wrap - 50, 10, 0), (500, 1000, 200, 0)]
        after = [(100, 50, 10, 0), (500, 1100, 200, 0)]  # +100 wrapped on core 0, +100 normal on core 1
        self.assertAlmostEqual(usage._busy_from_ticks(before, after, wrap, max_busy_s=2 * 10.0), 200 / clk)
        # Reboot reset produces a huge wrapped delta > max_busy_s and must return None.
        rebooted = [(10, 50000, 10, 0), (10, 1000, 10, 0)]
        after_reboot = [(10, 100, 10, 0), (10, 100, 10, 0)]
        self.assertIsNone(usage._busy_from_ticks(rebooted, after_reboot, wrap, max_busy_s=2 * 100.0))
        # Linux (wrap=None) rejects counter decrease.
        self.assertIsNone(usage._busy_from_ticks([(0, 100)], [(0, 90)], None))

        # End-to-end through take_burst with _cpu_ticks mocked on Darwin.
        with patch.object(usage.platform, "system", return_value="Darwin"), \
                patch.object(usage.time, "time", return_value=1000.0), \
                patch.object(usage, "_cpu_ticks", return_value=before), \
                patch.object(usage, "processes", return_value={1: (0, 1.0, GIB, "worker")}), \
                patch.object(usage, "jobs", return_value={1: "com.example.worker"}):
            self.assertIsNone(usage.take_burst(self.folder))
        with patch.object(usage.platform, "system", return_value="Darwin"), \
                patch.object(usage.time, "time", return_value=1060.0), \
                patch.object(usage, "_cpu_ticks", return_value=after), \
                patch.object(usage, "processes", return_value={1: (0, 1.0 + 200 / clk, GIB, "worker")}), \
                patch.object(usage, "jobs", return_value={1: "com.example.worker"}):
            row = usage.take_burst(self.folder)
        self.assertIsNotNone(row)
        self.assertAlmostEqual(row["busy"], round(200 / clk / 60, 2))


class FamilyAndCgroupTests(unittest.TestCase):
    def test_family_collapses_instance_ids_without_mangling_real_names(self) -> None:
        cases = {
            "com.example.agent.53.PZQ5qb": "com.example.agent",
            "org.example.job.7": "org.example.job",
            "com.example.agy-pool.78afb717b80f": "com.example.agy-pool",
            "com.example.worker.550e8400-e29b-41d4-a716-446655440000": "com.example.worker",
            "com.example.disk-guard": "com.example.disk-guard",
            "com.example.app.v2": "com.example.app.v2",
            "com.example.app.deadbeef": "com.example.app.deadbeef",
            "com.example.app.abc123": "com.example.app.abc123",
        }
        for raw, expected in cases.items():
            self.assertEqual(usage._family(raw), expected, raw)

    def test_linux_job_avoids_empty_root_slice_and_session_noise(self) -> None:
        cases = {
            "": "python3",
            "0::": "python3",
            "0::/": "python3",
            "0::/init.scope": "python3",
            "0::/user.slice": "python3",
            "0::/user.slice/user-1000.slice": "python3",
            "0::/user.slice/user-1000.slice/user@1000.service": "python3",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice": "python3",
            "0::/user.slice/user-1000.slice/session-1.scope": "python3",
            "0::/system.slice/NetworkManager.service": "NetworkManager",
            "12:pids:/user.slice/user-1000.slice/session-2.scope\n0::/system.slice/worker.service": "worker",
        }
        for cgroup_text, expected in cases.items():
            self.assertEqual(usage._linux_job(cgroup_text, "python3"), expected, cgroup_text)


class IdleRamHogTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="disk-v54-idle-")
        self.addCleanup(tmp.cleanup)
        self.folder = tmp.name

    def _write_rows(self, name: str, rows: list[dict]) -> None:
        Path(self.folder, name).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    def test_detects_persistent_idle_daemons_and_skips_active_transient_or_system(self) -> None:
        self._write_rows("usage.jsonl", [
            {
                "ts": 1000, "window_s": 900, "cores": 8, "busy": 1.0, "unseen": 0.0,
                "jobs": {
                    "old-server": [0.0, 1.2, "java"],
                    "borderline": [0.0, 0.8, "node"],
                    "busy-daemon": [0.0, 2.0, "python3"],
                    "dipped-mem": [0.0, 1.0, "ruby"],
                    "disappeared": [0.0, 2.0, "go"],
                    "WindowServer": [0.0, 3.0, "WindowServer"],
                },
            },
            {
                "ts": 1900, "window_s": 900, "cores": 8, "busy": 1.0, "unseen": 0.0,
                "jobs": {
                    "old-server": [0.01, 1.5, "java"],
                    "borderline": [0.03, 0.8, "node"],  # avg 0.015 <= 0.02, max 0.03 <= 0.04
                    "busy-daemon": [0.05, 2.0, "python3"],  # max > 0.04
                    "dipped-mem": [0.0, 0.4, "ruby"],  # min < 0.5
                    "WindowServer": [0.0, 3.0, "WindowServer"],
                    "new-daemon": [0.0, 1.0, "daemon"],  # only 1 reading
                },
            },
        ])
        findings = usage.idle_ram_hogs(self.folder, min_gib=0.5, max_cpu=0.02, min_hours=0.5, min_readings=2)
        self.assertEqual([f["fingerprint"] for f in findings], ["ram:idle-daemon:old-server", "ram:idle-daemon:borderline"])
        first = findings[0]
        self.assertEqual(set(first), {"fingerprint", "severity", "category", "title", "detail", "recommended_fix", "estimated_reclaim_bytes"})
        self.assertEqual(first["severity"], "WARN")
        self.assertEqual(first["category"], "memory")
        self.assertEqual(first["estimated_reclaim_bytes"], int(round(1.2 * GIB)))
        self.assertIsInstance(first["estimated_reclaim_bytes"], int)

    def test_merges_burst_when_main_log_has_fewer_readings(self) -> None:
        self._write_rows("usage.jsonl", [
            {"ts": 1000, "window_s": 900, "cores": 4, "busy": 0.5, "unseen": 0.0, "jobs": {"cache-daemon": [0.0, 0.9, "cache"]}},
        ])
        self._write_rows("usage-burst.jsonl", [
            {"ts": 1900, "window_s": 900, "cores": 4, "busy": 0.5, "unseen": 0.0, "jobs": {"cache-daemon": [0.0, 1.0, "cache"]}},
        ])
        findings = usage.idle_ram_hogs(self.folder)
        self.assertEqual([f["fingerprint"] for f in findings], ["ram:idle-daemon:cache-daemon"])
        # Insufficient duration yields nothing.
        self.assertEqual(usage.idle_ram_hogs(self.folder, min_hours=1.0), [])


class FormatMemorySummaryTests(unittest.TestCase):
    def test_cgroup_and_host_clarity_and_fallback(self) -> None:
        mem_cg = {
            "status": "ok",
            "mem_source": "memavailable_cgroup_v2",
            "mem_total_bytes": int(4.0 * GIB),
            "mem_avail_bytes": int(3.26 * GIB),
            "cgroup_limit_bytes": int(4.0 * GIB),
            "cgroup_headroom_bytes": int(3.26 * GIB),
            "host_mem_total_bytes": int(15.4 * GIB),
            "host_mem_avail_bytes": int(8.12 * GIB),
        }
        self.assertEqual(
            pressure.format_memory_summary(mem_cg),
            "cgroup 3.26 GiB/4.00 GiB (host 8.12 GiB/15.40 GiB)",
        )
        # Missing cgroup_headroom_bytes falls back to mem_avail_bytes.
        mem_cg_no_headroom = {**mem_cg, "cgroup_headroom_bytes": None}
        self.assertEqual(
            pressure.format_memory_summary(mem_cg_no_headroom),
            "cgroup 3.26 GiB/4.00 GiB (host 8.12 GiB/15.40 GiB)",
        )
        # No cgroup limit.
        mem_host = {
            "status": "ok",
            "mem_source": "memavailable",
            "mem_total_bytes": 16 * GIB,
            "mem_avail_bytes": 8 * GIB,
            "cgroup_limit_bytes": None,
        }
        self.assertEqual(pressure.format_memory_summary(mem_host), "8.00 GiB/16.00 GiB (memavailable)")
        self.assertEqual(pressure.format_memory_summary(pressure._empty_memory()), "unavailable")


if __name__ == "__main__":
    unittest.main()
