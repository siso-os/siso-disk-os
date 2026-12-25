"""Replays measured pressure, including missing evidence and clone inflation, without starting a job."""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from disk_os.capacity import Workload, decide, replay
from disk_os.cli import main
from disk_os.fleet_plane import record_history_sample

G = 1024**3
MEM = {"mem_total_bytes": 10 * G, "mem_avail_bytes": 5 * G, "psi_mem_avg10": 0.0}
JOB = Workload(jobs=3, disk_bytes=2 * G, ram_bytes=G, floor_bytes=30 * G)


class CapacityTests(unittest.TestCase):
    def test_invalid_programmatic_budgets_are_refused(self):
        for bad in (float("nan"), float("inf"), -1, False, 1.5, 2**63):
            for i in range(4):
                args = [1, G, G, G]
                args[i] = bad
                with self.assertRaises(ValueError):
                    Workload(*args)

    def test_limit_by_both_resources_and_hold_reserve(self):
        for free, avail, fit, decision in (
            (36 * G, 4 * G, 3, "ready"), (36 * G - 1, 4 * G, 2, "reduce"),
            (36 * G, 4 * G - 1, 2, "reduce"), (36 * G, 2 * G - 1, 0, "defer"),
            (29 * G, 5 * G, 0, "defer"),
        ):
            got = decide(JOB, free, dict(MEM, mem_avail_bytes=avail))
            self.assertEqual((got["jobs_fit"], got["decision"]), (fit, decision))
        # Swap files, dedupe candidates and sparse VM estimates buy zero space for new work.
        low = decide(JOB, 28 * G, dict(MEM, swap_on_disk_bytes=8 * G, free_structural_bytes=50 * G))
        self.assertEqual(low["disk_shortfall_bytes"], 8 * G)
        self.assertIn("disk-floor", low["reasons"])

    def test_independent_pressure_overrides_ample_bytes(self):
        for signal in ({"psi_mem_avg10": 20}, {"pressure_level": 2}, {"pressure_level": 4}, {"memorystatus_level": 19}):
            result = decide(JOB, 60 * G, {**MEM, **signal})
            self.assertEqual(result["jobs_fit"], 0)
            self.assertEqual(result["decision"], "defer")
        for bad in (None, -1, True, float("nan"), 12 * G):
            result = decide(JOB, 60 * G, dict(MEM, mem_avail_bytes=bad))
            self.assertEqual((result["jobs_fit"], result["decision"]), (0, "unknown"))
        self.assertEqual(decide(JOB, None, MEM)["decision"], "unknown")

    def test_host_and_process_each_keep_their_own_reserve(self):
        capped = dict(MEM, mem_total_bytes=4 * G, mem_avail_bytes=3 * G,
                      host_mem_total_bytes=64 * G, host_mem_avail_bytes=8 * G)
        self.assertEqual(decide(JOB, 60 * G, capped)["jobs_fit"], 1)

    def test_replay_counts_observations_not_claimed_incidents(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.jsonl"
            now = int(time.time())
            rows = []
            for h, free, mem in [(1, 45, 6), (2, 35, 6), (3, 27, 6), (4, 50, None), (200, 50, 6), (-1, 50, 6)]:
                rows.append({"ts": now - h * 3600, "free_bytes": free * G, "free_gb": free, "free_struct_gb": 90,
                             "ram_total_bytes": 10 * G, "ram_avail_bytes": mem and mem * G})
            rows += [rows[0], {"ts": now - 6 * 3600, "free_gb": 45}, {"ts": now - 7 * 3600, "free_gb": 23}]
            path.write_text("corrupt\n" + "".join(json.dumps(row) + "\n" for row in rows))
            before = path.read_bytes()
            got = replay(JOB, str(path))
            self.assertEqual(got["samples"], 6)
            self.assertEqual(got["decisions"], {"ready": 1, "reduce": 1, "defer": 1, "unknown": 3})
            self.assertEqual(got["below_floor"], 2)
            self.assertEqual(path.read_bytes(), before)

    def test_host_replay_separate_from_capped_live_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "history.jsonl")
            limited = dict(MEM, mem_avail_bytes=G, host_mem_avail_bytes=8 * G, host_mem_total_bytes=10 * G, comm="private")
            record_history_sample(45, 48, 3, history_path=path, mem=limited, free_bytes=45 * G)
            self.assertEqual(decide(JOB, 45 * G, limited)["decision"], "defer")
            self.assertEqual(replay(JOB, path)["decisions"]["ready"], 1)
            self.assertNotIn("private", Path(path).read_text())

    def test_cli_no_writes_no_paths_even_when_unknown(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"HOME": tmp, "XDG_STATE_HOME": tmp, "XDG_CACHE_HOME": ""}):
            def invoke(*params):
                raw = io.StringIO()
                with contextlib.redirect_stdout(raw):
                    code = main(["capacity", "--json", *params])
                self.assertNotIn(tmp, raw.getvalue())
                return code, json.loads(raw.getvalue())
            for value in ("nan", "inf", "-1", "1e308"):
                self.assertEqual(invoke("--floor", value)[0], 2)
            for invalid in (["--jobs", "0"], ["--jobs", "3"], ["--ram-gib", "1"], ["--disk-gib", "2"]):
                self.assertEqual(invoke(*invalid)[0], 2)
            code, out = invoke("--path", tmp + "/missing")
            self.assertEqual((code, out["data"]["decision"]), (3, "unknown"))
            code, out = invoke("--path", tmp, "--profile", "mac-server", "--disk-gib", "100000", "--ram-gib", "2", "--replay")
            self.assertEqual(code, 3)
            self.assertEqual(out["data"]["floor_bytes"], 30 * G)
            self.assertEqual(out["data"]["replay"]["samples"], 0)
            self.assertEqual(os.listdir(tmp), [])

    def test_no_cpu_skips_processor_sample_unless_processors_are_requested(self):
        sample = dict(cores_total=8, cores_idle=6, error=None)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"HOME": tmp, "XDG_STATE_HOME": tmp}), \
                patch("disk_os.capacity.collect_cpu", return_value=sample) as probe:
            def invoke(*params):
                raw = io.StringIO()
                with contextlib.redirect_stdout(raw):
                    code = main(["capacity", "--json", "--path", tmp, *params])
                return code, json.loads(raw.getvalue())["data"]
            code, plain = invoke("--no-cpu")
            self.assertEqual(probe.call_count, 0)
            self.assertNotIn("cpu-unknown", plain["reasons"])
            code, sampled = invoke()
            self.assertEqual(probe.call_count, 1)
            self.assertEqual(plain["decision"], sampled["decision"])
            invoke("--no-cpu", "--cores", "1")
            self.assertEqual(probe.call_count, 2)

if __name__ == "__main__":
    unittest.main()
