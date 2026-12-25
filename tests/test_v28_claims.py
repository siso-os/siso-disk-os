"""Exercise real contenders, inherited file locks and exit paths without allocating the advertised GiB."""
from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from disk_os.capacity import Workload, capacity, decide
from disk_os.claims import Claims, LIMIT, pool
from disk_os.cli import main

G = 1024**3
MEM = {"mem_total_bytes": 10 * G, "mem_avail_bytes": 5 * G}
JOB = Workload(1, 2 * G, 2 * G, 30 * G)
ROOT = Path(__file__).resolve().parents[1]

# Only machine readings are synthetic. All contenders see identical readings until their jobs finish.
BOOT = """
import os, sys
from types import SimpleNamespace
import disk_os.capacity as budget
from disk_os.cli import main
budget.collect_memory = lambda: dict(mem_total_bytes=10<<30, mem_avail_bytes=5<<30)
budget.os.statvfs = lambda path: SimpleNamespace(f_bavail=34, f_frsize=1<<30, f_flag=0)
sys.stdin.readline()
sys.exit(main(sys.argv[1:]))
"""
JOB_CODE = """
import os, sys
print(sys.argv[1], flush=True)
os._exit(int(sys.stdin.readline()))
"""
ARGS = ["run", "--disk-gib", "2", "--ram-gib", "2", "--floor", "30", "--"]


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.home = Path(fixture.name)
        self.claims = self.home / "siso-disk" / "claims-v1"
        env = patch.dict(os.environ, {"XDG_STATE_HOME": fixture.name, "XDG_CONFIG_HOME": fixture.name})
        env.start()
        self.addCleanup(env.stop)

    def test_a_claim_made_while_waiting_for_the_lock_counts(self):
        with pool(write=True):
            pass
        with pool(write=True) as first:
            waiting = os.open(self.claims, os.O_RDONLY | os.O_DIRECTORY)  # this one waits, and saw an empty folder
            claim = first.claim(1, 2 * G, 2 * G, 30 * G)
        with patch("disk_os.claims.folder", return_value=waiting), pool(write=True) as second:
            self.assertEqual((second.total.jobs, second.slot), (1, 1))
        os.close(claim)

    def test_concurrent_peak_claims_survive_exec_and_exit_releases_them(self):
        command = [sys.executable, "-B", "-c", BOOT, *ARGS, sys.executable, "-B", "-c", JOB_CODE, "private ; $word"]
        workers = []
        try:
            for _ in range(6):
                workers.append(subprocess.Popen(command, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                stderr=subprocess.PIPE, text=True))
            for worker in workers:
                worker.stdin.write("go\n")
                worker.stdin.flush()
            admitted = []
            for worker in workers:
                self.assertTrue(select.select([worker.stdout], [], [], 20)[0], "decision deadline")
                line = worker.stdout.readline()
                if line:
                    self.assertEqual(line, "private ; $word\n")
                    admitted.append(worker)
                else:
                    self.assertEqual(worker.wait(timeout=5), 3)
                    self.assertIn("active-claims", worker.stderr.read())
            self.assertEqual(len(admitted), 2)
            with pool() as state:
                self.assertEqual(state.total, Claims(2, 2, 4 * G, 4 * G, 30 * G))
            # An abrupt _exit must also release a claim. Child status and arguments pass through verbatim.
            for i, worker in enumerate(admitted):
                worker.communicate("27\n", timeout=5)
                self.assertEqual(worker.returncode, 27)
                with pool() as state:
                    self.assertEqual(state.total.jobs, 1 - i)
        finally:
            for worker in workers:
                if worker.poll() is None:
                    worker.communicate("0\n0\n", timeout=10)
                for stream in (worker.stdin, worker.stdout, worker.stderr):
                    stream.close()
        self.assertEqual(len(list(self.claims.iterdir())), 2)
        for f in self.claims.iterdir():
            self.assertNotIn(b"private", f.read_bytes())
            self.assertEqual(f.stat().st_mode & 0o077, 0)

    def test_capacity_sees_live_claims_without_changing_raw_readings_or_replay(self):
        with pool(write=True) as state:
            fd = state.claim(1, G, 2 * G, 32 * G)
        try:
            before = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.claims.iterdir()}
            with patch("disk_os.capacity.collect_memory", return_value=MEM):
                live = capacity(JOB, str(self.home), True)
            self.assertEqual(live["active_jobs"], 1)
            self.assertEqual(live["floor_bytes"], 32 * G)
            self.assertEqual(live["ram_avail_bytes"], 5 * G)
            self.assertEqual(live["ram_budget_bytes"], 2 * G)
            self.assertEqual(live["replay"]["samples"], 0)
            self.assertEqual(before, {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.claims.iterdir()})
        finally:
            os.close(fd)
        with pool() as state:
            self.assertEqual(state.total, Claims())
        with pool(write=True) as state:
            os.close(state.claim(1, 1, 1, 0))
        self.assertEqual(len(list(self.claims.iterdir())), 1)

    def test_shortfall_includes_active_peaks_and_stricter_floor(self):
        job = Workload(2, 2 * G, 2 * G, 15 * G)
        active = Claims(1, 1, G, G, 30 * G)
        report = decide(job, 34 * G, MEM, active)
        self.assertEqual((report["jobs_fit"], report["decision"]), (1, "reduce"))
        self.assertEqual((report["disk_shortfall_bytes"], report["ram_shortfall_bytes"]), (G, G))
        self.assertEqual(report["free_bytes"], 34 * G)
        self.assertEqual(decide(JOB, 90 * G, MEM, Claims(LIMIT, LIMIT, 1, 1))["decision"], "defer")

    def test_closed_standard_streams_never_alias_a_claim(self):
        launcher = BOOT.replace("sys.stdin.readline()", "os.close(1); os.close(2)")
        child = """
import os
from disk_os.claims import pool
for stream in (1, 2):
    try:
        os.fstat(stream)
    except OSError:
        continue
    raise SystemExit(40 + stream)
with pool() as state:
    raise SystemExit(0 if state.total.jobs == 1 else 50)
"""
        result = subprocess.run([sys.executable, "-B", "-c", launcher, *ARGS, sys.executable, "-B", "-c", child],
                                cwd=ROOT, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0)

    def test_lifetime_follows_last_descriptor_even_in_a_descendant(self):
        with pool(write=True) as state:
            fd = state.claim(1, G, G, 0)
        child = "import os,sys; input(); os.close(int(sys.argv[1])); print('closed', flush=True); input()"
        with subprocess.Popen([sys.executable, "-B", "-c", child, str(fd)], pass_fds=(fd,),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as worker:
            os.close(fd)
            try:
                with pool() as state:
                    self.assertEqual(state.total.jobs, 1)
                worker.stdin.write("drop\n")
                worker.stdin.flush()
                self.assertTrue(select.select([worker.stdout], [], [], 10)[0])
                self.assertEqual(worker.stdout.readline().strip(), "closed")
                with pool() as state:
                    self.assertEqual(state.total.jobs, 0)
                self.assertIsNone(worker.poll())
            finally:
                worker.communicate("finish\nfinish\n", timeout=10)

    def test_stale_torn_record_is_preserved_and_another_slot_is_used(self):
        self.claims.mkdir(mode=0o700, parents=True)
        slot = self.claims / "0"
        slot.touch(mode=0o600)
        slot.write_bytes(b"DS")
        with pool(write=True) as state:
            self.assertEqual(state.slot, 1)
            os.close(state.claim(1, G, G, 0))
        self.assertEqual(slot.read_bytes(), b"DS")

    def test_inspection_holds_shared_lock_through_sensor_read(self):
        self.claims.mkdir(mode=0o700, parents=True)
        def observe():
            contender = os.open(self.claims, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(contender)
            return MEM
        with patch("disk_os.capacity.collect_memory", side_effect=observe) as probe:
            self.assertEqual(capacity(JOB, str(self.home), False)["active_jobs"], 0)
            probe.assert_called_once()

    def test_damaged_active_record_and_linked_slot_hold_without_writing_the_target(self):
        self.claims.mkdir(mode=0o700, parents=True)
        slot = self.claims / "0"
        slot.touch(mode=0o600)
        with slot.open("wb") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            report = capacity(JOB, str(self.home), False)
            self.assertEqual((report["decision"], report["active_jobs"]), ("unknown", None))
        slot.unlink()
        other = self.home / "preserve"
        other.write_text("untouched")
        slot.symlink_to(other)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([*ARGS, "never-runs"]), 3)
        self.assertEqual(other.read_text(), "untouched")

    def test_invalid_input_creates_no_pool_and_missing_command_releases_claim(self):
        with contextlib.redirect_stdout(io.StringIO()):
            for args in (["run", "--", "no-cost"], ARGS, ARGS[:-1] + ["missing-separator"], ["--json", *ARGS, "mix"]):
                self.assertEqual(main(args), 2)
        self.assertFalse(self.claims.exists())
        p = subprocess.run([sys.executable, "-B", "-c", BOOT, *ARGS, str(self.home / "missing")],
                           cwd=ROOT, input="go\n", capture_output=True, text=True, timeout=15)
        self.assertEqual(p.returncode, 127, p.stderr)
        self.assertNotIn(str(self.home), p.stderr)
        with pool() as state:
            self.assertEqual(state.total, Claims())


if __name__ == "__main__":
    unittest.main()
