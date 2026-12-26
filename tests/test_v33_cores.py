"""Processors as a budget: the reading, claims shared with an older version, and learning. Real processes and locks."""
from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import platform
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from disk_os import pressure, telemetry
from disk_os.capacity import Workload, decide
from disk_os.claims import Claims, pool
from disk_os.cli import main
from tests import claims_3_0_0 as old

G = 1024**3
ROOT = Path(__file__).resolve().parents[1]
MEM = {"mem_total_bytes": 64 * G, "mem_avail_bytes": 60 * G}
APPLE_PYTHON = Path("/Library/Developer/CommandLineTools/usr/bin/python3")

# Four processors, IDLE of them idle. Only the kernel's counters and the disk and RAM readings are synthetic.
BOOT = """
import os, sys
from types import SimpleNamespace
import disk_os.capacity as budget
import disk_os.pressure as pressure
from disk_os.cli import main
budget.collect_memory = lambda: dict(mem_total_bytes=64<<30, mem_avail_bytes=60<<30)
budget.os.statvfs = lambda path: SimpleNamespace(f_bavail=900, f_frsize=1<<30, f_flag=0)
idle = round(float(os.environ["IDLE"]) * 100)
reads = [[(0, 0)] * 4, [(min(100, max(0, idle - 100 * i)), 100 - min(100, max(0, idle - 100 * i))) for i in range(4)]]
pressure._cpu_ticks = lambda: reads.pop(0)
pressure._cgroup_cpu = lambda: []
pressure.collect_cpu.__defaults__ = (0.01,)
sys.exit(main(sys.argv[1:]))
"""
JOB = "import sys; print('started', flush=True); sys.stdin.readline()"

# The table as 3.0.0 created it, and the statement it writes a run with.
OLD_TABLE = """
CREATE TABLE interactions(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT UNIQUE, ts INTEGER, dev INTEGER,
 tenant TEXT, profile TEXT, repo TEXT, lane TEXT, actor TEXT, task_class TEXT, lockfile_hash TEXT,
 peak_disk_mib REAL, net_disk_mib REAL, peak_rss_mib REAL, peak_swap_mib REAL,
 cpu_ms INTEGER, duration_s REAL, left_dirty INTEGER, left_unpushed INTEGER,
 open_unlinked_fds INTEGER, outcome INTEGER, jobs INTEGER, disk_request REAL, ram_request REAL)
"""
OLD_INSERT = f"INSERT INTO interactions VALUES(NULL,{','.join('?' * 23)})"


class Local(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.home = Path(fixture.name).resolve()
        self.claims = self.home / "siso-disk" / "claims-v1"
        env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home), "XDG_CONFIG_HOME": str(self.home),
                                      "HOME": str(self.home), "SISO_DISK_POLICY": "", "SISO_DISK_TRACK": ""})
        env.start()
        self.addCleanup(env.stop)

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main([*args, "--json"])
        return code, json.loads(out.getvalue())["data"]


class ReadingTests(Local):
    def test_real_reading_and_real_work_lowers_it(self):
        cpu = pressure.collect_cpu(0.3)
        self.assertEqual((cpu["status"], cpu["error"], cpu["decides"]), ("ok", None, "cores_idle"))
        self.assertTrue(0 <= cpu["cores_idle"] <= cpu["cores_total"] <= os.cpu_count(), cpu)
        if platform.system() == "Darwin":
            self.assertEqual(cpu["cores_total"], os.cpu_count())
        if cpu["fast_cores"] is not None:
            self.assertEqual(cpu["fast_cores"] + cpu["slow_cores"], cpu["cores_total"])
            self.assertAlmostEqual(cpu["fast_idle"] + cpu["slow_idle"], cpu["cores_idle"], places=6)
        with subprocess.Popen([sys.executable, "-c", "print(flush=True)\nwhile True: pass"], stdout=subprocess.PIPE) as burner:
            try:
                burner.stdout.readline()
                busy = pressure.collect_cpu()
            finally:
                burner.kill()
        self.assertLess(busy["cores_idle"], busy["cores_total"] - 0.5)

    def test_counters_wrap_slow_processors_come_first_and_no_ticks_is_not_idle(self):
        top = 2**32
        before = [(top - 50, 7, 0, 0), (10, top - 10, 0, 0), (5, 5, 5, 0)]
        after = [(50, 7, 0, 0), (35, 65, 0, 0), (5, 5, 5, 0)]  # all idle, a quarter idle, switched off
        with patch.object(pressure.platform, "system", return_value="Darwin"), \
                patch.object(pressure, "_cpu_ticks", side_effect=[before, after]), \
                patch.object(pressure, "_mac_levels", return_value=(1, 2)):
            cpu = pressure.collect_cpu(0)
        self.assertEqual((cpu["cores_total"], cpu["cores_idle"]), (3, 1.25))
        self.assertEqual((cpu["slow_cores"], cpu["slow_idle"], cpu["fast_cores"], cpu["fast_idle"]), (2, 1.25, 1, 0))

    def test_linux_counters_are_capped_by_the_tightest_quota_less_what_its_group_uses(self):
        proc, sys_, group = self.home / "proc", self.home / "sys", self.home / "sys/fs/cgroup/pool/job"
        (proc / "self").mkdir(parents=True)
        group.mkdir(parents=True)
        (proc / "self/cgroup").write_text("0::/pool/job\n")
        ticks, groups = pressure._linux_ticks, pressure._cgroup_cpu

        def write(idle, wait, used):
            rows = "".join(f"cpu{i} 100 0 100 {idle} {wait} 0 0 0 0 0\n" for i in range(4))
            (proc / "stat").write_text(f"cpu  9 9 9 9 9 0 0 0 0 0\n{rows}intr 1 2\n")
            (group.parent / "cpu.stat").write_text(f"usage_usec {used}\nuser_usec 1\n")

        def read(quota, used):
            (group.parent / "cpu.max").write_text(quota)
            write(100, 50, 1000)
            clock = iter((10.0, 11.0))
            with patch.object(pressure.platform, "system", return_value="Linux"), \
                    patch.object(pressure.os, "sched_getaffinity", return_value=set(range(4)), create=True), \
                    patch.object(pressure, "_cpu_ticks", side_effect=lambda: ticks(proc)), \
                    patch.object(pressure, "_cgroup_cpu", side_effect=lambda: groups(proc, sys_)), \
                    patch.object(pressure.time, "monotonic", side_effect=lambda: next(clock)), \
                    patch.object(pressure.time, "sleep", side_effect=lambda _: write(190, 49, 1000 + used)):
                return pressure.collect_cpu()

        free = read("max 100000\n", 0)
        self.assertEqual((free["cores_total"], free["cores_idle"], free["fast_cores"]), (4, 4, None))
        capped = read("150000 100000\n", 1_250_000)  # 1.5 processors allowed, 1.25 of them in use
        self.assertEqual((capped["cores_total"], capped["cores_idle"]), (1.5, 0.25))
        self.assertEqual(read("150000 100000\n", 9_000_000)["cores_idle"], 0)
        self.assertEqual(read("broken 100000\n", 0)["status"], "unknown")

    def test_linux_counts_only_the_processors_it_may_run_on(self):
        (self.home / "stat").write_text("".join(f"cpu{i} 1 0 1 {i} 0 0 0 0 0 0\n" for i in range(8)))
        with patch.object(pressure.os, "sched_getaffinity", return_value={2, 5}, create=True):
            self.assertEqual([row[0] for row in pressure._linux_ticks(self.home)], [2, 5])

    def test_a_failed_reading_is_unknown_and_only_stops_who_asked_for_processors(self):
        still = [(5, 5)] * 4
        for reads in ([OSError("no counters")], [[], []], [still, still], [still, still[1:]]):
            with patch.object(pressure, "_cpu_ticks", side_effect=reads), patch.object(pressure, "_cgroup_cpu", return_value=[]):
                cpu = pressure.collect_cpu(0)
            self.assertEqual((cpu["status"], cpu["cores_idle"], cpu["cores_total"]), ("unknown", None, None))
            self.assertTrue(cpu["error"])
        asked = decide(Workload(1, G, G, 0, 500), 90 * G, MEM, cpu=cpu)
        self.assertEqual((asked["decision"], asked["jobs_fit"], asked["reasons"]), ("unknown", 0, ["cpu-unknown"]))
        self.assertEqual(decide(Workload(1, G, G, 0), 90 * G, MEM, cpu=cpu)["decision"], "ready")

    def test_pressure_and_doctor_show_the_reading_beside_the_load(self):
        for command in ("pressure", "doctor"):
            _, data = self.cli(command)
            self.assertEqual((data["cpu"]["status"], data["cpu"]["decides"]), ("ok", "cores_idle"))
            self.assertGreaterEqual(data["cpu"]["load_1m"], 0)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            main(["pressure"])
        self.assertRegex(out.getvalue(), r"Processors: .* idle of .*, this decides  \|  load average .*, this never decides")


class DecisionTests(unittest.TestCase):
    def test_budget_and_idle_rules(self):
        for jobs, cores, claimed, idle, fit, decision, reasons in (
            (2, 2000, 4000, 8.0, 2, "ready", []),                       # exactly what is left
            (3, 2000, 4000, 8.0, 2, "reduce", ["cpu-budget"]),
            (1, 2000, 7000, 8.0, 0, "defer", ["cpu-budget"]),           # the machine idles, but it is promised
            (1, 4000, 0, 1.0, 1, "ready", []),                          # one idle processor starts any job
            (1, 4000, 0, 0.99, 0, "defer", ["cpu-busy"]),
            (1, 300, 0, 0.3, 1, "ready", []),
            (1, 300, 0, 0.29, 0, "defer", ["cpu-busy"]),
            (4, 300, 0, 0.7, 2, "reduce", ["cpu-busy"]),
            (1, 100, 9000, 0.0, 0, "defer", ["cpu-budget", "cpu-busy"]),  # claimed by a larger, earlier quota
        ):
            got = decide(Workload(jobs, G, G, 0, cores), 90 * G, MEM, Claims(millicores=claimed),
                         {"cores_total": 8.0, "cores_idle": idle, "load_1m": 500.0})
            self.assertEqual((got["jobs_fit"], got["decision"], got["reasons"]), (fit, decision, reasons), (jobs, cores, claimed, idle))
        self.assertEqual((got["claimed_cores"], got["cores_budget"], got["cores_shortfall"]), (9, 0, 1.1))

    def test_a_caller_that_does_not_ask_keeps_the_same_answer(self):
        for free, mem in ((90 * G, MEM), (2 * G, MEM), (None, MEM), (90 * G, {})):
            job = Workload(3, G, G, 0)
            before = decide(job, free, mem)
            busy = decide(job, free, mem, Claims(millicores=99000), {"cores_total": 8.0, "cores_idle": 0.0})
            self.assertEqual({k: v for k, v in before.items() if "cores" not in k},
                             {k: v for k, v in busy.items() if "cores" not in k})

    def test_invalid_requests(self):
        for bad in (True, 1.5, -1, 99, 2**63):
            with self.assertRaises(ValueError):
                Workload(1, G, G, 0, bad)
        for bad in ("0", "0.09", "-1", "nan", "inf"):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["capacity", "--cores", bad]), 2)


class ClaimTests(Local):
    def start(self, cores, idle="4", boot=BOOT):
        args = ["run", "--disk-gib", "1", "--ram-gib", "1", "--floor", "0"] + (["--cores", str(cores)] if cores else [])
        worker = subprocess.Popen([sys.executable, "-B", "-c", boot, *args, "--", sys.executable, "-B", "-c", JOB],
                                  cwd=ROOT, env={**os.environ, "IDLE": idle}, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.stop, worker)
        return worker, worker.stdout.readline().strip() == "started"

    @staticmethod
    def stop(worker):
        if worker.poll() is None:
            worker.kill()
        with contextlib.suppress(ValueError):
            worker.communicate(timeout=10)

    def claimed(self):
        with pool() as state:
            return state.total.jobs, state.total.millicores

    def test_two_that_fit_run_together_and_the_third_waits_for_a_killed_one(self):
        first, started = self.start(1.5)
        self.assertTrue(started)
        second, started = self.start(2)
        self.assertTrue(started)
        self.assertIsNone(first.poll())
        self.assertEqual(self.claimed(), (2, 3500))
        third, started = self.start(1)
        self.assertFalse(started)
        self.assertEqual(third.wait(timeout=10), 3)
        self.assertIn("defer (0/1 fit): cpu-budget, active-claims", third.stderr.read())
        first.send_signal(signal.SIGKILL)
        first.wait(timeout=10)
        self.assertEqual(self.claimed(), (1, 2000))
        self.assertTrue(self.start(1)[1])
        self.assertEqual(self.claimed(), (2, 3000))

    def test_a_machine_filled_by_strangers_refuses(self):
        refused, started = self.start(2, idle="0.6")
        self.assertFalse(started)
        self.assertEqual(refused.wait(timeout=10), 3)
        self.assertIn("defer (0/1 fit): cpu-busy\n", refused.stderr.read())
        self.assertTrue(self.start(0.5, idle="0.6")[1])
        self.assertTrue(self.start(None, idle="0")[1])  # did not ask, so processors do not decide

    def test_an_older_version_and_this_one_share_the_same_claims(self):
        worker, started = self.start(1.5)
        self.assertTrue(started)
        with old.pool(write=True) as state:
            self.assertEqual(state.total, old.Claims(1, 1, G, G, 0))
            fd = state.claim(1, G, G, 0)
        try:
            self.assertEqual(self.claimed(), (2, 1500))
            self.assertTrue(self.start(2)[1])
            self.assertEqual(self.claimed(), (3, 3500))
        finally:
            os.close(fd)
        # The older version takes over a slot that carried processors. They must not stick to its claim.
        worker.kill()
        worker.wait(timeout=10)
        self.assertLess((self.claims / "0").stat().st_mtime, 10**9)
        with old.pool(write=True) as state:
            self.assertEqual(state.slot, 0)
            fd = state.claim(1, G, G, 0)
        try:
            self.assertEqual(self.claimed(), (2, 2000))
        finally:
            os.close(fd)

    def test_only_the_modified_time_carries_the_number(self):
        with pool(write=True) as state:
            fd = state.claim(1, G, G, 0, 1500)
        self.addCleanup(os.close, fd)
        self.assertEqual(os.fstat(fd).st_mtime, 1500)
        self.assertGreater(os.fstat(fd).st_atime, 10**9)

    def test_what_a_tracked_job_leaves_running_keeps_no_claim(self):
        args = ["run", "--track", "--cores", "1.5", "--disk-gib", "1", "--ram-gib", "1", "--floor", "0", "--path", str(self.home)]
        done = subprocess.run([sys.executable, "-B", "-c", BOOT, *args, "--", "sh", "-c", "sleep 60 >/dev/null 2>&1 & echo $!"],
                              cwd=ROOT, env={**os.environ, "IDLE": "4"}, capture_output=True, text=True, timeout=30)
        left = int(done.stdout)
        try:
            with pool() as state:
                self.assertEqual(state.total, Claims(1, 1, 1, 1, 0, 0))
        finally:
            os.kill(left, signal.SIGKILL)

    def test_a_job_that_does_not_say_leaves_no_processors_behind(self):
        for millicores in (700, 0):
            with pool(write=True) as state:
                fd = state.claim(1, G, G, 0, millicores)
            self.assertEqual(self.claimed(), (1, millicores))
            os.close(fd)
        self.assertEqual(len(list(self.claims.iterdir())), 1)

    def test_the_second_long_reading_never_holds_the_lock_others_wait_for(self):
        self.claims.mkdir(mode=0o700, parents=True)
        reads = iter([[(0, 0)] * 4, [(100, 0)] * 4])

        def ticks():
            contender = os.open(self.claims, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(contender)
            return next(reads)

        with patch.object(pressure, "_cpu_ticks", side_effect=ticks), patch.object(pressure, "_cgroup_cpu", return_value=[]), \
                patch("disk_os.capacity.collect_memory", return_value=MEM):
            code, report = self.cli("capacity", "--cores", "1.5", "--floor", "0")
        self.assertEqual((code, report["cores_per_job"], report["cores_idle"]), (0, 1.5, 4))


class LearningTests(Local):
    KEY = ("one", "linux", "repo", "test", "a")

    def row(self, run, cpu_ms, duration, jobs=1, outcome=0):
        return (run, 0, 1, *self.KEY[:3], "lane", "local", *self.KEY[3:], 1, 1, 1, None, cpu_ms, duration, 0, 0, None,
                outcome, jobs, 100, 100)

    def test_an_older_database_keeps_every_row_and_both_versions_go_on_writing(self):
        path = telemetry.database("one")
        path.parent.mkdir(parents=True, mode=0o700)
        with contextlib.closing(sqlite3.connect(path)) as db, db:
            db.execute(OLD_TABLE)
            db.executemany(OLD_INSERT, [self.row(f"r{i}", 500 * 60, 60) for i in range(3)])
            before = db.execute("SELECT * FROM interactions").fetchall()
        self.assertEqual(telemetry.recent(self.KEY)[0], 0.5)  # what it recorded is already of use
        self.assertEqual([row["cores"] for row in telemetry.learn("one", True)["cores"]], [0.5])
        with contextlib.closing(sqlite3.connect(path)) as db, db:
            self.assertEqual(db.execute("SELECT * FROM interactions").fetchall(), before)
            db.execute(OLD_INSERT, self.row("r3", 4000, 1, jobs=2))
        self.assertEqual(telemetry.recent(self.KEY)[0], 2)

    def test_the_highest_of_the_last_five_runs_and_a_level_beats_an_average(self):
        def run(name, cpu_ms, level=None):
            with telemetry.connect("one") as db:
                db.execute(OLD_INSERT, self.row(name, cpu_ms, 1))
                if level is not None:
                    db.execute("INSERT INTO run_cores VALUES(?,?)", (name, level))
            return telemetry.recent(self.KEY)[0]

        self.assertEqual(telemetry.recent(self.KEY), (None, None, None))
        self.assertEqual(run("burst", 1000, level=4), 4)  # raised at once, by a run that averaged one
        self.assertEqual([run(f"calm{i}", 500) for i in range(5)], [4, 4, 4, 4, 0.5])
        self.assertEqual([run(f"asleep{i}", 1) for i in range(5)][-1], 0.1)

    def test_runs_that_failed_count_only_when_too_few_passed(self):
        def run(name, cpu_ms, outcome):
            with telemetry.connect("one") as db:
                db.execute(OLD_INSERT, self.row(name, cpu_ms, 1, outcome=outcome))
            return telemetry.recent(self.KEY)[0]

        self.assertEqual(run("died first", 700, 1), 0.7)  # better than nothing
        for i in range(5):
            run(f"passed{i}", 335, 0)
        self.assertEqual(telemetry.recent(self.KEY)[0], 0.335)
        self.assertEqual([run(f"died{i}", 1, 1) for i in range(5)][-1], 0.335)

    def test_the_end_of_a_run_counts(self):
        levels = telemetry._Levels(0.0)
        levels.read(0.1, 10.0)  # nearly asleep, then one processor for the last 4.5 of 16.6 seconds
        self.assertAlmostEqual(levels.end(4.6, 16.6), 4.5 / 6.6)
        args = ["run", "--track", "--task-class", "late", "--path", str(self.home), "--floor", "0", "--disk-gib", ".01",
                "--ram-gib", ".01", "--", sys.executable, "-c",
                "import time\ntime.sleep(2.1)\nwhile time.process_time() < 1.1: pass"]
        with patch("disk_os.capacity.collect_memory", return_value=MEM), patch.object(telemetry, "READING", 2.0):
            self.assertEqual(main(args), 0)
        with telemetry.connect("default") as db:
            row = db.execute("SELECT cpu_ms/1000.0/duration_s AS average, cores FROM interactions JOIN run_cores USING(run_id)").fetchone()
        self.assertGreaterEqual(row["cores"], row["average"] * 0.9)

    def test_one_low_reading_is_no_burst_and_a_child_that_left_hides_nothing(self):
        def level(*totals):
            levels, now = telemetry._Levels(0.0), 0.0
            for total in totals:
                now += 0.1 if levels.fell else 10.0
                levels.read(total, now)
            return levels

        slipped = level(5, 10, 2, 10, 15)  # one total without a child of eight seconds
        self.assertAlmostEqual(slipped.end(15, 40.2), 0.5, places=1)
        left = level(5, 10, 2, 2, 22)      # the child really left, and then the job used two processors
        self.assertEqual((left.seen, left.found[-1]), (22, 2))
        self.assertEqual(telemetry._Levels(0.0).end(0.5, 0.9), None)

    def test_a_tree_counts_children_that_ended_and_descendants_that_live(self):
        burn = f"{sys.executable} -c 'import time\nwhile time.process_time() < .2: pass'"
        live = f"{sys.executable} -c 'import time\nwhile time.process_time() < .2: pass\nprint(flush=True); input()'"
        with subprocess.Popen(["sh", "-c", f"{burn}; {burn}; (sh -c \"$0\"; true); true", live],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
            p.stdout.readline()
            used = telemetry._tree(p.pid)[0]
            p.communicate(b"\n", timeout=10)
        self.assertTrue(0.5 <= used < 3, used)

    def test_linux_tree_survives_odd_process_names(self):
        for pid, parent, name, own, waited in ((10, 1, "job", 100, 50), (11, 10, "a) R 1 (b", 200, 0), (12, 11, "c d", 25, 0),
                                               (13, 1, "stranger", 9000, 0)):
            folder = self.home / str(pid)
            folder.mkdir()
            (folder / "stat").write_text(f"{pid} ({name}) S {parent} 1 1 0 -1 0 0 0 0 0 {own} 0 {waited} 0 20 0 1\n")
        with patch.object(telemetry.sys, "platform", "linux"):
            self.assertAlmostEqual(telemetry._tree(10, self.home)[0], 375 / os.sysconf("SC_CLK_TCK"))

    def test_a_burst_is_learned_as_a_burst(self):
        args = ["run", "--track", "--task-class", "burst", "--path", str(self.home), "--floor", "0", "--disk-gib", ".01",
                "--ram-gib", ".01", "--", sys.executable, "-c",
                "import time\nwhile time.process_time() < .8: pass\ntime.sleep(2)"]
        with patch("disk_os.capacity.collect_memory", return_value=MEM), patch.object(telemetry, "READING", 0.4):
            self.assertEqual(main(args), 0)
        with telemetry.connect("default") as db:
            row = db.execute("SELECT cpu_ms/1000.0/duration_s AS average, cores FROM interactions JOIN run_cores USING(run_id)").fetchone()
        self.assertGreater(row["cores"], row["average"])

    def test_a_tracked_run_teaches_its_task_class(self):
        (self.home / "uv.lock").write_text("locked")
        args = ["--task-class", "burn", "--path", str(self.home), "--floor", "0", "--disk-gib", ".01", "--ram-gib", ".01"]
        burn = "import time\nwhile time.process_time() < .4: pass"
        with patch("disk_os.capacity.collect_memory", return_value=MEM):
            self.assertEqual(self.cli("capacity", *args)[1]["cores_per_job"], 0)
            self.assertEqual(main(["run", "--track", *args, "--", sys.executable, "-c", burn]), 0)
            learned = self.cli("learn")[1]["cores"][0]["cores"]
            with telemetry.connect("default") as db:
                row = db.execute("SELECT cpu_ms, duration_s FROM interactions").fetchone()
            self.assertGreaterEqual(row["cpu_ms"], 400)
            self.assertAlmostEqual(learned, max(0.1, row["cpu_ms"] / 1000 / row["duration_s"]), delta=0.02)
            self.assertAlmostEqual(self.cli("capacity", *args)[1]["cores_per_job"], learned, places=3)
            self.assertEqual(self.cli("capacity", *args, "--cores", "3")[1]["cores_per_job"], 3)

    @unittest.skipUnless(APPLE_PYTHON.exists(), "needs the Python that macOS ships")
    def test_the_python_that_macos_ships_reads_processors_and_lockfiles(self):
        (self.home / "uv.lock").write_text("locked")
        p = subprocess.run([str(APPLE_PYTHON), "-B", str(ROOT / "bin/siso-disk"), "capacity", "--json", "--task-class", "x",
                            "--path", str(self.home), "--floor", "0"], capture_output=True, text=True, timeout=30)
        self.assertGreater(json.loads(p.stdout)["data"].get("cores_total", 0), 0, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
