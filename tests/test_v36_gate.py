"""`siso-disk wait`: jobs start when their memory fits beside the others. Real shells, processes, locks and databases."""
from __future__ import annotations

import contextlib
from dataclasses import replace
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from disk_os import capacity, gate, pressure, telemetry
from disk_os.capacity import Workload
from disk_os.claims import Claims, pool
from disk_os.policy import Policy
from tests.test_v33_cores import APPLE_PYTHON, G, Local, ROOT

ENTRY = str(ROOT / "bin/siso-disk")
# The same entry point on a machine with 64 GiB of which AVAIL are free, and with LONGEST seconds to wait.
BOOT = f"""
import os, sys
sys.path.insert(0, {str(ROOT)!r})
import disk_os.capacity as capacity, disk_os.gate as gate
capacity.collect_memory = lambda: dict(mem_total_bytes=64<<30, mem_avail_bytes=int(os.environ["AVAIL"])<<30)
gate.LONGEST = float(os.environ.get("LONGEST", 30))
sys.exit(gate.main(sys.argv[1:]))
"""


def until(true, seconds=15.0):
    end = time.monotonic() + seconds
    while not (found := true()) and time.monotonic() < end:
        time.sleep(.02)
    return found


def claimed():
    with pool() as state:
        return state.total


class GateTests(Local):
    def setUp(self):
        super().setUp()
        os.environ.pop("SISO_DISK_JOB", None)  # These tests may be part of a job themselves. It is put back with the rest.
        self.shells = []
        self.addCleanup(self.watchers_end)

    def watchers_end(self):
        """They write what they learned after the shell has gone, into the folder that is about to be removed."""
        mark = [f"--pid {shell} " for shell in self.shells]
        def none():
            seen = subprocess.run(["ps", "-axwwo", "command"], capture_output=True, text=True).stdout
            return not any(m in seen for m in mark)
        until(none)

    def shell(self, script, *args, avail=60, **env):
        """A shell that waits, says when it starts and then does its job. Reading ends when the job does."""
        done = subprocess.Popen(["bash", "-c", f'"$0" -c "$BOOT" --pid $$ --path "$HOME" "$@"; echo at $(date +%s%N); {script}',
                                 sys.executable, *args],
                                env={**os.environ, "BOOT": BOOT, "AVAIL": str(avail), **env}, text=True,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.shells.append(done.pid)
        self.addCleanup(done.wait)
        self.addCleanup(done.kill)
        for stream in (done.stdin, done.stdout, done.stderr):
            self.addCleanup(stream.close)
        return done

    def learned(self, name):
        def found():
            with contextlib.suppress(sqlite3.Error):  # The first watcher is still making the database.
                row = telemetry.recent(telemetry.workload_key("default", "wait", str(self.home), name))
                return row[2] and row
        return until(found)

    def test_the_claim_lives_as_long_as_the_shell_and_teaches_the_next_run(self):
        # The entry point itself, on the machine as it is.
        job = subprocess.Popen(["bash", "-c", f'{sys.executable} {ENTRY} wait --pid $$ --path "$HOME" --task-class units; '
                                              'echo go; read line; exit 7'],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.shells.append(job.pid)
        self.assertEqual(job.stdout.readline(), "go\n")
        self.assertEqual(claimed(), Claims(1, 1, G // 2, G, 2 * G, 2000))
        time.sleep(2.5)  # The first look comes after a second or two.
        out, _ = job.communicate("\n", timeout=10)
        self.assertEqual((out, job.returncode), ("", 7))  # nothing of ours keeps the shell's output open or its status
        self.assertTrue(until(lambda: claimed() == Claims()))
        cores, ram, seconds = self.learned("units")
        self.assertTrue(.1 <= cores < 1 and 0 < ram < 100 and 2 <= seconds < 15, (cores, ram, seconds))

    def test_a_job_that_does_not_fit_starts_when_another_ends(self):
        first = self.shell("read line", "--task-class", "a", "--ram-gib", "30", avail=40)
        self.assertTrue(first.stdout.readline())
        second = self.shell("true", "--task-class", "b", "--ram-gib", "30", avail=40)
        time.sleep(1.2)
        self.assertEqual(claimed().jobs, 1)
        ended = time.time_ns()
        first.communicate("\n", timeout=10)
        self.assertGreater(int(second.stdout.readline().split()[1]), ended)
        self.assertIn("starting when there is room", second.communicate(timeout=10)[1])

    def test_as_many_as_fit_run_at_once(self):
        # Give the simulated 64 GiB machine four CPUs so memory is the limiting resource.
        policy = self.home / "machine.json"
        policy.write_text('{"job_cores": 4}')
        jobs = [self.shell("read line", "--task-class", f"job{i}", "--policy", str(policy),
                           "--ram-gib", "10", avail=40) for i in range(4)]
        self.assertTrue(until(lambda: claimed().jobs == 3))  # 40 less a reserve of 6.4 holds three
        time.sleep(1.2)
        self.assertEqual(claimed().jobs, 3)
        for job in jobs:
            job.stdin.write("\n")
            job.stdin.flush()
        # Nobody has collected these shells yet, and still the fourth starts as soon as one has ended.
        self.assertEqual([len(job.communicate(timeout=20)[0].split()) for job in jobs], [2] * 4)

    def test_nobody_waits_longer_than_the_limit(self):
        first = self.shell("read line", "--task-class", "a", "--ram-gib", "30", avail=40)
        self.assertTrue(first.stdout.readline())
        began = time.monotonic()
        late = [self.shell("read line", "--task-class", f"late{i}", "--ram-gib", "30", avail=40, LONGEST="1") for i in range(3)]
        for job in late:
            self.assertTrue(job.stdout.readline())
        self.assertTrue(1 <= time.monotonic() - began < 30)
        self.assertEqual(claimed().jobs, 4)  # and those that started anyway still count

    def test_a_machine_says_how_many_processors_its_jobs_share(self):
        policy = self.home / "policy.json"
        policy.write_text('{"job_cores": 1}')
        first = self.shell("read line", "--task-class", "a", "--policy", str(policy))
        self.assertTrue(first.stdout.readline())
        second = self.shell("true", "--task-class", "b", "--cores", "0.5", "--policy", str(policy))  # 2 and 0.5 on 2 x 1
        time.sleep(1.2)
        self.assertEqual(claimed().jobs, 1)
        first.communicate("\n", timeout=10)
        self.assertIn("starting when there is room", second.communicate(timeout=10)[1])
        for wrong in ('"5"', "0", "true"):
            policy.write_text(f'{{"job_cores": {wrong}}}')
            with self.assertRaisesRegex(ValueError, "job_cores"):
                Policy.load(str(policy))

    def test_a_job_known_to_be_short_never_waits(self):
        self.shell("true", "--task-class", "short").communicate(timeout=10)
        self.assertTrue(self.learned("short"))
        first = self.shell("read line", "--task-class", "a", "--ram-gib", "30", avail=8)
        self.assertTrue(first.stdout.readline())
        began = time.monotonic()
        self.assertTrue(self.shell("read line", "--task-class", "short", avail=8).stdout.readline())
        self.assertLess(time.monotonic() - began, 30)

    def test_a_job_that_ends_before_its_watcher_looks_is_remembered_as_short(self):
        late = "real = gate.ending\ngate.ending = lambda pid: (gate.time.sleep(.4), real(pid))[1]\nsys.exit"
        self.shell("true", "--task-class", "quick", BOOT=BOOT.replace("sys.exit", late)).communicate(timeout=10)
        self.assertLess(self.learned("quick")[2], gate.SHORT)

    def test_a_part_of_a_job_does_not_wait_for_the_whole(self):
        inner = f'"$0" -c "$BOOT" --pid $$ --path "$HOME" --task-class part --ram-gib 30; echo done'
        whole = self.shell(f"export SISO_DISK_JOB=$$; {inner}; read line", "--task-class", "whole", "--ram-gib", "30", avail=40)
        self.assertTrue(whole.stdout.readline())
        self.assertEqual(whole.stdout.readline(), "done\n")
        self.assertEqual(claimed().jobs, 1)
        gone = subprocess.Popen(["true"])
        gone.wait()
        after = self.shell("read line", "--task-class", "later", SISO_DISK_JOB=str(gone.pid))  # a job that has ended
        self.assertTrue(after.stdout.readline())
        self.assertEqual(claimed().jobs, 2)

    def test_a_waiter_whose_shell_is_gone_leaves(self):
        first = self.shell("read line", "--task-class", "a", "--ram-gib", "30", avail=40)
        self.assertTrue(first.stdout.readline())
        second = self.shell("true", "--task-class", "b", "--ram-gib", "30", avail=40)
        time.sleep(1)
        second.send_signal(signal.SIGKILL)
        second.wait()
        self.assertEqual(second.stderr.read().count("\n"), 1)  # The reading ends when the waiter does.
        self.assertEqual(claimed().jobs, 1)

    def test_whatever_breaks_the_shell_goes_on(self):
        (self.home / "siso-disk").mkdir(mode=0o700)
        self.claims.write_text("not a folder")
        out, err = self.shell("exit 3", "--task-class", "a").communicate(timeout=10)
        self.assertEqual(out[:3], "at ")
        self.assertIn("starting without a claim", err)

    def test_whatever_hangs_the_shell_goes_on(self):
        def starts(change, *args):
            boot = BOOT.replace("sys.exit(", f"gate.GRACE = 0\n{change}\nsys.exit(")
            began = time.monotonic()
            job = self.shell("read line", *args, BOOT=boot, LONGEST="1")
            self.assertTrue(job.stdout.readline())
            self.assertTrue(1 <= time.monotonic() - began < 30)
            self.assertIn("starting without a claim (Late", job.stderr.readline())

        starts("", "--task-class", "-")  # Nobody closes its input.
        starts("gate.pool = lambda **_: gate.time.sleep(99)", "--task-class", "a")
        starts("gate.Policy.load = lambda _: gate.time.sleep(99)", "--task-class", "b")

    def test_a_watcher_that_hangs_gives_the_claim_back(self):
        hang = "gate.HANGS = 1\ngate.telemetry.Watch.look = lambda *_: gate.time.sleep(99)\nsys.exit("
        job = self.shell("read line", "--task-class", "a", BOOT=BOOT.replace("sys.exit(", hang))
        self.assertTrue(job.stdout.readline())
        self.assertEqual(claimed().jobs, 1)
        self.assertTrue(until(lambda: claimed().jobs == 0, 6))
        self.assertIsNone(job.poll())

    def test_only_a_hash_of_the_command_is_kept(self):
        secret = "node --test tests/a-very-private-name.test.mjs"
        script = f"echo '{secret}' | {sys.executable} {ENTRY} wait --pid $$ --path \"$HOME\" --task-class -"
        subprocess.run(["bash", "-c", script], check=True, timeout=20)

        def tasks():
            with contextlib.suppress(Exception), telemetry.connect("default") as db:
                return [row[0] for row in db.execute("SELECT task_class FROM interactions")]
        self.assertRegex((until(tasks) or [""])[0], r"^[0-9a-f]{16}$")
        for path in self.home.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"private-name", path.read_bytes(), path)

    def test_the_claim_follows_the_job(self):
        with pool(write=True) as state:
            fd = state.claim(1, G, G, 0, 4000)
        self.addCleanup(os.close, fd)
        hold = "import sys, time\nkept = bytearray(300 << 20)\nprint(flush=True)\ntime.sleep(60)"
        with subprocess.Popen([sys.executable, "-c", hold], stdout=subprocess.PIPE) as job, \
                patch.object(telemetry, "READING", .3):
            try:
                job.stdout.readline()
                watch = telemetry.Watch(fd, str(self.home), Workload(1, G, G, 0, 4000), usual=1.5)
                time.sleep(.35)
                watch.look(job.pid)
                held = G - claimed().ram  # What it holds shows in the machine's own reading, so only the rest is claimed.
                self.assertTrue(300 << 20 <= held < 400 << 20, held)
                self.assertEqual(claimed().millicores, 4000)
                time.sleep(1.4)
                watch.look(job.pid)  # Past its usual time it has shown what it takes.
                self.assertEqual((claimed().ram, claimed().disk), (1, G))
                self.assertLess(claimed().millicores, 100)
            finally:
                job.kill()

    def test_what_a_shell_did_before_is_not_the_jobs(self):
        burn = "import time\nwhile time.process_time() < .5: pass\nprint(flush=True)\ntime.sleep(60)"
        with subprocess.Popen([sys.executable, "-c", burn], stdout=subprocess.PIPE) as job, patch.object(telemetry, "READING", .1):
            try:
                job.stdout.readline()
                with pool(write=True) as state:
                    fd = state.claim(1, G, G, 0, 4000)
                self.addCleanup(os.close, fd)
                watch = telemetry.Watch(fd, str(self.home), Workload(1, G, G, 0, 4000), pid=job.pid)
                time.sleep(.15)
                watch.look(job.pid)
                self.assertLess(watch.total[0], .3)
            finally:
                job.kill()

    def test_the_gate_loads_nothing_slow(self):
        slow = "concurrent.futures", "urllib.request", "disk_os.cli", "disk_os.fleet_plane"
        code = f"import sys, disk_os.gate; print([name for name in {slow} if name in sys.modules])"
        done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=20)
        self.assertEqual((done.stdout, done.stderr), ("[]\n", ""))

    @unittest.skipUnless(APPLE_PYTHON.exists(), "macOS only")
    def test_apples_own_python_can_wait(self):
        done = subprocess.run(["bash", "-c", f'{APPLE_PYTHON} -B {ENTRY} wait --pid $$ --path "$HOME" --task-class x; echo go'],
                              capture_output=True, text=True, timeout=20)
        self.assertEqual((done.stdout, done.stderr), ("go\n", ""))


class RoomTests(unittest.TestCase):
    JOB = Workload(1, G, 2 * G, 0, 2000)

    def test_processors_are_shared_twice_over_and_memory_never(self):
        with patch.object(gate, "live") as live:
            live.return_value = {"decision": "ready"}
            self.assertTrue(gate.fits(self.JOB, "/", Claims(3, 3, 1, 1, 0, 6000), 4))
            self.assertFalse(gate.fits(self.JOB, "/", Claims(3, 3, 1, 1, 0, 6100), 4))
            for word in ("reduce", "defer", "unknown"):
                live.return_value = {"decision": word, "reasons": ["memory-pressure"], "pressure_level": None}
                self.assertFalse(gate.fits(self.JOB, "/", Claims(1, 1, 1, 1, 0, 2000), 4))
                self.assertTrue(gate.fits(self.JOB, "/", Claims(1, 1, 1, 1, 0, 99), 4))  # nobody works, so nothing gets free

    def test_a_mac_that_always_says_memory_is_short_still_shares_a_little(self):
        def fits(claimed, level=2, *reasons):
            with patch.object(gate, "live", return_value={"decision": "defer", "reasons": [*reasons], "pressure_level": level}):
                return gate.fits(self.JOB, "/", Claims(1, 1, 1, claimed * G, 0, 2000), 4)

        self.assertTrue(fits(2, 2, "ram-floor", "memory-pressure", "active-claims"))
        self.assertFalse(fits(3, 2, "memory-pressure"))  # 3 and this job's 2 are more than 4
        self.assertFalse(fits(2, 4, "memory-pressure"))  # macOS is about to end programs
        self.assertFalse(fits(2, 2, "memory-pressure", "disk-budget"))
        self.assertFalse(fits(2, 2, "ram-unknown"))

    def test_a_limit_of_the_commands_own_is_nothing_to_wait_for(self):
        def mem(own, shared, host):
            return dict(mem_total_bytes=4 * G, mem_avail_bytes=own * G, shared_mem_total_bytes=10 * G,
                        shared_mem_avail_bytes=shared * G, host_mem_total_bytes=20 * G, host_mem_avail_bytes=host * G)

        def ready(memory, own, ram=0):
            memory["avail_pct"] = 100 * memory["mem_avail_bytes"] / memory["mem_total_bytes"]
            with patch.object(capacity, "collect_memory", return_value=memory):
                report = capacity.live(replace(self.JOB, millicores=0), str(ROOT), Claims(1, 1, 1, ram, 0, 0), None, own)
            return "ram" not in "".join(report["reasons"]) and "memory-low" not in report["reasons"]

        self.assertEqual([ready(mem(own_, 9, 19), own) for own_ in (0, 1) for own in (True, False)], [False, True] * 2)
        self.assertEqual([ready(mem(4, 2, 19), own) for own in (True, False)], [False, False])
        self.assertEqual([ready(mem(4, 9, 3), own) for own in (True, False)], [False, False])
        # What others claim is taken from the memory they share, not from this command's own.
        self.assertEqual([ready(mem(3, 9, 19), True, ram * G) for ram in (5, 7)], [True, False])


class CacheTests(unittest.TestCase):
    def test_file_cache_nobody_uses_is_spare_and_the_outermost_limit_is_shared(self):
        import tempfile
        with tempfile.TemporaryDirectory() as home:
            home = Path(home)
            job = home / "sys/fs/cgroup/all/job"
            job.mkdir(parents=True)
            (home / "proc/self").mkdir(parents=True)
            (home / "proc/self/cgroup").write_text("0::/all/job\n")
            (home / "proc/meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 900 kB\n")
            for group, most, now, cache in ((job, 300, 250, 100), (job.parent, 600, 590, 400)):
                (group / "memory.max").write_text(f"{most << 10}\n")
                (group / "memory.current").write_text(f"{now << 10}\n")
                (group / "memory.stat").write_text(f"active_file 7\ninactive_file {cache << 10}\nzswap 9\n")
            mem = pressure._probe_linux_memory(home / "proc", home / "sys")
            found = [mem[scope + "_bytes"] >> 10 for scope in ("mem_total", "mem_avail", "shared_mem_total", "shared_mem_avail",
                                                                "host_mem_total", "host_mem_avail")]
            self.assertEqual(found, [300, 150, 600, 410, 1000, 900])
            (job / "memory.stat").unlink()  # an old kernel: nothing is known to be spare
            self.assertEqual(pressure._probe_linux_memory(home / "proc", home / "sys")["mem_avail_bytes"], 50 << 10)


if __name__ == "__main__":
    unittest.main()
