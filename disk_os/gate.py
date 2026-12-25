"""As many heavy jobs at once as fit in this machine's memory.

A shell calls this in front of a test run, a build or a type check, and then goes on by itself:

  siso-disk wait --pid $$ --task-class unit-tests

It returns as soon as the job fits beside the others, and after 45 seconds in any case. A watcher stays behind and
holds the claim until process $$ ends. It also remembers what the job took, and that is what the job claims next time.
Nothing is ever refused: the job runs in the shell that called, whatever happens here."""
from __future__ import annotations

import argparse
import contextlib
from dataclasses import replace
import fcntl
import hashlib
import os
import select
import shutil
import signal
import sys
import time

from disk_os import telemetry
from disk_os.capacity import Workload, gib_bytes, live, thousandths
from disk_os.claims import Claims, folder, pool
from disk_os.policy import Policy

SHORT = 5.0  # A job that is usually over in fewer seconds waits for nobody.
LONGEST = 43.0  # Seconds, and 45 with GRACE. Most shells of coding agents are cut off after two minutes, waiting included.
GRACE = 2.0  # After this many more seconds a call that hangs is given up, and the job starts.
HANGS = 60.0  # A watcher that gets no answer for so long ends, and its claim with it.
SHARE = 2  # Jobs may together claim this many times the processors there are. At 1 they waited longer than they gained.
ROOM = 4  # GiB that jobs may claim together on a Mac that says memory is short. One with a virtual machine says so most of
# the day, and one job at a time made that day half as long again as no gate at all.
FULL = 5 * 1024**3  # Below this much free space each heavy job is told so, or below the policy's alarm where that is higher.
SHORT_OF_MEMORY = {"ram-budget", "ram-floor", "memory-low", "memory-pressure", "active-claims"}


class Late(BaseException):
    """Out of time. Not an Exception, so nothing on the way takes it for a fault of its own."""


def late(*_):
    raise Late("no answer in time")


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except PermissionError:
        pass
    except (OSError, OverflowError):
        return False
    return True


def ending(pid: int):
    """A function that waits some seconds and says whether the process has ended, collected by its parent or not."""
    try:
        if hasattr(os, "pidfd_open"):
            fd = os.pidfd_open(pid)
            return lambda seconds: bool(select.select([fd], [], [], seconds)[0])
        queue = select.kqueue()
        queue.control([select.kevent(pid, select.KQ_FILTER_PROC, select.KQ_EV_ADD, select.KQ_NOTE_EXIT)], 0)
        return lambda seconds: bool(queue.control([], 1, seconds))
    except ProcessLookupError:
        return lambda seconds: True  # It was quicker than its watcher. That it is a short job is still worth knowing.


def fits(job: Workload, path: str, others: Claims, cores: float) -> bool:
    if others.millicores < 100:
        return True  # No other job is working, so there is nothing to wait for.
    if others.millicores + job.millicores > SHARE * 1000 * cores:
        return False
    room = live(replace(job, millicores=0), path, others, None, own=False)
    return room["decision"] == "ready" or (
        room["pressure_level"] in (1, 2)  # Only macOS has levels, and 4 is the one at which it ends programs.
        and SHORT_OF_MEMORY.issuperset(room["reasons"]) and others.ram + job.ram_bytes <= gib_bytes(ROOM))


def first(turn: int) -> bool:
    try:
        fcntl.flock(turn, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def say_when_full(path: str, elsewhere: str, alarm_gib: float = 0.0) -> None:
    """The job starts all the same. An agent reads this line and can take the next one elsewhere."""
    free = shutil.disk_usage(path).free
    if free < max(FULL, alarm_gib * 1024**3):
        print(f"siso-disk: only {free / 1024**3:.1f} GiB free on this machine. Run the next build or test on another one"
              f"{': ' + elsewhere if elsewhere else ''}. Delete what this job leaves behind", file=sys.stderr)


def wait(job: Workload, path: str, ended, longest: float, cores: float) -> int | None:
    """Return a claim, or None when the process that asked is gone."""
    began, told = time.monotonic(), False
    turn = folder("line-v1", create=True)
    try:
        while not ended(0):  # Its number may already belong to another process.
            waited = time.monotonic() - began
            # One waiter at a time looks for room, and keeps looking until it has some.
            if waited >= longest or first(turn):
                with contextlib.suppress(BlockingIOError), pool(write=True) as state:  # Blocked: somebody else decides.
                    if waited >= longest or fits(job, path, state.total, cores):
                        return state.claim(1, job.disk_bytes, job.ram_bytes, job.floor_bytes, job.millicores)
            if not told:
                told = True
                print("siso-disk: other heavy jobs are using this machine, starting when there is room", file=sys.stderr)
            time.sleep(.5)
    finally:
        os.close(turn)
    return None


def keep(fd: int, pid: int, job: Workload, path: str, key: tuple, usual: float | None, state_db: str | None) -> None:
    """Hold the claim until the process ends. Nothing of the shell that called stays open here."""
    os.setsid()
    os.chdir("/")
    null = os.open(os.devnull, os.O_RDWR)
    for stream in range(3):
        os.dup2(null, stream)
    os.closerange(3, fd)
    os.closerange(fd + 1, 4096)
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, HANGS)
    ended = ending(pid)
    watch = telemetry.Watch(fd, path, job, usual or 60, pid)
    while not ended(1):
        watch.look(pid)
        signal.setitimer(signal.ITIMER_REAL, HANGS)
    os.close(fd)
    watch.record(key, 0, state_db)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="siso-disk wait", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pid", type=int, required=True, help="The process that does the work, $$ in a shell")
    parser.add_argument("--task-class", required=True,
                        help="Names the job, so that it claims what it took before. With -, standard input names it, "
                             "and only a hash of that is kept")
    parser.add_argument("--cores", type=float, default=2, help="Processors, until this job has been measured (default 2)")
    parser.add_argument("--ram-gib", type=float, default=1, help="Memory, until this job has been measured (default 1)")
    parser.add_argument("--disk-gib", type=float, default=.5, help="Free space the job may take (default 0.5)")
    parser.add_argument("--floor", type=float, default=2, help="Free space to leave alone, in GiB (default 2)")
    parser.add_argument("--path", default=".", help="Where the job writes (default: here)")
    parser.add_argument("--policy", help=argparse.SUPPRESS)
    parser.add_argument("--state-db", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    outer = os.environ.get("SISO_DISK_JOB", "")
    if outer.isdigit() and alive(int(outer)):
        return 0  # Part of a job that has its place. It would wait for itself.
    try:
        # An input nobody closes, or a folder that macOS holds back while it asks somebody for permission.
        signal.signal(signal.SIGALRM, late)
        signal.setitimer(signal.ITIMER_REAL, LONGEST + GRACE)
        ended = ending(args.pid)
        name = args.task_class
        if name == "-":
            name = hashlib.sha256(sys.stdin.buffer.read(65536)).hexdigest()[:16]
        path = os.path.realpath(args.path)
        policy = Policy.load(args.policy)
        say_when_full(path, policy.elsewhere, float(policy.alarm.get("below_gib", 0)))
        key = telemetry.workload_key(policy.tenant, "wait", path, name)
        cores, ram, usual = telemetry.recent(key, args.state_db)
        job = Workload(1, gib_bytes(args.disk_gib), gib_bytes(ram / 1024 if ram else args.ram_gib), gib_bytes(args.floor),
                       thousandths(cores or args.cores))
        fd = wait(job, path, ended, 0 if usual is not None and usual < SHORT else LONGEST,
                  policy.job_cores or os.cpu_count() or 1)
        signal.setitimer(signal.ITIMER_REAL, 0)
        if fd is None or os.fork():
            return 0
    except (Exception, Late) as exc:  # The shell goes on without a claim. Say why, and never stop a job over it.
        print(f"siso-disk: starting without a claim ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 0
    try:
        keep(fd, args.pid, job, path, key, usual, args.state_db)
    finally:
        os._exit(0)
