"""Local resource accounting. No command lines, file contents or cross-tenant queries."""
from __future__ import annotations

import contextlib
import ctypes
import hashlib
import math
import os
from pathlib import Path
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time

from disk_os.claims import settle, update
from disk_os.leases import default_lease_db
from disk_os.pressure import mac_library

MIB = 1 << 20
CAP = 256 * MIB
WEEK = 7 * 86400
READING = 10.0  # seconds over which a job's processors are measured
KEYS = "tenant,profile,repo,task_class,lockfile_hash"
MATCH = " AND ".join(f"{col}=?" for col in KEYS.split(","))
# Versions installed side by side share this database, and an older one inserts interactions by position. That table
# may not gain a column, so a new measurement of a run gets its own table.
SCHEMA = f"""
CREATE TABLE IF NOT EXISTS interactions(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT UNIQUE, ts INTEGER, dev INTEGER,
 tenant TEXT, profile TEXT, repo TEXT, lane TEXT, actor TEXT, task_class TEXT, lockfile_hash TEXT,
 peak_disk_mib REAL, net_disk_mib REAL, peak_rss_mib REAL, peak_swap_mib REAL,
 cpu_ms INTEGER, duration_s REAL, left_dirty INTEGER, left_unpushed INTEGER,
 open_unlinked_fds INTEGER, outcome INTEGER, jobs INTEGER, disk_request REAL, ram_request REAL);
CREATE INDEX IF NOT EXISTS workload ON interactions({KEYS},seq);
CREATE TABLE IF NOT EXISTS disposition_events(
 id INTEGER PRIMARY KEY, ts INTEGER, dev INTEGER, action TEXT, logical_bytes INTEGER NOT NULL,
 estimated_exclusive_bytes INTEGER NOT NULL, observed_net_df_delta INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS learned_budgets(
 tenant TEXT, profile TEXT, repo TEXT, task_class TEXT, lockfile_hash TEXT,
 seq INTEGER, samples INTEGER, disk_mib REAL, ram_mib REAL, disk_ewma REAL, ram_ewma REAL,
 disk_p95 REAL, ram_p95 REAL, last_lower INTEGER, PRIMARY KEY({KEYS}));
CREATE TABLE IF NOT EXISTS run_cores(run_id TEXT PRIMARY KEY, cores REAL);
CREATE TABLE IF NOT EXISTS bloat_signatures(
 signature TEXT PRIMARY KEY, first_seen INTEGER, last_seen INTEGER, occurrences INTEGER, evidence TEXT);
CREATE TABLE IF NOT EXISTS growth_samples(dev INTEGER PRIMARY KEY, ts INTEGER, free INTEGER, counters TEXT);
"""


def database(tenant: str, state_db: str | None = None) -> Path:
    if not isinstance(tenant, str) or not tenant.strip():
        raise ValueError("missing telemetry tenant")
    key = hashlib.sha256((socket.gethostname() + "\0" + tenant).encode()).hexdigest()
    return Path(state_db or default_lease_db()).parent / key / "resource.sqlite"


def _downsample(db: sqlite3.Connection) -> None:
    # Keep recent samples intact, thin older observations. Never evict learned safety budgets.
    size = db.execute("PRAGMA page_size").fetchone()[0]
    pages = db.execute("PRAGMA page_count").fetchone()[0]
    free_pages = db.execute("PRAGMA freelist_count").fetchone()[0]
    if (pages - free_pages) * size < CAP * 0.90:
        return
    for table in ("interactions", "run_cores", "disposition_events", "bloat_signatures"):
        db.execute(f"""DELETE FROM {table} WHERE rowid IN
                    (SELECT rowid FROM {table} ORDER BY rowid LIMIT (SELECT count(*)*2/3 FROM {table}))
                    AND rowid%2=0""")
    db.commit()
    db.execute("PRAGMA wal_checkpoint(PASSIVE)")
    db.execute("PRAGMA incremental_vacuum(4096)").fetchall()


@contextlib.contextmanager
def connect(tenant: str, state_db: str | None = None):
    path = database(tenant, state_db)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("unsafe telemetry directory")
    if path.is_symlink() or (path.exists() and path.stat().st_nlink != 1):
        raise ValueError("unsafe telemetry file")
    with contextlib.closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA auto_vacuum=INCREMENTAL")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA journal_size_limit=67108864")
        page = db.execute("PRAGMA page_size").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={CAP // page}")
        db.executescript(SCHEMA)
        _downsample(db)
        with db:
            yield db


def disposition(tenant: str, action: str, path: str, logical: int, exclusive: int, delta: int,
                state_db: str | None = None) -> dict:
    if any(type(v) is not int for v in (logical, exclusive, delta)) or min(logical, exclusive) < 0:
        raise ValueError("disposition requires three independent byte counts")
    with connect(tenant, state_db) as db:
        db.execute("INSERT INTO disposition_events VALUES(NULL,?,?,?,?,?,?)",
                   (int(time.time()), os.stat(path).st_dev, action, logical, exclusive, delta))
    return dict(logical_bytes=logical, estimated_exclusive_bytes=exclusive, observed_net_df_delta=delta)


def _git(path: str, *args: str) -> str | None:
    try:
        r = subprocess.run(["git", "-C", path, "--no-optional-locks", *args], capture_output=True,
                           env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
                           timeout=2)
        return os.fsdecode(r.stdout).strip() if not r.returncode else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _resolve_git_paths_pure(path: str) -> tuple[Path, Path] | None:
    """Resolve (toplevel, common_dir) by walking up to `.git` using pure file reads (no git subprocess).

    Returns None only when GIT_DIR/GIT_WORK_TREE overrides are set or a `.git` file is unreadable/malformed.
    """
    if os.environ.get("GIT_DIR") or os.environ.get("GIT_WORK_TREE"):
        return None
    try:
        resolved = Path(path).resolve()
    except OSError:
        return None
    start = resolved.parent if resolved.is_file() else resolved
    for cur in (start, *start.parents):
        dot_git = cur / ".git"
        try:
            st = dot_git.lstat()
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            if resolved == dot_git or dot_git in resolved.parents:
                return (resolved, resolved)
            if not ((dot_git / "HEAD").is_file() or (dot_git / "objects").is_dir()):
                continue
            common = dot_git
            commondir_f = dot_git / "commondir"
            if commondir_f.is_file():
                try:
                    cd_raw = commondir_f.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
                    if cd_raw:
                        common = (Path(cd_raw) if os.path.isabs(cd_raw) else (dot_git / cd_raw)).resolve()
                except (OSError, IndexError):
                    return None
            return (cur, common.resolve())
        if stat.S_ISREG(st.st_mode):
            try:
                first = dot_git.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
            except (OSError, IndexError):
                return None
            if not first.startswith("gitdir:"):
                return None
            raw_gd = first.split(":", 1)[1].strip()
            if not raw_gd:
                return None
            try:
                gd = (Path(raw_gd) if os.path.isabs(raw_gd) else (cur / raw_gd)).resolve()
            except OSError:
                return None
            common = gd
            commondir_f = gd / "commondir"
            if commondir_f.is_file():
                try:
                    cd_raw = commondir_f.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
                    if cd_raw:
                        common = (Path(cd_raw) if os.path.isabs(cd_raw) else (gd / cd_raw)).resolve()
                except (OSError, IndexError):
                    return None
            return (cur, common)
    return (resolved, resolved)


def workload_key(tenant: str, profile: str, path: str, task: str) -> tuple:
    pure = _resolve_git_paths_pure(path)
    if pure is not None:
        root, common_path = pure
        repo = str(common_path)
    else:
        found = _git(path, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir")
        root_str, _, common = (found or path).partition("\n")
        root = Path(root_str).resolve()
        repo = str(Path(common).resolve() if common else root)
    digest = hashlib.sha256()
    for name in ("pnpm-lock.yaml", "yarn.lock", "package-lock.json", "bun.lock", "Cargo.lock",
                 "go.sum", "uv.lock", "poetry.lock", "requirements.txt"):
        lock = root / name
        if lock.is_file() and not lock.is_symlink():
            digest.update(name.encode())
            digest.update(hashlib.sha256(lock.read_bytes()).digest())
    return tenant, profile, repo, task, digest.hexdigest()


def learned(key: tuple, state_db: str | None = None) -> tuple[float, float] | None:
    path = database(key[0], state_db)
    if not path.exists():
        return None
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(f"SELECT disk_mib,ram_mib FROM learned_budgets WHERE {MATCH}", key).fetchone()


def _recent(db: sqlite3.Connection, key: tuple) -> tuple:
    # A run measured by an older version has only its average, and its database may not have the table yet.
    known = db.execute("SELECT 1 FROM sqlite_master WHERE name='run_cores'").fetchone()
    level = "(SELECT cores FROM run_cores r WHERE r.run_id=interactions.run_id)" if known else "NULL"
    cores, *rest = db.execute(f"""SELECT max(cores), max(ram), max(duration_s) FROM (
                                  SELECT COALESCE({level}, cpu_ms/1000.0/duration_s)/jobs AS cores,
                                         peak_rss_mib/jobs AS ram, duration_s
                                  FROM interactions WHERE {MATCH} AND duration_s>0
                                  ORDER BY outcome != 0, seq DESC LIMIT 5)""", key).fetchone()
    return None if cores is None else max(0.1, cores), *rest


def recent(key: tuple, state_db: str | None = None) -> tuple[float | None, float | None, float | None]:
    """Processors, MiB and seconds of one job: the most its last five runs took, those that passed first."""
    path = database(key[0], state_db)
    if not path.exists():
        return None, None, None
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return _recent(db, key)


def _p95(values: list[float]) -> float:
    return sorted(values)[math.ceil(0.95 * len(values)) - 1]


def _budget(values: list[float], new: list[float], old: float, ewma: float | None,
            floor: float, lower: bool) -> tuple[float, float, float]:
    for obs in new:
        ewma = obs if ewma is None else 0.2 * obs + 0.8 * ewma
    window = values[-512:]
    p95 = _p95(window)
    # A fresh outlier must raise even when hidden by the rolling percentile.
    return max(floor, old * (0.95 if lower else 1), ewma, p95, max(new)), ewma, p95


def learn(tenant: str, apply: bool = False, *, state_db: str | None = None, now: int | None = None,
          disk_floor: float = 1, ram_floor: float = 1) -> dict:
    now = int(time.time()) if now is None else now
    proposals, cores = [], []
    with connect(tenant, state_db) as db:
        db.execute("BEGIN IMMEDIATE")
        for key_row in db.execute(f"SELECT DISTINCT {KEYS} FROM interactions WHERE tenant=?", (tenant,)):
            key = tuple(key_row)
            if (top := _recent(db, key)[0]) is not None:
                cores.append({**dict(zip(KEYS.split(","), key)), "cores": top})
            prev = db.execute(f"SELECT * FROM learned_budgets WHERE {MATCH}", key).fetchone()
            seq = prev["seq"] if prev else 0
            rows = db.execute(f"""SELECT * FROM interactions WHERE {MATCH}
                               AND peak_disk_mib IS NOT NULL AND peak_rss_mib IS NOT NULL
                               AND (seq>? OR seq IN (SELECT seq FROM interactions WHERE {MATCH}
                                   ORDER BY seq DESC LIMIT 512))
                               ORDER BY seq""", (*key, seq, *key)).fetchall()
            fresh = [r for r in rows if r["seq"] > seq]
            if not fresh:
                continue
            count = len(fresh) + (prev["samples"] if prev else 0)
            last = prev["last_lower"] if prev else rows[0]["ts"]
            lower = count >= 30 and now - last >= WEEK and all(r["outcome"] == 0 for r in fresh)
            result = dict(zip(KEYS.split(","), key))
            lowered = False
            for kind, col, floor in (("disk", "peak_disk_mib", disk_floor), ("ram", "peak_rss_mib", ram_floor)):
                old = prev[kind + "_mib"] if prev else rows[0][kind + "_request"]
                ewma = prev[kind + "_ewma"] if prev else None
                values = [r[col] / r["jobs"] for r in rows]
                budget, ewma, p95 = _budget(values, values[-len(fresh):], old, ewma, floor, lower)
                lowered |= budget < old
                result.update({kind + "_mib": budget, kind + "_ewma": ewma, kind + "_p95": p95})
            result.update(seq=fresh[-1]["seq"], samples=count, last_lower=now if lowered else last)
            if apply:
                db.execute(f"INSERT OR REPLACE INTO learned_budgets ({','.join(result)}) "
                           f"VALUES ({','.join('?' for _ in result)})", tuple(result.values()))
            proposals.append(result)
    return {"applied": apply, "budgets": proposals, "cores": cores}


def _tree(pid: int, proc: Path = Path("/proc")) -> tuple[float, int]:
    """Processor seconds used so far, and bytes of memory held now, by a process and its live descendants.

    The seconds include children they have waited for. The bytes leave out file cache."""
    if sys.platform == "darwin":
        lib, base, used = mac_library(), (ctypes.c_uint32 * 2)(), (ctypes.c_uint64 * 32)()
        lib.mach_timebase_info(base)
        # Flavor 1. Two words of UUID, user and system time, five other counters, the memory macOS charges the process
        # with, two more, then user and system time of children.
        if lib.proc_pid_rusage(pid, 1, used):
            return 0.0, 0
        seconds, held = (used[2] + used[3] + used[12] + used[13]) * base[0] / base[1] / 1e9, used[9]
        children = (ctypes.c_int * 4096)()
        lib.proc_listchildpids(pid, children, ctypes.sizeof(children))
        for child in filter(None, children):
            more = _tree(child)
            seconds, held = seconds + more[0], held + more[1]
        return seconds, held
    ticks, children = {}, {}
    for stat_file in proc.glob("[0-9]*/stat"):
        with contextlib.suppress(OSError, ValueError, IndexError):
            fields = stat_file.read_text().rpartition(")")[2].split()  # The name before it may hold anything.
            ticks[int(stat_file.parent.name)] = sum(map(int, fields[11:15]))
            children.setdefault(int(fields[1]), []).append(stat_file.parent.name)
    total, pages, queue = 0, 0, [str(pid)]
    while queue:
        name = queue.pop()
        total += ticks.get(int(name), 0)
        with contextlib.suppress(OSError, ValueError):
            _, resident, shared = map(int, (proc / name / "statm").read_text().split()[:3])
            pages += resident - shared
        queue += children.get(int(name), [])
    return total / os.sysconf("SC_CLK_TCK"), pages * os.sysconf("SC_PAGE_SIZE")


class _Levels:
    """Processors in use between readings of a run's total processor time."""

    def __init__(self, start: float) -> None:
        self.found: list[float] = []
        self.seen, self.at, self.fell = 0.0, start, False

    def read(self, total: float, now: float) -> None:
        if total < self.seen:
            # A child reaped while the tree is read is missing from that one total. Believing it would charge the
            # child's whole life to the next interval. Read again at once: a fall that stays is a child that left.
            if not self.fell:
                self.fell = True
                return
        else:
            self.found.append((total - self.seen) / (now - self.at))
        self.seen, self.at, self.fell = total, now, False

    def end(self, total: float, now: float) -> float | None:
        """The level the run stayed under for 95% of the time, or None for a run too short to have one."""
        if now - self.at >= 1:
            self.found.append(max(0.0, total - self.seen) / (now - self.at))
        return _p95(self.found) if self.found else None


def _free(path: str) -> int | None:
    try:
        fs = os.statvfs(path)
        return fs.f_bavail * fs.f_frsize
    except OSError:
        return None


class Watch:
    """What a job takes, and its claim kept to what may still come.

    Memory the job already holds shows in the machine's own readings. Once it has run as long as it usually does, it has
    shown what it takes, and claims no more than it uses. `pid` is a process that may have worked before it got this job."""

    def __init__(self, fd: int, path: str, job, usual: float = math.inf, pid: int = 0) -> None:
        self.fd, self.path, self.job, self.usual = fd, os.path.realpath(path), job, usual
        self.dev, self.before = os.stat(path).st_dev, _free(path)
        self.spent = _tree(pid)[0] if pid else 0.0
        self.start = time.monotonic()
        self.due = self.start + min(READING, 1)
        self.levels = _Levels(self.start)
        self.after, self.peak, self.held = self.before, 0, 0
        self.total: tuple[float, float] | None = None  # Processor seconds, and when they were read.

    def look(self, pid: int) -> None:
        """Free space every time. The processes after a second, and then less and less often, up to READING."""
        self.after = _free(self.path)
        if self.before is not None and self.after is not None:
            self.peak = max(self.peak, self.before - self.after)
        now = time.monotonic()
        if not pid or now < self.due:
            return
        self.due = now + min(READING, 1 + (now - self.start) / 2)
        with contextlib.suppress(OSError, ValueError):
            seconds, held = _tree(pid)
            self.total, self.held = (max(0.0, seconds - self.spent), now), max(self.held, held)
            if self.levels.fell or now - self.levels.at >= READING:
                self.levels.read(*self.total)
                self.due = now if self.levels.fell else self.due
            job = self.job
            ram, millicores = job.jobs * job.ram_bytes - held, job.jobs * job.millicores
            if now - self.start > self.usual and self.levels.found:
                ram, millicores = 0, round(self.levels.found[-1] * 1000)
            update(self.fd, job.jobs, job.jobs * job.disk_bytes, max(1, ram), job.floor_bytes, millicores)

    def record(self, key: tuple, outcome: int, state_db: str | None = None) -> None:
        duration = time.monotonic() - self.start
        cores = None
        if self.total:
            # An average hides a run's bursts, and its peak keeps a machine half empty for one of them.
            cores = max(self.total[0] / duration, self.levels.end(*self.total) or 0)
        run_id, job = os.urandom(16).hex(), self.job
        disk = None if None in (self.before, self.after) else self.before - self.after
        # Swap, what a run left dirty or unpushed, and files it deleted while open: nobody ever read those four.
        row = (run_id, int(time.time()), self.dev, key[0], key[1], key[2], self.path,
               os.environ.get("SISO_DISK_ACTOR", "local")[:64], key[3], key[4],
               None if disk is None else self.peak / MIB, None if disk is None else disk / MIB, self.held / MIB or None,
               None, round(self.total[0] * 1000) if self.total else None, duration, None, None, None,
               outcome, job.jobs, job.disk_bytes / MIB, job.ram_bytes / MIB)
        try:
            with connect(key[0], state_db) as db:
                db.execute(f"INSERT INTO interactions VALUES(NULL,{','.join('?' for _ in row)})", row)
                if cores is not None:
                    db.execute("INSERT INTO run_cores VALUES(?,?)", (run_id, cores))
        except (OSError, sqlite3.Error, ValueError):
            print("siso-disk: telemetry write failed", file=sys.stderr)


def supervise(argv: list[str], fd: int, path: str, job, key: tuple, state_db: str | None = None) -> int:
    """Retain the flock in both processes. wait4 has the short-lived peaks that no look caught."""
    watch = Watch(fd, path, job)
    # Like execvp, preserve every inheritable claim (including a parent run's).
    os.set_inheritable(fd, True)
    child = subprocess.Popen(argv, close_fds=False)
    def forward(signum, _frame):
        with contextlib.suppress(ProcessLookupError):
            os.kill(child.pid, signum)

    handlers = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            handlers[sig] = signal.signal(sig, forward)
        while True:
            done, status, usage = os.wait4(child.pid, os.WNOHANG)
            watch.look(0 if done else child.pid)
            if done:
                child.returncode = os.waitstatus_to_exitcode(status)
                break
            time.sleep(.1)
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    with contextlib.suppress(OSError):
        settle(fd)
    watch.total = usage.ru_utime + usage.ru_stime, time.monotonic()
    watch.held = max(watch.held, usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024))
    rc = child.returncode if child.returncode >= 0 else 128 - child.returncode
    watch.record(key, rc, state_db)
    return rc
