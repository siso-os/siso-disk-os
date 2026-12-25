"""Who uses the processors and the memory, job by job, and one job kept from taking the whole machine (INV-42).

The guard takes a reading on every run: how much processor time each process has used since the last one, added up by the job
it belongs to. Numbers and job names only. A process that ended counts through its parent, which both systems keep a sum for. What
nobody was left to account for is `unseen`."""
from __future__ import annotations

import ctypes
import fnmatch
import json
import os
import platform
import re
import subprocess
import time
from collections import Counter
from typing import Any

from disk_os.policy import Policy
from disk_os.pressure import _cpu_ticks
from disk_os.tracker import open_or_bump_issue

KEEP_S = 14 * 86400
BURST_KEEP_ROWS = 1440  # 24h at 60s
BURST_MIN_WINDOW_S = 10.0
FULL = 0.9  # of the processors in use: the others wait for them
MOST = 3.0  # processors a scheduled job may take while the machine is full
_LOWER_NICE = 15
_INSTANCE_SUFFIX = re.compile(
    r"(?:\.\d+(?:\.\w+)?|\.(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{8,}))$"
)
_NOISY_CGROUP_UNITS = re.compile(r"^(?:user|session|init|system|app|background|machine|user-\d+|user@\d+|session-[\w.-]+)$")
_UNIT_NAME = re.compile(r"^[A-Za-z0-9@._:-]+$")
_SYSTEM_BASICS = frozenset({
    "kernel_task", "launchd", "systemd", "init", "kthreadd",
    "WindowServer", "loginwindow", "kernel",
})


def _seconds(text: str) -> float:
    """`ps` writes 1-02:03:04, 02:03:04 or 3:04.56."""
    days, _, rest = text.rpartition("-")
    total = 0.0
    for part in rest.split(":"):
        total = total * 60 + float(part)
    return total + int(days or 0) * 86400


def _output(*argv: str) -> str:
    try:
        return subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _mac_accounts(pids: list[int]) -> dict[int, tuple[float, int]]:
    """For each of our own processes: processor seconds of itself and of its ended children, and bytes in memory with the
    compressed ones. `ps` knows neither. Note: on macOS `proc_pid_rusage` fails with EPERM on root-owned daemons
    (`WindowServer`, `mds`, `fseventsd`, `launchd`, `sshd`), contributing to `unseen` alongside short-lived exited children."""
    lib, base = ctypes.CDLL("/usr/lib/libproc.dylib"), (ctypes.c_uint32 * 2)()
    ctypes.CDLL("/usr/lib/libSystem.B.dylib").mach_timebase_info(base)
    found = {}
    for pid in pids:
        row = (ctypes.c_uint64 * 20)()  # rusage_info_v2: 16 bytes of name, then user, system, ..., footprint, ..., children's user, system
        if lib.proc_pid_rusage(pid, 2, row) == 0:
            found[pid] = (row[2] + row[3] + row[12] + row[13]) * base[0] / base[1] / 1e9, row[9]
    return found


def _linux_seconds(pid: int) -> float | None:
    """The same sum on Linux, from the kernel's own line about a process."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as fh:
            return sum(map(int, fh.read().rpartition(")")[2].split()[11:15])) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError):
        return None


def processes() -> dict[int, tuple[int, float, int, str]]:
    """Each process: its parent, processor seconds of itself and its ended children, bytes in memory and program name."""
    found = {}
    for line in _output("ps", "-Ao", "pid=,ppid=,time=,rss=,comm=").splitlines():
        parts = line.split(None, 4)
        if len(parts) == 5:
            try:
                found[int(parts[0])] = int(parts[1]), _seconds(parts[2]), int(parts[3]) * 1024, os.path.basename(parts[4])
            except ValueError:
                continue
    if platform.system() == "Darwin":
        for pid, (seconds, size) in _mac_accounts(list(found)).items():
            found[pid] = found[pid][0], seconds, size, found[pid][3]
    else:
        for pid, row in list(found.items()):
            if (seconds := _linux_seconds(pid)) is not None:
                found[pid] = row[0], seconds, *row[2:]
    return found


def spent(before: dict[int, tuple[int, float]], found: dict[int, tuple[int, float, int, str]]) -> dict[int, float]:
    """Processor seconds of each process since the last reading. What an ended child had used by then has moved into the sum of
    its parent, so it is taken off there: it was counted last time."""
    counted: Counter = Counter()
    for pid, (parent, seconds) in before.items():
        at, line = pid, set()
        while at not in found and at in before and at not in line:
            line.add(at)
            at = before[at][0]
        counted[at] += seconds
    # A number can belong to a new process by now, and an ended child can have been nobody's: never less than nothing.
    return {pid: row[1] - counted[pid] if row[1] >= counted[pid] else (row[1] if row[1] < before.get(pid, (0, 0.0))[1] else 0.0)
            for pid, row in found.items()}


def _family(label: str) -> str:
    """Jobs started one by one end in a number, hex id, or UUID suffix. Together they are one job."""
    return _INSTANCE_SUFFIX.sub("", label)


def _linux_job(cgroup_text: str, program: str) -> str:
    """Extract a meaningful systemd unit from /proc/<pid>/cgroup, falling back to program for root/slice/session noise."""
    rows = [line.strip() for line in cgroup_text.splitlines() if line.strip()]
    unified = next((line[3:] for line in rows if line.startswith("0::")), None)
    path = unified if unified is not None else (rows[-1].rpartition(":")[2] if rows else "")
    unit = path.rstrip("/").rpartition("/")[2]
    if not unit:
        return program
    name = re.sub(r"\.(service|scope|slice)$", "", unit)
    if not name or _NOISY_CGROUP_UNITS.fullmatch(name):
        return program
    return _family(name)


def jobs(found: dict[int, tuple[int, float, int, str]]) -> dict[int, str]:
    """The job of each process: the launchd label or systemd unit that started it, else the program at the top of its line."""
    if platform.system() != "Darwin":
        named = {}
        for pid, (_, _, _, program) in found.items():
            try:
                with open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="replace") as fh:
                    named[pid] = _linux_job(fh.read(), program)
            except OSError:
                named[pid] = program
        return named
    labels = {int(row[0]): _family(row[2]) for line in _output("launchctl", "list").splitlines()
              if len(row := line.split("\t")) == 3 and row[0].isdigit()}
    named = {}
    for pid in found:
        line, at = [], pid
        while at in found and at not in labels and at not in named and at not in line and found[at][0] > 1:
            line.append(at)
            at = found[at][0]
        job = labels.get(at) or named.get(at) or (found[at][3] if at in found else "ended")
        named.update(dict.fromkeys([*line, at], job))
    return {pid: named[pid] for pid in found}


def _counters() -> tuple[int, float]:
    """How many processors there are, and how many seconds of them have been used since the start."""
    ticks = _cpu_ticks()
    return len(ticks), sum(sum(row) - row[0] for row in ticks) / os.sysconf("SC_CLK_TCK")


_DEFAULT_COUNTERS = _counters


def _read_counters() -> tuple[int, float, list[list[int]] | None]:
    if _counters is not _DEFAULT_COUNTERS:
        cores, used = _counters()
        return cores, used, None
    ticks = _cpu_ticks()
    clk = os.sysconf("SC_CLK_TCK")
    return len(ticks), sum(sum(row) - row[0] for row in ticks) / clk, [list(r) for r in ticks]


def _busy_from_ticks(
    before_ticks: list[list[int]] | None,
    after_ticks: list[list[int]] | None,
    wrap: int | None,
    max_busy_s: float | None = None,
) -> float | None:
    """Compute elapsed busy CPU seconds from raw per-core ticks (idle at index 0), handling Darwin uint32 wraparound."""
    if not before_ticks or not after_ticks or len(before_ticks) != len(after_ticks):
        return None
    clk = os.sysconf("SC_CLK_TCK")
    if clk <= 0:
        return None
    moved = 0
    for a_row, b_row in zip(before_ticks, after_ticks):
        if len(a_row) != len(b_row) or len(a_row) < 2:
            return None
        for a, b in zip(a_row[1:], b_row[1:]):
            if wrap:
                moved += (b - a) % wrap
            elif b < a:
                return None
            else:
                moved += b - a
    busy = moved / clk
    # Distinguish a real reboot (counter reset wrapping to ~2^32 ticks) from a genuine uint32 wraparound.
    if wrap and max_busy_s is not None and busy > max_busy_s:
        return None
    return busy


def _paths(folder: str) -> tuple[str, str]:
    return os.path.join(folder, "usage-last.json"), os.path.join(folder, "usage.jsonl")


def _burst_paths(folder: str) -> tuple[str, str]:
    return os.path.join(folder, "usage-burst-last.json"), os.path.join(folder, "usage-burst.jsonl")


def _read_jsonl(path: str, since: float = 0.0) -> list[dict[str, Any]]:
    rows = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                    if row["ts"] >= since:
                        rows.append(row)
                except (ValueError, KeyError, TypeError):
                    continue
    except OSError:
        pass
    return rows


def readings(folder: str, since: float = 0.0) -> list[dict[str, Any]]:
    return _read_jsonl(_paths(folder)[1], since)


def burst_readings(folder: str, since: float = 0.0) -> list[dict[str, Any]]:
    return _read_jsonl(_burst_paths(folder)[1], since)


def _write(path: str, text: str) -> None:
    temporary = f"{path}.{os.getpid()}"
    with open(temporary, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(temporary, path)


def _take_sample(
    folder: str,
    last_path: str,
    log_path: str,
    min_window_s: float,
    keep_s: float | None = None,
    max_rows: int | None = None,
) -> dict[str, Any] | None:
    now, (cores, used, ticks), found = time.time(), _read_counters(), processes()
    wrap = 2**32 if platform.system() == "Darwin" else None
    try:
        with open(last_path, encoding="utf-8") as fh:
            last = json.load(fh)
        window = now - last["ts"]
        busy_ticks = (
            _busy_from_ticks(last.get("ticks"), ticks, wrap, max_busy_s=cores * (window + 1.0))
            if ticks is not None and last.get("ticks") is not None and window > 0 and cores
            else None
        )
        if ticks is not None and last.get("ticks") is not None:
            busy = busy_ticks if busy_ticks is not None else -1.0
        else:
            busy = used - last["used"]
        before = {int(pid): (row[0], row[1]) for pid, row in last["processes"].items()}
    except (OSError, ValueError, KeyError, TypeError):
        window, busy, before = 0.0, 0.0, {}
    for target_dir in {folder, os.path.dirname(last_path), os.path.dirname(log_path)}:
        if target_dir:
            os.makedirs(target_dir, exist_ok=True)
    snapshot: dict[str, Any] = {"ts": now, "used": used, "processes": {pid: row[:2] for pid, row in found.items()}}
    if ticks is not None:
        snapshot["ticks"] = ticks
    _write(last_path, json.dumps(snapshot, separators=(",", ":")))
    if window <= 0 or window < min_window_s or busy < 0 or not cores:
        return None
    named, time_of, memory, programs = jobs(found), Counter(), Counter(), {}
    for pid, seconds in spent(before, found).items():
        time_of[named[pid]] += seconds
        memory[named[pid]] += found[pid][2]
        programs.setdefault(named[pid], Counter())[found[pid][3]] += seconds
    seen = sum(time_of.values())
    row = {"ts": int(now), "window_s": round(window), "cores": cores, "busy": round(min(busy / window, cores), 2),
           "unseen": round(max(0.0, busy - seen) / window, 2),
           "jobs": {job: [round(time_of[job] / window, 2), round(memory[job] / 1024**3, 2), programs[job].most_common(1)[0][0]]
                    for job in memory if time_of[job] / window >= 0.05 or memory[job] >= 256 * 1024**2}}
    kept = _read_jsonl(log_path, now - keep_s if keep_s is not None else 0.0)
    kept.append(row)
    if max_rows is not None and max_rows > 0:
        kept = kept[-max_rows:]
    _write(log_path, "".join(json.dumps(one, separators=(",", ":")) + "\n" for one in kept))
    return row


def take(folder: str, last_path: str | None = None, record_path: str | None = None) -> dict[str, Any] | None:
    """One reading: what each job used since the last one. None the first time, and after a restart of the machine."""
    default_last, default_log = _paths(folder)
    return _take_sample(folder, last_path or default_last, record_path or default_log, min_window_s=30.0, keep_s=KEEP_S)


def take_burst(folder: str, min_window_s: float = BURST_MIN_WINDOW_S) -> dict[str, Any] | None:
    """Short-window reading (e.g., 60s) written atomically to usage-burst.jsonl, capped at BURST_KEEP_ROWS rows."""
    last_path, log_path = _burst_paths(folder)
    return _take_sample(folder, last_path, log_path, min_window_s=min_window_s, max_rows=BURST_KEEP_ROWS)


def scheduled(job: str) -> bool:
    """Started by the clock, so nobody waits for it. A service or an agent is not."""
    if platform.system() == "Darwin":
        return bool(re.search(r"run interval = |com\.apple\.launchd\.calendarinterval", _output("launchctl", "print", f"gui/{os.getuid()}/{job}")))
    return ".timer" in _output("systemctl", "--user", "show", f"{job}.service", "-p", "TriggeredBy")


def lower_undo_hint(job: str) -> str:
    """Exact command to undo lower(job) on the current OS."""
    system = platform.system()
    if system == "Darwin":
        return "taskpolicy -B -p PID"
    if system == "Linux":
        return f"renice -n 0 -p PID; systemctl --user set-property --runtime {job}.service CPUWeight=100"
    return ""


def lower(job: str) -> int:
    """Lower CPU scheduling priority for every owned process of a job without stopping it.
    Darwin: `taskpolicy -b -p PID`. Linux: nice 15 (only raising nice) plus runtime CPUWeight=10 on .timer units."""
    system = platform.system()
    if system == "Darwin":
        found = processes()
        mine = [pid for pid, name in jobs(found).items() if name == job]
        return sum(subprocess.run(["/usr/sbin/taskpolicy", "-b", "-p", str(pid)], capture_output=True, timeout=10).returncode == 0 for pid in mine)
    if system != "Linux":
        return 0
    found = processes()
    mine = [pid for pid, name in jobs(found).items() if name == job]
    uid = os.getuid()
    moved = 0
    for pid in mine:
        try:
            if os.stat(f"/proc/{pid}").st_uid != uid:
                continue
            if os.getpriority(os.PRIO_PROCESS, pid) < _LOWER_NICE:
                os.setpriority(os.PRIO_PROCESS, pid, _LOWER_NICE)
                moved += 1
        except OSError:
            continue
    if job and not job.startswith("-") and _UNIT_NAME.fullmatch(job) and scheduled(job):
        try:
            subprocess.run(
                ["systemctl", "--user", "set-property", "--runtime", f"{job}.service", "CPUWeight=10"],
                capture_output=True, text=True, timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    return moved


def watch(policy: Policy, folder: str, apply: bool, issues_path: str | None = None) -> dict[str, Any]:
    """The guard's part. A scheduled job that takes more than its share of a full machine becomes an issue, and it moves out
    of the way when the policy names it. Services and agents are only written down."""
    row = take(folder)
    if row is None:
        return {"reading": None}
    most = policy.processors.get("most", MOST)
    out: dict[str, Any] = {"reading": {k: row[k] for k in ("window_s", "cores", "busy", "unseen")}, "too_much": {}}
    if row["busy"] < FULL * row["cores"]:
        return out
    for job, (used, _, program) in row["jobs"].items():
        if used < most or not scheduled(job):
            continue
        moved = lower(job) if apply and any(fnmatch.fnmatch(job, one) for one in policy.processors.get("lower", [])) else 0
        out["too_much"][job] = {"cores": used, "moved": moved}
        if apply:
            moved_note = ""
            if moved:
                where = "slow processors" if platform.system() == "Darwin" else f"lower priority (nice {_LOWER_NICE})"
                hint = lower_undo_hint(job)
                moved_note = f" {moved} processes moved to the {where}." + (f" Undo: {hint}." if hint else "")
            open_or_bump_issue(
                title=f"{job} took {used:.1f} of {row['cores']} processors while the machine was full", severity="WARN", category="processors",
                detail=f"For {row['window_s'] / 60:.0f} minutes, mostly in {program}." + moved_note,
                fingerprint=f"processors:{job}", opened_by="autopilot", local_path=issues_path,
                recommended_fix="Give it less to read or fewer threads. `siso-disk usage` shows its share over time.")
    return out


def _summarize_rows(rows: list[dict[str, Any]], hours: float) -> dict[str, Any]:
    length = sum(row["window_s"] for row in rows)
    if not length:
        return {"hours": hours, "readings": 0, "jobs": []}
    by_job: dict[str, dict[str, Any]] = {}
    for row in rows:
        for job, (used, size, program) in row["jobs"].items():
            one = by_job.setdefault(job, {"job": job, "cores": 0.0, "most": 0.0, "memory_gib": 0.0, "program": program})
            one["cores"] += used * row["window_s"] / length
            if used >= one["most"]:
                one.update(most=used, program=program)
            one["memory_gib"] = max(one["memory_gib"], size)
    return {"hours": round(length / 3600, 1), "readings": len(rows), "cores": rows[-1]["cores"],
            "busy": round(sum(r["busy"] * r["window_s"] for r in rows) / length, 2),
            "unseen": round(sum(r["unseen"] * r["window_s"] for r in rows) / length, 2),
            "full_pct": round(100 * sum(r["window_s"] for r in rows if r["busy"] >= FULL * r["cores"]) / length),
            "jobs": [dict(one, cores=round(one["cores"], 2)) for one in sorted(by_job.values(), key=lambda one: -one["cores"])]}


def summary(folder: str, hours: float) -> dict[str, Any]:
    """Each job's average and highest use over the last hours, weighted by how long each reading lasted."""
    return _summarize_rows(readings(folder, time.time() - hours * 3600), hours)


def burst_summary(folder: str, hours: float = 1.0) -> dict[str, Any]:
    """Same schema as summary(), read from usage-burst.jsonl, with source='burst'."""
    data = _summarize_rows(burst_readings(folder, time.time() - hours * 3600), hours)
    data["source"] = "burst"
    return data


def idle_ram_hogs(
    folder: str,
    min_gib: float = 0.5,
    max_cpu: float = 0.02,
    min_hours: float = 0.5,
    min_readings: int = 2,
) -> list[dict[str, Any]]:
    """Read-only findings for jobs holding >= min_gib RAM while nearly idle across the recorded window.

    Reads usage.jsonl, falling back/merging usage-burst.jsonl when usage.jsonl has fewer than min_readings entries.
    Never kills or modifies any process."""
    rows = readings(folder)
    if len(rows) < min_readings:
        seen = {(r.get("ts"), r.get("window_s", 0)) for r in rows}
        extra = [r for r in burst_readings(folder) if (r.get("ts"), r.get("window_s", 0)) not in seen]
        rows = sorted([*rows, *extra], key=lambda r: r.get("ts", 0))
    rows = [r for r in rows if (r.get("window_s") or 0) > 0 and isinstance(r.get("jobs"), dict)]
    if len(rows) < min_readings:
        return []
    first_seen: dict[str, int] = {}
    for idx, row in enumerate(rows):
        for job in row["jobs"]:
            first_seen.setdefault(job, idx)
    findings: list[dict[str, Any]] = []
    min_window_s = min_hours * 3600
    for job, start_idx in first_seen.items():
        if job in _SYSTEM_BASICS:
            continue
        span_rows = rows[start_idx:]
        if len(span_rows) < min_readings:
            continue
        # Any missing reading after first appearance means it exited or dropped below the usage floor.
        if any(job not in row["jobs"] for row in span_rows):
            continue
        samples = []
        valid = True
        for row in span_rows:
            entry = row["jobs"][job]
            if not isinstance(entry, list) or len(entry) < 3:
                valid = False
                break
            samples.append((row["window_s"], float(entry[0]), float(entry[1]), str(entry[2])))
        if not valid:
            continue
        total_s = sum(w for w, _, _, _ in samples)
        if total_s < min_window_s:
            continue
        min_mem_gib = min(mem for _, _, mem, _ in samples)
        if min_mem_gib < min_gib:
            continue
        avg_cpu = sum(cpu * w for w, cpu, _, _ in samples) / total_s
        peak_cpu = max(cpu for _, cpu, _, _ in samples)
        if not (peak_cpu <= max_cpu or (avg_cpu <= max_cpu and peak_cpu <= max_cpu * 2)):
            continue
        program = samples[-1][3]
        findings.append({
            "fingerprint": f"ram:idle-daemon:{job}",
            "severity": "WARN",
            "category": "memory",
            "title": f"Idle daemon holding {min_mem_gib:.2f} GiB RAM: {job}",
            "detail": (
                f"{job} ({program}) held at least {min_mem_gib:.2f} GiB across "
                f"{total_s / 3600:.2f} h ({len(samples)} readings) with "
                f"avg {avg_cpu:.3f} cores (max {peak_cpu:.3f})."
            ),
            "recommended_fix": (
                f"Inspect {job} ({program}) and stop or disable it if idle "
                "(read-only finding; never auto-stopped)."
            ),
            "estimated_reclaim_bytes": int(round(min_mem_gib * 1024**3)),
        })
    findings.sort(key=lambda f: (-f["estimated_reclaim_bytes"], f["fingerprint"]))
    return findings


def lines(data: dict[str, Any]) -> list[str]:
    if not data["readings"]:
        return ["No readings yet. The guard takes one on every run, and a second one is needed to compare."]
    head = (f"USAGE of {data['hours']:g} h in {data['readings']} readings: {data['busy']:.1f} of {data['cores']} processors in use on average, "
            f"full {data['full_pct']}% of the time.")
    rows = [f"  {one['cores']:5.2f} cores  most {one['most']:5.2f}  {one['memory_gib']:5.1f} GiB  {one['job']}"
            + ("" if one["program"] == one["job"] else f" ({one['program']})") for one in data["jobs"]]
    return [head, *rows, f"  {data['unseen']:5.2f} cores went to processes that ended with nobody left to account for them."]
