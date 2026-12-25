"""One workload decision for inspection, coordinated execution and local replay."""
from __future__ import annotations

from dataclasses import dataclass, replace
import math
import os
import sys
from typing import Any

from disk_os.claims import Claims, LIMIT, pool
from disk_os.fleet import pressure_state, previous_state
from disk_os.telemetry import supervise
from disk_os.pressure import collect_cpu, collect_memory, memory_pressure_reasons, shared_memory

GIB = 1024**3


def gib_bytes(value: float) -> int:
    if not math.isfinite(value) or not 0 <= value <= (2**63 - 1) // GIB:
        raise ValueError("expected finite, non-negative GiB within the host byte range")
    return math.ceil(value * GIB)


def thousandths(cores: float) -> int:
    if not math.isfinite(cores) or not 0.1 <= cores <= 65536:
        raise ValueError("--cores takes 0.1 or more processors per job")
    return round(cores * 1000)


@dataclass(frozen=True)
class Workload:
    jobs: int
    disk_bytes: int
    ram_bytes: int
    floor_bytes: int
    millicores: int = 0  # Zero means the caller did not say, and processors do not decide.

    def __post_init__(self) -> None:
        if type(self.jobs) is not int or not 1 <= self.jobs <= 65536:
            raise ValueError("jobs must be in 1..65536")
        if any(_bytes(v) is None for v in (self.disk_bytes, self.ram_bytes, self.floor_bytes)):
            raise ValueError("budgets must be non-negative integer bytes")
        if type(self.millicores) is not int or (self.millicores and not 100 <= self.millicores <= 65536000):
            raise ValueError("processors must be whole thousandths, 100 or more per job")
        if not (self.jobs == 1 and self.disk_bytes == self.ram_bytes == 0) and min(self.disk_bytes, self.ram_bytes) <= 0:
            raise ValueError("give positive --disk-gib and --ram-gib per job, or omit both to inspect headroom")


def _bytes(value: Any) -> int | None:
    return value if type(value) is int and 0 <= value < 2**63 else None


def _millicores(value: Any) -> int | None:
    return round(value * 1000) if type(value) in (int, float) and 0 <= value <= 65536 else None


def decide(job: Workload, free: int | None, mem: dict[str, Any], claims: Claims = Claims(),
           cpu: dict[str, Any] | None = None) -> dict[str, Any]:
    """Charge everything that running jobs claim."""
    total = _bytes(mem.get("mem_total_bytes"))
    avail = _bytes(mem.get("mem_avail_bytes"))
    free = _bytes(free)
    if not total or (avail is not None and avail > total):
        avail = None
    reserve = (total + 9) // 10 if total else None
    floor = max(job.floor_bytes, claims.floor)
    disk = free - floor - claims.disk if free is not None else None
    # Every limit keeps its own reserve. Jobs share the machine and the widest limit, so their claims count there. A
    # narrower one is this command's own.
    wide = [scope for scope in ("shared_mem", "host_mem") if mem.get(scope + "_total_bytes") is not None]
    rooms = []
    for scope in ("mem", *wide):
        most, spare = _bytes(mem.get(scope + "_total_bytes")), _bytes(mem.get(scope + "_avail_bytes"))
        rooms.append(spare - (most + 9) // 10 - (0 if wide and scope == "mem" else claims.ram)
                     if most and spare is not None and spare <= most else None)
    ram = None if None in rooms else min(rooms)
    reasons: list[str] = []
    fit = job.jobs
    for name, headroom, cost in (("disk", disk, job.disk_bytes), ("ram", ram, job.ram_bytes)):
        if headroom is None:
            reasons.append(name + "-unknown")
            fit = 0
        elif headroom < 0:
            reasons.append(name + "-floor")
            fit = 0
        elif cost and headroom // cost < job.jobs:
            reasons.append(name + "-budget")
            fit = min(fit, headroom // cost)
    cores = _millicores((cpu or {}).get("cores_total"))
    idle = _millicores((cpu or {}).get("cores_idle"))
    if not cores or idle is None or idle > cores:
        cores = idle = None
    unclaimed = cores - claims.millicores if cores else None
    if job.millicores and unclaimed is None:
        reasons.append("cpu-unknown")
        fit = 0
    elif job.millicores:
        if unclaimed < job.jobs * job.millicores:
            reasons.append("cpu-budget")
            fit = min(fit, max(0, unclaimed // job.millicores))
        # Claims cannot see work that nobody declared. One idle processor is enough to start any job.
        if idle < min(1000, job.jobs * job.millicores):
            reasons.append("cpu-busy")
            fit = min(fit, idle // job.millicores)
    if claims.batches >= LIMIT:
        reasons.append("claim-limit")
        fit = 0
    if claims.jobs and reasons:
        reasons.append("active-claims")
    pressure = memory_pressure_reasons(mem)
    if pressure:
        reasons.extend(pressure)
        fit = 0
    decision = "unknown" if disk is None or ram is None or (job.millicores and unclaimed is None) else (
        "ready" if fit == job.jobs else "reduce" if fit else "defer"
    )
    return {
        "state": pressure_state(free, floor),
        "decision": decision, "reasons": reasons, "jobs_requested": job.jobs, "jobs_fit": fit,
        "disk_per_job_bytes": job.disk_bytes, "ram_per_job_bytes": job.ram_bytes,
        "free_bytes": free, "floor_bytes": floor,
        "active_jobs": claims.jobs, "claimed_disk_bytes": claims.disk, "claimed_ram_bytes": claims.ram,
        "ram_total_bytes": total, "ram_avail_bytes": avail, "ram_reserve_bytes": reserve,
        "ram_budget_bytes": max(0, ram) if ram is not None else None,
        "disk_shortfall_bytes": max(0, job.jobs * job.disk_bytes - disk) if disk is not None else None,
        "ram_shortfall_bytes": max(0, job.jobs * job.ram_bytes - ram) if ram is not None else None,
        "cores_per_job": job.millicores / 1000, "claimed_cores": claims.millicores / 1000,
        "cores_total": cores / 1000 if cores else None, "cores_idle": idle / 1000 if cores else None,
        "cores_budget": max(0, unclaimed) / 1000 if cores else None,
        "cores_shortfall": max(0, job.jobs * job.millicores - unclaimed) / 1000 if cores else None,
    }


def replay(job: Workload, history_path: str | None = None) -> dict[str, Any]:
    """Seven days of observed host samples. Never infer RAM or a full fit from older rounded disk-only rows."""
    from disk_os.fleet_plane import _load_history, default_history_path  # Slow to load, and `wait` never needs it.

    job = replace(job, millicores=0)  # No processor history is kept.
    counts = dict.fromkeys(("ready", "reduce", "defer", "unknown"), 0)
    seen: set[int] = set()
    below = 0
    for row in _load_history(history_path or default_history_path(), max_age_days=7):
        ts = int(row["ts"])
        if row.get("event") or ts in seen:
            continue
        seen.add(ts)
        raw = _bytes(row.get("free_bytes"))
        old = row.get("free_gb")
        if raw is not None:
            below += int(raw < job.floor_bytes)
        elif type(old) in (int, float) and 0 <= old <= 2**33:
            below += int((old + 0.005) * GIB < job.floor_bytes)
        mem = {"mem_total_bytes": row.get("ram_total_bytes"), "mem_avail_bytes": row.get("ram_avail_bytes")}
        for key in ("psi_mem_avg10", "pressure_level", "memorystatus_level"):
            v = row.get(key)
            if v is not None and (type(v) not in (int, float) or not 0 <= v <= 100 or
                                  (key == "pressure_level" and v not in (1, 2, 4))):
                raw = None
                break
            mem[key] = v
        counts[decide(job, raw, mem)["decision"]] += 1
    return {"scope": "host-root", "days": 7, "samples": len(seen), "below_floor": below, "decisions": counts}


def live(job: Workload, path: str, claims: Claims, cpu: dict[str, Any] | None, own: bool = True) -> dict[str, Any]:
    try:
        disk = os.statvfs(path)
        free = disk.f_bavail * disk.f_frsize if disk.f_frsize and not disk.f_flag & os.ST_RDONLY else None
    except OSError:
        free = None
    mem = collect_memory() if own else shared_memory(collect_memory())
    report = decide(job, free, mem, claims, cpu)
    report["probe_errors"] = dict(mem.get("probe_errors", {}))
    if cpu and cpu["error"]:
        report["probe_errors"]["processors"] = cpu["error"]
    if free is not None and os.stat(path).st_dev == os.stat("/").st_dev:
        from disk_os.fleet_plane import default_heartbeat_path

        report["state"] = pressure_state(free, report["floor_bytes"], previous_state(default_heartbeat_path()))
        if report["state"] == "hold" and report["jobs_fit"]:
            report.update(decision="defer", jobs_fit=0)
            report["reasons"].append("disk-recovery")
    report["ram_source"] = mem.get("mem_source")
    report["psi_mem_avg10"] = mem.get("psi_mem_avg10")
    report["pressure_level"] = mem.get("pressure_level")
    return report


def capacity(job: Workload, path: str, include_replay: bool, sample_cpu: bool = True) -> dict[str, Any]:
    """Inspect without creating a claim. Replay remains independent of today's outstanding work.

    sample_cpu=False skips the one-second processor sample for callers that read only disk and RAM. A job that states
    processors is always sampled, so it never fits on an unknown processor count."""
    # A second long, so never under the lock. Other callers wait at most one second for it.
    cpu = collect_cpu() if sample_cpu or job.millicores else None
    try:
        with pool() as state:
            report = live(job, path, state.total, cpu)
    except OSError:
        report = decide(job, None, {}, cpu=cpu)
        report.update(reasons=["claims-unavailable"], active_jobs=None, claimed_disk_bytes=None, claimed_ram_bytes=None,
                      claimed_cores=None, cores_budget=None, cores_shortfall=None,
                      ram_source=None, psi_mem_avg10=None, pressure_level=None)
    if include_replay:
        report["replay"] = replay(job)
    return report


def run(job: Workload, path: str, argv: list[str], *, track_key: tuple | None = None,
        state_db: str | None = None) -> int:
    """Check and publish atomically, then replace this process. Never start a partial batch."""
    if not argv or not argv[0] or not job.disk_bytes or not job.ram_bytes:
        raise ValueError("run requires positive disk and RAM costs and -- COMMAND")
    cpu = collect_cpu() if job.millicores else None
    try:
        with pool(write=True) as state:
            report = live(job, path, state.total, cpu)
            if report["decision"] != "ready":
                print(f"siso-disk: {report['decision']} ({report['jobs_fit']}/{job.jobs} fit): "
                      + ", ".join(report["reasons"]), file=sys.stderr)
                return 3
            fd = state.claim(job.jobs, job.jobs * job.disk_bytes, job.jobs * job.ram_bytes, job.floor_bytes,
                             job.jobs * job.millicores)
    except OSError:
        print("siso-disk: hold (claims unavailable)", file=sys.stderr)
        return 3
    try:
        os.set_inheritable(fd, True)
        if track_key:
            return supervise(argv, fd, path, job, track_key, state_db)
        os.execvp(argv[0], argv)
    except OSError as exc:
        print("siso-disk: could not start command", file=sys.stderr)
        return 127 if isinstance(exc, FileNotFoundError) else 126
    finally:
        os.close(fd)
