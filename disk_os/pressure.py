"""Processor, RAM, swap, PSI, Lima/Colima VM sparse disk & Docker pressure probes (<1.8s bounded)."""
from __future__ import annotations

import contextlib
import ctypes
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import time
from typing import Any

from disk_os.btrfs import detect_engine

_REAL_PLATFORM_SYSTEM = platform.system
_REAL_SUBPROCESS_RUN = subprocess.run
_REAL_TIME_SLEEP = time.sleep


def _native_fn(name: str):
    if (
        os.environ.get("SISO_DISK_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_DISK_NO_NATIVE") == "1"
        or subprocess.run is not _REAL_SUBPROCESS_RUN
    ):
        return None
    try:
        from disk_os import native_fast
    except Exception:
        return None
    fn = getattr(native_fast, name, None)
    return fn if callable(fn) else None


def _empty_memory() -> dict[str, Any]:
    return {
        "status": "unavailable",
        "mem_source": None,
        "mem_total_bytes": None,
        "mem_avail_bytes": None,
        "avail_pct": None,
        "swap_total_bytes": None,
        "swap_used_bytes": None,
        "swap_on_disk_bytes": None,
        "psi_mem_avg10": None,
        "psi_io_avg10": None,
        "memorystatus_level": None,
        "pressure_level": None,
    }


def _percent(available: int | None, total: int | None) -> float | None:
    # Round down so a reading just below an admission threshold never rounds up to it.
    return (available * 1000 // total) / 10 if total and available is not None else None


def _finish_memory(out: dict[str, Any]) -> dict[str, Any]:
    out["avail_pct"] = _percent(out["mem_avail_bytes"], out["mem_total_bytes"])
    counters = ("mem_total_bytes", "mem_avail_bytes", "swap_total_bytes", "swap_used_bytes", "swap_on_disk_bytes")
    if all(out[key] is not None for key in counters):
        out["status"] = "ok"
    elif any(out[key] is not None for key in counters):
        out["status"] = "partial"
    return out


def _text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _unsigned(value: str) -> int | None:
    return int(value) if re.fullmatch(r"[0-9]{1,20}", value) else None


def _cgroups(proc: Path, sys: Path) -> list[Path]:
    """This process's visible v2 groups, innermost first. Empty on a host without v2."""
    membership = _text(proc / "self/cgroup")
    unified = next((line[3:] for line in membership.splitlines() if line.startswith("0::")), None)
    if unified is None:
        if (sys / "fs/cgroup/cgroup.controllers").exists():
            raise ValueError("unknown v2 membership")
        return []
    if not unified.startswith("/") or ".." in Path(unified).parts:
        raise ValueError("unresolved cgroup")
    root = sys / "fs/cgroup"
    groups = [root / unified.lstrip("/")]
    while groups[-1] != root:
        groups.append(groups[-1].parent)
    return groups


def _cgroup_setting(group: Path, name: str) -> str:
    try:
        return (group / name).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        # The root and groups without the controller have no such file.
        if not group.is_dir():
            raise
        return "max"


def _cgroup_limits(proc: Path, sys: Path) -> list[tuple[int, int]]:
    """Limit and spare bytes of each visible v2 group that has a memory.max, innermost first.

    File cache that nobody used lately is spare: the kernel takes it back before it stops anything."""
    out = []
    for group in _cgroups(proc, sys):
        maximum = _cgroup_setting(group, "memory.max")
        if maximum != "max":
            limit = _unsigned(maximum)
            current = _unsigned(_text(group / "memory.current").strip())
            if limit is None or current is None:
                raise ValueError("incomplete cgroup counters")
            cache = re.search(r"^inactive_file (\d+)$", _text(group / "memory.stat"), re.M)
            out.append((limit, min(limit, max(0, limit - current + int(cache[1] if cache else 0)))))
    return out


def _probe_linux_memory(proc: Path = Path("/proc"), sys: Path = Path("/sys")) -> dict[str, Any]:
    out = _empty_memory()
    fields = {
        key: int(value) * 1024
        for key, value in re.findall(r"^(\w+):[ \t]+([0-9]{1,16})[ \t]+kB$", _text(proc / "meminfo"), re.M)
    }
    total = fields.get("MemTotal") or None
    avail = fields.get("MemAvailable")
    if total is None or (avail is not None and avail > total):
        avail = None
    out.update(host_mem_total_bytes=total, host_mem_avail_bytes=avail, host_avail_pct=_percent(avail, total))
    try:
        groups = _cgroup_limits(proc, sys)
    except (OSError, ValueError):
        # Host headroom alone is not proof when the caller's own limit is unreadable.
        groups, avail = [], None
    limit = min((most for most, _ in groups), default=None)
    spare = min((left for _, left in groups), default=None)
    out.update(cgroup_limit_bytes=limit, cgroup_headroom_bytes=spare)
    if groups:
        out.update(shared_mem_total_bytes=groups[-1][0], shared_mem_avail_bytes=groups[-1][1])
    out["mem_total_bytes"] = min(total, limit) if total is not None and limit is not None else total
    out["mem_avail_bytes"] = min(avail, spare) if avail is not None and spare is not None else avail
    if avail is not None:
        out["mem_source"] = "memavailable_cgroup_v2" if limit is not None else "memavailable"

    st, sf = fields.get("SwapTotal"), fields.get("SwapFree")
    out["swap_total_bytes"] = st
    if st is not None and sf is not None and sf <= st:
        out["swap_used_bytes"] = st - sf

    stats = _text(sys / "block/zram0/mm_stat").split()
    out["zram_orig_bytes"] = _unsigned(stats[0]) if stats else None
    out["zram_compr_bytes"] = _unsigned(stats[1]) if len(stats) >= 2 else None
    rows = _text(proc / "swaps").splitlines()
    if rows and rows[0].split()[:4] == ["Filename", "Type", "Size", "Used"]:
        disk_swap = 0
        for row in rows[1:]:
            cols = row.split()
            used = _unsigned(cols[3]) if len(cols) >= 4 else None
            if used is None:
                break
            if not re.fullmatch(r"/dev/zram[0-9]+", cols[0]):
                disk_swap += used * 1024
        else:
            out["swap_on_disk_bytes"] = disk_swap

    for kind, key in (("memory", "psi_mem_avg10"), ("io", "psi_io_avg10")):
        match = re.search(r"^some\s+avg10=(\d+(?:\.\d+)?)(?:\s|$)", _text(proc / "pressure" / kind), re.M)
        if match and float(match[1]) <= 100:
            out[key] = float(match[1])
    return _finish_memory(out)


def _mac_output(errors: dict[str, str], path: str, *args: str) -> str:
    name = os.path.basename(path)
    try:
        result = subprocess.run([path, *args], capture_output=True, text=True, timeout=0.45,
                                env={**os.environ, "LC_ALL": "C"})
        if result.returncode:
            errors[name] = f"exit {result.returncode}: {(result.stderr or '').strip()[:160]}"
            # One unsupported sysctl key need not invalidate the other named values.
            if name != "sysctl":
                return ""
        return result.stdout
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        errors[name] = f"{type(exc).__name__}: {exc}"
        return ""


def _probe_macos_memory(vm_dir: Path = Path("/System/Volumes/VM")) -> dict[str, Any]:
    out = _empty_memory()
    errors = out["probe_errors"] = {}
    raw = _mac_output(errors, "/usr/sbin/sysctl", "hw.memsize", "kern.memorystatus_level", "kern.memorystatus_vm_pressure_level", "vm.swapusage")
    fields = dict(re.findall(r"^([\w.]+):[ \t]*(.*)$", raw, re.M))
    total = _unsigned(fields.get("hw.memsize", "")) or None
    out["mem_total_bytes"] = total
    level = _unsigned(fields.get("kern.memorystatus_level", ""))
    if level is not None and level <= 100:
        out["memorystatus_level"] = level
    pressure = _unsigned(fields.get("kern.memorystatus_vm_pressure_level", ""))
    if pressure in (1, 2, 4):  # XNU NOTE_MEMORYSTATUS_PRESSURE_NORMAL, WARN, CRITICAL
        out["pressure_level"] = pressure

    # Estimate only. Inactive pages may still need writeback. Purgeable and file-backed counts
    # overlap active/inactive; vm_stat prints (free_count - speculative_count) as "Pages free"
    # and speculative_count separately, so free + speculative + inactive matches host_statistics64's
    # vmstat.free_count + vmstat.inactive_count in siso_disk_native.c. Neither pressure scale measures bytes.
    vm = _mac_output(errors, "/usr/bin/vm_stat")
    size = re.search(r"page size of (\d{1,6}) bytes", vm)
    pages = dict(re.findall(r"^Pages (free|inactive|speculative):[ \t]*(\d{1,16})\.?[ \t]*$", vm, re.M))
    if total and size and "free" in pages and "inactive" in pages:
        page_size = int(size[1])
        avail = (int(pages["free"]) + int(pages.get("speculative", "0")) + int(pages["inactive"])) * page_size
        if page_size in (4096, 8192, 16384, 65536) and avail <= total:
            out.update(mem_avail_bytes=avail, mem_source="vm_stat_free_inactive")

    if not total:
        errors.setdefault("sysctl", "missing or invalid hw.memsize")
    if out["mem_avail_bytes"] is None:
        errors.setdefault("vm_stat", "missing or invalid page counters or RAM total")
    if out["pressure_level"] is None and out["memorystatus_level"] is None:
        # Query only. The pressure percentage is a stop signal, never an available byte count.
        query = _mac_output(errors, "/usr/bin/memory_pressure", "-Q")
        pct = re.search(r"System-wide memory free percentage:\s*(\d{1,3})%", query)
        if pct and int(pct[1]) <= 100:
            out["memorystatus_level"] = int(pct[1])
        else:
            errors.setdefault("memory_pressure", "missing or invalid system free percentage")

    factors = {"K": 1024, "M": 1024**2, "G": 1024**3}
    for field, value, unit in re.findall(r"\b(total|used)\s*=\s*(\d{1,16}(?:\.\d+)?)([KMG])\b", fields.get("vm.swapusage", "")):
        out[f"swap_{field}_bytes"] = int(float(value) * factors[unit])
    try:
        with os.scandir(vm_dir) as entries:
            out["swap_on_disk_bytes"] = sum(
                ent.stat(follow_symlinks=False).st_blocks * 512 for ent in entries
                if ent.name.startswith("swapfile") and ent.is_file(follow_symlinks=False)
            )
    except OSError as exc:
        errors["swapfiles"] = f"{type(exc).__name__}: {exc.strerror}"
    if out["swap_used_bytes"] is None or out["swap_total_bytes"] is None:
        errors.setdefault("sysctl", "missing or invalid vm.swapusage")
    return _finish_memory(out)


_REAL_PROBE_LINUX_MEMORY = _probe_linux_memory
_REAL_PROBE_MACOS_MEMORY = _probe_macos_memory


def _memory_from_native(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    out = _empty_memory()
    for key in (
        "mem_source",
        "mem_total_bytes",
        "mem_avail_bytes",
        "swap_total_bytes",
        "swap_used_bytes",
        "swap_on_disk_bytes",
        "psi_mem_avg10",
        "psi_io_avg10",
        "memorystatus_level",
        "pressure_level",
    ):
        if key in raw:
            out[key] = raw[key]
    for key in (
        "host_mem_total_bytes",
        "host_mem_avail_bytes",
        "host_avail_pct",
        "cgroup_limit_bytes",
        "cgroup_headroom_bytes",
        "shared_mem_total_bytes",
        "shared_mem_avail_bytes",
        "zram_orig_bytes",
        "zram_compr_bytes",
    ):
        if raw.get(key) is not None:
            out[key] = raw[key]
    if out["mem_total_bytes"] is None and "total_bytes" in raw:
        out["mem_total_bytes"] = raw["total_bytes"]
    if out["mem_avail_bytes"] is None and "avail_bytes" in raw:
        out["mem_avail_bytes"] = raw["avail_bytes"]
    if isinstance(raw.get("probe_errors"), dict):
        out["probe_errors"] = dict(raw["probe_errors"])
    if out.get("host_mem_total_bytes") is not None and out.get("host_avail_pct") is None:
        out["host_avail_pct"] = _percent(out.get("host_mem_avail_bytes"), out.get("host_mem_total_bytes"))
    _finish_memory(out)
    if out["status"] == "unavailable":
        return None
    return out


def collect_memory() -> dict[str, Any]:
    """Read current RAM, swap and pressure only. Never start Docker or inspect processes."""
    patched = (
        platform.system is not _REAL_PLATFORM_SYSTEM
        or subprocess.run is not _REAL_SUBPROCESS_RUN
        or _probe_macos_memory is not _REAL_PROBE_MACOS_MEMORY
        or _probe_linux_memory is not _REAL_PROBE_LINUX_MEMORY
    )
    if not patched:
        native_cap = _native_fn("native_capacity")
        if native_cap is not None:
            try:
                # Strictly read-only probe: never cold-compile or create ~/.cache during capacity/memory checks.
                data = native_cap(path="/", cpu_sample_ms=0, build=False)
            except TypeError:
                try:
                    data = native_cap(path="/", cpu_sample_ms=0)
                except Exception:
                    data = None
            except Exception:
                data = None
            if isinstance(data, dict):
                mem = _memory_from_native(data.get("memory"))
                if mem is not None:
                    return mem
    system = platform.system()
    if system == "Darwin":
        return _probe_macos_memory()
    if system == "Linux":
        return _probe_linux_memory()
    return _empty_memory()


def mac_library() -> ctypes.CDLL:
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    lib.mach_host_self.restype = ctypes.c_uint
    lib.host_processor_info.argtypes = [ctypes.c_uint, ctypes.c_int] + [ctypes.c_void_p] * 3
    lib.vm_deallocate.argtypes = [ctypes.c_uint, ctypes.c_size_t, ctypes.c_size_t]
    lib.sysctlbyname.argtypes = [ctypes.c_char_p] + [ctypes.c_void_p] * 3 + [ctypes.c_size_t]
    return lib


def _mac_ticks() -> list[tuple[int, ...]]:
    lib = mac_library()
    count, size, info = ctypes.c_uint(), ctypes.c_uint(), ctypes.POINTER(ctypes.c_uint)()
    # 2 is PROCESSOR_CPU_LOAD_INFO: user, system, idle and nice ticks for each processor.
    if lib.host_processor_info(lib.mach_host_self(), 2, ctypes.byref(count), ctypes.byref(info), ctypes.byref(size)):
        raise OSError("host_processor_info failed")
    try:
        ticks = info[:size.value]
    finally:
        lib.vm_deallocate(ctypes.c_uint.in_dll(lib, "mach_task_self_"), ctypes.cast(info, ctypes.c_void_p).value,
                          size.value * ctypes.sizeof(ctypes.c_uint))
    if len(ticks) != count.value * 4:
        raise ValueError("unexpected processor tick layout")
    return [(idle, user, system, nice) for user, system, idle, nice in zip(*[iter(ticks)] * 4)]


def _linux_ticks(proc: Path = Path("/proc")) -> list[tuple[int, ...]]:
    # A container pinned to two processors sees all of the host's. macOS has no such call, and runs this only in tests.
    pinned = getattr(os, "sched_getaffinity", lambda _: None)(0)
    # user nice system idle iowait irq softirq steal. Guest time is already inside user and nice.
    rows = [tuple(map(int, row.split())) for cpu, row in re.findall(r"^cpu([0-9]+) ([0-9 ]+)$", _text(proc / "stat"), re.M)
            if pinned is None or int(cpu) in pinned]
    return [(r[3] + sum(r[4:5]), *r[:3], *r[5:8]) for r in rows if len(r) >= 4]


def _cpu_ticks() -> list[tuple[int, ...]]:
    """Counters since boot for each processor, idle first."""
    if platform.system() == "Darwin":
        return _mac_ticks()
    return _linux_ticks()  # Empty anywhere without /proc/stat.


def _mac_levels() -> tuple[int, int] | None:
    """How many fast and slow processors. Intel Macs have no levels."""
    counts = []
    for level in (b"0", b"1"):
        value, size = ctypes.c_int(), ctypes.c_size_t(ctypes.sizeof(ctypes.c_int))
        if mac_library().sysctlbyname(b"hw.perflevel" + level + b".logicalcpu", ctypes.byref(value),
                                       ctypes.byref(size), None, 0):
            return None
        counts.append(value.value)
    return counts[0], counts[1]


def _cgroup_cpu(proc: Path = Path("/proc"), sys: Path = Path("/sys")) -> list[tuple[float, int]]:
    """Quota in processors and microseconds used so far, for each visible v2 group that has a quota."""
    out = []
    for group in _cgroups(proc, sys):
        quota, _, period = _cgroup_setting(group, "cpu.max").partition(" ")
        if quota != "max":
            used = re.search(r"^usage_usec (\d+)$", _text(group / "cpu.stat"), re.M)
            if not used or not int(period or 0):
                raise ValueError("incomplete cgroup processor counters")
            out.append((int(quota) / int(period), int(used[1])))
    return out


def _idle_thousandths(before: tuple[int, ...], after: tuple[int, ...], wrap: int | None) -> int | None:
    """Idle share of one processor, rounded down. macOS counters are 32 bits wide and wrap."""
    moved = [(b - a) % wrap if wrap else max(0, b - a) for a, b in zip(before, after)]
    return moved[0] * 1000 // sum(moved) if any(moved) else None


def _empty_cpu(error: str | None = None) -> dict[str, Any]:
    return {"status": "unknown", "decides": "cores_idle", "cores_total": None, "cores_idle": None,
            "fast_cores": None, "fast_idle": None, "slow_cores": None, "slow_idle": None, "load_1m": None, "error": error}


_REAL_CPU_TICKS = _cpu_ticks
_REAL_MAC_LEVELS = _mac_levels
_REAL_CGROUP_CPU = _cgroup_cpu


def _cpu_from_native(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    if raw.get("error"):
        return None
    if raw.get("status") != "ok" and raw.get("sampled") is not True:
        return None
    cores_total = raw.get("cores_total")
    cores_idle = raw.get("cores_idle")
    if cores_total is None or cores_idle is None:
        return None
    out = _empty_cpu()
    with contextlib.suppress(OSError):
        out["load_1m"] = round(os.getloadavg()[0], 2)
    if raw.get("load_1m") is not None:
        out["load_1m"] = round(float(raw["load_1m"]), 2)
    for key in ("cores_total", "cores_idle", "fast_cores", "fast_idle", "slow_cores", "slow_idle"):
        if key in raw and raw[key] is not None:
            out[key] = raw[key]
    out["status"] = "ok"
    out["error"] = None
    return out


def collect_cpu(seconds: float = 1.0) -> dict[str, Any]:
    """Processors idle over about a second. The load average is shown beside it and never decides."""
    patched = (
        platform.system is not _REAL_PLATFORM_SYSTEM
        or _cpu_ticks is not _REAL_CPU_TICKS
        or _cgroup_cpu is not _REAL_CGROUP_CPU
        or _mac_levels is not _REAL_MAC_LEVELS
        or time.sleep is not _REAL_TIME_SLEEP
    )
    if not patched and seconds > 0:
        native_cap = _native_fn("native_capacity")
        if native_cap is not None:
            sample_ms = max(1, int(round(seconds * 1000)))
            try:
                # Skip cold C compilation on the CPU sampling path so 1.8s pressure deadlines are never blown.
                data = native_cap(path="/", cpu_sample_ms=sample_ms, timeout_s=max(3.0, seconds + 3.0), build=False)
            except TypeError:
                try:
                    data = native_cap(path="/", cpu_sample_ms=sample_ms, timeout_s=max(3.0, seconds + 3.0))
                except Exception:
                    data = None
            except Exception:
                data = None
            if isinstance(data, dict):
                cpu = _cpu_from_native(data.get("cpu"))
                if cpu is not None:
                    return cpu
    out = _empty_cpu()
    with contextlib.suppress(OSError):
        out["load_1m"] = round(os.getloadavg()[0], 2)
    system = platform.system()
    try:
        groups = _cgroup_cpu() if system == "Linux" else []
        before, start = _cpu_ticks(), time.monotonic()
        time.sleep(seconds)
        after, elapsed = _cpu_ticks(), time.monotonic() - start
        if not before or len(before) != len(after):
            raise ValueError("no processor counters, or their number changed")
        shares = [_idle_thousandths(a, b, 2**32 if system == "Darwin" else None) for a, b in zip(before, after)]
        if all(share is None for share in shares):
            raise ValueError("processor counters did not move")
        # A processor that is switched off counts no ticks. It is not idle capacity.
        shares = [share or 0 for share in shares]
        total, idle = len(shares) * 1000, sum(shares)
        later = _cgroup_cpu() if groups else []
        if [quota for quota, _ in groups] != [quota for quota, _ in later]:
            raise ValueError("cgroup quota changed")
        for (quota, was), (_, now) in zip(groups, later):
            total = min(total, int(quota * 1000))
            idle = min(idle, max(0, int((quota - (now - was) / 1e6 / elapsed) * 1000)))
        levels = _mac_levels() if system == "Darwin" else None
        if levels and sum(levels) == len(shares):
            fast, slow = levels  # Apple silicon numbers the slow ones first.
            out.update(fast_cores=fast, fast_idle=sum(shares[slow:]) / 1000,
                       slow_cores=slow, slow_idle=sum(shares[:slow]) / 1000)
        out.update(status="ok", cores_total=total / 1000, cores_idle=idle / 1000)
    except (OSError, ValueError, AttributeError) as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


TMPFS_PRESSURE_PCT = 85.0


def shared_memory(mem: dict[str, Any]) -> dict[str, Any]:
    """The reading without this command's own limit, for a job that waits. No other job's end makes that any wider."""
    total, avail = mem.get("shared_mem_total_bytes"), mem.get("shared_mem_avail_bytes")
    if total is None:
        return mem
    return {**mem, "mem_total_bytes": total, "mem_avail_bytes": avail, "avail_pct": _percent(avail, total)}


def _fmt_gib(value: int | None) -> str:
    return "?" if value is None else f"{value / 1024**3:.2f} GiB"


def format_memory_summary(mem: dict[str, Any]) -> str:
    """Format memory reading showing both cgroup limit and host RAM when a cgroup limit applies."""
    cg_limit = mem.get("cgroup_limit_bytes")
    host_total = mem.get("host_mem_total_bytes")
    host_avail = mem.get("host_mem_avail_bytes")
    if cg_limit is not None and (host_total is not None or host_avail is not None):
        cg_avail = mem.get("cgroup_headroom_bytes")
        if cg_avail is None:
            cg_avail = mem.get("mem_avail_bytes")
        return f"cgroup {_fmt_gib(cg_avail)}/{_fmt_gib(cg_limit)} (host {_fmt_gib(host_avail)}/{_fmt_gib(host_total)})"
    avail = mem.get("mem_avail_bytes")
    total = mem.get("mem_total_bytes")
    source = mem.get("mem_source")
    if avail is None and total is None and source is None:
        return "unavailable"
    return f"{_fmt_gib(avail)}/{_fmt_gib(total)} ({source or 'unknown'})"


def memory_pressure_reasons(mem: dict[str, Any]) -> list[str]:
    """Stable, independent stop signals. Callers must separately require a usable RAM reading.

    A `tmpfs` list (from `collect_pressure`) counts too: tmpfs pages are RAM, so one at >= 85% is memory pressure.
    """
    reasons = []
    percentages = (mem.get("avail_pct"), mem.get("host_avail_pct"))
    psi = mem.get("psi_mem_avg10")
    level = mem.get("memorystatus_level")
    if any(p is not None and p < 10 for p in percentages) or mem.get("mem_avail_bytes") == 0:
        reasons.append("memory-low")
    if psi is not None and psi >= 20:
        reasons.append("memory-psi")
    if mem.get("pressure_level") in (2, 4) or (level is not None and level < 20):
        reasons.append("memory-pressure")
    if any((t.get("used_pct") or 0) >= TMPFS_PRESSURE_PCT for t in mem.get("tmpfs") or []):
        reasons.append("tmpfs-pressure")
    return reasons


def _probe_tmpfs(paths: tuple[str, ...] = ("/tmp", "/dev/shm")) -> list[dict[str, Any]]:
    """RAM-backed tmpfs mounts only (statvfs + mount type, no walk)."""
    if subprocess.run is _REAL_SUBPROCESS_RUN:
        native_cap = _native_fn("native_capacity")
        if native_cap is not None:
            try:
                data = native_cap(path="/", cpu_sample_ms=0, tmpfs_paths=list(paths), build=False)
            except TypeError:
                try:
                    data = native_cap(path="/", cpu_sample_ms=0, tmpfs_paths=list(paths))
                except Exception:
                    data = None
            except Exception:
                data = None
            if isinstance(data, dict) and isinstance(data.get("tmpfs"), list):
                out_nat: list[dict[str, Any]] = []
                seen_devs: set[int] = set()
                for item in data["tmpfs"]:
                    if not isinstance(item, dict) or item.get("fstype") != "tmpfs":
                        continue
                    p = item.get("path")
                    if not isinstance(p, str):
                        continue
                    try:
                        dev = os.stat(p).st_dev
                    except OSError:
                        continue
                    if dev in seen_devs:
                        continue
                    seen_devs.add(dev)
                    out_nat.append({
                        "path": p,
                        "fstype": "tmpfs",
                        "total_bytes": item.get("total_bytes"),
                        "used_bytes": item.get("used_bytes"),
                        "used_pct": item.get("used_pct"),
                        "inodes_used_pct": item.get("inodes_used_pct"),
                    })
                return out_nat

    from disk_os.tmpwatch import tmpfs_health

    out = []
    seen: set[int] = set()
    for path in paths:
        try:
            dev = os.stat(path).st_dev
        except OSError:
            continue
        if dev in seen:
            continue
        seen.add(dev)
        try:
            h = tmpfs_health(path, du_budget_s=0.0, top_n=0)
        except OSError:
            continue
        if h["fstype"] == "tmpfs":
            out.append({k: h[k] for k in ("path", "fstype", "total_bytes", "used_bytes", "used_pct", "inodes_used_pct")})
    return out


def _probe_vm_sparse_disks() -> dict[str, Any]:
    """Read Lima / Colima sparse disk images (st_blocks*512 vs st_size) — NEVER touches macOS Docker TCC path."""
    home = os.path.expanduser("~")
    globs = [
        ("lima", os.path.join(home, ".lima")),
        ("colima", os.path.join(home, ".colima", "_lima")),
    ]
    disks: list[dict[str, Any]] = []
    total_alloc = 0
    reclaim_est = 0
    for kind, base in globs:
        if not os.path.isdir(base):
            continue
        try:
            for inst in sorted(os.listdir(base)):
                inst_dir = os.path.join(base, inst)
                if not os.path.isdir(inst_dir):
                    continue
                for fname in ("disk", "diffdisk", "datadisk"):
                    fp = os.path.join(inst_dir, fname)
                    if not os.path.isfile(fp) or os.path.islink(fp):
                        continue
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    alloc = int(getattr(st, "st_blocks", 0)) * 512
                    logical = int(st.st_size)
                    # Conservative sparse trim estimate when allocated blocks exceed 8 GiB.
                    est = int(max(0, alloc - 8 * 1024**3) * 0.4) if alloc > 8 * 1024**3 else 0
                    total_alloc += alloc
                    reclaim_est += est
                    disks.append(
                        {
                            "kind": kind,
                            "instance": inst,
                            "file": fname,
                            "allocated_bytes": alloc,
                            "logical_bytes": logical,
                            "reclaim_est_bytes": est,
                        }
                    )
        except OSError:
            pass
    return {
        "status": "ok",
        "disks": disks,
        "total_allocated_bytes": total_alloc,
        "reclaim_est_bytes": reclaim_est,
    }


def _probe_docker(deep: bool = False) -> dict[str, Any]:
    docker = shutil.which("docker")
    if not docker:
        return {"status": "absent"}
    # On macOS inside launchd, avoid touching ~/Library/Containers/com.docker.docker.
    try:
        r = subprocess.run([docker, "info", "--format", "{{json .}}"], capture_output=True, text=True, timeout=1.0)
        if r.returncode != 0:
            return {"status": "daemon-stopped"}
        info = json.loads(r.stdout) if r.stdout.strip().startswith("{") else {}
        res: dict[str, Any] = {
            "status": "ok",
            "containers_running": info.get("ContainersRunning", 0),
            "images": info.get("Images", 0),
        }
        if deep:
            r2 = subprocess.run([docker, "system", "df", "--format", "{{json .}}"], capture_output=True, text=True, timeout=1.5)
            if r2.returncode == 0:
                rows = []
                for ln in r2.stdout.splitlines():
                    ln = ln.strip()
                    if ln.startswith("{"):
                        try:
                            rows.append(json.loads(ln))
                        except json.JSONDecodeError:
                            pass
                res["system_df"] = rows
        return res
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"status": f"error:{exc}"}


def _probe_leaked_loops(sys_block: Path = Path("/sys/block")) -> list[dict[str, str]]:
    """Fast read of Linux `/sys/block/loop*/loop/backing_file` (<2 ms) for deleted loop backing files."""
    leaked: list[dict[str, str]] = []
    try:
        entries = list(os.scandir(sys_block))
    except OSError:
        return leaked
    for entry in sorted(entries, key=lambda e: e.name):
        if not entry.name.startswith("loop"):
            continue
        bf = Path(entry.path) / "loop" / "backing_file"
        backing = _text(bf).strip()
        if backing.endswith(" (deleted)"):
            leaked.append({"device": entry.name, "backing_file": backing})
    return leaked


def _top_rss_processes(limit: int = 5) -> list[dict[str, Any]]:
    try:
        r = subprocess.run(
            ["ps", "-axo", "pid=,rss=,comm="],
            capture_output=True,
            text=True,
            timeout=1.0,
        )
        if r.returncode != 0:
            return []
        rows: list[tuple[int, int, str]] = []
        for ln in r.stdout.splitlines():
            parts = ln.strip().split(None, 2)
            if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
                rows.append((int(parts[1]) * 1024, int(parts[0]), os.path.basename(parts[2].strip())))
        rows.sort(reverse=True)
        return [{"pid": pid, "rss_bytes": rss, "comm": comm} for rss, pid, comm in rows[:limit]]
    except (OSError, subprocess.SubprocessError):
        return []


def collect_pressure(deep: bool = False, deadline_s: float = 1.8) -> dict[str, Any]:
    """Run processor, RAM, swap, PSI, VM sparse disk & Docker probes in parallel under a hard 1.8s deadline."""
    from concurrent.futures import ThreadPoolExecutor, wait  # Slow to load, and nothing else here needs it.

    t0 = time.monotonic()
    sys_name = platform.system()
    pool = ThreadPoolExecutor(max_workers=6)
    futs = {
        "cpu": pool.submit(collect_cpu),
        "mem": pool.submit(collect_memory),
        "vm": pool.submit(_probe_vm_sparse_disks),
        "docker": pool.submit(_probe_docker, deep),
        "top_rss": pool.submit(_top_rss_processes, 5),
        "tmpfs": pool.submit(_probe_tmpfs),
    }
    # After the probes have started. On a busy host this alone can take the second that the processor reading needs.
    health = detect_engine("/").fs_health("/")
    remaining = max(0.2, deadline_s - (time.monotonic() - t0))
    done, pending = wait(futs.values(), timeout=remaining)
    results: dict[str, Any] = {}
    for k, fut in futs.items():
        if fut in done:
            try:
                results[k] = fut.result(timeout=0)
            except Exception as exc:
                results[k] = {"status": f"error:{exc}"}
        else:
            fut.cancel()
            results[k] = {"status": "timeout"}
    pool.shutdown(wait=False, cancel_futures=True)

    mem = {**_empty_memory(), **results["mem"]} if isinstance(results["mem"], dict) else _empty_memory()
    vm = results["vm"] if isinstance(results["vm"], dict) else {"status": "timeout"}
    docker = results["docker"] if isinstance(results["docker"], dict) else {"status": "timeout"}
    top_rss = results["top_rss"] if isinstance(results["top_rss"], list) else []
    tmpfs = results["tmpfs"] if isinstance(results["tmpfs"], list) else []
    cpu = results["cpu"] if isinstance(results["cpu"], dict) and "decides" in results["cpu"] else _empty_cpu(
        results["cpu"].get("status") if isinstance(results["cpu"], dict) else "timeout"
    )

    swap_on_disk = mem.get("swap_on_disk_bytes")
    vm_reclaim = int(vm.get("reclaim_est_bytes", 0)) if vm.get("status") == "ok" else 0
    free_raw = health.df_free_bytes
    # Linux swap usage lives inside preallocated files or partitions. It does not reduce df.
    transient_swap = (swap_on_disk or 0) if sys_name == "Darwin" else 0
    free_structural = (free_raw + transient_swap + vm_reclaim) if free_raw is not None else 0

    actions: list[dict[str, Any]] = []
    if vm.get("status") == "ok":
        for d in vm.get("disks", []):
            if d["allocated_bytes"] >= 10 * 1024**3:
                inst = d["instance"]
                cmd = (
                    f"limactl shell {inst} sudo fstrim -av"
                    if d["kind"] == "lima"
                    else "colima ssh -- sudo fstrim -av"
                )
                actions.append(
                    {
                        "severity": "WARN",
                        "kind": "vm-fstrim",
                        "summary": f"{d['kind']} instance '{inst}' {d['file']} uses {d['allocated_bytes'] / (1024**3):.1f} GiB on host",
                        "command": cmd,
                        "est_reclaim_bytes": d["reclaim_est_bytes"],
                    }
                )
    if swap_on_disk is not None and swap_on_disk >= 6 * 1024**3:
        top_str = ", ".join(f"{p['comm']} ({p['rss_bytes'] / (1024**2):.0f} MiB)" for p in top_rss[:3])
        actions.append(
            {
                "severity": "WARN",
                "kind": "swap-pressure",
                "summary": f"Disk-backed swap {swap_on_disk / (1024**3):.1f} GiB. Top RSS: {top_str}",
                "command": "Review worker concurrency and current memory pressure before starting more jobs",
                "est_reclaim_bytes": transient_swap,
            }
        )
    psi_mem = mem.get("psi_mem_avg10")
    signals = memory_pressure_reasons({**mem, "tmpfs": tmpfs})
    if "memory-psi" in signals:
        actions.append(
            {
                "severity": "CRITICAL",
                "kind": "psi-memory-stall",
                "summary": f"Linux memory PSI avg10={psi_mem:.1f}% (system thrashing — protect interactive cockpit/dictation)",
                "command": "Pause heavy parallel builds/tests until memory PSI drops below 10%",
                "est_reclaim_bytes": 0,
            }
        )

    for kind in ("memory-low", "memory-pressure"):
        if kind in signals:
            actions.append(
                {
                    "severity": "CRITICAL" if mem.get("pressure_level") == 4 else "WARN",
                    "kind": kind,
                    "summary": "Low available RAM" if kind == "memory-low" else "macOS reports elevated memory pressure",
                    "command": "Defer additional workers and recheck memory pressure",
                    "est_reclaim_bytes": 0,
                }
            )

    hot_tmpfs = [
        t
        for t in tmpfs
        if ((t.get("used_pct") or 0) >= 80.0)
        or ((t.get("used_bytes") or 0) >= 1024**3 and (t.get("used_pct") or 0) >= 50.0)
    ]
    if hot_tmpfs and "tmpfs-pressure" not in signals:
        signals.append("tmpfs-pressure")
    if "tmpfs-pressure" in signals:
        hot = hot_tmpfs or [t for t in tmpfs if (t.get("used_pct") or 0) >= TMPFS_PRESSURE_PCT]
        actions.append(
            {
                "severity": "CRITICAL" if any((t.get("used_pct") or 0) >= 95 for t in hot) else "WARN",
                "kind": "tmpfs-pressure",
                "summary": "tmpfs (RAM) " + ", ".join(f"{t['path']} {t['used_pct']:.0f}%" for t in hot),
                "command": "siso-disk tmp --apply (or wait for the 15-minute guard tmp sweep)",
                "est_reclaim_bytes": 0,
            }
        )

    df_total = health.df_total_bytes
    has_total = isinstance(df_total, (int, float)) and not isinstance(df_total, bool) and df_total > 0
    if free_raw is not None and isinstance(free_raw, (int, float)) and not isinstance(free_raw, bool):
        pct_suffix = f" ({free_raw * 100.0 / df_total:.1f}%)" if has_total else ""
        if free_raw < 5 * 1024**3 or (has_total and free_raw * 100 < df_total * 3):
            signals.append("disk-emergency")
            actions.append(
                {
                    "severity": "CRITICAL",
                    "kind": "disk-emergency",
                    "summary": f"Disk free critically low: {_fmt_gib(int(free_raw))}{pct_suffix}",
                    "command": "siso-disk brief && siso-disk reset-to-core",
                    "est_reclaim_bytes": 0,
                }
            )
        elif free_raw < 15 * 1024**3 or (has_total and free_raw * 100 < df_total * 8):
            signals.append("disk-critical")
            actions.append(
                {
                    "severity": "WARN",
                    "kind": "disk-critical",
                    "summary": f"Disk free low: {_fmt_gib(int(free_raw))}{pct_suffix}",
                    "command": "siso-disk brief && siso-disk autopilot --apply",
                    "est_reclaim_bytes": 0,
                }
            )

    if cpu.get("status") == "ok" and cpu.get("cores_idle") is not None and cpu.get("cores_total"):
        if cpu["cores_idle"] <= 0.1 and (cpu.get("load_1m") or 0) >= cpu["cores_total"]:
            signals.append("cpu-saturated")
            actions.append(
                {
                    "severity": "WARN",
                    "kind": "cpu-saturated",
                    "summary": (
                        f"CPU saturated ({cpu['cores_idle']:.2f}/{cpu['cores_total']:.0f} idle cores, "
                        f"load_1m={cpu.get('load_1m')})"
                    ),
                    "command": "Pause or throttle parallel background jobs until CPU headroom returns",
                    "est_reclaim_bytes": 0,
                }
            )

    if sys_name == "Linux":
        leaked_loops = _probe_leaked_loops()
        if leaked_loops:
            signals.append("loop-leak")
            sample = ", ".join(f"{item['device']} ({item['backing_file']})" for item in leaked_loops[:3])
            actions.append(
                {
                    "severity": "WARN",
                    "kind": "loop-leak",
                    "summary": f"{len(leaked_loops)} loop device(s) hold deleted backing file(s): {sample}",
                    "command": "Detach orphaned loop devices with `sudo losetup -d /dev/<loopN>` after verifying mounts",
                    "est_reclaim_bytes": 0,
                }
            )

    return {
        "engine": health.engine,
        "os": sys_name.lower(),
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "tmpfs": tmpfs,
        "signals": signals,
        "cpu": cpu,
        "disk": {
            "total_bytes": health.df_total_bytes,
            "free_bytes": free_raw,
            "free_structural_bytes": free_structural,
            "unallocated_bytes": health.unallocated_bytes,
        },
        "memory": mem,
        "vm": vm,
        "docker": docker,
        "top_rss": top_rss,
        "actions": actions,
    }
