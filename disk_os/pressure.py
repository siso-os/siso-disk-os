"""RAM, swap, PSI, Lima/Colima VM sparse disk & Docker pressure probes (<1.8s bounded)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
import json
import os
import platform
import re
import shutil
import subprocess
import time
from typing import Any

from disk_os.btrfs import detect_engine


def _probe_linux_memory() -> dict[str, Any]:
    out: dict[str, Any] = {
        "status": "ok",
        "mem_total_bytes": 0,
        "mem_avail_bytes": 0,
        "avail_pct": None,
        "swap_total_bytes": 0,
        "swap_used_bytes": 0,
        "swap_on_disk_bytes": 0,
        "zram_orig_bytes": 0,
        "zram_compr_bytes": 0,
        "psi_mem_avg10": None,
        "psi_io_avg10": None,
    }
    try:
        kv: dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split(":")
                if len(parts) == 2:
                    nums = parts[1].strip().split()
                    if nums and nums[0].isdigit():
                        kv[parts[0]] = int(nums[0]) * 1024
        tot = kv.get("MemTotal", 0)
        avail = kv.get("MemAvailable", 0)
        st = kv.get("SwapTotal", 0)
        sf = kv.get("SwapFree", 0)
        su = max(0, st - sf)
        out["mem_total_bytes"] = tot
        out["mem_avail_bytes"] = avail
        out["avail_pct"] = round((avail / tot) * 100.0, 1) if tot > 0 else None
        out["swap_total_bytes"] = st
        out["swap_used_bytes"] = su
    except OSError as exc:
        out["status"] = f"error:{exc}"

    # Check zram0 (lives in RAM, NOT disk!).
    zram_stat = "/sys/block/zram0/mm_stat"
    if os.path.isfile(zram_stat):
        try:
            with open(zram_stat, "r", encoding="utf-8") as zfh:
                parts = zfh.read().split()
            if len(parts) >= 2:
                out["zram_orig_bytes"] = int(parts[0])
                out["zram_compr_bytes"] = int(parts[1])
        except (OSError, ValueError):
            pass

    # Check non-zram swap files/partitions from /proc/swaps to know true disk-backed swap.
    if os.path.isfile("/proc/swaps"):
        disk_swap = 0
        try:
            with open("/proc/swaps", "r", encoding="utf-8") as fh:
                for line in fh.readlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 4 and "zram" not in cols[0]:
                        disk_swap += int(cols[3]) * 1024
        except (OSError, ValueError):
            pass
        out["swap_on_disk_bytes"] = disk_swap

    for kind, key in (("memory", "psi_mem_avg10"), ("io", "psi_io_avg10")):
        p = f"/proc/pressure/{kind}"
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8") as pfh:
                    raw = pfh.read()
                m = re.search(r"some\s+avg10=([0-9.]+)", raw)
                if m:
                    out[key] = float(m.group(1))
            except (OSError, ValueError):
                pass
    return out


def _probe_macos_memory() -> dict[str, Any]:
    out: dict[str, Any] = {
        "status": "ok",
        "mem_total_bytes": 0,
        "mem_avail_bytes": 0,
        "avail_pct": None,
        "swap_total_bytes": 0,
        "swap_used_bytes": 0,
        "swap_on_disk_bytes": 0,
        "memorystatus_level": None,
        "psi_mem_avg10": None,
        "psi_io_avg10": None,
    }
    try:
        r = subprocess.run(
            ["sysctl", "-n", "hw.memsize", "kern.memorystatus_level", "vm.swapusage"],
            capture_output=True,
            text=True,
            timeout=1.2,
        )
        if r.returncode == 0:
            lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
            if len(lines) >= 1 and lines[0].isdigit():
                out["mem_total_bytes"] = int(lines[0])
            if len(lines) >= 2 and lines[1].isdigit():
                lvl = int(lines[1])
                out["memorystatus_level"] = lvl
                out["avail_pct"] = float(lvl)
                if out["mem_total_bytes"] > 0:
                    out["mem_avail_bytes"] = int(out["mem_total_bytes"] * (lvl / 100.0))
            if len(lines) >= 3:
                m_tot = re.search(r"total\s*=\s*([0-9.]+)([MGK])", lines[2])
                m_used = re.search(r"used\s*=\s*([0-9.]+)([MGK])", lines[2])
                mult = {"K": 1024, "M": 1024**2, "G": 1024**3}
                if m_tot:
                    out["swap_total_bytes"] = int(float(m_tot.group(1)) * mult[m_tot.group(2)])
                if m_used:
                    out["swap_used_bytes"] = int(float(m_used.group(1)) * mult[m_used.group(2)])
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        out["status"] = f"error:{exc}"

    # Direct scandir of /System/Volumes/VM/swapfile* for exact swap bytes sitting on APFS container.
    vm_dir = "/System/Volumes/VM"
    swapfiles = 0
    if os.path.isdir(vm_dir):
        try:
            with os.scandir(vm_dir) as it:
                for ent in it:
                    if ent.name.startswith("swapfile"):
                        try:
                            swapfiles += ent.stat(follow_symlinks=False).st_size
                        except OSError:
                            pass
        except OSError:
            pass
    out["swap_on_disk_bytes"] = swapfiles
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
                for fname in ("diffdisk", "datadisk"):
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
    """Run RAM, swap, PSI, VM sparse disk & Docker probes in parallel under a hard 1.8s deadline."""
    t0 = time.monotonic()
    sys_name = platform.system()
    health = detect_engine("/").fs_health("/")

    mem_fn = _probe_macos_memory if sys_name == "Darwin" else _probe_linux_memory
    pool = ThreadPoolExecutor(max_workers=4)
    futs = {
        "mem": pool.submit(mem_fn),
        "vm": pool.submit(_probe_vm_sparse_disks),
        "docker": pool.submit(_probe_docker, deep),
        "top_rss": pool.submit(_top_rss_processes, 5),
    }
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

    mem = results["mem"] if isinstance(results["mem"], dict) else {"status": "timeout"}
    vm = results["vm"] if isinstance(results["vm"], dict) else {"status": "timeout"}
    docker = results["docker"] if isinstance(results["docker"], dict) else {"status": "timeout"}
    top_rss = results["top_rss"] if isinstance(results["top_rss"], list) else []

    swap_on_disk = int(mem.get("swap_on_disk_bytes", 0)) if mem.get("status") == "ok" else 0
    vm_reclaim = int(vm.get("reclaim_est_bytes", 0)) if vm.get("status") == "ok" else 0
    free_raw = health.df_free_bytes
    # Separate transient swap/VM pressure from structural disk free space!
    free_structural = free_raw + swap_on_disk + vm_reclaim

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
    if swap_on_disk >= 6 * 1024**3:
        top_str = ", ".join(f"{p['comm']} ({p['rss_bytes'] / (1024**2):.0f} MiB)" for p in top_rss[:3])
        actions.append(
            {
                "severity": "WARN",
                "kind": "swap-pressure",
                "summary": f"Disk-backed swapfiles consuming {swap_on_disk / (1024**3):.1f} GiB (transient RAM pressure, not file burn); top RSS: {top_str}",
                "command": "Close or restart top RSS workers before cutting CI runners or hibernating worktrees",
                "est_reclaim_bytes": swap_on_disk,
            }
        )
    psi_mem = mem.get("psi_mem_avg10")
    if isinstance(psi_mem, (int, float)) and psi_mem >= 20.0:
        actions.append(
            {
                "severity": "CRITICAL",
                "kind": "psi-memory-stall",
                "summary": f"Linux memory PSI avg10={psi_mem:.1f}% (system thrashing — protect interactive cockpit/dictation)",
                "command": "Pause heavy parallel builds/tests until memory PSI drops below 10%",
                "est_reclaim_bytes": 0,
            }
        )

    return {
        "engine": health.engine,
        "os": sys_name.lower(),
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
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
