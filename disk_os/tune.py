"""Compare a host with the agent workload baseline. Only emit staged Linux files."""
from __future__ import annotations

import os
from pathlib import Path
import platform
import resource

from disk_os import pressure, topology

SYSCTLS = {
    "fs.inotify.max_user_watches": 524288,
    "fs.inotify.max_user_instances": 1024,
    "vm.max_map_count": 1048576,
}
SOFT_FILES = 65536
HARD_FILES = 1048576


def _sysctl(key):
    try:
        return int(Path("/proc/sys", *key.split(".")).read_text())
    except (OSError, ValueError):
        return None


def audit_tune(paths=None) -> dict:
    """Report unavailable measurements separately from baseline violations."""
    system = platform.system()
    checks = []

    def check(name, actual, expected, ok):
        status = "unknown" if actual is None else "ok" if ok else "warn"
        checks.append(dict(name=name, actual=actual, expected=expected, status=status))

    if system == "Linux":
        for name, minimum in SYSCTLS.items():
            value = _sysctl(name)
            check(name, value, f">= {minimum}", value is not None and value >= minimum)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    check("RLIMIT_NOFILE", soft, f">= {SOFT_FILES}", soft == resource.RLIM_INFINITY or soft >= SOFT_FILES)

    mem = pressure.collect_memory()
    reasons = pressure.memory_pressure_reasons(mem)
    check("available RAM (%)", mem.get("avail_pct"), ">= 10", "memory-low" not in reasons)
    if system == "Linux":
        check("memory PSI avg10 (%)", mem.get("psi_mem_avg10"), "< 20", "memory-psi" not in reasons)
    elif system == "Darwin":
        check("memory pressure", mem.get("pressure_level"), "normal", "memory-pressure" not in reasons)
    total, used = mem.get("swap_total_bytes"), mem.get("swap_used_bytes")
    free = total - used if total is not None and used is not None else None
    if system == "Linux" or total:
        check("swap free (bytes)", free, "> 0", free is not None and free > 0)

    cache = Path(os.getenv("XDG_CACHE_HOME") or Path.home() / ".cache")
    data = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local/share")
    stores = [os.getenv("npm_config_cache") or Path.home() / ".npm",
              os.getenv("UV_CACHE_DIR") or cache / "uv",
              os.getenv("PNPM_STORE_DIR") or data / "pnpm/store"]
    layout = topology.audit_layout(paths or [os.getcwd()], stores)
    for root in layout["roots"]:
        check(f"CoW {root['path']}", root["method"] if root["supported"] else root["reason"],
              "strict clone", root["supported"])
        if system == "Linux":
            check(f"noatime {root['path']}", root["options"] or None,
                  "noatime", "noatime" in root["options"])
    check("EXDEV boundaries", len(layout["cross_mounts"]), "0", not layout["cross_mounts"])
    return dict(os=system, checks=checks, layout=layout, memory=mem, nofile_hard=hard,
                ok=all(c["status"] == "ok" for c in checks))


def emit_dropins(out_dir) -> dict:
    """Stage four removable files. Never edit a live setting or replace a file."""
    root = Path(out_dir).expanduser().resolve()
    if root == Path("/"):
        raise ValueError("select a staging directory outside the live configuration")
    manager = f"[Manager]\nDefaultLimitNOFILE={SOFT_FILES}:{HARD_FILES}\n"
    payloads = {
        "sysctl.d": "".join(f"{key} = {value}\n" for key, value in SYSCTLS.items()),
        "security/limits.d": f"* soft nofile {SOFT_FILES}\n* hard nofile {HARD_FILES}\n",
        "systemd/system.conf.d": manager,
        "systemd/user.conf.d": manager,
    }
    files = {root / "etc" / folder / "90-siso-disk.conf": text for folder, text in payloads.items()}
    for path in files:
        if path.resolve() != path or os.path.lexists(path):
            raise ValueError(f"refusing existing file or symlink in output path {path}")
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="ascii") as output:
            output.write(text)
    return {"files": list(map(str, files)), "applied": False}
