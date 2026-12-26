"""Login status from bounded local snapshots. Never load policy or run a probe."""
from __future__ import annotations

import json
import os
import stat
import time

STALE_S = 7200  # same two missed hourly readings as the fleet page
STATES = ("healthy", "watch", "constrained", "hold", "emergency")


def _read(path: str) -> dict:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                raw = os.read(fd, 4097)
                if len(raw) <= 4096:
                    value = json.loads(raw)
                    if isinstance(value, dict):
                        return value
        finally:
            os.close(fd)
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def _number(value: object) -> bool:
    return type(value) in (int, float) and 0 <= value < 2**63


def render() -> str:
    root = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    state_dir = os.path.join(root, "siso-disk")
    hb = _read(os.path.join(state_dir, "heartbeat.json"))
    now = time.time()
    if not hb:
        return "DISK IDLE | no heartbeat yet"
    if not _number(hb.get("ts")) or not 0 <= now - hb["ts"] <= STALE_S:
        return "DISK IDLE | stale heartbeat"
    invalid = "DISK IDLE | invalid heartbeat"
    if hb.get("v") == 2:
        index = hb.get("state")
        if type(index) is not int or not 0 <= index < len(STATES):
            return invalid
        state = STATES[index]
        free, floor = hb.get("free_mib"), hb.get("floor_mib")
        if not (_number(free) and _number(floor)):
            return invalid
        free, floor = free / 1024, floor / 1024
    else:
        disk = hb.get("disk")
        if not isinstance(disk, dict):
            return invalid
        state, free, floor = disk.get("state"), disk.get("free_gb"), disk.get("floor_gb")
        if state not in STATES or not (_number(free) and _number(floor)):
            return invalid

    level = "CRIT" if free < floor or state in ("hold", "emergency") else "WARN" if state != "healthy" else "OK"
    parts = [f"DISK {level}", f"{free:.0f} GiB free", f"floor {floor:g}"]
    burn = hb.get("burn")
    if isinstance(burn, dict) and _number(burn.get("days_to_floor")):
        parts.append(f"{burn['days_to_floor']:.0f}d runway")
    # The heartbeat time is not a guard run. Only show optional, timestamped local summaries.
    guard = _read(os.path.join(state_dir, "guard.json")).get("ts")
    if _number(guard) and guard <= now:
        parts.append(f"guard {int(now - guard) // 60}m")
    fleet = _read(os.path.join(state_dir, "fleet.json"))
    ok, total = fleet.get("ok"), fleet.get("total")
    if (_number(fleet.get("ts")) and 0 <= now - fleet["ts"] <= STALE_S
            and type(ok) is int and type(total) is int and 0 <= ok <= total < 1000000):
        parts.append(f"fleet {ok}/{total}")
    return " | ".join(parts)
