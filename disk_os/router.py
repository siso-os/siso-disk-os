"""Fleet-aware routing for heavy CPU, RAM, disk, and CI workloads (zero SSH probing)."""
from __future__ import annotations

import json
import math
import os
import shlex
import time
from typing import Any

from disk_os.fleet import GUARD_FLOOR_GIB, LOCAL_ONLY, STATES, installed_profile, pressure_state
from disk_os.fleet_plane import (
    OPAQUE_ID_RE,
    default_fleet_config_path,
    default_heartbeat_path,
    display_node_id,
    validate_heartbeat,
    validate_numeric_heartbeat,
)

VALID_NEEDS = ("cpu", "ram", "disk", "ci", "any")
STALE_HB_S = 7200
SWAP_PENALTY_GB = 4.0
SWAP_REJECT_GB = 6.0


def _finite(val: Any) -> float | None:
    if type(val) in (int, float) and math.isfinite(val):
        return float(val)
    return None


def _clean_reason(text: str, limit: int = 240) -> str:
    return " ".join(text.split())[:limit]


def read_ci_hold(path: str | None) -> dict[str, Any]:
    """Safely parse an optional CI hold JSON file (fail-closed on unreadable/malformed files)."""
    if not path:
        return {"held": False, "reason": "", "source": ""}
    expanded = os.path.expanduser(str(path))
    if not os.path.exists(expanded):
        return {"held": False, "reason": "", "source": ""}
    try:
        with open(expanded, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"held": True, "reason": "unreadable ci hold file", "source": expanded}
    if not isinstance(data, dict):
        return {"held": True, "reason": "unreadable ci hold file", "source": expanded}

    stopped = data.get("stopped")
    if isinstance(stopped, dict) and stopped:
        why = str(stopped.get("why") or stopped.get("reason") or "ci stopped")
        return {"held": True, "reason": _clean_reason(why), "source": expanded}
    if isinstance(stopped, str) and stopped.strip():
        return {"held": True, "reason": _clean_reason(stopped), "source": expanded}
    if stopped is True:
        why = str(data.get("why") or data.get("reason") or "ci stopped")
        return {"held": True, "reason": _clean_reason(why), "source": expanded}

    held = data.get("held")
    if isinstance(held, dict) and held:
        why = held.get("why") or held.get("reason")
        if not why:
            keys = ", ".join(sorted(str(k) for k in held)[:3])
            why = f"ci held ({keys})"
        return {"held": True, "reason": _clean_reason(str(why)), "source": expanded}
    if isinstance(held, str) and held.strip():
        return {"held": True, "reason": _clean_reason(held), "source": expanded}
    if held is True:
        why = str(data.get("why") or data.get("reason") or "ci held")
        return {"held": True, "reason": _clean_reason(why), "source": expanded}

    return {"held": False, "reason": "", "source": expanded}


def _load_roster(config_path: str | None) -> list[dict[str, Any]]:
    cfg = config_path or default_fleet_config_path()
    if not cfg or not os.path.isfile(cfg):
        return []
    try:
        with open(cfg, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        nodes = raw.get("nodes") if isinstance(raw, dict) else None
        return [n for n in nodes if isinstance(n, dict)] if isinstance(nodes, list) else []
    except (OSError, ValueError):
        return []


def _read_cached_heartbeat(path: str | None = None) -> dict[str, Any] | None:
    hp = path or default_heartbeat_path()
    if not os.path.isfile(hp):
        return None
    try:
        with open(hp, "r", encoding="utf-8") as fh:
            hb = json.load(fh)
    except (OSError, ValueError):
        return None
    if isinstance(hb, dict) and (validate_heartbeat(hb)[0] or validate_numeric_heartbeat(hb)[0]):
        return hb
    return None


def _safe_ssh_target(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    s = val.strip()
    if not s or s.startswith("-") or any(ch.isspace() for ch in s):
        return ""
    return s


def _cpu_metrics(cpu: Any) -> tuple[float | None, float | None]:
    if not isinstance(cpu, dict):
        return (None, None)
    total = _finite(cpu.get("cores_total"))
    idle = _finite(cpu.get("cores_idle"))
    if total is None or idle is None or total <= 0:
        return (None, None)
    idle_clamped = max(0.0, min(idle, total))
    return (round((idle_clamped / total) * 100.0, 1), round(idle_clamped, 2))


def _pressure_to_snapshot(pr: dict[str, Any], policy: Any) -> dict[str, Any]:
    disk = pr.get("disk") if isinstance(pr.get("disk"), dict) else {}
    mem = pr.get("memory") if isinstance(pr.get("memory"), dict) else {}
    prof = str(getattr(policy, "profile", "") or installed_profile())
    floor_gb = float(GUARD_FLOOR_GIB.get(prof, 23.0))
    free_b = _finite(disk.get("free_bytes"))
    total_b = _finite(disk.get("total_bytes"))
    free_gb = (free_b / (1024**3)) if free_b is not None else -1.0
    total_gb = (total_b / (1024**3)) if total_b is not None else 0.0
    swap_b = _finite(mem.get("swap_on_disk_bytes"))
    swap_gb = (swap_b / (1024**3)) if swap_b is not None and swap_b >= 0 else None
    avail_pct = _finite(mem.get("host_avail_pct"))
    if avail_pct is None:
        avail_pct = _finite(mem.get("avail_pct"))
    state = pressure_state(int(free_b) if free_b is not None else None, int(floor_gb * (1024**3)))
    cpu_idle_pct, cpu_cores_idle = _cpu_metrics(pr.get("cpu"))
    return {
        "role": prof,
        "free_gb": free_gb,
        "total_gb": total_gb,
        "floor_gb": floor_gb,
        "disk_state": state,
        "avail_pct": avail_pct,
        "swap_gb": swap_gb,
        "psi10": _finite(mem.get("psi_mem_avg10")),
        "pressure_level": mem.get("pressure_level") if mem.get("pressure_level") in (2, 4) else None,
        "memorystatus_level": mem.get("memorystatus_level") if type(mem.get("memorystatus_level")) is int else None,
        "cpu_idle_pct": cpu_idle_pct,
        "cpu_cores_idle": cpu_cores_idle,
        "hb_age_s": 0,
    }


def _hb_to_snapshot(hb: dict[str, Any], now: float, extra_cpu: Any = None) -> dict[str, Any] | None:
    if validate_numeric_heartbeat(hb)[0]:
        free_gb = hb["free_mib"] / 1024.0
        total_gb = hb["total_mib"] / 1024.0
        floor_gb = hb["floor_mib"] / 1024.0
        cpu_idle_pct, cpu_cores_idle = _cpu_metrics(extra_cpu)
        return {
            "role": LOCAL_ONLY,
            "free_gb": free_gb,
            "total_gb": total_gb,
            "floor_gb": floor_gb,
            "disk_state": STATES[hb["state"]],
            "avail_pct": float(hb["ram_pct"]) if hb["ram_pct"] >= 0 else None,
            "swap_gb": (hb["swap_mib"] / 1024.0) if hb["swap_mib"] >= 0 else None,
            "psi10": None,
            "pressure_level": None,
            "memorystatus_level": None,
            "cpu_idle_pct": cpu_idle_pct,
            "cpu_cores_idle": cpu_cores_idle,
            "hb_age_s": max(0, int(now - hb["ts"])),
        }
    if not validate_heartbeat(hb)[0]:
        return None
    mem = hb["mem"]
    cpu_idle_pct, cpu_cores_idle = _cpu_metrics(extra_cpu if extra_cpu is not None else hb.get("cpu"))
    floor_gb = float(hb["disk"]["floor_gb"])
    free_gb = float(hb["disk"]["free_gb"])
    disk_state = hb["disk"].get("state") or pressure_state(int(free_gb * 1024**3), int(floor_gb * 1024**3))
    return {
        "role": str(hb["role"]),
        "free_gb": free_gb,
        "total_gb": float(hb["disk"]["total_gb"]),
        "floor_gb": floor_gb,
        "disk_state": str(disk_state),
        "avail_pct": _finite(mem.get("avail_pct")),
        "swap_gb": _finite(mem.get("swap_gb")),
        "psi10": _finite(mem.get("psi10")),
        "pressure_level": mem.get("pressure_level") if mem.get("pressure_level") in (2, 4) else None,
        "memorystatus_level": mem.get("memorystatus_level") if type(mem.get("memorystatus_level")) is int else None,
        "cpu_idle_pct": cpu_idle_pct,
        "cpu_cores_idle": cpu_cores_idle,
        "hb_age_s": max(0, int(now - float(hb["ts"]))),
    }


def _evaluate_candidate(
    target: str,
    node_id: str,
    is_local: bool,
    ssh_target: str,
    roster_entry: dict[str, Any] | None,
    snap: dict[str, Any] | None,
    status: str,
    need: str,
) -> dict[str, Any]:
    reasons: list[str] = []
    penalties = 0.0
    profile = str((roster_entry or {}).get("profile") or (snap or {}).get("role") or "")

    if status == "not-enrolled" or (roster_entry and roster_entry.get("enrolled") is False):
        reasons.append("not-enrolled")
    if not is_local and (status == "local-only" or profile == LOCAL_ONLY):
        reasons.append("local-only-peer")
    if not is_local and roster_entry is not None and not ssh_target:
        reasons.append("no-ssh-target")

    if snap is None:
        if "not-enrolled" not in reasons and "local-only-peer" not in reasons:
            reasons.append("no-valid-heartbeat")
        return {
            "target": target,
            "node": node_id,
            "is_local": is_local,
            "ssh": ssh_target,
            "role": profile,
            "eligible": False,
            "score": -999.0,
            "reasons": list(dict.fromkeys(reasons)),
            "metrics": {},
        }

    free_gb = snap["free_gb"]
    floor_gb = snap["floor_gb"]
    headroom_gb = round(free_gb - floor_gb, 2)
    avail_pct = snap["avail_pct"]
    swap_gb = snap["swap_gb"]
    psi10 = snap["psi10"]
    pressure_level = snap["pressure_level"]
    memstatus = snap["memorystatus_level"]
    cpu_idle_pct = snap["cpu_idle_pct"]
    hb_age_s = snap["hb_age_s"]
    disk_state = snap["disk_state"]

    # Hard rejection gates for live routing.
    if hb_age_s > STALE_HB_S:
        reasons.append(f"stale-heartbeat:{hb_age_s // 3600}h")
    if free_gb < 0 or headroom_gb <= 0:
        reasons.append("disk-below-floor")
    if disk_state in ("hold", "emergency"):
        reasons.append(f"disk-{disk_state}")
    if avail_pct is not None and avail_pct < 10.0:
        reasons.append("ram-low")
    if psi10 is not None and psi10 >= 20.0:
        reasons.append("memory-psi")
    if pressure_level == 4 or (memstatus is not None and memstatus < 20):
        reasons.append("memory-pressure-critical")

    if need == "cpu":
        if cpu_idle_pct is not None and cpu_idle_pct < 15.0:
            reasons.append("cpu-saturated")
        if swap_gb is not None and swap_gb >= SWAP_REJECT_GB:
            reasons.append("high-swap")
        if avail_pct is not None and avail_pct < 15.0:
            reasons.append("ram-low")
    elif need == "ram":
        if avail_pct is not None and avail_pct < 20.0:
            reasons.append("ram-low")
        if swap_gb is not None and swap_gb >= SWAP_PENALTY_GB:
            reasons.append("high-swap")
        if psi10 is not None and psi10 >= 15.0:
            reasons.append("memory-psi")
        if pressure_level == 2:
            reasons.append("memory-pressure")
    elif need == "disk":
        if headroom_gb < 5.0:
            reasons.append("disk-low")
    elif need == "any":
        if avail_pct is not None and avail_pct < 15.0:
            reasons.append("ram-low")
        if swap_gb is not None and swap_gb >= SWAP_REJECT_GB:
            reasons.append("high-swap")
        if cpu_idle_pct is not None and cpu_idle_pct < 15.0:
            reasons.append("cpu-saturated")

    # Smooth scoring & penalties.
    disk_score = min(40.0, max(0.0, headroom_gb) * 0.5)
    ram_score = (avail_pct * 0.4) if avail_pct is not None else 15.0
    cpu_score = (cpu_idle_pct * 0.4) if cpu_idle_pct is not None else 20.0

    if need == "disk":
        base = disk_score * 1.5 + ram_score * 0.5 + cpu_score * 0.5
    elif need == "ram":
        base = ram_score * 1.5 + disk_score * 0.5 + cpu_score * 0.5
    elif need == "cpu":
        base = cpu_score * 1.5 + ram_score * 0.75 + disk_score * 0.25
    else:
        base = disk_score * 0.8 + ram_score * 0.8 + cpu_score * 0.8

    if swap_gb is not None and swap_gb >= SWAP_PENALTY_GB:
        penalties += 40.0 + (20.0 if swap_gb >= SWAP_REJECT_GB else 0.0)
        reasons.append("swap-penalty")
    if psi10 is not None and psi10 >= 10.0:
        penalties += 25.0
    if pressure_level == 2:
        penalties += 25.0
    if floor_gb > 0 and headroom_gb < floor_gb * 0.4:
        penalties += 15.0
    if 3600 < hb_age_s <= STALE_HB_S:
        penalties += 10.0
    if avail_pct is None or swap_gb is None:
        penalties += 5.0
    if profile == "linux-vps":
        penalties += 30.0
    if is_local:
        base += 2.0

    reject_tags = {
        "not-enrolled", "local-only-peer", "no-ssh-target", "no-valid-heartbeat",
        "disk-below-floor", "disk-hold", "disk-emergency", "disk-low",
        "ram-low", "memory-psi", "memory-pressure", "memory-pressure-critical",
        "cpu-saturated", "high-swap",
    }
    eligible = not any(r in reject_tags or r.startswith("stale-heartbeat:") for r in reasons)

    return {
        "target": target,
        "node": node_id,
        "is_local": is_local,
        "ssh": ssh_target,
        "role": profile,
        "eligible": eligible,
        "score": round(base - penalties, 2),
        "reasons": list(dict.fromkeys(reasons)),
        "metrics": {
            "free_gb": round(free_gb, 2),
            "floor_gb": round(floor_gb, 2),
            "disk_headroom_gb": headroom_gb,
            "avail_pct": avail_pct,
            "swap_gb": round(swap_gb, 2) if swap_gb is not None else None,
            "psi10": psi10,
            "cpu_idle_pct": cpu_idle_pct,
            "cpu_cores_idle": snap["cpu_cores_idle"],
            "hb_age_s": hb_age_s,
            "disk_state": disk_state,
        },
    }


def _roster_lookup(roster: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], str]:
    by_id: dict[str, dict[str, Any]] = {}
    local_id = "n0"
    for entry in roster:
        nid = str(entry.get("id", ""))
        if nid:
            by_id[nid] = entry
        cid = entry.get("canonical_id")
        if isinstance(cid, str) and OPAQUE_ID_RE.fullmatch(cid):
            by_id[cid] = entry
        if not entry.get("ssh") and entry.get("enrolled") is not False and nid:
            local_id = nid
    return by_id, local_id


def route(
    policy: Any,
    need: str = "cpu",
    fleet_config_path: str | None = None,
    fleet_data: dict[str, Any] | None = None,
    local_pressure: dict[str, Any] | None = None,
    ci_hold_path: str | None = None,
    ci_command: str = "",
) -> dict[str, Any]:
    """Deterministically rank local, fleet, and CI targets without ever SSH-probing peers."""
    if need not in VALID_NEEDS:
        raise ValueError(f"invalid need {need!r}; expected one of {VALID_NEEDS}")

    now = time.time()
    effective_hold_path = getattr(policy, "ci_hold_file", "") if ci_hold_path is None else ci_hold_path
    ci_hold = read_ci_hold(effective_hold_path)
    ci_blocked_reason = ci_hold["reason"] if ci_hold["held"] else ""
    ci_cmd = str(ci_command or getattr(policy, "elsewhere", "") or "").strip()

    roster = _load_roster(fleet_config_path)
    by_id, local_id = _roster_lookup(roster)
    candidates: list[dict[str, Any]] = []
    seen_targets: set[str] = set()

    source_nodes = list((fleet_data or {}).get("nodes", [])) if fleet_data is not None else []
    if source_nodes:
        for item in source_nodes:
            if not isinstance(item, dict):
                continue
            nid = str(item.get("node") or "unknown")
            cid = item.get("canonical_id")
            r_entry = by_id.get(cid) if isinstance(cid, str) else None
            if r_entry is None:
                r_entry = by_id.get(nid)
            merged_for_display = dict(item)
            if r_entry and isinstance(r_entry.get("canonical_id"), str) and "canonical_id" not in merged_for_display:
                merged_for_display["canonical_id"] = r_entry["canonical_id"]
            target = display_node_id(merged_for_display)
            if target in seen_targets:
                continue
            seen_targets.add(target)

            if "is_local" in item:
                is_local = bool(item["is_local"])
            elif r_entry is not None:
                is_local = not r_entry.get("ssh") and r_entry.get("enrolled") is not False
            else:
                is_local = nid == local_id or nid == "n0"

            ssh_target = _safe_ssh_target((r_entry or {}).get("ssh") if r_entry is not None else item.get("ssh"))
            hb = item.get("heartbeat")
            snap: dict[str, Any] | None = None
            if is_local and isinstance(local_pressure, dict):
                snap = _pressure_to_snapshot(local_pressure, policy)
            elif isinstance(hb, dict):
                snap = _hb_to_snapshot(hb, now, extra_cpu=item.get("cpu"))
            candidates.append(
                _evaluate_candidate(
                    target=target,
                    node_id=nid,
                    is_local=is_local,
                    ssh_target=ssh_target,
                    roster_entry=r_entry,
                    snap=snap,
                    status=str(item.get("status") or ("ok" if snap else "unknown")),
                    need=need,
                )
            )

    # Ensure local node is evaluated if local_pressure or cached local heartbeat exists and wasn't in fleet_data.
    local_entry = by_id.get(local_id)
    local_target = display_node_id({"node": local_id, **({"canonical_id": local_entry["canonical_id"]} if local_entry and isinstance(local_entry.get("canonical_id"), str) else {})})
    if not any(c["is_local"] for c in candidates):
        local_snap: dict[str, Any] | None = None
        if isinstance(local_pressure, dict):
            local_snap = _pressure_to_snapshot(local_pressure, policy)
        elif fleet_data is None:
            cached = _read_cached_heartbeat()
            if cached is not None:
                local_snap = _hb_to_snapshot(cached, now)
        if local_snap is not None and local_target not in seen_targets:
            seen_targets.add(local_target)
            candidates.append(
                _evaluate_candidate(
                    target=local_target,
                    node_id=local_id,
                    is_local=True,
                    ssh_target="",
                    roster_entry=local_entry,
                    snap=local_snap,
                    status="ok",
                    need=need,
                )
            )

    # Surface roster peers when no fleet_data was passed (never SSH-probing them).
    if fleet_data is None:
        for entry in roster:
            nid = str(entry.get("id") or "")
            if not nid or (not entry.get("ssh") and entry.get("enrolled") is not False):
                continue
            target = display_node_id({"node": nid, **({"canonical_id": entry["canonical_id"]} if isinstance(entry.get("canonical_id"), str) else {})})
            if target in seen_targets:
                continue
            seen_targets.add(target)
            status = "not-enrolled" if entry.get("enrolled") is False else ("local-only" if entry.get("profile") == LOCAL_ONLY else "no-cached-heartbeat")
            candidates.append(
                _evaluate_candidate(
                    target=target,
                    node_id=nid,
                    is_local=False,
                    ssh_target=_safe_ssh_target(entry.get("ssh")),
                    roster_entry=entry,
                    snap=None,
                    status=status,
                    need=need,
                )
            )

    candidates.sort(key=lambda c: (0 if c["eligible"] else 1, -float(c["score"]), 0 if c["is_local"] else 1, str(c["target"])))
    eligible = [c for c in candidates if c["eligible"]]

    if need == "ci":
        if not ci_hold["held"] and ci_cmd:
            return {
                "need": need,
                "decision": "ci",
                "target": "ci",
                "command": ci_cmd,
                "reason": "ci available and not held",
                "ci_hold": ci_hold,
                "ci_blocked_reason": ci_blocked_reason,
                "candidates": candidates,
            }
        if eligible:
            best = eligible[0]
            cmd = "" if best["is_local"] else (f"ssh -- {shlex.quote(best['ssh'])}" if best["ssh"] else "")
            prefix = f"ci held ({ci_blocked_reason}); " if ci_hold["held"] else "ci command not configured; "
            return {
                "need": need,
                "decision": "local" if best["is_local"] else "remote",
                "target": best["target"],
                "command": cmd,
                "reason": f"{prefix}routing to {best['target']} (score {best['score']})",
                "ci_hold": ci_hold,
                "ci_blocked_reason": ci_blocked_reason,
                "candidates": candidates,
            }
        why = f"ci held ({ci_blocked_reason}) and no eligible fleet host" if ci_hold["held"] else "no ci command configured and no eligible fleet host"
        return {
            "need": need,
            "decision": "wait",
            "target": None,
            "command": "",
            "reason": why,
            "ci_hold": ci_hold,
            "ci_blocked_reason": ci_blocked_reason,
            "candidates": candidates,
        }

    if eligible:
        best = eligible[0]
        cmd = "" if best["is_local"] else (f"ssh -- {shlex.quote(best['ssh'])}" if best["ssh"] else "")
        m = best["metrics"]
        parts = [f"headroom={m['disk_headroom_gb']:.1f}G"]
        if m.get("avail_pct") is not None:
            parts.append(f"ram={m['avail_pct']:.0f}%")
        if m.get("swap_gb") is not None:
            parts.append(f"swap={m['swap_gb']:.1f}G")
        if m.get("cpu_idle_pct") is not None:
            parts.append(f"cpu_idle={m['cpu_idle_pct']:.0f}%")
        return {
            "need": need,
            "decision": "local" if best["is_local"] else "remote",
            "target": best["target"],
            "command": cmd,
            "reason": f"best eligible {need} host ({', '.join(parts)})",
            "ci_hold": ci_hold,
            "ci_blocked_reason": ci_blocked_reason,
            "candidates": candidates,
        }

    if not ci_hold["held"] and ci_cmd:
        return {
            "need": need,
            "decision": "ci",
            "target": "ci",
            "command": ci_cmd,
            "reason": f"no eligible local or fleet host for {need}; routing to ci",
            "ci_hold": ci_hold,
            "ci_blocked_reason": ci_blocked_reason,
            "candidates": candidates,
        }

    wait_why = (
        f"no eligible host for {need} and ci held ({ci_blocked_reason})"
        if ci_hold["held"]
        else f"no eligible host for {need} and no ci command configured"
    )
    return {
        "need": need,
        "decision": "wait",
        "target": None,
        "command": "",
        "reason": wait_why,
        "ci_hold": ci_hold,
        "ci_blocked_reason": ci_blocked_reason,
        "candidates": candidates,
    }


def format_route(result: dict[str, Any]) -> str:
    """Render a crisp plain-text summary of a routing decision."""
    lines = [
        f"ROUTE ({result.get('need', 'cpu')}): {str(result.get('decision', 'wait')).upper()} -> {result.get('target') or 'none'}",
        f"  Reason: {result.get('reason', '')}",
    ]
    if result.get("ci_blocked_reason"):
        lines.append(f"  CI blocked: {result['ci_blocked_reason']}")
    if result.get("command"):
        lines.append(f"  Command: {result['command']}")
    for cand in result.get("candidates", [])[:8]:
        tag = "OK" if cand.get("eligible") else "SKIP"
        loc = "local" if cand.get("is_local") else "remote"
        extra = f" [{', '.join(cand['reasons'])}]" if cand.get("reasons") else ""
        lines.append(f"  [{tag:4s}] {cand.get('target')} ({loc}, score={cand.get('score')}){extra}")
    return "\n".join(lines)
