"""Sanitized (<1 KB) fleet heartbeat, Theil-Sen burn-rate predictor, SSH collector & T3-native HTML renderer."""
from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait
import html
import json
import math
import os
import re
import sqlite3
import subprocess
import time
from typing import Any

from disk_os.fleet import GUARD_FLOOR_GIB, LOCAL_ONLY, STATES, installed_profile, pressure_state, previous_state
from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.pressure import collect_pressure, memory_pressure_reasons
from disk_os.tracker import default_runs_log_path, list_issues

from disk_os.release import VERSION
MEASURED_DF_VERSION = (2, 7, 0)
STALE_SCAN_S = 3 * 3600  # hourly scan timer missed 3 runs
LEARN_MIN_SAMPLES = 6  # Theil-Sen is robust on few points, but not on one or two
LEARN_MIN_SPAN_S = 12 * 3600
HEARTBEAT_MAX_BYTES = 1024
OPAQUE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,15}$")
ALLOWED_ROLES = frozenset({*GUARD_FLOOR_GIB, "unknown"})
ALLOWED_OS = frozenset({"linux", "darwin", "unknown"})
ALLOWED_FS = frozenset({"btrfs", "apfs", "ext4", "xfs", "generic", "unknown"})
FORBIDDEN_STR_CHARS = ("/", "\\", "@", " ")


def _state_dir() -> str:
    return os.path.join(
        os.environ.get("XDG_STATE_HOME", os.path.join(os.path.expanduser("~"), ".local", "state")),
        "siso-disk",
    )


def default_history_path() -> str:
    return os.path.join(_state_dir(), "history.jsonl")


def default_heartbeat_path() -> str:
    return os.path.join(_state_dir(), "heartbeat.json")


def default_fleet_config_path() -> str:
    return os.path.join(
        os.environ.get("XDG_CONFIG_HOME", os.path.join(os.path.expanduser("~"), ".config")),
        "siso-disk",
        "fleet.json",
    )


def _is_finite_num(val: Any) -> bool:
    try:
        return type(val) in (int, float) and math.isfinite(val)
    except OverflowError:
        return False


def validate_numeric_heartbeat(hb: dict) -> tuple[bool, str]:
    keys = {"v", "ts", "free_mib", "total_mib", "floor_mib", "ram_pct", "swap_mib", "state"}
    if not isinstance(hb, dict) or set(hb) != keys:
        return False, "numeric-keys"
    if any(type(n) is not int or not -1 <= n < 2**63 for n in hb.values()):
        return False, "numeric-values"
    if (hb["v"] != 2 or hb["ram_pct"] > 100 or not 0 <= hb["state"] < len(STATES)
            or min(hb["ts"], hb["floor_mib"], hb["free_mib"]) < 0 or hb["free_mib"] > hb["total_mib"]
            or len(json.dumps(hb).encode()) >= 1024):
        return False, "numeric-range"
    return True, "ok"


def validate_heartbeat(hb: dict[str, Any]) -> tuple[bool, str]:
    """Fail-closed nested schema + finite-number + privacy validator (INV-06/INV-14; <=1 KB)."""
    if not isinstance(hb, dict):
        return (False, "not-a-dict")
    try:
        raw = json.dumps(hb, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        return (False, f"non-json-or-nan:{exc}")
    if len(raw) > HEARTBEAT_MAX_BYTES:
        return (False, f"exceeds-{HEARTBEAT_MAX_BYTES}-bytes:{len(raw)}")

    required_top = {"v", "node", "role", "os", "fs", "ts", "disk", "mem", "vm", "db", "wt", "burn", "ap", "scan_age_s", "ver"}
    if set(hb.keys()) != required_top:
        return (False, f"unexpected-keys:{sorted(set(hb.keys()) ^ required_top)}")
    if hb["v"] != 1:
        return (False, f"bad-schema-version:{hb['v']}")
    if not isinstance(hb["node"], str) or not OPAQUE_ID_RE.fullmatch(hb["node"]):
        return (False, f"invalid-opaque-node-id:{hb['node']!r}")
    if not isinstance(hb["role"], str) or hb["role"] not in ALLOWED_ROLES or hb["role"] == LOCAL_ONLY:
        return (False, f"invalid-role:{hb['role']!r}")
    if not isinstance(hb["os"], str) or hb["os"] not in ALLOWED_OS:
        return (False, f"invalid-os:{hb['os']!r}")
    if not isinstance(hb["fs"], str) or hb["fs"] not in ALLOWED_FS:
        return (False, f"invalid-fs:{hb['fs']!r}")
    if not isinstance(hb["ver"], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", hb["ver"]):
        return (False, f"invalid-ver:{hb['ver']!r}")
    if not _is_finite_num(hb["ts"]) or not _is_finite_num(hb["scan_age_s"]):
        return (False, "non-finite-ts-or-scan-age")

    nested_schema: dict[str, dict[str, bool]] = {
        "disk": {"total_gb": False, "free_gb": False, "free_struct_gb": False, "floor_gb": False},
        "mem": {"avail_pct": True, "swap_gb": True, "psi10": True},
        "vm": {"sparse_gb": False, "reclaim_est_gb": False},
        "db": {"largest_gb": True, "freelist_pct": True},
        "wt": {"n": True, "idle48": True, "hib_gb": True},
        "burn": {"gbpd_24h": False, "gbpd_7d": False, "days_to_floor": False},
        "ap": {"last_ok_h": False, "reclaimed_gb_24h": True, "p1": False},
    }
    if isinstance(hb["disk"], dict) and "state" in hb["disk"]:
        if hb["disk"]["state"] not in STATES:
            return False, "invalid-state"
        nested_schema["disk"]["state"] = False
    # A Darwin warning can be independent of available bytes. Normal readings keep the v1 shape.
    if hb["os"] == "darwin" and isinstance(hb["mem"], dict):
        if "pressure_level" in hb["mem"]:
            if hb["mem"]["pressure_level"] not in (2, 4):
                return (False, "invalid-memory-pressure")
            nested_schema["mem"]["pressure_level"] = False
        if "memorystatus_level" in hb["mem"]:
            level = hb["mem"]["memorystatus_level"]
            if type(level) is not int or not 0 <= level < 20:
                return (False, "invalid-memorystatus")
            nested_schema["mem"]["memorystatus_level"] = False
    for sec, fields in nested_schema.items():
        sub = hb.get(sec)
        if not isinstance(sub, dict) or set(sub.keys()) != set(fields.keys()):
            return (False, f"bad-nested-section:{sec}")
        for fk, allow_none in fields.items():
            if sec == "disk" and fk == "state":
                continue
            fv = sub[fk]
            if fv is None:
                if not allow_none:
                    return (False, f"null-disallowed:{sec}.{fk}")
            elif not _is_finite_num(fv):
                return (False, f"non-numeric:{sec}.{fk}")
            elif sec == "mem" and (fv < 0 or (fk in ("avail_pct", "psi10") and fv > 100)):
                return (False, f"invalid-range:{sec}.{fk}")
            elif sec == "disk" and fv < 0:
                return (False, f"negative-disk:{fk}")

    return (True, "ok")


def _load_history(history_path: str, max_age_days: int = 90) -> list[dict[str, Any]]:
    if not os.path.isfile(history_path):
        return []
    now = time.time()
    cutoff = now - max_age_days * 86400
    rows: list[dict[str, Any]] = []
    try:
        with open(history_path, "r", encoding="utf-8", errors="ignore") as fh:
            for ln in fh:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    rec = json.loads(ln)
                    if (
                        isinstance(rec, dict)
                        and _is_finite_num(rec.get("ts"))
                        and _is_finite_num(rec.get("free_struct_gb", rec.get("free_gb")))
                        and cutoff <= float(rec["ts"]) <= now
                    ):
                        rec.setdefault("free_struct_gb", rec.get("free_gb"))
                        rows.append(rec)
                except (json.JSONDecodeError, ValueError, TypeError):
                    continue
    except OSError:
        return []
    rows.sort(key=lambda r: float(r.get("ts", 0)))
    return rows


def record_history_sample(
    free_gb: float,
    free_struct_gb: float,
    swap_gb: float,
    reclaimed_event: bool = False,
    history_path: str | None = None,
    mem: dict[str, Any] | None = None,
    free_bytes: int | None = None,
) -> None:
    hp = history_path or default_history_path()
    os.makedirs(os.path.dirname(hp), mode=0o700, exist_ok=True)
    now = int(time.time())
    existing = _load_history(hp, max_age_days=90)
    # Dedupe: keep at most 1 non-event sample per 50 minutes to avoid spamming history.jsonl.
    if existing and not reclaimed_event and (now - int(existing[-1].get("ts", 0))) < 3000:
        return
    sample = {
        "ts": now,
        "free_gb": round(free_gb, 2),
        "free_struct_gb": round(free_struct_gb, 2),
        "swap_gb": round(swap_gb, 2),
        "event": bool(reclaimed_event),
    }
    # Local replay uses exact raw free space and host RAM. Never persist the full probe (e.g. process names).
    if free_bytes is not None:
        sample["free_bytes"] = free_bytes if type(free_bytes) is int and free_bytes >= 0 else None
    if mem is not None:
        fields = {
            "ram_total_bytes": mem.get("host_mem_total_bytes", mem.get("mem_total_bytes")),
            "ram_avail_bytes": mem.get("host_mem_avail_bytes", mem.get("mem_avail_bytes")),
            "psi_mem_avg10": mem.get("psi_mem_avg10"),
            "pressure_level": mem.get("pressure_level"),
            "memorystatus_level": mem.get("memorystatus_level"),
        }
        sample.update({k: v if _is_finite_num(v) else None for k, v in fields.items()})
    existing.append(sample)
    tmp = f"{hp}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        for row in existing[-2400:]:
            fh.write(json.dumps(row, separators=(",", ":")) + "\n")
    os.replace(tmp, hp)


def _theil_sen_burn_gbpd(samples: list[dict[str, Any]], max_gap_s: float = 6 * 3600.0) -> float:
    """Median GiB/day lost, or -1 while learning. Zero is reserved for measured flat or rising space."""
    if len(samples) < LEARN_MIN_SAMPLES:
        return -1.0
    # Split into contiguous segments: break at reclaim events or gaps > 6h (laptop sleep).
    segments: list[list[dict[str, Any]]] = []
    cur: list[dict[str, Any]] = [samples[0]]
    for prev, nxt in zip(samples, samples[1:]):
        dt = float(nxt["ts"]) - float(prev["ts"])
        df = float(nxt["free_struct_gb"]) - float(prev["free_struct_gb"])
        # Break segment on sleep gap, explicit event, or sudden >2 GiB jump up (manual reclaim/fstrim).
        if dt <= 0 or dt >= max_gap_s or nxt.get("event") or df > 2.0:
            if len(cur) >= 2:
                segments.append(cur)
            cur = [nxt]
        else:
            cur.append(nxt)
    if len(cur) >= 2:
        segments.append(cur)

    slopes: list[float] = []
    support: set[float] = set()
    for seg in segments:
        # Cap pairwise combinations per segment cleanly.
        pts = seg[-48:]
        n = len(pts)
        for i in range(n):
            ti = float(pts[i]["ts"])
            fi = float(pts[i]["free_struct_gb"])
            for j in range(i + 1, n):
                tj = float(pts[j]["ts"])
                dt_days = (tj - ti) / 86400.0
                if dt_days < (15.0 / 1440.0):
                    continue
                support.update((ti, tj))
                # Burn rate is POSITIVE when free_struct drops.
                burn = (fi - float(pts[j]["free_struct_gb"])) / dt_days
                slopes.append(burn)

    # Isolated readings around a sleep or reclaim cannot lend confidence to a different segment.
    if len(support) < LEARN_MIN_SAMPLES or max(support) - min(support) < LEARN_MIN_SPAN_S:
        return -1.0
    slopes.sort()
    mid = len(slopes) // 2
    median = slopes[mid] if len(slopes) % 2 == 1 else (slopes[mid - 1] + slopes[mid]) / 2.0
    return round(max(0.0, median), 2)


def compute_burn_metrics(
    free_gb: float,
    floor_gb: float,
    history_path: str | None = None,
    free_struct_gb: float | None = None,
) -> dict[str, Any]:
    hp = history_path or default_history_path()
    now = time.time()
    all_rows = _load_history(hp, max_age_days=14)
    rows_7d = [r for r in all_rows if (now - float(r.get("ts", 0))) <= 7 * 86400]
    rows_24h = [r for r in all_rows if (now - float(r.get("ts", 0))) <= 86400]
    gbpd_7d = _theil_sen_burn_gbpd(rows_7d)
    gbpd_24h = _theil_sen_burn_gbpd(rows_24h)
    eff_burn = gbpd_24h if gbpd_7d >= 0 and gbpd_24h >= 2.0 * gbpd_7d else gbpd_7d
    # Conservative days_to_floor computed from RAW free_gb (never padded with optimistic VM reclaim guesses!).
    headroom = max(0.0, free_gb - floor_gb)
    if headroom == 0:
        days_to_floor = 0.0  # A current breach is known even when the rate is unknown.
    elif eff_burn < 0:
        days_to_floor = -1.0
    elif eff_burn <= 0.01:
        days_to_floor = 999.0
    else:
        days_to_floor = round(headroom / eff_burn, 1)
    spark = [round(float(r.get("free_struct_gb", r.get("free_gb", 0))), 1) for r in rows_7d[-24:]]
    return {
        "gbpd_24h": gbpd_24h,
        "gbpd_7d": gbpd_7d,
        "days_to_floor": min(999.0, days_to_floor),
        "samples": len(rows_7d),
        "sparkline": spark,
    }


def _read_latest_scan_metrics(index_db_path: str) -> dict[str, Any]:
    """Read worktree + watched-DB rollups from the newest scan snapshot.

    Any field this cannot read stays None ("unknown"), never 0: a silent 0 renders as
    "All clear" and hides a 9 GiB DB or 250 lanes (ops/SOLVED-ISSUES.md, heartbeat-zeros).
    """
    out: dict[str, Any] = {"scan_age_s": -1, "wt_n": None, "wt_idle48": None, "largest_db_gb": None, "freelist_pct": None}
    if not os.path.isfile(index_db_path):
        return out
    try:
        conn = sqlite3.connect(f"file:{index_db_path}?mode=ro", uri=True, timeout=0.5)
    except sqlite3.Error:
        return out
    try:
        conn.execute("PRAGMA query_only=ON")
        row = conn.execute("SELECT id, ts FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            return out
        snap_id, snap_ts = int(row[0]), int(row[1])
        out["scan_age_s"] = max(0, int(time.time()) - snap_ts)
        cutoff_ns = int((time.time() - 48 * 3600) * 1e9)
        try:
            n_row = conn.execute("SELECT COUNT(*) FROM worktrees WHERE snapshot_id=?", (snap_id,)).fetchone()
            out["wt_n"] = int(n_row[0] or 0)
            idle_row = conn.execute(
                "SELECT COUNT(*) FROM worktrees w JOIN worktree_cache c ON c.path = w.path "
                "WHERE w.snapshot_id=? AND MAX(c.root_mtime_ns, c.git_index_mtime_ns, c.git_head_mtime_ns) < ?",
                (snap_id, cutoff_ns),
            ).fetchone()
            out["wt_idle48"] = int(idle_row[0] or 0)
        except sqlite3.Error:
            pass
        try:
            db_row = conn.execute(
                "SELECT main_bytes + wal_bytes, freelist_bytes FROM watched_dbs WHERE snapshot_id=? "
                "ORDER BY (main_bytes + wal_bytes) DESC LIMIT 1",
                (snap_id,),
            ).fetchone()
            if db_row is None:
                out["largest_db_gb"], out["freelist_pct"] = 0.0, 0
            else:
                tot = int(db_row[0] or 0)
                fl = int(db_row[1] or 0)
                out["largest_db_gb"] = round(tot / (1024**3), 2)
                out["freelist_pct"] = int(round((fl / tot) * 100)) if tot > 0 else 0
        except sqlite3.Error:
            pass
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return out


def _run_metrics(path: str, now: int) -> tuple[float, float | None, float | None]:
    """Latest applied run, signed change in free space over applied windows and logical hibernation.

    The run lock serializes these windows. Other processes can write during a run, so a
    negative delta is valid. A day with an unmeasured run cannot give a complete total.
    """
    latest = 0
    net = hib = 0
    measured = hib_known = True
    seen: set[tuple[int, int, int]] = set()
    try:
        # Stream the append-only ledger. A busy day can span more than the last 50 lines.
        with open(path, "rb") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(r, dict) or r.get("mode") != "apply":
                    continue
                ts = r.get("ts")
                if type(ts) is not int or not 0 < ts <= now:
                    continue
                latest = max(latest, ts)
                if now - ts > 86400:
                    continue
                before, after = r.get("df_free_before_bytes"), r.get("df_free_after_bytes")
                if not all(type(b) is int and 0 <= b < 2**64 for b in (before, after)):
                    measured = hib_known = False
                    continue
                # v2.6 records have no run ID. Replayed copies share the same measurement window.
                key = (ts, before, after)
                if key in seen:
                    continue
                seen.add(key)
                net += after - before
                amount = r.get("l1_5_reclaimed_bytes")
                if type(amount) is int and 0 <= amount < 2**64:
                    hib += amount
                else:
                    hib_known = False
    except OSError:
        return -1.0, None, None
    return (
        round((now - latest) / 3600, 1) if latest else -1.0,
        round(net / 1024**3, 2) if seen and measured else None,
        round(hib / 1024**3, 2) if seen and hib_known else None,
    )


def normalize_node_id(node_id: str, default: str = "n0") -> str:
    """Normalize an opaque node identifier consistently across heartbeat, fetch, and label lookup."""
    clean = re.sub(r"[^a-z0-9_-]", "", str(node_id).lower())[:16] or default
    if not clean[0].isalnum():
        clean = "n" + clean[:15]
    return clean


def build_heartbeat(
    policy: Policy,
    store: LeaseStore | None = None,
    node_id: str = "n0",
    role: str | None = None,
    floor_gb: float | None = None,
    record_history: bool = True,
    history_path: str | None = None,
    heartbeat_path: str | None = None,
    index_db_path: str | None = None,
    issues_path: str | None = None,
    runs_path: str | None = None,
    strict_numeric: bool = False,
) -> dict[str, Any]:
    """Build and strictly validate a <=1 KB sanitized heartbeat (zero paths, secrets, or tenant names)."""
    clean_node = normalize_node_id(node_id, default="n0")

    pr = collect_pressure(deep=False, deadline_s=1.8)
    sys_os = pr["os"] if pr["os"] in ALLOWED_OS else "unknown"
    fs_eng = pr["engine"] if pr["engine"] in ALLOWED_FS else "unknown"
    inferred_role = role or ("mac-server" if sys_os == "darwin" else "linux-workstation")
    if LOCAL_ONLY in (installed_profile(), policy.profile, inferred_role):
        inferred_role = LOCAL_ONLY
        strict_numeric = True
    if inferred_role not in ALLOWED_ROLES:
        inferred_role = "unknown"
    if floor_gb is None:
        floor_gb = GUARD_FLOOR_GIB.get(inferred_role, 23.0)

    disk = pr["disk"]
    total_gb = round(disk["total_bytes"] / (1024**3), 1)
    # Round only for display. One byte below the guard floor must still be a breach.
    free_gb = disk["free_bytes"] / (1024**3)
    free_struct_gb = round(disk["free_structural_bytes"] / (1024**3), 2)

    mem = pr["memory"]
    swap = mem.get("swap_on_disk_bytes")
    swap_gb = round(swap / 1024**3, 2) if _is_finite_num(swap) and swap >= 0 else None
    # A timer's own MemoryMax does not describe the host.
    ram = {
        "avail_pct": mem.get("host_avail_pct", mem.get("avail_pct")),
        "swap_gb": swap_gb,
        "psi10": mem.get("psi_mem_avg10"),
    }
    if sys_os == "darwin":
        if mem.get("pressure_level") in (2, 4):
            ram["pressure_level"] = mem["pressure_level"]
        level = mem.get("memorystatus_level")
        if type(level) is int and 0 <= level < 20:
            ram["memorystatus_level"] = level

    vm = pr["vm"]
    vm_sparse_gb = round(int(vm.get("total_allocated_bytes", 0)) / (1024**3), 1)
    vm_reclaim_gb = round(int(vm.get("reclaim_est_bytes", 0)) / (1024**3), 1)

    # Skip recording a history sample if memory probe timed out (prevents phantom swap=0 burn-rate spikes!).
    if record_history and mem.get("status") == "ok" and swap_gb is not None:
        try:
            record_history_sample(free_gb, free_struct_gb, swap_gb, history_path=history_path,
                                  mem=mem, free_bytes=disk["free_bytes"])
        except OSError as exc:
            raise ValueError("could not save local capacity history") from exc

    hb_path = heartbeat_path or default_heartbeat_path()
    state = pressure_state(disk["free_bytes"], int(floor_gb * 1024**3), previous_state(hb_path))
    if strict_numeric:
        numeric = {"v": 2, "ts": int(time.time()), "free_mib": disk["free_bytes"] // 2**20,
                   "total_mib": disk["total_bytes"] // 2**20, "floor_mib": int(floor_gb * 1024),
                   "ram_pct": int(ram["avail_pct"]) if ram["avail_pct"] is not None else -1,
                   "swap_mib": swap // 2**20 if type(swap) is int else -1, "state": STATES.index(state)}
        if not validate_numeric_heartbeat(numeric)[0]:
            raise ValueError("invalid numeric heartbeat")
        return _publish(numeric, hb_path, record_history or heartbeat_path is not None)

    burn = compute_burn_metrics(free_gb=free_gb, floor_gb=floor_gb, history_path=history_path, free_struct_gb=free_struct_gb)
    idx_path = index_db_path or os.path.join(_state_dir(), "index.sqlite")
    scan_m = _read_latest_scan_metrics(idx_path)

    now = int(time.time())
    last_ok_h, net_gb, hib_gb = _run_metrics(runs_path or default_runs_log_path(), now)

    open_issues = list_issues(scope="local", status="open", local_path=issues_path)
    p1_count = sum(1 for i in open_issues if i.get("severity") in ("CRITICAL", "HIGH", "WARN"))

    hb: dict[str, Any] = {
        "v": 1,
        "node": clean_node,
        "role": inferred_role,
        "os": sys_os,
        "fs": fs_eng,
        "ts": now,
        "disk": {
            "total_gb": total_gb,
            "free_gb": free_gb,
            "free_struct_gb": free_struct_gb,
            "floor_gb": floor_gb,
            "state": state,
        },
        "mem": ram,
        "vm": {
            "sparse_gb": vm_sparse_gb,
            "reclaim_est_gb": vm_reclaim_gb,
        },
        "db": {
            "largest_gb": scan_m["largest_db_gb"],
            "freelist_pct": scan_m["freelist_pct"],
        },
        "wt": {
            "n": scan_m["wt_n"],
            "idle48": scan_m["wt_idle48"],
            "hib_gb": hib_gb,
        },
        "burn": {
            "gbpd_24h": burn["gbpd_24h"],
            "gbpd_7d": burn["gbpd_7d"],
            "days_to_floor": burn["days_to_floor"],
        },
        "ap": {
            "last_ok_h": last_ok_h,
            "reclaimed_gb_24h": net_gb,
            "p1": p1_count,
        },
        "scan_age_s": scan_m["scan_age_s"],
        "ver": VERSION,
    }
    ok, why = validate_heartbeat(hb)
    if not ok:
        raise ValueError(f"heartbeat failed privacy/schema validation: {why}")

    return _publish(hb, hb_path, record_history or heartbeat_path is not None)


def _publish(hb: dict, hb_path: str, save: bool) -> dict:
    if save:
        try:
            os.makedirs(os.path.dirname(hb_path), mode=0o700, exist_ok=True)
            tmp = f"{hb_path}.tmp.{os.getpid()}"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(hb, fh, separators=(",", ":"), sort_keys=True)
            os.replace(tmp, hb_path)
        except OSError as exc:
            raise ValueError("could not save local heartbeat") from exc
    return hb


def _fetch_remote_heartbeat(entry: dict[str, Any]) -> dict[str, Any]:
    node_id = str(entry.get("id", "remote")).lower()
    if not OPAQUE_ID_RE.fullmatch(node_id):
        return {"node": node_id[:16], "status": "invalid-node-id", "heartbeat": None}
    ssh_target = entry.get("ssh")
    role = entry.get("profile")
    floor_gb = entry.get("floor_gb")
    if role is not None and (not isinstance(role, str) or role not in ALLOWED_ROLES):
        return {"node": node_id, "status": "invalid-profile", "heartbeat": None}
    if floor_gb is not None and (not _is_finite_num(floor_gb) or floor_gb < 0):
        return {"node": node_id, "status": "invalid-floor", "heartbeat": None}
    # A missing override leaves the receiving machine's installed profile in charge.
    opts = f" --role {role}" if role is not None else ""
    if role == LOCAL_ONLY:
        opts += " --strict-numeric"
    if floor_gb is not None:
        opts += f" --floor {floor_gb}"
    if not ssh_target:
        return {"node": node_id, "status": "no-ssh-target", "heartbeat": None}
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=3",
        "--",
        str(ssh_target),
        # Only the timer should refresh the saved sample used to detect a missed run.
        f"~/.local/bin/siso-disk heartbeat --node {node_id}{opts} --no-record --json",
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=6.5)
        if r.returncode != 0:
            return {"node": node_id, "status": f"ssh-rc:{r.returncode}", "heartbeat": None}
        envelope = json.loads(r.stdout)
        hb = envelope.get("data", envelope) if isinstance(envelope, dict) else {}
        if role == LOCAL_ONLY or isinstance(hb, dict) and hb.get("v") == 2:
            ok, why = validate_numeric_heartbeat(envelope)
            if len(r.stdout.encode()) >= 1024:
                ok, why = False, "oversize"
        else:
            ok, why = validate_heartbeat(hb)
        if not ok:
            return {"node": node_id, "status": f"rejected-invalid-heartbeat:{why}", "heartbeat": None}
        return {"node": node_id, "status": "ok", "heartbeat": hb}
    except subprocess.TimeoutExpired:
        return {"node": node_id, "status": "timeout", "heartbeat": None}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"node": node_id, "status": f"error:{type(exc).__name__}", "heartbeat": None}


def _valid_canonical_id(entry: dict[str, Any]) -> str | None:
    cid = entry.get("canonical_id")
    if isinstance(cid, str) and OPAQUE_ID_RE.fullmatch(cid):
        return cid
    return None


def display_node_id(item: dict[str, Any]) -> str:
    """Return validated canonical fleet ID if present, else opaque node ID."""
    cid = _valid_canonical_id(item)
    if cid:
        return cid
    return str(item.get("node", "unknown"))


def burn_text(burn: dict[str, Any]) -> str:
    """Format burn rate honestly so sharp 24h spikes are never hidden behind the 7d median."""
    raw_7d = burn.get("gbpd_7d") if isinstance(burn, dict) else None
    raw_24h = burn.get("gbpd_24h") if isinstance(burn, dict) else None
    raw_ttf = burn.get("days_to_floor") if isinstance(burn, dict) else None
    b7 = float(raw_7d) if _is_finite_num(raw_7d) else -1.0
    b24 = float(raw_24h) if _is_finite_num(raw_24h) else -1.0
    ttf = float(raw_ttf) if _is_finite_num(raw_ttf) else -1.0
    if b7 < 0 or ttf < 0:
        return f"24h={b24:.2f}G/d" if b24 >= 0 else "learning"
    if b24 >= 0 and abs(b24 - b7) >= 1.0 and abs(b24 - b7) / max(b7, 0.1) >= 0.25:
        return f"{b24:.2f}G/d (24h) | {b7:.2f}G/d (7d)"
    return f"{b7:.2f}G/d"


def _attach_canonical_id(item: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    cid = _valid_canonical_id(cfg)
    if cid:
        item["canonical_id"] = cid
    return item


def collect_fleet(
    policy: Policy,
    store: LeaseStore | None = None,
    fleet_config_path: str | None = None,
    deadline_s: float = 8.0,
) -> dict[str, Any]:
    """Collect validated heartbeats from local node + configured SSH fleet nodes in parallel (<=8s)."""
    cfg_path = fleet_config_path or default_fleet_config_path()
    nodes_cfg: list[dict[str, Any]] = []
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as cfh:
                raw = json.load(cfh)
            if isinstance(raw, dict) and isinstance(raw.get("nodes"), list):
                nodes_cfg = [n for n in raw["nodes"] if isinstance(n, dict)]
        except (OSError, json.JSONDecodeError):
            nodes_cfg = []

    if not nodes_cfg:
        nodes_cfg = [{"id": "n0", "ssh": None}]

    results: list[dict[str, Any]] = []
    remote_cfgs: list[dict[str, Any]] = []
    for n in nodes_cfg:
        nid = str(n.get("id", "n?"))
        safe_nid = nid if OPAQUE_ID_RE.fullmatch(nid) else "n?"
        if n.get("enrolled") is False:
            results.append(_attach_canonical_id({"node": safe_nid, "status": "not-enrolled", "heartbeat": None}, n))
            continue
        if n.get("profile") == LOCAL_ONLY and n.get("ssh"):
            results.append(_attach_canonical_id({"node": safe_nid, "status": "local-only", "heartbeat": None}, n))
            continue
        if not n.get("ssh"):
            hb = build_heartbeat(
                policy,
                store=store,
                node_id=str(n.get("id", "n0")),
                role=str(n.get("profile") or installed_profile()),
                floor_gb=float(n["floor_gb"]) if n.get("floor_gb") is not None else None,
            )
            results.append(_attach_canonical_id({"node": hb.get("node", str(n.get("id", "n0"))), "status": "ok", "heartbeat": hb}, n))
        else:
            remote_cfgs.append(n)

    if remote_cfgs:
        pool = ThreadPoolExecutor(max_workers=min(6, len(remote_cfgs)))
        futs = {pool.submit(_fetch_remote_heartbeat, cfg): cfg for cfg in remote_cfgs}
        done, _ = wait(futs.keys(), timeout=deadline_s)
        for fut, cfg in futs.items():
            if fut in done:
                try:
                    results.append(_attach_canonical_id(fut.result(timeout=0), cfg))
                except Exception as exc:
                    results.append(_attach_canonical_id({"node": str(cfg.get("id", "remote")), "status": f"error:{exc}", "heartbeat": None}, cfg))
            else:
                fut.cancel()
                results.append(_attach_canonical_id({"node": str(cfg.get("id", "remote")), "status": "timeout", "heartbeat": None}, cfg))
        pool.shutdown(wait=False, cancel_futures=True)

    # Put critical pressure ahead of long runway, even if the disk itself is healthy.
    def _sort_key(item: dict[str, Any]) -> tuple[int, float, str]:
        hb = item.get("heartbeat")
        if not hb:
            return (4 if item.get("status") in ("not-enrolled", "local-only") else 0, -1.0, display_node_id(item))
        if hb.get("v") == 2:
            stale_v2 = time.time() - hb["ts"] > 7200
            return (1 if hb["state"] >= 3 else 2 if (hb["state"] or stale_v2) else 3, 999., display_node_id(item))
        ttf = float(hb["burn"]["days_to_floor"])
        rank = {"crit": 1, "warn": 2}.get(_next_action_for_hb(hb)[1], 3)
        return (rank, 999.0 if ttf < 0 else ttf, display_node_id(item))

    results.sort(key=_sort_key)
    return {
        "ts": int(time.time()),
        "node_count": len(results),
        "online_count": sum(1 for r in results if r.get("status") == "ok"),
        "not_enrolled_count": sum(1 for r in results if r.get("status") == "not-enrolled"),
        "local_only_count": sum(1 for r in results if r.get("status") == "local-only"),
        "nodes": results,
    }


def default_notice_path() -> str:
    return os.path.join(_state_dir(), "low-disk-notices.json")


def node_labels(config_path: str | None = None) -> dict[str, str]:
    """Names from this machine's own roster. They never enter a heartbeat."""
    try:
        with open(config_path or default_fleet_config_path(), "r", encoding="utf-8") as fh:
            out: dict[str, str] = {}
            for n in json.load(fh)["nodes"]:
                raw_id = str(n["id"])
                label = str(n.get("label") or raw_id)
                out[raw_id] = label
                out[normalize_node_id(raw_id, default=raw_id.lower()[:16] or "n0")] = label
                cid = _valid_canonical_id(n)
                if cid:
                    out[cid] = label
            return out
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def desktop_notice(title: str, body: str) -> bool:
    try:
        cmd = ["notify-send", "--urgency=critical", "--app-name=Disk", title, body]
        return subprocess.run(cmd, capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def notify_low_disks(
    fleet: dict[str, Any],
    below_gb: float,
    labels: dict[str, str],
    state_path: str,
    now: float,
    notify: Callable[[str, str], bool] = desktop_notice,
) -> list[str]:
    """Tell the person at this desk about every machine under the limit.

    Each machine is mentioned once a day, or again as soon as its free space has halved. A notice that could not be
    shown is not remembered, so the next run tries again.
    """
    try:
        with open(state_path, "r", encoding="utf-8") as fh:
            told = json.load(fh)
    except (OSError, ValueError):
        told = {}
    shown = []
    for node in fleet.get("nodes", []):
        hb = node.get("heartbeat")
        if not hb:
            continue
        free = hb["free_mib"] / 1024 if hb.get("v") == 2 else hb["disk"]["free_gb"]
        last = told.get(node["node"], {"at": 0, "free_gb": math.inf})
        if free >= below_gb or (now - last["at"] < 86400 and free > last["free_gb"] / 2):
            continue
        title = f"{labels.get(node['node'], node['node'])} has {free:.0f} GB free"
        if notify(title, "Builds and tests start failing when it runs out. `siso-disk top` there shows what is using the space."):
            told[node["node"]] = {"at": now, "free_gb": free}
            shown.append(title)
    if shown:
        os.makedirs(os.path.dirname(state_path), exist_ok=True)
        with open(state_path + ".new", "w", encoding="utf-8") as fh:
            json.dump(told, fh)
        os.replace(state_path + ".new", state_path)
    return shown


def _ver_tuple(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return (0,)


def _scan_stale(hb: dict[str, Any]) -> bool:
    age = hb.get("scan_age_s")
    if hb.get("role") == "linux-vps" and age == -1:  # heartbeat-only profile
        return False
    return not _is_finite_num(age) or age < 0 or age > STALE_SCAN_S


def _memory_alert(hb: dict[str, Any]) -> tuple[str, str] | None:
    mem = hb["mem"]
    avail = mem["avail_pct"]
    if hb["os"] == "darwin" and _ver_tuple(hb["ver"]) < MEASURED_DF_VERSION:
        # Old Darwin agents placed memorystatus_level in the percentage field.
        return ("siso-disk pressure (legacy RAM telemetry)", "warn")
    signals = memory_pressure_reasons({**mem, "psi_mem_avg10": mem["psi10"]})
    if signals:
        critical = "memory-psi" in signals or mem.get("pressure_level") == 4 or (avail is not None and avail < 5)
        return ("Defer new workers and check siso-disk pressure", "crit" if critical else "warn")
    if mem["swap_gb"] is None or avail is None:
        return ("siso-disk pressure (RAM or swap reading unavailable)", "warn")
    return None


def _resource_note(hb: dict[str, Any]) -> str:
    notes: list[str] = []
    mem = hb.get("mem") if isinstance(hb.get("mem"), dict) else {}
    swap = mem.get("swap_gb")
    avail = mem.get("avail_pct")
    psi = mem.get("psi10")
    if _is_finite_num(swap) and float(swap) >= 6.0:
        notes.append(f"{float(swap):.1f} GiB swap")
    if _is_finite_num(avail) and float(avail) < 15.0:
        notes.append(f"{float(avail):.0f}% RAM free")
    if _is_finite_num(psi) and float(psi) >= 10.0:
        notes.append(f"PSI {float(psi):.0f}%")
    cpu = hb.get("cpu")
    if isinstance(cpu, dict):
        idle = cpu.get("cores_idle")
        total = cpu.get("cores_total")
        if _is_finite_num(idle) and _is_finite_num(total) and float(total) > 0:
            idle_pct = (float(idle) / float(total)) * 100.0
            if idle_pct < 15.0:
                notes.append(f"CPU {idle_pct:.0f}% idle")
    return f" [pressure: {', '.join(notes)}]" if notes else ""


def _next_action_for_hb(hb: dict[str, Any]) -> tuple[str, str]:
    """Compute the single highest-value next action for a fleet node."""
    stale_s = time.time() - float(hb["ts"]) if _is_finite_num(hb.get("ts")) else 0.0
    is_stale = stale_s > 7200
    stale_h = max(0, int(stale_s) // 3600)
    stale_note = f" (stale heartbeat, {stale_h}h old)" if is_stale else ""
    res_note = _resource_note(hb)

    if float(hb["disk"]["free_gb"]) < float(hb["disk"]["floor_gb"]):
        return (f"siso-disk pressure (below floor). Review growth with siso-disk blame{res_note}{stale_note}", "crit")
    alert = _memory_alert(hb)
    if alert:
        return (f"{alert[0]}{stale_note}", alert[1])
    if is_stale:
        return (f"STALE heartbeat ({stale_h}h old): refresh with siso-disk heartbeat{res_note}", "warn")
    if _scan_stale(hb):
        return (f"Scans stopped: run siso-disk doctor on this node and check its timers{res_note}", "warn")
    if hb["disk"].get("state") in ("hold", "emergency"):
        return (f"Disk hold active until the recovery threshold is reached{res_note}", "crit")
    if hb["disk"].get("state") in ("watch", "constrained") or float(hb["disk"]["free_gb"]) < float(hb["disk"]["floor_gb"]) * 1.4:
        return (f"siso-disk blame (within 40% of the {float(hb['disk']['floor_gb']):.0f} GiB floor){res_note}", "warn")
    if 0 <= float(hb["burn"]["days_to_floor"]) < 7.0:
        return (f"siso-disk blame (floor in {float(hb['burn']['days_to_floor']):.1f} days){res_note}", "warn")
    if hb["mem"]["swap_gb"] is not None and float(hb["mem"]["swap_gb"]) >= 6.0:
        return (f"siso-disk pressure ({hb['mem']['swap_gb']:.1f} GiB swap on disk)", "warn")
    if float(hb["vm"]["reclaim_est_gb"]) >= 4.0:
        return (f"siso-disk pressure (check the VM allocation estimate){res_note}", "warn")
    if res_note:
        return (f"siso-disk pressure{res_note}", "warn")
    if hb["ap"]["p1"] > 0:
        return ("siso-disk issue list --status open", "warn")
    if hb["role"] == "linux-vps":
        return ("Observe-only host. Review its pressure readings locally.", "info")
    if hb["db"]["largest_gb"] is None or hb["wt"]["n"] is None or hb["wt"]["idle48"] is None:
        return ("Telemetry incomplete: run siso-disk scan, then check the index schema", "warn")
    if _ver_tuple(hb["ver"]) < MEASURED_DF_VERSION or hb["ap"]["reclaimed_gb_24h"] is None:
        return ("Check local autopilot receipts for measured free space changes", "warn")
    if float(hb["db"]["largest_gb"]) >= 5.0:
        return (f"siso-disk optimize-audit ({hb['db']['largest_gb']:.1f} GiB DB)", "info")
    if int(hb["wt"]["idle48"] or 0) >= 10:
        return (f"siso-disk plan ({hb['wt']['idle48']} idle lanes)", "info")
    return ("All clear — zero manual action needed", "ok")


def render_fleet_html(fleet_data: dict[str, Any]) -> str:
    """Render a T3 Code html_render-compliant fleet dashboard (100% HTML-escaped, theme CSS vars only)."""
    now = int(time.time())
    rows_html: list[str] = []

    for item in fleet_data.get("nodes", []):
        node_label = html.escape(display_node_id(item))
        status = html.escape(str(item.get("status", "unknown")))
        hb = item.get("heartbeat")
        if item.get("status") == "not-enrolled" and not hb:
            rows_html.append(
                f"""<div class="node-card">
  <div class="row-top">
    <div><span class="node-id">{node_label}</span> <span class="badge badge-muted">NOT ENROLLED</span></div>
    <div class="mono muted">No agent on this node yet; nothing is measured</div>
  </div>
</div>"""
            )
            continue
        if item.get("status") == "local-only" and not hb:
            rows_html.append(
                f"""<div class="node-card">
  <div class="row-top">
    <div><span class="node-id">{node_label}</span> <span class="badge badge-muted">LOCAL-ONLY</span></div>
    <div class="mono muted">Local-only profile; never SSH-probed</div>
  </div>
</div>"""
            )
            continue
        if validate_numeric_heartbeat(hb)[0]:
            v2_age_s = max(0, now - int(hb["ts"]))
            stale_badge = (
                f' <span class="badge badge-crit">STALE HB ({v2_age_s // 3600}h)</span>'
                if v2_age_s > 7200
                else ""
            )
            state_txt = html.escape(STATES[hb["state"]])
            rows_html.append(
                f'<div class="node-card">{node_label} · {state_txt}{stale_badge} · '
                f'{hb["free_mib"]} MiB free · RAM available {hb["ram_pct"]}%</div>'
            )
            continue
        if not hb or not validate_heartbeat(hb)[0]:
            err_tag = status if not hb else "invalid-heartbeat"
            rows_html.append(
                f"""<div class="node-card">
  <div class="row-top">
    <div><span class="node-id">{node_label}</span> <span class="badge badge-crit">OFFLINE ({html.escape(err_tag)})</span></div>
    <div class="mono muted">No valid heartbeat received</div>
  </div>
  <div class="next-line">Check SSH reachability or run <code>siso-disk doctor</code> on node.</div>
</div>"""
            )
            continue

        try:
            role = html.escape(str(hb["role"]))
            os_fs = html.escape(f"{hb['os']}/{hb['fs']}")
            total_gb = max(1.0, float(hb["disk"]["total_gb"]))
            free_gb = float(hb["disk"]["free_gb"])
            struct_gb = float(hb["disk"]["free_struct_gb"])
            floor_gb = float(hb["disk"]["floor_gb"])
            swap_gb = hb["mem"]["swap_gb"]
            swap_txt = "unknown" if swap_gb is None else f"{swap_gb:.1f}G"
            vm_rec = float(hb["vm"]["reclaim_est_gb"])
            ttf = float(hb["burn"]["days_to_floor"])
            gbpd = float(hb["burn"]["gbpd_7d"])
            last_ok_h = float(hb["ap"]["last_ok_h"])
            rec_24h = hb["ap"]["reclaimed_gb_24h"]
            p1 = int(hb["ap"]["p1"])
            age_s = max(0, now - int(hb["ts"]))

            free_pct = min(100.0, max(2.0, (free_gb / total_gb) * 100.0))
            trans_pct = min(100.0 - free_pct, max(0.0, ((struct_gb - free_gb) / total_gb) * 100.0))

            learning = ttf < 0 or gbpd < 0
            if free_gb < floor_gb or 0 <= ttf < 2.0:
                bar_var = "var(--destructive)"
                pill_cls, pill_txt = "badge-crit", "BREACH" if free_gb < floor_gb else f"TTF {ttf:.1f}d"
            elif free_gb < floor_gb * 1.4 or 0 <= ttf < 7.0:
                bar_var = "var(--warning)"
                pill_cls, pill_txt = "badge-warn", ("NEAR FLOOR" if learning or ttf >= 7.0 else f"TTF {ttf:.1f}d")
            else:
                bar_var = "var(--success)"
                pill_cls, pill_txt = "badge-ok", "HEALTHY" if (learning or ttf >= 90) else f"TTF {ttf:.0f}d"

            act_txt, severity = _next_action_for_hb(hb)
            if severity in ("warn", "crit") and pill_cls == "badge-ok":
                pill_cls, pill_txt = f"badge-{severity}", "CHECK"
            stale_badges = []
            ram_alert = _memory_alert(hb)
            if ram_alert:
                stale_badges.append(f'<span class="badge badge-{ram_alert[1]}">CHECK RAM</span>')
            if _scan_stale(hb):
                sa = hb.get("scan_age_s")
                sa_txt = "NO SCAN" if (not _is_finite_num(sa) or sa < 0) else f"SCAN STALE ({int(sa) // 3600}h)"
                stale_badges.append(f'<span class="badge badge-crit">{sa_txt}</span>')
                pill_cls, pill_txt = "badge-crit", "STALE"
            if learning:
                stale_badges.append('<span class="badge badge-muted">BURN: LEARNING</span>')
            nv, ov = str(hb["ver"]), VERSION
            if _ver_tuple(nv) < _ver_tuple(ov):
                stale_badges.append(f'<span class="badge badge-warn">OLD v{html.escape(nv)}</span>')
            elif _ver_tuple(nv) > _ver_tuple(ov):
                stale_badges.append(f'<span class="badge badge-muted">NEWER v{html.escape(nv)}</span>')
            if age_s > 7200:
                stale_badges.append(f'<span class="badge badge-crit">STALE HB ({age_s // 3600}h)</span>')
            if hb["role"] != "linux-vps" and last_ok_h > 26.0:
                stale_badges.append(f'<span class="badge badge-warn">AUTOPILOT {last_ok_h:.0f}h AGO</span>')
            if hb["role"] == "linux-vps":
                stale_badges.append('<span class="badge badge-muted">OBSERVE-ONLY</span>')
            if p1 > 0:
                stale_badges.append(f'<span class="badge badge-warn">{p1} OPEN ISSUE{"S" if p1 != 1 else ""}</span>')

            act_escaped = html.escape(act_txt)
            legacy = _ver_tuple(nv) < MEASURED_DF_VERSION
            delta = "unknown (legacy)" if legacy else "unknown" if rec_24h is None else f"{rec_24h:+.2f} GiB"
            last_run = f"last {last_ok_h:.1f}h ago" if last_ok_h >= 0 else "no applied run recorded"
            ap_str = f"{last_run} &middot; net free change during runs (24h) {delta}"
            avail = hb["mem"]["avail_pct"]
            psi = hb["mem"]["psi10"]
            if legacy and hb["os"] == "darwin":
                avail = None
            ram_str = "unknown" if avail is None else f"{avail:.1f}% available"
            if hb["os"] == "darwin" and avail is not None:
                ram_str += " (estimate)"
            if psi is not None:
                ram_str += f" &middot; PSI 10s {psi:.1f}%"
            wt_n, wt_idle = hb["wt"]["n"], hb["wt"]["idle48"]
            wt_str = (
                f"{int(wt_n)} wt ({'?' if wt_idle is None else int(wt_idle)} idle &gt;48h)"
                if wt_n is not None
                else "unknown"
            )
            db_gb = hb["db"]["largest_gb"]
            db_str = "max DB unknown" if db_gb is None else f"max DB {float(db_gb):.1f} GiB"

            btxt = burn_text(hb["burn"])
            if btxt == "learning":
                burn_display = "learning (needs 6 usable samples over 12 h)"
            elif btxt.startswith("24h="):
                burn_display = f"{html.escape(btxt)} (7d learning)"
            else:
                burn_display = html.escape(btxt)

            rows_html.append(
                f"""<div class="node-card">
  <div class="row-top">
    <div class="title-group">
      <span class="node-id">{node_label}</span>
      <span class="badge badge-muted">{role}</span>
      <span class="badge badge-muted">{os_fs}</span>
      <span class="badge {pill_cls}">{html.escape(pill_txt)}</span>
      {"".join(stale_badges)}
    </div>
    <div class="mono"><strong>{free_gb:.1f} GiB</strong> free <span class="muted">/ {total_gb:.0f} GiB (floor {floor_gb:.0f}G)</span></div>
  </div>
  <div class="bar-track" aria-label="Free space bar">
    <div class="bar-free" style="width:{free_pct:.1f}%;background:{bar_var}"></div>
    <div class="bar-trans" style="width:{trans_pct:.1f}%"></div>
  </div>
  <div class="metrics-grid mono">
    <div><span class="muted">Structural estimate:</span> {struct_gb:.1f}G <span class="muted">(VM {vm_rec:.1f}G)</span></div>
    <div><span class="muted">RAM:</span> {ram_str} &middot; disk swap {swap_txt}</div>
    <div><span class="muted">Burn:</span> {burn_display}</div>
    <div><span class="muted">Worktrees:</span> {wt_str}</div>
    <div><span class="muted">SQLite:</span> {db_str}</div>
    <div><span class="muted">Autopilot:</span> {ap_str}</div>
  </div>
  <div class="next-line"><span class="muted">Next:</span> <code>{act_escaped}</code></div>
</div>"""
            )
        except Exception as exc:
            rows_html.append(
                f'<div class="node-card"><span class="node-id">{node_label}</span> '
                f'<span class="badge badge-crit">RENDER ERROR ({html.escape(type(exc).__name__)})</span></div>'
            )

    online = int(fleet_data.get("online_count", 0))
    not_enrolled = int(fleet_data.get("not_enrolled_count", 0))
    local_only = int(fleet_data.get("local_only_count", 0))
    total_n = int(fleet_data.get("node_count", 0)) - not_enrolled - local_only
    extra_status = (
        (f" &middot; {not_enrolled} not enrolled" if not_enrolled else "")
        + (f" &middot; {local_only} local-only" if local_only else "")
    )
    body_rows = "\n".join(rows_html) if rows_html else '<div class="node-card muted">No fleet nodes configured.</div>'

    # Strictly obeys T3 html_render rules: no background/border/padding on html/body/outer container;
    # 16px padded inner boxes with var(--radius); CSS variables only; no vh/height:100%.
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; }}
  .fleet-wrap {{ display: flex; flex-direction: column; gap: 12px; font-family: var(--font-sans, system-ui, sans-serif); color: var(--foreground); }}
  .summary-strip {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; padding: 12px 16px; background: var(--card); border: 1px solid var(--border); border-radius: var(--radius, 8px); font-size: 13px; }}
  .node-card {{ display: flex; flex-direction: column; gap: 10px; padding: 16px; background: var(--card); border: 1px solid var(--border); border-radius: var(--radius, 8px); }}
  .row-top {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }}
  .title-group {{ display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }}
  .node-id {{ font-weight: 700; font-size: 15px; font-family: var(--font-mono, monospace); }}
  .mono {{ font-family: var(--font-mono, monospace); font-size: 12px; }}
  .muted {{ color: var(--muted-foreground, var(--muted)); }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; font-family: var(--font-mono, monospace); }}
  .badge-ok {{ background: color-mix(in srgb, var(--success) 18%, transparent); color: var(--success); }}
  .badge-warn {{ background: var(--warning-surface, color-mix(in srgb, var(--warning) 18%, transparent)); color: var(--warning); }}
  .badge-crit {{ background: var(--destructive-surface, color-mix(in srgb, var(--destructive) 18%, transparent)); color: var(--destructive); }}
  .badge-muted {{ background: var(--secondary); color: var(--secondary-foreground, var(--foreground)); }}
  .bar-track {{ display: flex; width: 100%; height: 10px; border-radius: 999px; background: var(--secondary); overflow: hidden; }}
  .bar-free {{ height: 100%; }}
  .bar-trans {{ height: 100%; background: var(--chart-3, var(--info)); opacity: 0.7; }}
  .metrics-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr)); gap: 6px 12px; }}
  .next-line {{ font-size: 12px; padding-top: 6px; border-top: 1px solid var(--border); }}
  code {{ font-family: var(--font-mono, monospace); background: var(--code-background, var(--secondary)); padding: 2px 5px; border-radius: 4px; font-size: 11.5px; }}
</style>
</head>
<body>
<div class="fleet-wrap">
  <div class="summary-strip">
    <div><strong>SISO Disk OS v{html.escape(VERSION)}</strong> &middot; Fleet Telemetry ({online}/{total_n} online{extra_status})</div>
    <div class="mono muted">Solid bar = free space &middot; Blue extension = estimated transient usage</div>
  </div>
  {body_rows}
</div>
</body>
</html>
"""
