"""Sanitized (<1 KB) fleet heartbeat, Theil-Sen burn-rate predictor, SSH collector & T3-native HTML renderer."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
import html
import json
import math
import os
import platform
import re
import sqlite3
import subprocess
import time
from typing import Any

from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.pressure import collect_pressure
from disk_os.tracker import _read_jsonl, default_runs_log_path, list_issues

VERSION = "2.5.0"
STALE_SCAN_S = 3 * 3600  # hourly scan timer missed 3 runs
LEARN_MIN_SAMPLES = 6  # Theil-Sen is robust on few points, but not on one or two
LEARN_MIN_SPAN_S = 12 * 3600
HEARTBEAT_MAX_BYTES = 1024
OPAQUE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,15}$")
ALLOWED_ROLES = frozenset({"linux-workstation", "mac-server", "mac-client", "linux-vps", "unknown"})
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
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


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
    if hb["role"] not in ALLOWED_ROLES:
        return (False, f"invalid-role:{hb['role']!r}")
    if hb["os"] not in ALLOWED_OS:
        return (False, f"invalid-os:{hb['os']!r}")
    if hb["fs"] not in ALLOWED_FS:
        return (False, f"invalid-fs:{hb['fs']!r}")
    if not isinstance(hb["ver"], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", hb["ver"]):
        return (False, f"invalid-ver:{hb['ver']!r}")
    if not _is_finite_num(hb["ts"]) or not _is_finite_num(hb["scan_age_s"]):
        return (False, "non-finite-ts-or-scan-age")

    nested_schema: dict[str, dict[str, bool]] = {
        "disk": {"total_gb": False, "free_gb": False, "free_struct_gb": False, "floor_gb": False},
        "mem": {"avail_pct": True, "swap_gb": False, "psi10": True},
        "vm": {"sparse_gb": False, "reclaim_est_gb": False},
        "db": {"largest_gb": True, "freelist_pct": True},
        "wt": {"n": True, "idle48": True, "hib_gb": False},
        "burn": {"gbpd_24h": False, "gbpd_7d": False, "days_to_floor": False},
        "ap": {"last_ok_h": False, "reclaimed_gb_24h": False, "p1": False},
    }
    for sec, fields in nested_schema.items():
        sub = hb.get(sec)
        if not isinstance(sub, dict) or set(sub.keys()) != set(fields.keys()):
            return (False, f"bad-nested-section:{sec}")
        for fk, allow_none in fields.items():
            fv = sub[fk]
            if fv is None:
                if not allow_none:
                    return (False, f"null-disallowed:{sec}.{fk}")
            elif not _is_finite_num(fv):
                return (False, f"non-numeric:{sec}.{fk}")

    return (True, "ok")


def _load_history(history_path: str, max_age_days: int = 90) -> list[dict[str, Any]]:
    if not os.path.isfile(history_path):
        return []
    cutoff = time.time() - max_age_days * 86400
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
                        and float(rec["ts"]) >= cutoff
                    ):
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
    existing.append(sample)
    tmp = f"{hp}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        for row in existing[-2400:]:
            fh.write(json.dumps(row, separators=(",", ":")) + "\n")
    os.replace(tmp, hp)


def _theil_sen_burn_gbpd(samples: list[dict[str, Any]], max_gap_s: float = 6 * 3600.0) -> float:
    """Robust Theil-Sen median burn rate (GiB/day lost) on free_struct_gb, breaking across sleep/reclaim jumps."""
    if len(samples) < 2:
        return 0.0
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
    for seg in segments:
        # Cap pairwise combinations per segment cleanly.
        pts = seg[-48:]
        n = len(pts)
        for i in range(n):
            ti = float(pts[i]["ts"])
            fi = float(pts[i]["free_struct_gb"])
            for j in range(i + 1, n):
                dt_days = (float(pts[j]["ts"]) - ti) / 86400.0
                if dt_days < (15.0 / 1440.0):
                    continue
                # Burn rate is POSITIVE when free_struct drops.
                burn = (fi - float(pts[j]["free_struct_gb"])) / dt_days
                slopes.append(burn)

    if not slopes:
        return 0.0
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
    eff_burn = gbpd_24h if (gbpd_7d > 0 and gbpd_24h >= 2.0 * gbpd_7d) else max(gbpd_7d, gbpd_24h if gbpd_7d == 0 else 0.0)
    # Conservative days_to_floor computed from RAW free_gb (never padded with optimistic VM reclaim guesses!).
    headroom = max(0.0, free_gb - floor_gb)
    span_s = (float(rows_7d[-1]["ts"]) - float(rows_7d[0]["ts"])) if len(rows_7d) >= 2 else 0.0
    if headroom > 0 and (len(rows_7d) < LEARN_MIN_SAMPLES or span_s < LEARN_MIN_SPAN_S):
        days_to_floor = -1.0  # "learning": too little history to predict; never a fake 999
    elif eff_burn <= 0.01:
        days_to_floor = 999.0 if headroom > 0 else 0.0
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


def build_heartbeat(
    policy: Policy,
    store: LeaseStore | None = None,
    node_id: str = "n0",
    role: str | None = None,
    floor_gb: float = 23.0,
    record_history: bool = True,
    history_path: str | None = None,
    heartbeat_path: str | None = None,
    index_db_path: str | None = None,
    issues_path: str | None = None,
    runs_path: str | None = None,
) -> dict[str, Any]:
    """Build and strictly validate a <=1 KB sanitized heartbeat (zero paths, secrets, or tenant names)."""
    clean_node = re.sub(r"[^a-z0-9_-]", "", node_id.lower())[:16] or "n0"
    if not clean_node[0].isalnum():
        clean_node = "n" + clean_node[:15]

    pr = collect_pressure(deep=False, deadline_s=1.8)
    sys_os = pr["os"] if pr["os"] in ALLOWED_OS else "unknown"
    fs_eng = pr["engine"] if pr["engine"] in ALLOWED_FS else "unknown"
    inferred_role = role or ("mac-server" if sys_os == "darwin" else "linux-workstation")
    if inferred_role not in ALLOWED_ROLES:
        inferred_role = "unknown"

    disk = pr["disk"]
    total_gb = round(disk["total_bytes"] / (1024**3), 1)
    free_gb = round(disk["free_bytes"] / (1024**3), 2)
    free_struct_gb = round(disk["free_structural_bytes"] / (1024**3), 2)

    mem = pr["memory"]
    swap_gb = round(int(mem.get("swap_on_disk_bytes", 0)) / (1024**3), 2)
    avail_pct = mem.get("avail_pct")
    psi10 = mem.get("psi_mem_avg10")

    vm = pr["vm"]
    vm_sparse_gb = round(int(vm.get("total_allocated_bytes", 0)) / (1024**3), 1)
    vm_reclaim_gb = round(int(vm.get("reclaim_est_bytes", 0)) / (1024**3), 1)

    # Skip recording a history sample if memory probe timed out (prevents phantom swap=0 burn-rate spikes!).
    if record_history and mem.get("status") == "ok":
        record_history_sample(free_gb, free_struct_gb, swap_gb, history_path=history_path)

    burn = compute_burn_metrics(free_gb=free_gb, floor_gb=floor_gb, history_path=history_path, free_struct_gb=free_struct_gb)
    idx_path = index_db_path or os.path.join(_state_dir(), "index.sqlite")
    scan_m = _read_latest_scan_metrics(idx_path)

    runs = _read_jsonl(runs_path or default_runs_log_path())[-50:]
    now = int(time.time())
    last_ok_h = -1.0
    reclaimed_24h = 0
    hib_24h = 0
    if runs:
        last_ts = int(runs[-1].get("ts", 0))
        if last_ts > 0:
            last_ok_h = round(max(0.0, (now - last_ts) / 3600.0), 1)
        for r in runs:
            if (now - int(r.get("ts", 0))) <= 86400:
                reclaimed_24h += int(r.get("total_reclaimed_bytes", 0))
                hib_24h += int(r.get("l1_5_reclaimed_bytes", 0))

    open_issues = list_issues(scope="local", status="open", local_path=issues_path)
    p1_count = sum(1 for i in open_issues if i.get("severity") in ("CRITICAL", "WARN"))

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
            "floor_gb": round(floor_gb, 1),
        },
        "mem": {
            "avail_pct": avail_pct,
            "swap_gb": swap_gb,
            "psi10": psi10,
        },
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
            "hib_gb": round(hib_24h / (1024**3), 2),
        },
        "burn": {
            "gbpd_24h": burn["gbpd_24h"],
            "gbpd_7d": burn["gbpd_7d"],
            "days_to_floor": burn["days_to_floor"],
        },
        "ap": {
            "last_ok_h": last_ok_h,
            "reclaimed_gb_24h": round(reclaimed_24h / (1024**3), 2),
            "p1": p1_count,
        },
        "scan_age_s": scan_m["scan_age_s"],
        "ver": VERSION,
    }
    ok, why = validate_heartbeat(hb)
    if not ok:
        raise ValueError(f"heartbeat failed privacy/schema validation: {why}")

    # Persist latest validated local heartbeat only when record_history or explicit heartbeat_path is requested.
    if record_history or heartbeat_path is not None:
        try:
            hb_path = heartbeat_path or default_heartbeat_path()
            os.makedirs(os.path.dirname(hb_path), mode=0o700, exist_ok=True)
            tmp = f"{hb_path}.tmp.{os.getpid()}"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(hb, fh, separators=(",", ":"), sort_keys=True)
            os.replace(tmp, hb_path)
        except OSError:
            pass
    return hb


def _fetch_remote_heartbeat(entry: dict[str, Any]) -> dict[str, Any]:
    node_id = str(entry.get("id", "remote"))
    if not OPAQUE_ID_RE.fullmatch(node_id):
        return {"node": node_id[:16], "status": "invalid-node-id", "heartbeat": None}
    ssh_target = entry.get("ssh")
    floor_gb = round(float(entry.get("floor_gb", 23.0)), 1)
    role = str(entry.get("profile", "unknown"))
    if role not in ALLOWED_ROLES:
        role = "unknown"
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
        f"~/.local/bin/siso-disk heartbeat --node {node_id} --role {role} --floor {floor_gb} --json",
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=6.5)
        if r.returncode != 0:
            return {"node": node_id, "status": f"ssh-rc:{r.returncode}", "heartbeat": None}
        envelope = json.loads(r.stdout)
        hb = envelope.get("data", envelope) if isinstance(envelope, dict) else {}
        ok, why = validate_heartbeat(hb)
        if not ok:
            return {"node": node_id, "status": f"rejected-invalid-heartbeat:{why}", "heartbeat": None}
        return {"node": node_id, "status": "ok", "heartbeat": hb}
    except subprocess.TimeoutExpired:
        return {"node": node_id, "status": "timeout", "heartbeat": None}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"node": node_id, "status": f"error:{type(exc).__name__}", "heartbeat": None}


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
        default_role = "mac-server" if platform.system() == "Darwin" else "linux-workstation"
        nodes_cfg = [{"id": "n0", "ssh": None, "profile": default_role, "floor_gb": 23.0}]

    results: list[dict[str, Any]] = []
    remote_cfgs: list[dict[str, Any]] = []
    for n in nodes_cfg:
        if n.get("enrolled") is False:
            nid = str(n.get("id", "n?"))
            results.append({"node": nid if OPAQUE_ID_RE.fullmatch(nid) else "n?", "status": "not-enrolled", "heartbeat": None})
            continue
        if not n.get("ssh"):
            hb = build_heartbeat(
                policy,
                store=store,
                node_id=str(n.get("id", "n0")),
                role=str(n.get("profile") or ("mac-server" if platform.system() == "Darwin" else "linux-workstation")),
                floor_gb=float(n.get("floor_gb", 23.0)),
            )
            results.append({"node": hb["node"], "status": "ok", "heartbeat": hb})
        else:
            remote_cfgs.append(n)

    if remote_cfgs:
        pool = ThreadPoolExecutor(max_workers=min(6, len(remote_cfgs)))
        futs = {pool.submit(_fetch_remote_heartbeat, cfg): cfg for cfg in remote_cfgs}
        done, _ = wait(futs.keys(), timeout=deadline_s)
        for fut, cfg in futs.items():
            if fut in done:
                try:
                    results.append(fut.result(timeout=0))
                except Exception as exc:
                    results.append({"node": str(cfg.get("id", "remote")), "status": f"error:{exc}", "heartbeat": None})
            else:
                fut.cancel()
                results.append({"node": str(cfg.get("id", "remote")), "status": "timeout", "heartbeat": None})
        pool.shutdown(wait=False, cancel_futures=True)

    # Sort by urgency: failing/unreachable first, then shortest days_to_floor!
    def _sort_key(item: dict[str, Any]) -> tuple[int, float, str]:
        hb = item.get("heartbeat")
        if not hb:
            return (2 if item.get("status") == "not-enrolled" else 0, -1.0, str(item.get("node", "")))
        ttf = float(hb["burn"]["days_to_floor"])
        return (1, 999.0 if ttf < 0 else ttf, str(hb["node"]))

    results.sort(key=_sort_key)
    return {
        "ts": int(time.time()),
        "node_count": len(results),
        "online_count": sum(1 for r in results if r.get("status") == "ok"),
        "not_enrolled_count": sum(1 for r in results if r.get("status") == "not-enrolled"),
        "nodes": results,
    }


def _ver_tuple(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return (0,)


def _scan_stale(hb: dict[str, Any]) -> bool:
    age = hb.get("scan_age_s")
    return not _is_finite_num(age) or age < 0 or age > STALE_SCAN_S


def _next_action_for_hb(hb: dict[str, Any]) -> tuple[str, str]:
    """Compute the single highest-value next action for a fleet node."""
    if float(hb["disk"]["free_gb"]) < float(hb["disk"]["floor_gb"]):
        return ("siso-disk autopilot --apply (below floor)", "crit")
    if _scan_stale(hb):
        return ("Scans stopped: run siso-disk doctor on this node and check its timers", "warn")
    if float(hb["disk"]["free_gb"]) < float(hb["disk"]["floor_gb"]) * 1.4:
        return (f"siso-disk blame (within 40% of the {float(hb['disk']['floor_gb']):.0f} GiB floor)", "warn")
    if 0 <= float(hb["burn"]["days_to_floor"]) < 7.0:
        return (f"siso-disk blame (floor in {float(hb['burn']['days_to_floor']):.1f} days)", "warn")
    if float(hb["vm"]["reclaim_est_gb"]) >= 4.0:
        return (f"limactl fstrim (~{hb['vm']['reclaim_est_gb']:.1f} GiB VM sparse)", "warn")
    if float(hb["mem"]["swap_gb"]) >= 6.0:
        return (f"Check top RSS ({hb['mem']['swap_gb']:.1f} GiB swap on disk)", "warn")
    if hb["db"]["largest_gb"] is None or hb["wt"]["n"] is None:
        return ("Telemetry incomplete: run siso-disk scan, then check the index schema", "warn")
    if float(hb["db"]["largest_gb"]) >= 5.0:
        return (f"siso-disk compact-sqlite --check ({hb['db']['largest_gb']:.1f} GiB DB)", "info")
    if int(hb["wt"]["idle48"] or 0) >= 10:
        return (f"siso-disk autopilot --apply ({hb['wt']['idle48']} idle lanes)", "info")
    return ("All clear — zero manual action needed", "ok")


def render_fleet_html(fleet_data: dict[str, Any]) -> str:
    """Render a T3 Code html_render-compliant fleet dashboard (100% HTML-escaped, theme CSS vars only)."""
    now = int(time.time())
    rows_html: list[str] = []

    for item in fleet_data.get("nodes", []):
        node_label = html.escape(str(item.get("node", "unknown")))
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
            swap_gb = float(hb["mem"]["swap_gb"])
            vm_rec = float(hb["vm"]["reclaim_est_gb"])
            ttf = float(hb["burn"]["days_to_floor"])
            gbpd = float(hb["burn"]["gbpd_7d"])
            last_ok_h = float(hb["ap"]["last_ok_h"])
            rec_24h = float(hb["ap"]["reclaimed_gb_24h"])
            p1 = int(hb["ap"]["p1"])
            age_s = max(0, now - int(hb["ts"]))

            free_pct = min(100.0, max(2.0, (free_gb / total_gb) * 100.0))
            trans_pct = min(100.0 - free_pct, max(0.0, ((struct_gb - free_gb) / total_gb) * 100.0))

            learning = ttf < 0
            if free_gb < floor_gb or 0 <= ttf < 2.0:
                bar_var = "var(--destructive)"
                pill_cls, pill_txt = "badge-crit", "BREACH" if free_gb < floor_gb else f"TTF {ttf:.1f}d"
            elif free_gb < floor_gb * 1.4 or 0 <= ttf < 7.0:
                bar_var = "var(--warning)"
                pill_cls, pill_txt = "badge-warn", ("NEAR FLOOR" if learning or ttf >= 7.0 else f"TTF {ttf:.1f}d")
            else:
                bar_var = "var(--success)"
                pill_cls, pill_txt = "badge-ok", "HEALTHY" if (learning or ttf >= 90) else f"TTF {ttf:.0f}d"

            stale_badges = []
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
            if last_ok_h > 26.0:
                stale_badges.append(f'<span class="badge badge-warn">AUTOPILOT {last_ok_h:.0f}h AGO</span>')
            elif last_ok_h < 0:
                stale_badges.append('<span class="badge badge-muted">OBSERVE-ONLY</span>')
            if p1 > 0:
                stale_badges.append(f'<span class="badge badge-warn">{p1} OPEN ISSUE{"S" if p1 != 1 else ""}</span>')

            act_txt, _ = _next_action_for_hb(hb)
            act_escaped = html.escape(act_txt)
            ap_str = (
                f"last {last_ok_h:.1f}h ago &middot; +{rec_24h:.2f} GiB/24h"
                if last_ok_h >= 0
                else "observe-only"
            )
            wt_n, wt_idle = hb["wt"]["n"], hb["wt"]["idle48"]
            wt_str = (
                f"{int(wt_n)} wt ({'?' if wt_idle is None else int(wt_idle)} idle &gt;48h)"
                if wt_n is not None
                else "unknown"
            )
            db_gb = hb["db"]["largest_gb"]
            db_str = "max DB unknown" if db_gb is None else f"max DB {float(db_gb):.1f} GiB"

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
    <div><span class="muted">Structural:</span> {struct_gb:.1f}G <span class="muted">(swap {swap_gb:.1f}G, VM {vm_rec:.1f}G)</span></div>
    <div><span class="muted">Burn 7d:</span> {"learning (needs 12 h of samples)" if learning else f"{gbpd:.2f} GiB/d"}</div>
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
    total_n = int(fleet_data.get("node_count", 0)) - not_enrolled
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
    <div><strong>SISO Disk OS v{html.escape(VERSION)}</strong> &middot; Fleet Telemetry ({online}/{total_n} online{f" &middot; {not_enrolled} not enrolled" if not_enrolled else ""})</div>
    <div class="mono muted">Solid bar = raw free &middot; Blue extension = transient swap/VM reclaimable</div>
  </div>
  {body_rows}
</div>
</body>
</html>
"""
