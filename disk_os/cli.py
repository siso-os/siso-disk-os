"""Command-line interface for SISO Disk OS (Phase 1 read-only observability)."""
from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import math
import os
import sqlite3
import subprocess
import sys
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from disk_os.policy import Policy

GIB = 1024**3
LOCAL_ONLY = "mac-client-local-only"
STATES = ("healthy", "watch", "constrained", "hold", "emergency")
_PROFILE_CHOICES = ("linux-vps", "linux-workstation", "mac-client", "mac-client-local-only", "mac-server")


def default_state_db() -> str:
    state_home = os.environ.get(
        "XDG_STATE_HOME", os.path.join(os.path.expanduser("~"), ".local", "state")
    )
    return os.path.join(state_home, "siso-disk", "index.sqlite")


def default_lease_db() -> str:
    state_home = os.environ.get(
        "XDG_STATE_HOME", os.path.join(os.path.expanduser("~"), ".local", "state")
    )
    return os.path.join(state_home, "siso-disk", "state.sqlite")


def format_bytes(num: int) -> str:
    sign = "-" if num < 0 else ""
    val = float(abs(num))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{sign}{val:.2f} {unit}" if unit != "B" else f"{sign}{int(val)} B"
        val /= 1024.0
    return f"{sign}{val:.2f} TiB"


def dump_json_envelope(ok: bool, elapsed_ms: int, data: Any, hints: list[str] | None = None) -> str:
    return json.dumps(
        {
            "schema": "siso-disk.cli.v1",
            "ok": ok,
            "elapsed_ms": elapsed_ms,
            "data": data,
            "hints": hints or [],
        },
        indent=2,
        sort_keys=False,
    )


_LAZY_ATTRS: dict[str, tuple[str, str | None]] = {
    "ArchiveError": ("disk_os.archive", "ArchiveError"),
    "archive_git_ref": ("disk_os.archive", "archive_git_ref"),
    "preserve": ("disk_os.archive", "preserve"),
    "atlas_mod": ("disk_os.atlas", None),
    "inject": ("disk_os.inject", "inject"),
    "reap_zones": ("disk_os.zones", "reap_zones"),
    "core_reset": ("disk_os.core_reset", None),
    "fingerprint": ("disk_os.fingerprint", None),
    "native_fast": ("disk_os.native_fast", None),
    "release": ("disk_os.release", None),
    "update": ("disk_os.update", None),
    "telemetry": ("disk_os.telemetry", None),
    "tiering": ("disk_os.tiering", None),
    "finished": ("disk_os.finished", None),
    "propose": ("disk_os.propose", None),
    "router": ("disk_os.router", None),
    "share": ("disk_os.share", None),
    "spaces": ("disk_os.spaces", None),
    "usage": ("disk_os.usage", None),
    "rollup_fleet_patterns": ("disk_os.fleet", "rollup_fleet_patterns"),
    "GUARD_FLOOR_GIB": ("disk_os.fleet", "GUARD_FLOOR_GIB"),
    "external_scan": ("disk_os.fleet", "external_scan"),
    "install_agent": ("disk_os.fleet", "install_agent"),
    "installed_profile": ("disk_os.fleet", "installed_profile"),
    "units_stale": ("disk_os.fleet", "units_stale"),
    "ALARM_LAST": ("disk_os.autopilot", "ALARM_LAST"),
    "ROOMY_S": ("disk_os.autopilot", "ROOMY_S"),
    "URGENT_SURVEY_S": ("disk_os.autopilot", "URGENT_SURVEY_S"),
    "alarm_lines": ("disk_os.autopilot", "alarm_lines"),
    "full_speed": ("disk_os.autopilot", "full_speed"),
    "holders_in_words": ("disk_os.autopilot", "holders_in_words"),
    "is_roomy": ("disk_os.autopilot", "is_roomy"),
    "is_urgent": ("disk_os.autopilot", "is_urgent"),
    "optimize_audit": ("disk_os.autopilot", "optimize_audit"),
    "report_big_folders": ("disk_os.autopilot", "report_big_folders"),
    "run_autopilot": ("disk_os.autopilot", "run_autopilot"),
    "run_guard": ("disk_os.autopilot", "run_guard"),
    "save_unsaved": ("disk_os.autopilot", "save_unsaved"),
    "send_digest": ("disk_os.autopilot", "send_digest"),
    "sound_alarm": ("disk_os.autopilot", "sound_alarm"),
    "sweep_finished": ("disk_os.autopilot", "sweep_finished"),
    "worktree_activity_ns": ("disk_os.autopilot", "worktree_activity_ns"),
    "Workload": ("disk_os.capacity", "Workload"),
    "capacity": ("disk_os.capacity", "capacity"),
    "gib_bytes": ("disk_os.capacity", "gib_bytes"),
    "run_budgeted": ("disk_os.capacity", "run"),
    "thousandths": ("disk_os.capacity", "thousandths"),
    "unique_usage": ("disk_os.clones", "unique_usage"),
    "compress_folders": ("disk_os.compress", "compress_folders"),
    "dedupe_group": ("disk_os.dedupe", "dedupe_group"),
    "dedupe_policy_groups": ("disk_os.dedupe", "dedupe_policy_groups"),
    "audit_duplicate_repos": ("disk_os.dup_repos", "audit_duplicate_repos"),
    "detect_orphaned_headless_browsers": ("disk_os.reapers", "detect_orphaned_headless_browsers"),
    "prune_git_garbage": ("disk_os.reapers", "prune_git_garbage"),
    "reap_orphaned_headless_browsers": ("disk_os.reapers", "reap_orphaned_headless_browsers"),
    "detect_engine": ("disk_os.btrfs", "detect_engine"),
    "VERSION": ("disk_os.release", "VERSION"),
    "build_heartbeat": ("disk_os.fleet_plane", "build_heartbeat"),
    "burn_text": ("disk_os.fleet_plane", "burn_text"),
    "collect_fleet": ("disk_os.fleet_plane", "collect_fleet"),
    "default_notice_path": ("disk_os.fleet_plane", "default_notice_path"),
    "display_node_id": ("disk_os.fleet_plane", "display_node_id"),
    "node_labels": ("disk_os.fleet_plane", "node_labels"),
    "notify_low_disks": ("disk_os.fleet_plane", "notify_low_disks"),
    "render_fleet_html": ("disk_os.fleet_plane", "render_fleet_html"),
    "FsOpError": ("disk_os.fs_ops", "FsOpError"),
    "run_lock": ("disk_os.fs_ops", "run_lock"),
    "seeds": ("disk_os.seeds", None),
    "tune": ("disk_os.tune", None),
    "clone_deps": ("disk_os.kernels", "clone_deps"),
    "compact_sqlite": ("disk_os.kernels", "compact_sqlite"),
    "LeaseError": ("disk_os.leases", "LeaseError"),
    "LeaseStore": ("disk_os.leases", "LeaseStore"),
    "SafetyRefusal": ("disk_os.mutator", "SafetyRefusal"),
    "hibernate_worktree": ("disk_os.mutator", "hibernate_worktree"),
    "purge_quarantine": ("disk_os.mutator", "purge_quarantine"),
    "quarantine_worktree": ("disk_os.mutator", "quarantine_worktree"),
    "undo_quarantine": ("disk_os.mutator", "undo_quarantine"),
    "merge_small_packs": ("disk_os.packs", "merge_small_packs"),
    "thin_clones": ("disk_os.thin", "thin_clones"),
    "Policy": ("disk_os.policy", "Policy"),
    "collect_cpu": ("disk_os.pressure", "collect_cpu"),
    "collect_pressure": ("disk_os.pressure", "collect_pressure"),
    "format_memory_summary": ("disk_os.pressure", "format_memory_summary"),
    "adopt_scratch": ("disk_os.scratch", "adopt_scratch"),
    "discover_scratch_entries": ("disk_os.scratch", "discover_scratch_entries"),
    "sweep_scratch": ("disk_os.scratch", "sweep_scratch"),
    "rows_of": ("disk_os.holders", "rows_of"),
    "surveys": ("disk_os.holders", "surveys"),
    "explain": ("disk_os.sight", "explain"),
    "PERSISTENT_GATE_H": ("disk_os.tmpwatch", "PERSISTENT_GATE_H"),
    "root_kind": ("disk_os.tmpwatch", "root_kind"),
    "stale_persistent_entries": ("disk_os.tmpwatch", "stale_persistent_entries"),
    "sweep_tmp": ("disk_os.tmpwatch", "sweep_tmp"),
    "tmpfs_health": ("disk_os.tmpwatch", "tmpfs_health"),
    "SNAPSHOT_EVERY_S": ("disk_os.scanner", "SNAPSHOT_EVERY_S"),
    "_bounded_tree_size": ("disk_os.scanner", "_bounded_tree_size"),
    "init_db": ("disk_os.scanner", "init_db"),
    "inspect_sqlite_db": ("disk_os.scanner", "inspect_sqlite_db"),
    "parse_duration_seconds": ("disk_os.scanner", "parse_duration_seconds"),
    "query_latest_snapshot_id": ("disk_os.scanner", "query_latest_snapshot_id"),
    "refresh_snapshot": ("disk_os.scanner", "refresh_snapshot"),
    "run_scan": ("disk_os.scanner", "run_scan"),
    "add_task": ("disk_os.tracker", "add_task"),
    "complete_task": ("disk_os.tracker", "complete_task"),
    "list_issues": ("disk_os.tracker", "list_issues"),
    "list_tasks": ("disk_os.tracker", "list_tasks"),
    "open_or_bump_issue": ("disk_os.tracker", "open_or_bump_issue"),
    "solve_issue": ("disk_os.tracker", "solve_issue"),
}


def _lazy(name: str) -> Any:
    """Resolve a deferred disk_os attribute while honoring test patches on disk_os.cli."""
    g = globals()
    if name in g:
        return g[name]
    spec = _LAZY_ATTRS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr = spec
    mod = importlib.import_module(mod_name)
    val = mod if attr is None else getattr(mod, attr)
    g[name] = val
    return val


def __getattr__(name: str) -> Any:
    return _lazy(name)


def _handled_exceptions() -> tuple[type[BaseException], ...]:
    types: list[type[BaseException]] = [
        KeyError,
        ValueError,
        OSError,
        sqlite3.Error,
        subprocess.SubprocessError,
    ]
    for mod_name, cls_name in (
        ("disk_os.mutator", "SafetyRefusal"),
        ("disk_os.leases", "LeaseError"),
        ("disk_os.archive", "ArchiveError"),
        ("disk_os.fs_ops", "FsOpError"),
    ):
        mod = sys.modules.get(mod_name)
        if mod is not None:
            cls = getattr(mod, cls_name, None)
            if isinstance(cls, type) and issubclass(cls, BaseException):
                types.append(cls)
    return tuple(types)


def _cmd_doctor(policy: Policy, db_path: str) -> tuple[dict[str, Any], list[str]]:
    health = _lazy("detect_engine")("/").fs_health("/")
    findings: list[dict[str, Any]] = []
    score = 100

    # 1. Btrfs unallocated space cliff check.
    if health.engine == "btrfs":
        unalloc_gib = health.unallocated_bytes / GIB
        if unalloc_gib < 2.0:
            score -= 30
            findings.append(
                {
                    "severity": "CRIT",
                    "code": "btrfs-unallocated-cliff",
                    "penalty": -30,
                    "detail": f"Only {format_bytes(health.unallocated_bytes)} unallocated on Btrfs (ENOSPC risk)",
                }
            )
        elif unalloc_gib < 8.0:
            score -= 15
            findings.append(
                {
                    "severity": "WARN",
                    "code": "btrfs-low-unallocated",
                    "penalty": -15,
                    "detail": f"Low Btrfs unallocated headroom: {format_bytes(health.unallocated_bytes)}",
                }
            )
        if health.meta_pct_of_disk >= 15.0:
            score -= 10
            findings.append(
                {
                    "severity": "WARN",
                    "code": "btrfs-metadata-heavy",
                    "penalty": -10,
                    "detail": (
                        f"Metadata consumes {health.meta_pct_of_disk}% of SSD "
                        f"({format_bytes(health.meta_phys_alloc_bytes)} phys, "
                        f"{format_bytes(health.meta_slack_bytes)} slack)"
                    ),
                }
            )
        if health.dynamic_reclaim == 0:
            score -= 5
            findings.append(
                {
                    "severity": "WARN",
                    "code": "btrfs-dynamic-reclaim-off",
                    "penalty": -5,
                    "detail": "Btrfs dynamic_reclaim=0; freed block groups will not auto-return to unallocated",
                }
            )

    # 2. Free disk headroom check.
    free_gib = health.df_free_bytes / GIB
    if free_gib < 15.0:
        score -= 20
        findings.append(
            {
                "severity": "CRIT",
                "code": "low-free-space",
                "penalty": -20,
                "detail": f"Only {format_bytes(health.df_free_bytes)} free on {health.mount}",
            }
        )
    elif free_gib < 30.0:
        score -= 8
        findings.append(
            {
                "severity": "WARN",
                "code": "tight-free-space",
                "penalty": -8,
                "detail": f"Free space is {format_bytes(health.df_free_bytes)} on {health.mount}",
            }
        )

    # 3. Large watched SQLite DBs.
    dbs: list[dict[str, Any]] = []
    if policy.sqlite_watches:
        inspect_db = _lazy("inspect_sqlite_db")
        for watch in policy.sqlite_watches:
            info = inspect_db(watch)
            if not info:
                continue
            dbs.append(info)
            total_db = info["main_bytes"] + info["wal_bytes"]
            if total_db >= 2 * GIB:
                score -= 5
                findings.append(
                    {
                        "severity": "WARN",
                        "code": "large-sqlite-db",
                        "penalty": -5,
                        "detail": (
                            f"{watch} is {format_bytes(total_db)} "
                            f"(freelist {format_bytes(info['freelist_bytes'])})"
                        ),
                    }
                )

    # 4. Latest index checks (if available, zero slow walks inside doctor).
    index_age_s: int | None = None
    env_traps = 0
    hibernatable_total = 0
    if os.path.isfile(db_path):
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        try:
            snap_id = _lazy("query_latest_snapshot_id")(conn)
            if snap_id is not None:
                ts = conn.execute("SELECT ts FROM snapshots WHERE id=?", (snap_id,)).fetchone()[0]
                index_age_s = max(0, int(time.time()) - int(ts))
                row = conn.execute(
                    "SELECT COALESCE(SUM(ignored_secret_count),0), COALESCE(SUM(hibernatable_bytes),0) "
                    "FROM worktrees WHERE snapshot_id=?",
                    (snap_id,),
                ).fetchone()
                env_traps = int(row[0])
                hibernatable_total = int(row[1])
        finally:
            conn.close()

    # 5. v2.9: tmpfs fill (RAM), stale /var/tmp, unbacked scratch and stale scheduler units.
    tmp_health: list[dict[str, Any]] = []
    tmp_paths = policy.tmp_roots or ("/tmp",)
    rk_fn = _lazy("root_kind")
    th_fn = _lazy("tmpfs_health")
    for tp in tmp_paths:
        try:
            if not os.path.isdir(tp) or rk_fn(tp) != "tmpfs":
                continue
            h = th_fn(tp, du_budget_s=0.0, top_n=0)
        except OSError:
            continue
        tmp_health.append(h)
        if h["used_pct"] >= 95.0:
            score -= 20
            findings.append({"severity": "CRIT", "code": "tmpfs-full", "penalty": -20,
                             "detail": f"{tp} tmpfs (RAM) is {h['used_pct']:.0f}% full; run `siso-disk tmp --apply`"})
        elif h["used_pct"] >= 80.0:
            score -= 8
            findings.append({"severity": "WARN", "code": "tmpfs-high", "penalty": -8,
                             "detail": f"{tp} tmpfs (RAM) is {h['used_pct']:.0f}% full"})
    stale_tmp = _lazy("stale_persistent_entries")(policy)
    if stale_tmp["count"] > 0:
        score -= 3
        findings.append({"severity": "WARN", "code": "var-tmp-stale", "penalty": -3,
                         "detail": f"{stale_tmp['count']} own entr(y/ies) in persistent tmp roots idle > "
                                   f"{_lazy('PERSISTENT_GATE_H'):.0f}h (`siso-disk tmp`)"})
    unbacked = [i for i in _lazy("list_issues")(status="open", scope="local")
                if str(i.get("fingerprint", "")).startswith("scratch:unbacked:")]
    if unbacked:
        score -= 5
        findings.append({"severity": "WARN", "code": "scratch-unbacked", "penalty": -5,
                         "detail": ", ".join(f"{i['fingerprint'].split(':', 2)[2]}: {i.get('title', '')}" for i in unbacked[:3])})
    try:
        units = _lazy("units_stale")()
    except UnicodeDecodeError:
        # A corrupt unit must not prevent diagnosis or the bounded repair.
        units = None
        findings.append({"severity": "WARN", "code": "units-corrupt", "penalty": 0,
                         "detail": "Invalid scheduler unit encoding. Preview with siso-disk doctor --fix."})
    if units and units["stale"]:
        score -= 5
        findings.append({"severity": "WARN", "code": "units-stale", "penalty": -5,
                         "detail": f"{len(units['stale'])} scheduler unit(s) differ from this release "
                                   f"({', '.join(units['stale'][:4])}); run `siso-disk install-agent --profile "
                                   f"{units['profile']} --refresh-units`"})

    if env_traps > 0:
        score -= 4
        findings.append(
            {
                "severity": "WARN",
                "code": "ignored-env-in-worktrees",
                "penalty": -4,
                "detail": f"{env_traps} ignored secret/DB file(s) inside mutable worktrees (held at L4)",
            }
        )

    orphaned_browsers = _lazy("detect_orphaned_headless_browsers")(min_age_s=600)
    if orphaned_browsers:
        tot_rss = sum(int(b.get("rss_bytes", 0)) for b in orphaned_browsers)
        score -= 5
        findings.append(
            {
                "severity": "WARN",
                "code": "orphaned-headless-browsers",
                "penalty": -5,
                "detail": (
                    f"{len(orphaned_browsers)} leaked headless browser instance(s) "
                    f"({format_bytes(tot_rss)} RSS, 0 CDP clients); run `siso-disk guard --apply`"
                ),
            }
        )

    score = max(0, min(100, score))
    severities = {f["severity"] for f in findings}
    status = "CRITICAL" if "CRIT" in severities else "DEGRADED" if "WARN" in severities else "HEALTHY"
    hints: list[str] = []
    if index_age_s is None:
        hints.append("Run `siso-disk scan` to populate the local read-only index.")
    elif hibernatable_total >= GIB:
        hints.append(
            f"L1.5 hibernation estimate: {format_bytes(hibernatable_total)} safe regenerable build dirs in idle lanes."
        )
    return (
        {
            "score": score,
            "status": status,
            "policy_source": policy.policy_source,
            "index_age_s": index_age_s,
            "health": health.to_dict(),
            "cpu": _lazy("collect_cpu")(),
            "sqlite_dbs": dbs,
            "tmpfs": tmp_health,
            "findings": findings,
        },
        hints,
    )


def _cmd_top(db_path: str, limit: int) -> tuple[dict[str, Any], list[str]]:
    if not os.path.isfile(db_path):
        return ({"items": [], "snapshot_id": None}, ["Run `siso-disk scan` first."])
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        snap_id = _lazy("query_latest_snapshot_id")(conn)
        if snap_id is None:
            return ({"items": [], "snapshot_id": None}, ["Run `siso-disk scan` first."])
        rows = conn.execute(
            "SELECT path, bytes, file_count, level, reason, truncated FROM regions "
            "WHERE snapshot_id=? ORDER BY bytes DESC LIMIT ?",
            (snap_id, limit),
        ).fetchall()
    finally:
        conn.close()
    items = [
        {"path": p, "bytes": b, "files": c, "level": l, "reason": r,
         "lower_bound": int(t) == 1, "carried_forward": int(t) == 2}
        for (p, b, c, l, r, t) in rows
    ]
    hints: list[str] = []
    n_low = sum(1 for i in items if i["lower_bound"] or i["carried_forward"])
    if n_low:
        hints.append(
            f"{n_low} region(s) hit the scan budget: >= is a lower bound, ~ is the last complete size from the "
            "past 7 days. Exact: `siso-disk scan --no-worktrees --budget 120`."
        )
    hints.append("Sizes are du-style: every APFS/Btrfs clone counts in full. Physical bytes: `siso-disk unique ~`.")
    return ({"snapshot_id": snap_id, "items": items}, hints)


def _blame_whole_disk(conn: sqlite3.Connection, window_s: int, limit: int, policy: Policy | None) -> dict[str, Any] | None:
    """Every change in free space between two whole-disk surveys, or None without two of them."""
    taken = _lazy("surveys")(conn)
    if len(taken) < 2:
        return None
    last, last_ts = taken[-1]
    first, first_ts = next((row for row in reversed(taken) if row[1] <= last_ts - window_s), taken[0])
    rows_fn = _lazy("rows_of")
    data = _lazy("explain")(rows_fn(conn, first), rows_fn(conn, last))
    for row in data["deltas"]:
        row["level"] = policy.classify(row["path"])[0] if policy and row["kind"] == "folder" else row["kind"]
    shown, rest = data["deltas"][:limit], data["deltas"][limit:]
    return {**data, "deltas": shown, "other_changes": len(rest),
            "other_delta_bytes": sum(row["delta_bytes"] for row in rest),
            "from_snapshot": first, "to_snapshot": last, "elapsed_s": last_ts - first_ts, "whole_disk": True}


def _cmd_blame(db_path: str, since: str, limit: int, policy: Policy | None = None) -> tuple[dict[str, Any], list[str]]:
    if not os.path.isfile(db_path):
        return ({"deltas": []}, ["Run `siso-disk scan` at least twice to track growth deltas."])
    window_s = _lazy("parse_duration_seconds")(since)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        whole = _blame_whole_disk(conn, window_s, limit, policy)
        if whole:
            return (whole, [])
        latest = conn.execute(
            "SELECT id, ts, df_free_bytes, unallocated_bytes, meta_phys_used_bytes "
            "FROM snapshots ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if not latest:
            return ({"deltas": []}, ["Run `siso-disk scan` first."])
        latest_id, latest_ts = int(latest[0]), int(latest[1])
        cutoff = latest_ts - window_s
        base = conn.execute(
            "SELECT id, ts, df_free_bytes, unallocated_bytes, meta_phys_used_bytes "
            "FROM snapshots WHERE ts <= ? ORDER BY ts DESC LIMIT 1",
            (cutoff,),
        ).fetchone()
        if not base:
            base = conn.execute(
                "SELECT id, ts, df_free_bytes, unallocated_bytes, meta_phys_used_bytes "
                "FROM snapshots ORDER BY id ASC LIMIT 1"
            ).fetchone()
        base_id, base_ts = int(base[0]), int(base[1])

        cols = {row[1] for row in conn.execute("PRAGMA table_info(regions)")}
        has_trunc = "truncated" in cols
        if has_trunc:
            cur_map = {
                p: (int(b), l, int(t))
                for p, b, l, t in conn.execute(
                    "SELECT path, bytes, level, truncated FROM regions WHERE snapshot_id=?",
                    (latest_id,),
                )
            }
            old_map = {
                p: (int(b), int(t))
                for p, b, t in conn.execute(
                    "SELECT path, bytes, truncated FROM regions WHERE snapshot_id=?", (base_id,)
                )
            }
        else:
            cur_map = {
                p: (int(b), l, 0)
                for p, b, l in conn.execute(
                    "SELECT path, bytes, level FROM regions WHERE snapshot_id=?", (latest_id,)
                )
            }
            old_map = {
                p: (int(b), 0)
                for p, b in conn.execute(
                    "SELECT path, bytes FROM regions WHERE snapshot_id=?", (base_id,)
                )
            }
    finally:
        conn.close()

    deltas = []
    skipped_truncated = 0
    for path, (cur_b, level, cur_t) in cur_map.items():
        old_b, old_t = old_map.get(path, (0, 0))
        if cur_t or old_t:
            skipped_truncated += 1
            continue
        diff = cur_b - old_b
        if diff != 0:
            deltas.append({"path": path, "delta_bytes": diff, "current_bytes": cur_b, "level": level})
    deltas.sort(key=lambda item: item["delta_bytes"], reverse=True)
    hints: list[str] = []
    if base_id == latest_id:
        hints.append("Only one snapshot recorded so far; run `siso-disk scan` again later to measure growth.")
    if skipped_truncated > 0:
        hints.append(
            f"Skipped {skipped_truncated} truncated region(s); increase `siso-disk scan --budget` for exact deltas."
        )
    return (
        {
            "from_snapshot": base_id,
            "to_snapshot": latest_id,
            "elapsed_s": latest_ts - base_ts,
            "df_free_delta_bytes": int(latest[2]) - int(base[2]),
            "unallocated_delta_bytes": int(latest[3]) - int(base[3]),
            "meta_used_delta_bytes": int(latest[4]) - int(base[4]),
            "skipped_truncated": skipped_truncated,
            "deltas": deltas[:limit],
        },
        hints,
    )


def _cmd_dirty(db_path: str) -> tuple[dict[str, Any], list[str]]:
    if not os.path.isfile(db_path):
        return ({"blockers": []}, ["Run `siso-disk scan` first."])
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        snap_id = _lazy("query_latest_snapshot_id")(conn)
        if snap_id is None:
            return ({"blockers": []}, ["Run `siso-disk scan` first."])
        rows = conn.execute(
            "SELECT path, branch, head_oid, dirty_count, unpushed_count, ignored_secret_count, "
            "live_proc, hibernatable_bytes, level, blocker FROM worktrees "
            "WHERE snapshot_id=? AND level='L4' ORDER BY hibernatable_bytes DESC",
            (snap_id,),
        ).fetchall()
    finally:
        conn.close()
    blockers = [
        {
            "path": r[0],
            "branch": r[1],
            "head_oid": r[2],
            "dirty_count": r[3],
            "unpushed_count": r[4],
            "ignored_secret_count": r[5],
            "live_proc": bool(r[6]),
            "hibernatable_bytes": r[7],
            "level": r[8],
            "blocker": r[9],
        }
        for r in rows
    ]
    return ({"snapshot_id": snap_id, "count": len(blockers), "blockers": blockers}, [])


def _plan_scratch_tmp(policy: Policy | None) -> dict[str, Any]:
    """Cheap, read-only previews: no git, no network, no hashing (the real verdicts need `scratch` / `tmp`)."""
    out: dict[str, Any] = {}
    deadline = time.monotonic() + 2.0
    if policy is not None and policy.scratch_roots:
        entries = _lazy("discover_scratch_entries")(policy)
        bounded_size = _lazy("_bounded_tree_size")
        cutoff = time.time() - policy.scratch_idle_days * 86400.0
        idle, size, trunc = 0, 0, False
        for e in entries:
            try:
                if os.lstat(e["path"]).st_mtime > cutoff:
                    continue
            except OSError:
                continue
            idle += 1
            if os.path.isdir(e["path"]) and not os.path.islink(e["path"]):
                b, _f, t = bounded_size(e["path"], deadline)
                size, trunc = size + b, trunc or t
        out["scratch"] = {"entries": len(entries), "idle_entries": idle, "bytes": size, "lower_bound": trunc,
                          "reclaimable": "proof-gated",
                          "note": "INV-24: only clean live-pushed or rescued+drilled entries; run `siso-disk scratch`"}
    else:
        out["scratch"] = {"entries": 0, "bytes": 0, "reclaimable": "proof-gated", "note": "no scratch_roots"}
    if policy is not None and policy.tmp_roots:
        res = _lazy("sweep_tmp")(policy, None, apply=False, preview=True)
        out["tmp"] = {"candidates": res["reaped_count"], "bytes": res["reaped_bytes"], "held": res["held_count"],
                      "reclaimable": "proof-gated",
                      "note": "INV-25: owned, class + age gated, rescued or known blobs only; run `siso-disk tmp`"}
    else:
        out["tmp"] = {"candidates": 0, "bytes": 0, "reclaimable": "proof-gated", "note": "no tmp_roots"}
    return out


def _cmd_plan(db_path: str, policy: Policy | None = None, min_idle_hours: float = 48.0) -> tuple[dict[str, Any], list[str]]:
    if not os.path.isfile(db_path):
        return ({"tiers": {}}, ["Run `siso-disk scan` first."])
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        snap_id = _lazy("query_latest_snapshot_id")(conn)
        if snap_id is None:
            return ({"tiers": {}}, ["Run `siso-disk scan` first."])
        reg_rows = conn.execute(
            "SELECT level, COUNT(*), COALESCE(SUM(bytes),0), COALESCE(SUM(truncated > 0),0) FROM regions "
            "WHERE snapshot_id=? GROUP BY level",
            (snap_id,),
        ).fetchall()
        wt_l2 = conn.execute(
            "SELECT COUNT(*) FROM worktrees WHERE snapshot_id=? AND level='L2'", (snap_id,)
        ).fetchone()[0]
        hib_rows = conn.execute(
            "SELECT path, hibernatable_bytes FROM worktrees "
            "WHERE snapshot_id=? AND hibernatable_bytes > 0 AND live_proc=0 AND level NOT IN ('L0', 'L4')",
            (snap_id,),
        ).fetchall()
    finally:
        conn.close()
    # Idle by worktree-scoped git activity only (INV-26): a sibling's fetch rewriting packed-refs is not activity.
    idle_cutoff_ns = int((time.time() - min_idle_hours * 3600.0) * 1e9)
    wt_act = _lazy("worktree_activity_ns")
    idle = [(p, int(b)) for p, b in hib_rows if (wt_act(p)[0] or idle_cutoff_ns + 1) <= idle_cutoff_ns]
    hib_row = (len(idle), sum(b for _, b in idle))

    _PLAN_TIER_META: dict[str, tuple[bool, str]] = {
        "L0": (False, "SACRED — never reclaimable (INV-01)"),
        "L1": (True, "reclaimable regenerable caches (logical bytes; CoW/APFS clones overstate physical savings)"),
        "L2": (True, "reclaimable disposable/quarantine artifacts"),
        "L3": (False, "archive-candidate (requires verified archive before removal)"),
        "L4": (False, "HOLD — protected/unclassified, never auto-reclaimed"),
    }
    tiers: dict[str, Any] = {}
    for lvl, cnt, b, t in reg_rows:
        reclaimable, note = _PLAN_TIER_META.get(lvl, (False, "HOLD — unclassified, never auto-reclaimed"))
        tiers[lvl] = {
            "regions": int(cnt),
            "bytes": int(b),
            "lower_bound_regions": int(t),
            "reclaimable": reclaimable,
            "note": note,
        }
    tiers["L1.5"] = {
        "idle_worktrees": int(hib_row[0]),
        "hibernatable_bytes": int(hib_row[1]),
        "reclaimable": True,
        "note": "Idle (worktree-scoped activity) L1/L2 lanes only; strict git-ls-files-verified build dirs",
    }
    tiers.update(_plan_scratch_tmp(policy))
    tiers["L2_clean_worktrees"] = {"count": int(wt_l2), "reclaimable": True}
    reclaimable_logical_bytes = sum(
        int(v.get("bytes", v.get("hibernatable_bytes", 0)))
        for k, v in tiers.items()
        if isinstance(v, dict) and v.get("reclaimable") is True
    )
    return (
        {
            "mode": "read-only-dry-run",
            "snapshot_id": snap_id,
            "reclaimable_logical_bytes": reclaimable_logical_bytes,
            "tiers": tiers,
        },
        [
            "Phase 1 is strictly read-only; no files are modified by `plan`.",
            "L0 is SACRED (never reclaimable) and L4 is HOLD (never auto-reclaimed); excluded from reclaimable_logical_bytes.",
        ],
    )


def _size(n: int | None) -> str:
    return format_bytes(n) if n is not None else "unknown"


def _cores(cpu: dict[str, Any]) -> str:
    if cpu["cores_idle"] is None:
        text = f"unknown ({cpu['error']})"
    else:
        text = f"{cpu['cores_idle']:.1f} idle of {cpu['cores_total']:g}"
        if cpu["fast_cores"] is not None:
            text += (f" (fast {cpu['fast_idle']:.1f} of {cpu['fast_cores']}, "
                     f"slow {cpu['slow_idle']:.1f} of {cpu['slow_cores']})")
    load = cpu["load_1m"] if cpu["load_1m"] is not None else "unknown"
    return f"Processors: {text}, this decides  |  load average {load}, this never decides"


def _finished_lines(found: dict[str, Any]) -> list[str]:
    if not found.get("enabled"):
        return []
    kept = ", ".join(f"{n} {why}" for why, n in sorted(found["kept"].items(), key=lambda row: -row[1]))
    lines = [found["error"]] if found.get("error") else [
        f"FINISHED COPIES: {'removed' if found['apply'] else 'would remove'} {len(found['removed'])}. Staying: {kept or 'none'}."]
    if found.get("stopped"):
        lines.append("  It stopped before it had seen every copy. The next run goes on.")
    return lines + [f"  {row['path']} ({row['branch'] or row['head_oid'][:12]}, idle {row['idle_hours']} h"
                    + (f"; back with: siso-disk undo {row['op_id']})" if row.get("op_id") else ")") for row in found["removed"]]


def _saves_lines(found: dict[str, Any]) -> list[str]:
    if not found.get("enabled"):
        return []
    lines = [f"UNSAVED WORK: {'saved' if found['apply'] else 'would save'} {len(found['saved'])}, already on GitHub "
             f"{found['counts'].get('current', 0)}, only here {len(found['not_saved'])}."]
    if found.get("stopped"):
        lines.append("  It stopped before it had seen every copy. The next run goes on.")
    return lines + [f"  {row['path']}" + (f" -> {row['ref']}" if row.get("ref") else "") for row in found["saved"]]


def _share_lines(found: dict[str, Any]) -> list[str]:
    if not found or found.get("off"):
        return []
    if "error" in found:
        return [f"SHARED FILES: {found['error']}"]
    left = ", ".join(f"{count} {why}" for why, count in sorted(found["skipped"].items(), key=lambda row: -row[1]))
    lines = [f"SHARED FILES: {found['shared']} files {'now share' if found['mode'] == 'apply' else 'could share'} "
             f"{format_bytes(found['shared_bytes'])}, {found['already']} did already. {found['copies']} copies read, "
             f"{found['unchanged']} unchanged. Left alone: {left or 'none'}."]
    if found["stopped"]:
        lines.append("  It stopped before it had seen every copy. The next run goes on.")
    lines += [f"  {row['copy']}: {row['why']}" for row in found["errors"][:5]]
    return lines + [f"  {format_bytes(row['bytes']):>10s}  {row['files']:6d} files  {row['copy']}" for row in found["most"]]


def _anywhere_lines(found: dict[str, Any]) -> list[str]:
    if not found or found.get("off"):
        return []
    if "error" in found:
        return [f"LARGE FILES: {found['error']}"]
    left = ", ".join(f"{count} {why}" for why, count in sorted(found["skipped"].items(), key=lambda row: -row[1]))
    lines = [f"LARGE FILES: {found['shared']} files {'now share' if found['mode'] == 'apply' else 'could share'} "
             f"{format_bytes(found['shared_bytes'])}, {found['already']} did already. {found['files']} files had another of their size. "
             f"Left alone: {left or 'none'}."]
    if found["stopped"]:
        lines.append("  Time ran out before it had seen every file. The next run meets the others.")
    return lines + [f"  {format_bytes(row['bytes']):>10s}  {row['folder']}" for row in found["most"]]


def _net(s: dict[str, Any]) -> str:
    return f"net-free={_size(s['net_free_bytes'])}" if s["mode"] == "apply" else "preview"


def _print_slowest(summary: dict[str, Any]) -> None:
    if summary.get("phases"):
        phase, metrics = max(summary["phases"].items(), key=lambda item: item[1]["elapsed_ms"])
        change = f" net-free={_size(metrics['net_free_bytes'])}" if summary["mode"] == "apply" else ""
        print(f"  Longest phase: {phase} {metrics['elapsed_ms']}ms{change}")


def _burn_text(burn: dict[str, Any]) -> str:
    return _lazy("burn_text")(burn)


def _print_human(cmd: str, data: dict[str, Any], hints: list[str], elapsed_ms: int) -> None:
    if cmd == "mcp":
        for tool in data["tools"]:
            print(f"{tool['name']}  {tool['description']}")
        return
    if cmd == "probe":
        for report in data.get("hosts", [data]):
            host = report.get("host", "local")
            if "error" in report:
                print(f"{host}  {report['error']}")
                continue
            print(f"{host}  {report['os']} {report['arch']}  {report['cpu_count']} CPUs  "
                  f"{_size(report['mem']['available'])} RAM available  [{report['elapsed_ms']}ms]")
            for mount in report["mounts"]:
                print(f"  {mount['path']} ({mount['fstype']})  {format_bytes(mount['free'])} free "
                      f"of {format_bytes(mount['size'])}")
        return
    if cmd == "move-guard":
        for line in data["refused"]:
            print(f"  refused: {line}")
        print(f"{data['verdict']} {data['path']}  [{elapsed_ms}ms]")
        return
    if cmd == "inject":
        print(f"Agent hooks ({data['mode']}), {data['changed']} files changed")
        for row in data["files"]:
            print(f"  {data['mode'] if row['changed'] else row['status']}  {row['path']}")
        return
    if cmd == "doctor":
        h = data["health"]
        print(f"HEALTH SCORE: {data['score']}/100 ({data['status']})  [{elapsed_ms}ms]")
        print(
            f"  Engine: {h['engine']} ({h['mount']})  |  Free: {format_bytes(h['df_free_bytes'])}  |  "
            f"Unallocated: {format_bytes(h['unallocated_bytes'])}"
        )
        print(f"  {_cores(data['cpu'])}")
        if h["engine"] == "btrfs":
            print(
                f"  Metadata ({h['meta_ratio']:.0f}x): {format_bytes(h['meta_phys_used_bytes'])} / "
                f"{format_bytes(h['meta_phys_alloc_bytes'])} ({h['meta_pct_of_disk']}% SSD, "
                f"slack {format_bytes(h['meta_slack_bytes'])})  |  dynamic_reclaim={h['dynamic_reclaim']}"
            )
        for f in data["findings"]:
            print(f"  [{f['severity']:4s} {f['penalty']:3d}] {f['code']:26s} {f['detail']}")
        if not data["findings"]:
            print("  [PASS    ] All kernel and policy checks clear.")
        if "fix" in data:
            fix = data["fix"]
            print("  Repair preview (add --apply to run)" if fix["dry_run"] else "  Repair results")
            for item in fix["actions"]:
                print(f"  {item['kind']} [{item['status']}] {item['detail']}")
    elif cmd == "scan":
        cache_note = (
            f" (cache hits={data.get('worktree_cache_hits', 0)}, misses={data.get('worktree_cache_misses', 0)})"
            if data.get("mode") == "full"
            else " (fast mode)"
        )
        print(
            f"SCAN #{data['snapshot_id']} complete [{elapsed_ms}ms]{cache_note}: "
            f"{data['regions_indexed']} regions, {data['worktrees_indexed']} worktrees, "
            f"{data['sqlite_dbs_indexed']} SQLite DBs -> {data['db_path']}"
        )
    elif cmd == "top":
        print(f"TOP REGIONS (snapshot #{data.get('snapshot_id')}, {elapsed_ms}ms):")
        for item in data["items"]:
            mark = "≥" if item.get("lower_bound") else ("~" if item.get("carried_forward") else " ")
            size = mark + format_bytes(item["bytes"])
            print(
                f"  {item['level']:4s}  {size:>12s}  "
                f"{item['files']:>7d} files  {item['path']}"
            )
    elif cmd == "blame":
        print(
            f"GROWTH BLAME (#{data.get('from_snapshot')} -> #{data.get('to_snapshot')}, "
            f"{data.get('elapsed_s', 0)}s, {elapsed_ms}ms):"
        )
        for d in data.get("deltas", []):
            sign = "+" if d["delta_bytes"] >= 0 else ""
            print(f"  {sign}{format_bytes(d['delta_bytes']):>11s}  [{d['level']:4s}]  {d['path']}")
        if data.get("whole_disk"):
            if data["other_changes"]:
                print(f"  {format_bytes(data['other_delta_bytes']):>12s}  in {data['other_changes']} smaller changes")
            print(f"  {format_bytes(data['unexplained_bytes']):>12s}  not explained: held where no scan can read")
            print(f"  Free space went from {format_bytes(data['free_was_bytes'])} to {format_bytes(data['free_bytes'])} "
                  f"({format_bytes(data['df_free_delta_bytes'])}).")
    elif cmd == "dirty":
        print(f"L4 WORKTREE BLOCKERS ({data.get('count', 0)} found, {elapsed_ms}ms):")
        for b in data.get("blockers", [])[:25]:
            print(
                f"  L4  {b['blocker']:24s}  hib={format_bytes(b['hibernatable_bytes']):>10s}  "
                f"{b['branch']}  {b['path']}"
            )
    elif cmd == "plan":
        print(f"DRY-RUN RECLAMATION PLAN (snapshot #{data.get('snapshot_id')}, {elapsed_ms}ms):")
        tiers = data.get("tiers", {})
        reclaim_items = [(k, v) for k, v in sorted(tiers.items()) if isinstance(v, dict) and v.get("reclaimable") is True]
        gated_items = [(k, v) for k, v in sorted(tiers.items()) if isinstance(v, dict) and v.get("reclaimable") == "proof-gated"]
        protected_items = [(k, v) for k, v in sorted(tiers.items())
                           if not (isinstance(v, dict) and v.get("reclaimable") in (True, "proof-gated"))]
        print(
            f"  RECLAIMABLE TIERS (logical={format_bytes(data.get('reclaimable_logical_bytes', 0))}; "
            "CoW/APFS clones overstate physical savings):"
        )
        for tier, info in reclaim_items:
            print(f"    {tier:20s}  {info}")
        if gated_items:
            print("  PROOF-GATED TIERS (reclaimed only after per-entry proof or rescue; excluded from the total):")
            for tier, info in gated_items:
                print(f"    {tier:20s}  {info}")
        if protected_items:
            print("  PROTECTED / NON-RECLAIMABLE TIERS (NEVER RECLAIMED; excluded from reclaimable total):")
            for tier, info in protected_items:
                label = "L0 SACRED, never reclaimable" if tier == "L0" else ("L4 HOLD, never auto-reclaimed" if tier == "L4" else tier)
                print(f"    {label:30s}  {info}")
    elif cmd == "autopilot":
        s = data["summary"]
        print(
            f"AUTOPILOT ({s['mode']}, {s['machine']}) [{elapsed_ms}ms]: "
            f"{_net(s)} logical={format_bytes(s['total_reclaimed_bytes'])} "
            f"(L1={s['l1_pruned_count']} items/{format_bytes(s['l1_reclaimed_bytes'])}, "
            f"sessions={s['l1_sessions_reaped_count']} reaped/{format_bytes(s['l1_sessions_reclaimed_bytes'])} "
            f"{s['l1_sessions_held_count']} held, "
            f"L1.5={s['l1_5_hibernated_count']} lanes/{format_bytes(s['l1_5_reclaimed_bytes'])}, "
            f"L2-purged={s['l2_purged_count']})"
        )
        print(
            f"  Git garbage: {s.get('git_garbage_count', 0)} file(s)/{format_bytes(s.get('git_garbage_reclaimed_bytes', 0))}  |  "
            f"dedupe: {format_bytes(s.get('dedupe_bytes', 0))}  |  trigger={s.get('trigger')} escalated={s.get('escalated')}"
        )
        print(
            f"  Scratch: {s.get('scratch_reaped_count', 0)} reaped, {s.get('scratch_rescued_count', 0)} rescued, "
            f"{s.get('scratch_held_count', 0)} held  |  tmp: {s.get('tmp_reaped_count', 0)} reaped/"
            f"{format_bytes(s.get('tmp_reaped_bytes', 0))}, {s.get('tmp_rescued_count', 0)} rescued, "
            f"{s.get('tmp_held_count', 0)} held  |  L2 quarantined: {s.get('l2_quarantined_count', 0)}  |  "
            f"lane skips: {s.get('hib_skip_reasons', {})}"
        )
        if s["dedupe_deferred_for"]:
            print("  Dedupe deferred: " + ", ".join(s["dedupe_deferred_for"]))
        print(
            f"  Free: {format_bytes(s['df_free_before_bytes'])} -> {format_bytes(s['df_free_after_bytes'])}  |  "
            f"Active issues: {len(s['issues_active'])}  |  Auto-resolved: {len(s['issues_auto_resolved'])}"
        )
        _print_slowest(s)
    elif cmd == "guard":
        print(
            f"GUARD [{elapsed_ms}ms]: free={format_bytes(data['free_bytes'])} floor={format_bytes(data['floor_bytes'])} "
            f"action={data.get('action')}"
        )
        if data.get("file_watcher", {}).get("action", "none") != "none":
            print(f"  file watcher: {format_bytes(data['file_watcher'].get('bytes', 0))}, {data['file_watcher']['action']}")
        if data.get("snapshot", {}).get("taken"):
            print(f"  snapshot #{data['snapshot']['id']} taken in {data['snapshot']['seconds']}s")
        for line in _finished_lines(data.get("finished") or {}) + _saves_lines(data.get("saves") or {}) + _share_lines(data.get("share") or {}) + _anywhere_lines(data.get("share_anywhere") or {}):
            print(f"  {line}")
        if data.get("first_aid"):
            a = data["first_aid"]
            print(f"  FIRST AID, large files stored compressed: {a.get('error') or format_bytes(a['freed_bytes']) + ' freed'}")
        if data.get("cleared_tmp"):
            c = data["cleared_tmp"]
            print(f"  TEMPORARY FOLDERS: {c['error']}" if "error" in c else
                  f"  TEMPORARY FOLDERS: removed {c['reaped_count']} ({format_bytes(c['reaped_bytes'])}). Staying: {c['held_count']}.")
        for row in data.get("big_folders", []):
            over = f"over its limit of {row['limit_gib']:g} GiB" if row["limit_gib"] is not None else (
                "no limit" if row["owner"] else "no owner")
            print(f"  {format_bytes(row['bytes'])} {row['path']}: {over} ({row['owner'] or 'name one in the policy'})")
        if data.get("orphaned_browsers"):
            ob = data["orphaned_browsers"]
            verb = "reaped" if not ob.get("dry_run") else "detected"
            print(
                f"  orphaned-browsers: {verb} {ob['detected_count']} instance(s) "
                f"(+{ob['helper_count']} helpers, {format_bytes(ob['rss_bytes'])} RSS)"
            )
        if data.get("alarm"):
            print(f"  alarm: {data['alarm']}")
        if data.get("digest"):
            print(f"  digest to the owner: {data['digest']}")
        if data.get("why"):
            print(f"  {data['why']}\n  {data['holders']}")
        if data.get("tmp"):
            t = data["tmp"]
            print(f"  tmpfs: {t.get('used_pct')}% (threshold {t.get('threshold_pct'):g}%) action={t.get('action')}")
        if data.get("autopilot"):
            s = data["autopilot"]
            print(
                f"  {_net(s)} logical={format_bytes(s['total_reclaimed_bytes'])} free {format_bytes(s['df_free_before_bytes'])} -> "
                f"{format_bytes(s['df_free_after_bytes'])} (git={format_bytes(s['git_garbage_reclaimed_bytes'])}, "
                f"dedupe={format_bytes(s['dedupe_bytes'])})"
            )
            _print_slowest(s)
    elif cmd == "unique":
        print(
            f"UNIQUE ({data['mapper']}, depth {data['depth']}) [{elapsed_ms}ms]: logical "
            f"{format_bytes(data['total_logical_bytes'])}, physical {format_bytes(data['total_physical_bytes'])}, "
            f"saved by clones {format_bytes(data['clone_saved_bytes'])}{' (TRUNCATED)' if data['truncated'] else ''}"
        )
        print(f"  {'physical':>11s}  {'logical':>11s}  {'shared-out':>11s}  region")
        for r in data["regions"]:
            print(
                f"  {format_bytes(r['physical_bytes']):>11s}  {format_bytes(r['logical_bytes']):>11s}  "
                f"{format_bytes(r['cross_shared_bytes']):>11s}  {r['path']}"
            )
    elif cmd == "share":
        for line in [data["hook"]] if "hook" in data else _anywhere_lines(data) if "files" in data else _share_lines(data):
            print(line)
    elif cmd == "finished":
        for line in _finished_lines(data):
            print(line)
        for row in data["why"]:
            print(f"  stays {row['path']}: {row['reason']}")
    elif cmd == "save":
        for line in _saves_lines(data):
            print(line)
        for row in data["not_saved"]:
            print(f"  only here {row['path']}: {row['reason']}")
    elif cmd == "dedupe":
        groups = data.get("groups") or [data]
        for g in groups:
            if isinstance(g.get("skipped"), str):
                print(f"DEDUPE {g.get('name', '')}: skipped ({g['skipped']})")
                continue
            print(
                f"DEDUPE {g.get('name', 'ad-hoc')} ({g['mode']}, {g['members']} members) [{elapsed_ms}ms]: "
                f"deduped {g['deduped']} files / {format_bytes(g['deduped_bytes'])}, candidates "
                f"{format_bytes(g['candidate_bytes'])}, already shared {g['already_shared']}, differs {g['differs']}, "
                f"skipped {g['skipped']} {g['skip_reasons']}{' TRUNCATED' if g['truncated'] else ''}"
            )
            for r in g.get("races", []):
                print(f"  RACE: {r}")
        print(f"  Free-space delta: {format_bytes(data.get('free_delta_bytes', 0))}")
    elif cmd == "git-garbage":
        mode = "dry-run" if data["dry_run"] else "applied"
        print(f"GIT-GARBAGE ({mode}) [{elapsed_ms}ms]: {data['removed_count']} file(s), {format_bytes(data['reclaimed_bytes'])}")
        for r in data["removed"][:20]:
            print(f"  {format_bytes(r['bytes']):>11s}  {r['age_h']:>6.1f}h  {r['path']}")
        for h in data["held"][:10]:
            print(f"  HELD {h['reason']}: {h['path']}")
        for r in data["packs"]["repos"]:
            done = f"{r['packs_after']} left, {format_bytes(r['freed_bytes'])} freed" if "packs_after" in r else "to merge"
            print(f"  {r['packs']} small packs, {format_bytes(r['bytes'])}: {done}  {r['path']}  {r.get('error', '')}".rstrip())
        for r in data["thin"]["repos"]:
            print(f"  {r.get('files', 0)} old large files the remote holds, {format_bytes(r.get('bytes', 0))}: "
                  f"{r.get('error') or r.get('held') or ('gone' if 'freed_bytes' in r else 'can go')}  {r['path']}")
    elif cmd == "compress":
        for r in data["folders"]:
            did = f"{format_bytes(r['freed_bytes'])} freed" if not data["dry_run"] else "not compressed yet"
            print(f"  {r['files']} files, {format_bytes(r['bytes'])}: {r.get('skipped') or did}  {r['path']}  {r.get('stopped', '')}".rstrip())
    elif cmd == "scratch":
        if "archived_to" in data:
            print(f"SCRATCH ADOPT [{elapsed_ms}ms]: {data['path']} -> {data['archived_to']}")
        else:
            mode = "dry-run" if data["dry_run"] else "applied"
            print(f"SCRATCH ({mode}) [{elapsed_ms}ms]: {data['reaped_count']} reaped, {data['rescued_count']} rescued, "
                  f"{data['held_count']} held, {data['active_count']} active, shed {format_bytes(data['shed_bytes'])}")
            for r in data["reaped"][:20]:
                print(f"  {r['outcome']:24s} {r['path']}")
            for r in data["rescued"][:20]:
                print(f"  RESCUE {r.get('pack')}  <- {r['path']}")
            for h in data["held"][:20]:
                print(f"  HOLD {h['reason']}: {h['path']}")
    elif cmd == "tmp":
        mode = "dry-run" if data["dry_run"] else "applied"
        print(f"TMP ({mode}{', pressure' if data['pressure'] else ''}) [{elapsed_ms}ms]: reaped {data['reaped_count']}/"
              f"{format_bytes(data['reaped_bytes'])}, rescued {data['rescued_count']}/{format_bytes(data['rescued_bytes'])}, "
              f"held {data['held_count']}/{format_bytes(data['held_bytes'])}  tmpfs {data['tmpfs_used_pct_before']}% -> "
              f"{data['tmpfs_used_pct_after']}%")
        for h in data.get("health", []):
            top = ", ".join(f"{t['name']} {format_bytes(t['bytes'])}" for t in h["top"][:5])
            ino = "n/a" if h.get("inodes_used_pct") is None else f"{h['inodes_used_pct']}%"
            print(f"  {h['path']} {h['fstype']} {h['used_pct']}% used, inodes {ino}"
                  f"{' (truncated)' if h['truncated'] else ''}: {top}")
        print(f"  held reasons: {data['held_reasons']}  skipped: {data['skipped']}")
    elif cmd == "optimize-audit":
        print(
            f"STORAGE KERNEL AUDIT ({data['engine']}, free={format_bytes(data['df_free_bytes'])}, {elapsed_ms}ms): "
            f"{data['finding_count']} finding(s), est. reclaim {format_bytes(data['estimated_reclaim_bytes'])}"
        )
        for f in data["findings"]:
            print(f"  [{f['severity']:8s}] {f['title']}")
            print(f"             Fix: {f['recommended_fix']}")
    elif cmd == "issue":
        if "issues" in data:
            print(f"TRACKED ISSUES ({len(data['issues'])}, {elapsed_ms}ms):")
            for r in data["issues"][-30:]:
                print(
                    f"  [{r.get('status','?'):6s}] [{r.get('severity','INFO'):8s}] "
                    f"{r.get('id','?'):15s} ({r.get('scope','local')})  {r.get('title','')}"
                )
        else:
            print(f"ISSUE [{elapsed_ms}ms]: {data}")
    elif cmd == "task":
        if "tasks" in data:
            print(f"TRACKED TASKS ({len(data['tasks'])}, {elapsed_ms}ms):")
            for t in data["tasks"]:
                print(f"  [{t.get('status','?'):4s}] [{t.get('priority','P1')}] {t.get('id','?'):13s}  {t.get('title','')}")
        else:
            print(f"TASK [{elapsed_ms}ms]: {data}")
    elif cmd == "update":
        print(f"Disk OS {data['old_version'] or 'unknown'} -> {data['new_version'] or 'unknown'}"
              f"  {data['commit'] or 'unknown revision'} {data['tag'] or ''}")
        if data.get("recorded"):
            print(f"Recorded {data['recorded']['kind']} in {data['history']}")
        if data["interrupted"]:
            print(f"Unfinished update to {data['interrupted']['new_version']}. Review history before proceeding.")
        for entry in data["changes"]:
            print(entry)
        for path, state in data.get("files", {}).items():
            print(f"  {state:20s} {path}")
    elif cmd == "install-agent":
        print(
            f"INSTALL-AGENT ({data.get('profile')}, {data.get('os')}/{data.get('engine')}) [{elapsed_ms}ms]: "
            f"bin={data.get('bin_path')} units={len(data.get('units', data.get('planned_files', [])))} "
            f"activated={data.get('activated', [])}"
        )
    elif cmd == "seed":
        if "key" in data:
            print(f"SEED {data['action']} {data['key']} {data.get('method', '')} {data['path']}")
        else:
            print(f"SEED {data['action']} {data['count']} in {data['root']}")
            for seed in data["seeds"]:
                print(f"  {seed['key']}  {seed['age_days']:.1f} days old")
    elif cmd == "tune":
        if "files" in data:
            print("Staged Linux settings. No host settings changed.")
            for path in data["files"]:
                print(f"  {path}")
        else:
            for item in data["checks"]:
                print(f"{item['status']:7} {item['name']}  {item['actual']}  (expected {item['expected']})")
            for split in data["layout"]["cross_mounts"]:
                print(f"  EXDEV  {split['root']} and {split['other']}")
    elif cmd == "clone-deps":
        mode = "dry-run" if data.get("dry_run") else "cloned"
        drop = format_bytes(data.get("free_drop_bytes", 0))
        print(
            f"CLONE-DEPS ({mode}, {data.get('engine')}) [{elapsed_ms}ms]: "
            f"{data.get('src')} -> {data.get('dst')} | logical={format_bytes(data.get('logical_bytes', 0))} "
            f"free_drop={drop} lock={data.get('lock_check')}"
        )
    elif cmd == "compact-sqlite":
        if data.get("mode") == "check":
            print(
                f"COMPACT-SQLITE CHECK ({data.get('engine')}) [{elapsed_ms}ms]: {data.get('path')} "
                f"| size={format_bytes(data.get('main_bytes', 0))} wal={format_bytes(data.get('wal_bytes', 0))} "
                f"freelist={format_bytes(data.get('freelist_bytes', 0))} safe={data.get('safe_to_apply')}"
            )
        else:
            print(
                f"COMPACT-SQLITE APPLY [{elapsed_ms}ms]: {data.get('path')} "
                f"| {format_bytes(data.get('bytes_before', 0))} -> {format_bytes(data.get('bytes_after', 0))} "
                f"(logical_reclaimed {format_bytes(data.get('logical_reclaimed_bytes', 0))}, "
                f"actual_df_delta {data.get('actual_df_delta_bytes', 0):+d} B, backup={data.get('backup_path')})"
            )
    elif cmd == "capacity":
        print(
            f"CAPACITY {data['decision']} [{elapsed_ms}ms]  workers={data['jobs_fit']}/{data['jobs_requested']}  "
            f"disk={_size(data['free_bytes'])} free (floor {_size(data['floor_bytes'])})  "
            f"RAM={_size(data['ram_avail_bytes'])} available ({_size(data['ram_budget_bytes'])} after reserves)  "
            + (f"processors={data['cores_idle']:.1f} idle of {data['cores_total']:g}" if data["cores_total"]
               else "processors=unknown")
        )
        if data["active_jobs"]:
            print(f"  already claimed by {data['active_jobs']} workers: {_size(data['claimed_disk_bytes'])} disk, "
                  f"{_size(data['claimed_ram_bytes'])} RAM, {data['claimed_cores']:g} processors")
        if data["reasons"]:
            print(f"  {', '.join(data['reasons'])}  shortfall: disk {_size(data['disk_shortfall_bytes'])}, "
                  f"RAM {_size(data['ram_shortfall_bytes'])}"
                  + (f", processors {data['cores_shortfall']:g}" if data["cores_shortfall"] else ""))
        if "replay" in data:
            r = data["replay"]
            print(f"  7d host, root disk: {r['samples']} samples, {r['below_floor']} below floor  " +
                  " ".join(f"{k}={v}" for k, v in r["decisions"].items()))
    elif cmd == "space":
        for space in data["spaces"]:
            path = space["quarantine_dir"] if space["state"] == "quarantined" else space["space_dir"]
            print(space.get("action", ""), space["space_id"], space["state"], space["label"], path)
            if space["rescue_dir"]:
                print("  rescue", space["rescue_dir"])
        if not data["spaces"]:
            print("No matching spaces.")
    elif cmd == "usage":
        for line in _lazy("usage").lines(data):
            print(line)
    elif cmd == "route":
        print(_lazy("router").format_route(data))
    elif cmd == "propose-policy":
        print(_lazy("propose").format_proposals(data))
    elif cmd == "pressure":
        d = data.get("disk", {})
        m = data.get("memory", {})
        v = data.get("vm", {})
        print(
            f"PRESSURE ({data.get('os')}/{data.get('engine')}) [{elapsed_ms}ms]: "
            f"free={format_bytes(d.get('free_bytes', 0))} | structural={format_bytes(d.get('free_structural_bytes', 0))} "
            f"| RAM={_lazy('format_memory_summary')(m)} "
            f"| swap_on_disk={_size(m.get('swap_on_disk_bytes'))} | vm_alloc={_size(v.get('total_allocated_bytes'))}"
        )
        print(f"  {_cores(data['cpu'])}")
        for probe, error in m.get("probe_errors", {}).items():
            print(f"  {probe}: {error}")
        for act in data.get("actions", []):
            print(f"  [{act['severity']:8s}] {act['summary']}")
            print(f"             Cmd: {act['command']}")
    elif cmd == "heartbeat":
        print(
            f"HEARTBEAT ({data.get('node')}, {data.get('role')}, {data.get('os')}/{data.get('fs')}) [{elapsed_ms}ms]: "
            f"free={data['disk']['free_gb']:.1f}G struct={data['disk']['free_struct_gb']:.1f}G "
            f"floor={data['disk']['floor_gb']:.0f}G burn7d={_burn_text(data['burn'])} ttf={'learning' if data['burn']['days_to_floor'] < 0 else format(data['burn']['days_to_floor'], '.1f') + 'd'}"
        )
    elif cmd == "fleet":
        if "patterns" in data:
            print(
                f"FLEET PATTERNS ({data.get('nodes_count', 0)} node(s), {data.get('total_events', 0)} valid, "
                f"{data.get('rejected_events', 0)} rejected) [{elapsed_ms}ms]:"
            )
            for p in data.get("patterns", []):
                print(
                    f"  {p['pattern_id']:28s}  nodes={p['devices_affected']:2d}  occ={p['occurrences']:3d}  "
                    f"est>={p['est_gib_low']:6.1f}G  score={p['impact_score']:7.1f}  rule={p['suggested_rule']}"
                )
            if not data.get("patterns"):
                print("  (no validated INV-44 edge-case patterns found)")
        elif "html" in data:
            print(data["html"])
        else:
            print(f"FLEET ({data.get('online_count', 0)}/{data.get('node_count', 0)} online) [{elapsed_ms}ms]:")
            disp_nid = _lazy("display_node_id")
            for n in data.get("nodes", []):
                hb = n.get("heartbeat")
                nid = disp_nid(n) if n.get("canonical_id") else (hb.get("node", n.get("node", "?")) if hb else n.get("node", "?"))
                if not hb:
                    state = ("LOCAL-ONLY" if n.get("status") == "local-only"
                             else "NOT ENROLLED" if n.get("status") == "not-enrolled"
                             else f"OFFLINE ({n.get('status')})")
                    print(f"  {nid:12s}  {state}")
                else:
                    if hb.get("v") == 2:
                        print(f"  {nid} {STATES[hb['state']]} free={hb['free_mib']} MiB")
                        continue
                    print(
                        f"  {nid:12s}  {hb['role']:17s}  free={hb['disk']['free_gb']:5.1f}G "
                        f"(struct={hb['disk']['free_struct_gb']:5.1f}G, floor={hb['disk']['floor_gb']:.0f}G)  "
                        f"burn={_burn_text(hb['burn'])}  ttf={'learning' if hb['burn']['days_to_floor'] < 0 else format(hb['burn']['days_to_floor'], '5.1f') + 'd'}  p1={hb['ap']['p1']}"
                    )
    elif cmd == "fast-audit":
        df_raw = data.get("df") or {}
        df = df_raw.get("root") if isinstance(df_raw.get("root"), dict) else df_raw
        print(
            f"FAST-AUDIT ({data.get('os', '?')}/{data.get('arch', data.get('fs', '?'))}) [{elapsed_ms}ms, native={data.get('elapsed_ms', 0)}ms]: "
            f"free={format_bytes(int(df.get('free_bytes', 0)))} / {format_bytes(int(df.get('total_bytes', 0)))}"
        )
        for m in data.get("tmpfs") or []:
            if float(m.get("used_pct", 0.0)) >= 10.0:
                print(f"  [TMPFS ] {m.get('mount')}  used={m.get('used_pct', 0):.1f}% ({format_bytes(int(m.get('used_bytes', 0)))})")
        for lp in data.get("leaked_loops") or []:
            print(f"  [LOOP  ] {lp.get('device')}  {format_bytes(int(lp.get('size_bytes', 0)))}  backing={lp.get('backing_file')}")
        for ps in data.get("pnpm_stores") or []:
            vers = ps.get("versions") or []
            if len(vers) >= 2:
                print(f"  [PNPM  ] {ps.get('path')}  versions={','.join(str(v) for v in vers)}")
        for td in data.get("tmp_summary") or data.get("tmp_dirs") or []:
            cnt = int(td.get("total_entries", td.get("entry_count", 0)))
            old = int(td.get("older_than_12h", td.get("old_12h_count", 0)))
            if cnt >= 500:
                print(f"  [TMPDIR] {td.get('path')}  entries={cnt} (>12h={old})")
        for vm in data.get("vm_disks") or []:
            print(
                f"  [VMDISK] {vm.get('path')}  alloc={format_bytes(int(vm.get('allocated_bytes', 0)))} / "
                f"logical={format_bytes(int(vm.get('logical_bytes', 0)))}"
            )
    elif cmd == "brief":
        print(data.get("brief", ""))
    elif cmd == "atlas":
        if "brief" in data:
            print(data["brief"])
        else:
            acc = data.get("accounting") or {}
            print(
                f"ATLAS ({data.get('role')}, {data.get('os')}/{data.get('fs_engine')}, source={data.get('walk_source')}) [{elapsed_ms}ms]: "
                f"free={format_bytes(int(acc.get('df_free_bytes', 0)))} / {format_bytes(int(acc.get('df_total_bytes', 0)))}  |  "
                f"unexplained={acc.get('unexplained_pct', 0.0):.1f}% ({'OK' if acc.get('inv43_ok') else 'WARN'})"
            )
            print(
                f"  regions={len(data.get('regions') or [])}  git_repos={len(data.get('git_repos') or [])}  "
                f"sqlite_dbs={len(data.get('sqlite_dbs') or [])}  edge_cases={len(data.get('edge_cases') or [])}"
            )
        files = data.get("files") or {}
        if files:
            print(f"  written: {files.get('atlas_md')} | {files.get('atlas_json')} | {files.get('edge_cases_jsonl')}")
    elif cmd == "core-diff":
        s = data.get("summary") or {}
        print(
            f"CORE-DIFF ({s.get('role')}) [{elapsed_ms}ms]: free={s.get('current_free_gib', 0):.1f} GiB "
            f"(target {s.get('target_free_gib', 0):.1f} GiB)  |  "
            f"safe={format_bytes(int(s.get('auto_safe_reclaim_bytes', 0)))} ({s.get('counts', {}).get('tier_auto_safe', 0)})  "
            f"save={format_bytes(int(s.get('save_then_prune_bytes', 0)))} ({s.get('counts', {}).get('tier_save_then_prune', 0)})  "
            f"reloc={format_bytes(int(s.get('relocate_offload_bytes', 0)))} ({s.get('counts', {}).get('tier_relocate_or_offload', 0)})  "
            f"protected={s.get('counts', {}).get('tier_protected_report', 0)}"
        )
        for key, tag in (
            ("tier_auto_safe", "SAFE "),
            ("tier_save_then_prune", "SAVE "),
            ("tier_relocate_or_offload", "RELOC"),
            ("tier_protected_report", "PROT "),
        ):
            for it in (data.get(key) or [])[:8]:
                print(
                    f"  [{tag}] {format_bytes(int(it.get('bytes', 0))):>10s}  {it.get('kind', ''):24s}  "
                    f"{it.get('path', '')}  ({it.get('reason', '')})"
                )
    elif cmd == "reset-to-core":
        mode = "applied" if data.get("apply") else "dry-run"
        print(
            f"RESET-TO-CORE ({mode}, role={data.get('role')}, tier={data.get('tier')}) [{elapsed_ms}ms]: "
            f"executed={data.get('executed_count', 0)} skipped={data.get('skipped_count', 0)} "
            f"errors={data.get('error_count', 0)} net_free={format_bytes(int(data.get('net_free_bytes', 0)))}"
        )
        for ex in (data.get("executed") or [])[:15]:
            print(f"  [DONE ] {ex.get('kind', ''):24s}  {ex.get('path', '')}  {ex.get('detail', '')}")
        for err in (data.get("errors") or [])[:10]:
            print(f"  [ERR  ] {err.get('kind', ''):24s}  {err.get('path', '')}  {err.get('error', '')}")
        if not data.get("apply"):
            plan = data.get("plan") or {}
            s = plan.get("summary") or {}
            print(
                f"  preview: safe={format_bytes(int(s.get('auto_safe_reclaim_bytes', 0)))} "
                f"({s.get('counts', {}).get('tier_auto_safe', 0)} items), "
                f"save={format_bytes(int(s.get('save_then_prune_bytes', 0)))} "
                f"({s.get('counts', {}).get('tier_save_then_prune', 0)} items). Re-run with --apply to execute."
            )
    elif cmd == "duplicate-repos":
        dups = data.get("duplicate_clones", [])
        rogues = data.get("rogue_primary_worktrees", [])
        empties = data.get("empty_worktree_dirs", [])
        print(
            f"DUPLICATE-REPOS ({data.get('mode', 'check')}) [{elapsed_ms}ms]: "
            f"duplicate_clones={len(dups)} rogue_primary_worktrees={len(rogues)} "
            f"empty_dirs={len(empties)}"
        )
        for d in dups:
            paths = ", ".join(c["path"] for c in d.get("clones", []))
            print(f"  [DUP-CLONE] {d['remote']} ({d['count']}x): {paths}")
        for r in rogues[:10]:
            print(f"  [ROGUE-WT ] {r}")
        if data.get("pruned_empty_dirs"):
            print(f"  Applied: removed {len(data['pruned_empty_dirs'])} empty dir(s)")
    else:
        print(f"{cmd.upper()} [{elapsed_ms}ms]: {data}")
    for hint in hints:
        print(f"Hint: {hint}")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--policy", default=argparse.SUPPRESS, help="Path to private disk policy JSON")
    common.add_argument("--db", default=argparse.SUPPRESS, help="Path to local index.sqlite")
    common.add_argument("--state-db", default=argparse.SUPPRESS, help="Path to local lease/intent state.sqlite")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit strict JSON envelope")

    parser = argparse.ArgumentParser(
        prog="siso-disk",
        description="Fail-closed, kernel-native storage observability and proof-carrying lifecycle CLI.",
    )
    parser.add_argument("--policy", default=None, help="Path to private disk policy JSON")
    parser.add_argument("--db", default=None, help="Path to local index.sqlite")
    parser.add_argument("--state-db", default=None, help="Path to local lease/intent state.sqlite")
    parser.add_argument("--json", action="store_true", default=False, help="Emit strict JSON envelope")
    parser.add_argument("--version", action="version", version=f"siso-disk {_lazy('VERSION')}")

    sub = parser.add_subparsers(dest="command", required=True)
    doctor = sub.add_parser("doctor", parents=[common], help="Storage and metadata health audit, with a one-second processor reading")
    doctor.add_argument("--fix", action="store_true", help="Preview bounded repairs and storage layout advice")
    doctor.add_argument("--apply", action="store_true", help="Perform the repairs selected by --fix")
    sub.add_parser("hud", help="Show the last local heartbeat without probing the host")
    mcp = sub.add_parser("mcp", parents=[common], help="Serve read-only MCP tools on stdio")
    mcp.add_argument("--list-tools", action="store_true", help="Show tool schemas and exit")
    probe = sub.add_parser("probe", parents=[common], help="Inspect local or remote hosts without installation")
    probe.add_argument("--local", dest="probe_local", action="store_true")
    probe.add_argument("hosts", nargs="*", metavar="HOST")
    probe.add_argument("--timeout", type=float, help="Seconds per host (local 3, SSH 10)")
    probe.add_argument("--share", action="store_true", help="Mask private identifiers")

    spaces = sub.add_parser("space", parents=[common], help="Run a command in a disposable workspace")
    actions = spaces.add_subparsers(dest="space_action", required=True)
    commands = {name: actions.add_parser(name, parents=[common]) for name in ("run", "list", "reconcile", "undo")}
    for action in commands.values():
        action.add_argument("--spaces-root", metavar="DIR")
    run = commands["run"]
    run.add_argument("--label", default="")
    run.add_argument("--seed-from", metavar="DIR")
    run.add_argument("--repo", metavar="DIR", help="Rescue an external checkout without moving it")
    run.add_argument("--hold-seconds", type=int, default=86400)
    run.add_argument("--immediate", action="store_true", help="Destroy clean spaces on exit")
    run.add_argument("--slice", action="store_true", help="Request a systemd user scope")
    run.add_argument("--mem-max", help="Request a scoped memory limit, e.g. 2G")
    run.add_argument("argv", nargs=argparse.REMAINDER)
    commands["list"].add_argument("--all", action="store_true")
    commands["reconcile"].add_argument("--apply", action="store_true")
    commands["undo"].add_argument("space_id")

    p_inject = sub.add_parser("inject", parents=[common], help="Check, install or restore agent shell hooks")
    modes = p_inject.add_mutually_exclusive_group()
    for action in ("check", "apply", "remove"):
        modes.add_argument("--" + action, dest="inject_mode", action="store_const", const=action)
    p_inject.set_defaults(inject_mode="check")
    p_inject.add_argument("--home", metavar="DIR")
    p_inject.add_argument("--claude-settings", metavar="PATH")
    p_inject.add_argument("--codex-config", metavar="PATH")
    p_inject.add_argument("--shell-rc", action=argparse.BooleanOptionalAction, default=True,
                          help="Include interactive Bash and zsh profiles (default on)")

    p_scan = sub.add_parser("scan", parents=[common], help="Read-only index scan into local SQLite")
    p_scan.add_argument("--budget", type=float, default=2.0, help="Seconds per top-level region")
    p_scan.add_argument("--no-worktrees", action="store_true", help="Skip git worktree proofs")
    p_scan.add_argument("--fast", action="store_true", help="Fast bounded hourly scan (<5s, <80 MB RAM)")
    p_scan.add_argument("--no-cache", action="store_true", help="Bypass incremental mtime worktree cache")
    p_scan.add_argument("--whole", action="store_true",
                        help="Measure the whole disk in one pass, each byte once. macOS: with swap and VM disks. "
                             "Linux: the home folder. Takes minutes. `guard --apply` does it hourly")

    p_top = sub.add_parser("top", parents=[common], help="Top space consumers from latest snapshot")
    p_top.add_argument("--limit", type=int, default=15)

    p_blame = sub.add_parser("blame", parents=[common], help="Growth delta between indexed snapshots")
    p_blame.add_argument("--since", default="24h")
    p_blame.add_argument("--limit", type=int, default=15)

    sub.add_parser("dirty", parents=[common], help="List L4 worktree blockers and ignored secret traps")
    p_plan = sub.add_parser("plan", parents=[common], help="Read-only 6-tier cleanup and hibernation plan")
    p_plan.add_argument("--min-idle-hours", type=float, default=48.0)

    p_scr = sub.add_parser("scratch", parents=[common], help="INV-24 scratch lifecycle: prove, rescue, quarantine (dry-run by default)")
    p_scr.add_argument("--apply", action="store_true", help="Write rescue packs and quarantine proven entries")
    p_scr.add_argument("--max-entries", type=int, default=50)
    scr_sub = p_scr.add_subparsers(dest="scratch_cmd")
    p_adopt = scr_sub.add_parser("adopt", parents=[common], help="Move one scratch entry into <house>/_data/archive/YYYY-MM-DD-<slug>/")
    p_adopt.add_argument("path")
    p_adopt.add_argument("--archive", action="store_true", required=True,
                         help="Required: the only adopt mode (move, never delete)")

    p_tmp = sub.add_parser("tmp", parents=[common], help="INV-25 /tmp + /var/tmp health and guarded sweep (dry-run by default)")
    p_tmp.add_argument("--apply", action="store_true", help="Rescue unknown content, then reap (default is dry-run)")
    p_tmp.add_argument("--pressure", action="store_true", help="Lowered gates (tmpfs roots only), as the guard does")

    p_lease = sub.add_parser("lease", parents=[common], help="Manage multi-owner workspace leases")
    lsub = p_lease.add_subparsers(dest="lease_cmd", required=True)
    la = lsub.add_parser("acquire", parents=[common])
    la.add_argument("--path", default=".")
    la.add_argument("--owner-kind", required=True)
    la.add_argument("--owner-id", required=True)
    la.add_argument("--ttl", type=int, default=3600)
    la.add_argument("--tenant", default="default")
    la.add_argument("--pid", type=int, default=None)

    lr = lsub.add_parser("renew", parents=[common])
    lr.add_argument("--token", required=True)
    lr.add_argument("--ttl", type=int, default=None)

    ls = lsub.add_parser("settle", parents=[common])
    ls.add_argument("--token", required=True)

    ll = lsub.add_parser("list", parents=[common])
    ll.add_argument("--path", default=".")

    p_hib = sub.add_parser("hibernate", parents=[common], help="L1.5 shed verified regenerable build dirs from idle lane")
    p_hib.add_argument("path")
    p_hib.add_argument("--tenant", default="default")
    p_hib.add_argument("--dry-run", action="store_true")

    p_q = sub.add_parser("quarantine", parents=[common], help="Phase 1 atomic 24h quarantine for verified clean lane")
    p_q.add_argument("path")
    p_q.add_argument("--tenant", default="default")
    p_q.add_argument("--hold-seconds", type=int, default=86400)

    p_u = sub.add_parser("undo", parents=[common], help="Instant (<10ms) local restore from 24h quarantine")
    p_u.add_argument("op_id")

    p_p = sub.add_parser("purge", parents=[common], help="Phase 2 purge after 24h quarantine hold expires")
    p_p.add_argument("op_id")

    p_rec = sub.add_parser("reconcile", parents=[common], help="Reconcile any crashed PENDING/MOVED intents")
    p_rec.add_argument("--min-age", type=int, default=900, help="Minimum intent age in seconds before reconciling (default 900s)")

    p_update = sub.add_parser("update", parents=[common], help="Inspect releases, plan changes or record an update")
    modes = p_update.add_mutually_exclusive_group()
    modes.add_argument("--status", action="store_true", help="Show local release and unfinished updates (default)")
    modes.add_argument("--plan", action="store_true", help="Compare release trees without changing files")
    modes.add_argument("--record-event", choices=("started", "completed", "stopped", "declined"))
    for option in ("old-dir", "new-dir", "installed-dir", "history", "from-version", "to-version"):
        p_update.add_argument("--" + option)
    p_update.add_argument("--receipt", help="JSON details for --record-event (file path or - for stdin)")
    sub.add_parser("release-manifest", parents=[common], help="Show the source revision and immutable payload digest")
    fp = sub.add_parser("fingerprint", parents=[common], help="Attribute unexplained growth since the last five-minute reading")
    fp.add_argument("--path", default="/")
    learn = sub.add_parser("learn", parents=[common], help="Preview or apply local per-workload budgets")
    learn.add_argument("--apply", action="store_true")
    save = sub.add_parser("preserve", parents=[common], help="Archive tracked changes and explicitly approved untracked files")
    save.add_argument("path")
    save.add_argument("--tenant")
    save.add_argument("--include", action="append", default=[], metavar="FILE")
    mg = sub.add_parser("move-guard", parents=[common],
                        help="Read-only: may this estate folder move? Refuses a decision-pinned path or a worktree's git store (exit 4)")
    mg.add_argument("path")
    cold = sub.add_parser("offload", parents=[common], help="Verify an L3 contract and quarantine after a restore drill")
    cold.add_argument("path")
    cold.add_argument("--apply", action="store_true")

    p_ar = sub.add_parser("archive-ref", parents=[common], help="Push verified same-repo refs/archive/* with gitleaks + fetch proof")
    p_ar.add_argument("path")
    p_ar.add_argument("--tenant", required=True)
    p_ar.add_argument("--remote", default="origin")
    p_ar.add_argument("--slug", default=None)

    p_auto = sub.add_parser("autopilot", parents=[common], help="Fail-closed autonomous cleanup (L1 caches, L1.5 idle lanes, expired L2 purge, kernel audit)")
    p_auto.add_argument("--apply", action="store_true", help="Apply mutations (default is dry-run)")
    p_auto.add_argument("--min-idle-hours", type=float, default=48.0)
    p_auto.add_argument("--min-hib-mib", type=int, default=100)
    p_auto.add_argument("--cache-age-hours", type=float, default=24.0)
    p_auto.add_argument("--max-lanes", type=int, default=25)
    p_auto.add_argument("--machine", default=None)
    p_auto.add_argument("--no-issues", action="store_true", help="Skip auto-filing local issues")

    p_auto.add_argument("--git-garbage-age-hours", type=float, default=24.0)
    p_auto.add_argument("--dedupe-budget", type=float, default=300.0, help="Seconds for policy dedupe_groups (0 = off)")

    p_guard = sub.add_parser("guard", parents=[common], help="Hourly floor check: below the floor, run an escalated autopilot cycle")
    p_guard.add_argument("--floor", type=float, help="Free-space floor in GiB (default by installed profile)")
    p_guard.add_argument("--apply", action="store_true")
    p_guard.add_argument("--cooldown-hours", type=float, default=3.0)
    p_guard.add_argument("--survey", type=float, metavar="SECONDS", help=argparse.SUPPRESS)  # only the survey: see `survey_apart`

    p_uniq = sub.add_parser("unique", parents=[common], help="Clone-aware physical bytes per region (du counts every clone in full)")
    p_uniq.add_argument("roots", nargs="+")
    p_uniq.add_argument("--depth", type=int, default=1)
    p_uniq.add_argument("--min-kib", type=int, default=0, help="Map only files at least this big (smaller count as physical)")
    p_uniq.add_argument("--budget", type=float, default=600.0)
    p_uniq.add_argument("--limit", type=int, default=25)

    p_dd = sub.add_parser("dedupe", parents=[common], help="Content-verified clone dedupe of sibling dependency trees (INV-16)")
    p_dd.add_argument("--members", nargs="*", default=None, help="Lane globs (default: policy dedupe_groups)")
    p_dd.add_argument("--dirs", nargs="*", default=["node_modules"])
    p_dd.add_argument("--apply", action="store_true")
    p_dd.add_argument("--budget", type=float, default=600.0)
    p_dd.add_argument("--min-kib", type=int, default=4)

    p_fc = sub.add_parser("finished", parents=[common],
                          help="Working copies whose commit is on the remote with nothing unsaved (dry-run by default)")
    p_fc.add_argument("--apply", action="store_true", help="Remove them; `undo OP_ID` brings one back")

    p_sv = sub.add_parser("save", parents=[common],
                          help="Unsaved and unpushed work goes to a hidden ref of its own private repository (dry-run by default)")
    p_sv.add_argument("--apply", action="store_true", help="Push it. The copy itself is not touched")

    p_sh = sub.add_parser("share", parents=[common],
                          help="Store once the source files that working copies have in common (dry-run by default, policy `share`)")
    p_sh.add_argument("paths", nargs="*", help="Working copies (default: every one under the policy's share.roots)")
    p_sh.add_argument("--apply", action="store_true", help="Share them. No file's contents, name or time changes")
    p_sh.add_argument("--budget", type=float, default=600.0, help="Seconds")
    p_sh.add_argument("--anywhere", action="store_true", help="Instead: any two large files under share.folders with the same bytes")
    p_sh.add_argument("--hook", choices=("on", "off"), help="Whether Git calls this for each new copy, in your global Git settings")

    p_gg = sub.add_parser("git-garbage", parents=[common], help="Abandoned git temp files, small packs to merge, and old large files a remote holds (policy thin_clones)")
    p_gg.add_argument("--apply", action="store_true")
    p_gg.add_argument("--min-age-hours", type=float, default=24.0)
    p_co = sub.add_parser("compress", parents=[common], help="Store installed programs compressed (macOS), under policy compress_folders")
    p_co.add_argument("--apply", action="store_true")

    p_dup = sub.add_parser(
        "duplicate-repos",
        parents=[common],
        help="List duplicate Git clones, linked copies among whole clones, and empty folders",
    )
    p_dup.add_argument("--apply", action="store_true", help="Remove the empty folders. Working copies: see `finished`")

    sub.add_parser("optimize-audit", parents=[common], help="Audit per-project storage kernels & daily GB multipliers")

    p_iss = sub.add_parser("issue", parents=[common], help="Compounding issue ledger (universal + machine-local)")
    isub = p_iss.add_subparsers(dest="issue_cmd", required=True)
    il = isub.add_parser("list", parents=[common])
    il.add_argument("--status", default="all", choices=["all", "open", "solved"])
    il.add_argument("--scope", default="all", choices=["all", "repo", "local"])
    io_p = isub.add_parser("open", parents=[common])
    io_p.add_argument("--title", required=True)
    io_p.add_argument("--severity", default="WARN")
    io_p.add_argument("--category", default="storage")
    io_p.add_argument("--detail", default="")
    io_p.add_argument("--fix", default="")
    io_p.add_argument("--fingerprint", default=None)
    is_p = isub.add_parser("solve", parents=[common])
    is_p.add_argument("issue_id")
    is_p.add_argument("--resolution", required=True)
    is_p.add_argument("--proof", default="")
    is_p.add_argument("--test", default="")

    p_tsk = sub.add_parser("task", parents=[common], help="Structured agent cleanup/optimization task queue")
    tsub = p_tsk.add_subparsers(dest="task_cmd", required=True)
    tl = tsub.add_parser("list", parents=[common])
    tl.add_argument("--status", default="all", choices=["all", "open", "done"])
    ta = tsub.add_parser("add", parents=[common])
    ta.add_argument("--title", required=True)
    ta.add_argument("--priority", default="P1")
    ta.add_argument("--category", default="kernel-opt")
    ta.add_argument("--acceptance", default="")
    td = tsub.add_parser("done", parents=[common])
    td.add_argument("task_id")
    td.add_argument("--proof", default="")

    p_inst = sub.add_parser("install-agent", parents=[common], help="Rebuildable 1-command installer for Linux systemd / macOS LaunchAgents")
    p_inst.add_argument("--profile", required=True, help="linux-workstation|laptop | mac-server|mini | mac-client|client | mac-client-local-only | linux-vps|vps")
    p_inst.add_argument("--home", default=None)
    p_inst.add_argument("--no-enable", action="store_true", help="Write unit files without starting timers/LaunchAgents")
    p_inst.add_argument("--stage-only", action="store_true", help="Stage units into ~/.local/state/siso-disk/staged-units without activating")
    p_inst.add_argument("--force-policy", action="store_true", help="Overwrite existing policy.json")
    p_inst.add_argument("--merge-policy", action="store_true", help="Add new template entries to existing policy.json (never removes; backs up first)")
    p_inst.add_argument("--refresh-units", action="store_true", help="Only re-render and rewrite scheduler units, then reload changed timers")
    p_inst.add_argument("--dry-run", action="store_true")

    p_seed = sub.add_parser("seed", parents=[common], help="Manage immutable dependency seeds")
    actions = p_seed.add_subparsers(dest="seed_action", required=True)
    for action in ("status", "create", "clone", "prune"):
        seed = actions.add_parser(action, parents=[common])
        seed.add_argument("--seeds-root", help="Private seed store (default under ~/.local/state/siso-disk)")
        if action in ("create", "clone"):
            seed.add_argument("project_dir", nargs="?", default=".", help="Project with the matching lockfile")
            seed.add_argument("directory", nargs="?", default="node_modules",
                              help="Installed source for create or absent destination for clone, relative to project")
            seed.add_argument("--allow-copy", action="store_true", help="Permit full copy when CoW is unavailable")
        elif action == "prune":
            seed.add_argument("--max-age-days", type=float, default=30)
            seed.add_argument("--apply", action="store_true", help="Remove eligible seeds (default lists only)")

    p_tune = sub.add_parser("tune", parents=[common], help="Audit agent limits and filesystem layout")
    mode = p_tune.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Audit only (default)")
    mode.add_argument("--emit-dir", help="Stage Linux drop-ins without installing them")
    p_tune.add_argument("--path", action="append", help="Worktree to audit (repeatable)")

    p_clone = sub.add_parser("clone-deps", parents=[common], help="Zero-copy CoW dependency clone (Btrfs --reflink=always / APFS clonefile)")
    p_clone.add_argument("src", help="Source worktree/project root containing installed dependencies")
    p_clone.add_argument("dst", help="Destination worktree/project root")
    p_clone.add_argument("--target", default="node_modules", help="Dependency dir to clone (node_modules | target)")
    p_clone.add_argument("--force-stale", action="store_true", help="Allow clone on lockfile mismatch and write .siso-clone-stale")
    p_clone.add_argument("--dry-run", action="store_true")

    p_comp = sub.add_parser("compact-sqlite", parents=[common], help="Fail-closed local-only SQLite VACUUM INTO compaction")
    p_comp.add_argument("path", help="Path to local SQLite database")
    p_comp.add_argument("--apply", action="store_true", help="Apply compaction (default is read-only --check)")
    p_comp.add_argument("--tenant", default="local")

    budget = argparse.ArgumentParser(add_help=False)
    budget.add_argument("--task-class", help="Use a named local workload budget")
    budget.add_argument("--profile", choices=_PROFILE_CHOICES, help="Default disk floor by role")
    budget.add_argument("--floor", type=float, help="Override disk floor in GiB")
    budget.add_argument("--jobs", type=int, default=1, help="Concurrent workers requested")
    budget.add_argument("--disk-gib", type=float, default=0, help="Peak incremental disk use per worker")
    budget.add_argument("--ram-gib", type=float, default=0, help="Peak RAM per worker (10%% of effective memory kept in reserve)")
    budget.add_argument("--cores", type=float, help="Processors per worker, 0.1 and up. What you state wins over what was "
                        "learned: state it for work in virtual machines or databases started as daemons, which is never "
                        "measured. Left out, the learned --task-class level applies, or else processors do not decide")
    budget.add_argument("--path", default=".", help="Existing target on the worker filesystem (default current directory)")
    cap = sub.add_parser("capacity", parents=[common, budget], help="Check disk, RAM and processors before a fan-out (exit 3 unless the full request fits)")
    cap.add_argument("--replay", action="store_true", help="Also replay 7 days of local host RAM and root disk observations")
    cap.add_argument("--no-cpu", action="store_true", help="Skip the one-second processor sample (disk and RAM only; "
                     "ignored when processors are requested, by --cores or a learned --task-class)")
    run = sub.add_parser("run", parents=[budget], help="Claim peak disk, RAM and processors across cooperating jobs, then exec -- COMMAND")
    run.add_argument("--track", action="store_true", default=os.environ.get("SISO_DISK_TRACK") == "1",
                     help="Measure the run and learn from it. Its processors are free again when COMMAND ends. Without this, "
                          "anything it leaves running keeps them until that ends too")
    run.add_argument("--policy", default=argparse.SUPPRESS)
    run.add_argument("--state-db", default=argparse.SUPPRESS)
    run.add_argument("argv", nargs=argparse.REMAINDER, help="-- COMMAND [ARG ...]")

    sub.add_parser("wait", help="Wait in front of a test run or build until its memory fits, at most 45 seconds, then claim it")

    p_use = sub.add_parser("usage", parents=[common], help="Who used the processors and the memory, job by job (the guard takes a reading on every run)")
    p_use.add_argument("--hours", type=float, default=24.0, help="How far back (default: 24, kept for 14 days)")
    p_use.add_argument("--limit", type=int, default=15, help="How many jobs to print")
    p_use.add_argument("--burst", action="store_true", help="Show the 60-second burst ring-buffer summary")
    p_use.add_argument("--take-burst", action="store_true", help="Record one lightweight burst sample and exit")

    p_rt = sub.add_parser("route", parents=[common], help="Pick the best host for a job using live disk/RAM/CPU and CI hold state")
    p_rt.add_argument("--need", choices=("cpu", "ram", "disk", "ci", "any"), default="cpu", help="Resource bottleneck of the job")
    p_rt.add_argument("--config", default=None, help="Path to fleet.json node roster")
    p_rt.add_argument("--ci-hold-file", default=None, help="Optional CI budget hold JSON file (overrides policy ci_hold_file)")
    p_rt.add_argument("--ci-command", default="", help="Optional CI command string to return when CI is eligible")

    p_pp = sub.add_parser("propose-policy", parents=[common], help="Read-only feedback loop proposing policy.json additions from issues, caches, and held tmp")

    p_pres = sub.add_parser("pressure", parents=[common], help="Processor, RAM, swap, PSI, Lima/Colima VM sparse disk & Docker pressure probe (<1.8s)")
    p_pres.add_argument("--deep", action="store_true", help="Include Docker system df")

    p_hb = sub.add_parser("heartbeat", parents=[common], help="Emit strictly sanitized <=1 KB node heartbeat + burn-rate metrics")
    p_hb.add_argument("--strict-numeric", action="store_true", help="Emit only the small integer-only v2 object")
    p_hb.add_argument("--node", default="n0", help="Opaque node ID (<=16 chars, [a-z0-9_-], never hostname/tenant)")
    p_hb.add_argument("--role", default=None, help="linux-workstation | mac-server | mac-client | linux-vps")
    p_hb.add_argument("--floor", type=float, help="Free disk floor in GiB (default by role)")
    p_hb.add_argument("--no-record", action="store_true", help="Do not append sample to history.jsonl")

    p_fl = sub.add_parser("fleet", parents=[common], help="Collect multi-machine fleet telemetry and optional T3-native HTML dashboard")
    p_fl.add_argument("--config", default=None, help="Path to fleet.json node roster")
    p_fl.add_argument("--html", action="store_true", help="Emit T3 Code html_render-compliant dashboard HTML")
    p_fl.add_argument("--out", default=None, help="Write HTML or JSON output to file path")
    p_fl.add_argument("--notify-below", type=float, metavar="GB", help="Show a desktop notice for every machine with less free space than this")
    p_fl.add_argument("--patterns", action="store_true", help="Roll up INV-44 privacy-safe edge-cases.jsonl observations across fleet")
    p_fl.add_argument("--pattern-files", nargs="*", default=None, help="Explicit edge-cases.jsonl paths or node=path pairs for --patterns")

    p_fa = sub.add_parser("fast-audit", parents=[common], help="Sub-second C11 native host storage audit (df, tmpfs, loops, btrfs, pnpm, tmp, VM disks)")
    p_fa.add_argument("--roots", nargs="*", default=None, help="Optional extra roots to check for pnpm stores, tmp dirs, and VM disks")

    p_at = sub.add_parser("atlas", parents=[common], help="Build regeneratable Disk Atlas (atlas.json, ATLAS.md, INV-44 edge-cases.jsonl)")
    p_at.add_argument("--brief", action="store_true", help="Also emit the <600-token deterministic forensic brief")
    p_at.add_argument("--no-walk", action="store_true", help="Skip full filesystem walk (fast git + audit + sqlite + provenance pass)")
    p_at.add_argument("--no-write", action="store_true", help="Do not write atlas.json / ATLAS.md / edge-cases.jsonl to disk")
    p_at.add_argument("--out-dir", default=None, help="Output directory (default ~/.local/state/siso-disk/atlas)")
    p_at.add_argument("--walk-root", default=None, help="Root directory to walk (default home directory)")
    p_at.add_argument("--no-native", action="store_true", help="Disable C11 native engine and use Python fallback")

    p_br = sub.add_parser("brief", parents=[common], help="Emit <600-token deterministic forensic disk brief (Atlas + Core Diff)")
    p_br.add_argument("--no-walk", action="store_true", help="Skip full filesystem walk (fast pass)")
    p_br.add_argument("--no-write", action="store_true", help="Do not write atlas output files to disk")
    p_br.add_argument("--out-dir", default=None, help="Optional atlas output directory")
    p_br.add_argument("--walk-root", default=None, help="Optional walk root directory")
    p_br.add_argument("--no-native", action="store_true", help="Disable C11 native engine")

    p_cd = sub.add_parser("core-diff", parents=[common], help="Compute Current Disk minus Role Core Manifest across 4 safety tiers")
    p_cd.add_argument("--no-walk", action="store_true", help="Skip full filesystem walk (fast pass)")
    p_cd.add_argument("--no-native", action="store_true", help="Disable C11 native engine")

    p_rc = sub.add_parser("reset-to-core", parents=[common], help="Safely converge disk toward its Role Core Manifest (dry-run by default)")
    p_rc.add_argument("--apply", action="store_true", help="Execute allowed tier actions (default is read-only dry-run)")
    p_rc.add_argument("--tier", choices=("safe", "save", "all"), default="safe", help="Execution tier (default: safe)")
    p_rc.add_argument("--max-actions", type=int, default=50, help="Maximum actions per run")
    p_rc.add_argument("--no-walk", action="store_true", help="Skip full filesystem walk (fast pass)")
    p_rc.add_argument("--no-native", action="store_true", help="Disable C11 native engine")
    return parser


# The guard runs every 15 minutes, and launchd starts none while one is still at work. On 24 Dec a survey of a busy Mac took over
# half an hour, and in that time 3 GiB went and nothing was cleaned. Linux reads its disk within the minute.
SURVEY_APART = sys.platform == "darwin"


def survey_apart(args: argparse.Namespace, every_s: float | None = None) -> dict[str, Any]:
    """Start the survey as a process of its own. One that is not due, or finds another at work, ends at once."""
    if every_s is None:
        every_s = _lazy("SNAPSHOT_EVERY_S")
    command = [sys.executable, os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "bin", "siso-disk"),
               "guard", "--json", "--survey", str(every_s)]
    for flag, value in (("--policy", args.policy), ("--db", args.db), ("--state-db", args.state_db)):
        command += [flag, value] if value else []
    try:
        subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError as exc:
        return {"taken": False, "error": f"the survey did not start: {exc}"}
    return {"taken": False, "apart": True}


def _cmd_guard(args: argparse.Namespace, policy: Policy, db_path: str, state_db: str, hints: list[str]) -> dict[str, Any]:
    """One guard at a time. A second one sounds the alarm if it must and ends: on 24 Dec two waited for each other for two hours."""
    profile = _lazy("installed_profile")()
    floor = _lazy("GUARD_FLOOR_GIB")[profile] if args.floor is None else args.floor
    _lazy("gib_bytes")(floor)
    store = _lazy("LeaseStore")(state_db)
    lines = (int(floor * 1024**3), *_lazy("alarm_lines")(policy))
    # Clean first. The survey reads the whole disk, and on a crowded machine that once took over half an hour.
    # When free space falls under a line meanwhile, the survey stops and the guard starts over, so the alarm rings.
    # While finished copies are left, removing them comes before the survey. Deleting one can take minutes.
    surveys_n, gone, did, urgent, left = 0, [], {}, False, 0
    det_engine = _lazy("detect_engine")
    if args.apply and _lazy("is_urgent")(policy, det_engine("/").fs_health("/").df_free_bytes, lines[0]):
        _lazy("full_speed")()
        free = det_engine("/").fs_health("/").df_free_bytes
        if free < _lazy("ALARM_LAST")[0]:  # programs fail within minutes here, and the clean-up may first wait for another one
            _lazy("sound_alarm")(policy, store, free, _lazy("holders_in_words")(db_path, policy, store))
    with contextlib.ExitStack() as alone:
        if args.apply:
            try:
                alone.enter_context(_lazy("run_lock")(os.path.join(os.path.dirname(state_db), "guard.lock"), wait=False))
            except BlockingIOError:
                free = det_engine("/").fs_health("/").df_free_bytes
                return {"free_bytes": free, "floor_bytes": lines[0], "below_floor": free < lines[0], "action": "another-guard-is-at-work"}
        while True:
            data = _lazy("run_guard")(
                policy, store, floor_gib=floor, apply=args.apply, cooldown_hours=args.cooldown_hours,
                index_db_path=db_path,
            )
            if args.apply:
                left = det_engine("/").fs_health("/").df_free_bytes
                urgent = _lazy("is_urgent")(policy, left, lines[0])
                data["alarm"] = _lazy("sound_alarm")(policy, store, left, _lazy("holders_in_words")(db_path, policy, store))
            found = data.get("finished") or {}
            now = found.get("removed", [])
            gone += now
            did.update({part: data[part] for part in ("first_aid", "finished", "saves", "autopilot", "cleared_tmp") if data.get(part)})
            if args.apply and data.get("below_floor") and found.get("stopped") and now:
                continue
            # Below the alarm's line cleaning comes first, and a survey of some hours ago says enough.
            rare = {"every_s": _lazy("URGENT_SURVEY_S")} if urgent else {"every_s": _lazy("ROOMY_S")} if _lazy("is_roomy")(policy, left, lines[0]) else {}
            if args.apply and SURVEY_APART:
                snapshot = survey_apart(args, **rare)
                break
            snapshot = _lazy("refresh_snapshot")(policy, db_path, lines=lines, **rare) if args.apply else {"taken": False}
            surveys_n += 1
            if surveys_n == 3 or not snapshot.get("space_fell"):
                break
        data.update(did)  # the last round often has nothing due: what the earlier ones did belongs in the report
        if "finished" in did:
            data["finished"]["removed"] = gone
        if "autopilot" in did:
            data["action"] = "escalated-autopilot"
        if snapshot["taken"]:
            data["big_folders"] = _lazy("report_big_folders")(db_path, policy, store)
        data["snapshot"] = snapshot
        if args.apply:
            data["digest"] = _lazy("send_digest")(policy, store, *(  # beside the lease database, so a trial run never marks the machine's own list as told
                os.path.join(os.path.dirname(store.db_path), name) for name in ("issues.jsonl", "autopilot-runs.jsonl")))
        if snapshot.get("error"):
            hints.append(f"No snapshot this time: {snapshot['error']}")
        # An external scan owns the index, so the installer omits the built-in scan + heartbeat pair.
        # Use the existing hourly guard even during cooldown.
        if args.apply and profile == "mac-server" and _lazy("external_scan")(os.path.expanduser("~")):
            try:
                hb = _lazy("build_heartbeat")(policy, role=profile, floor_gb=floor, index_db_path=db_path)
                data["heartbeat_ts"] = hb["ts"]
            except (OSError, ValueError, sqlite3.Error):
                data["heartbeat_error"] = "unavailable"
                hints.append("Guard completed. Check local heartbeat storage and retry siso-disk heartbeat.")
        if data.get("autopilot", {}).get("dedupe_deferred_for"):
            hints.append("Dedupe deferred. Check siso-disk pressure before the next cycle.")
    return data


def main(argv: list[str] | None = None) -> int:
    t0 = time.monotonic()
    if (sys.argv[1:] if argv is None else argv) == ["hud"]:
        from disk_os.hud import render
        print(render())
        return 0
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "mcp":
        from disk_os.mcp_server import TOOLS, serve
        if not args.list_tools:
            return serve(policy_path=args.policy, db=args.db, state_db=args.state_db)
        data = {"tools": TOOLS}
        if args.json:
            print(dump_json_envelope(True, int((time.monotonic() - t0) * 1000), data))
        else:
            _print_human("mcp", data, [], 0)
        return 0
    if args.command == "hud":
        from disk_os.hud import render
        line = render()
        print(dump_json_envelope(True, int((time.monotonic() - t0) * 1000), {"line": line}) if args.json else line)
        return 0
    try:
        policy = _lazy("Policy").load(args.policy)
    except (ValueError, OSError):
        if args.command != "heartbeat":
            print("REFUSED: invalid policy")
        return 2
    db_path = args.db or default_state_db()
    state_db = args.state_db or default_lease_db()
    _lazy("init_db")(db_path).close() if args.command == "scan" else None

    try:
        hints: list[str] = []
        code = 0
        # One signed measurement per applied window. Autopilot and cold purges own their windows.
        measures = {"dedupe": "deduped_bytes", "git-garbage": "reclaimed_bytes", "scratch": "reclaimed_bytes",
                    "tmp": "reaped_bytes", "hibernate": "reclaimed_bytes", "clone-deps": "logical_bytes",
                    "compact-sqlite": "logical_reclaimed_bytes"}
        measured = args.command in measures and (getattr(args, "apply", False) or
                   (args.command in ("clone-deps", "hibernate") and not args.dry_run))
        if measured:
            target = args.dst if args.command == "clone-deps" else (
                args.path if args.command in ("hibernate", "compact-sqlite") else "/")
            before = os.statvfs(target)
        if args.command == "probe":
            from disk_os import probe, redact
            if args.probe_local and args.hosts:
                raise ValueError("--local and SSH destinations are mutually exclusive")
            if (args.share or args.hosts) and redact.local_only(policy):
                raise ValueError("local-only profile refuses remote probes and sharing")
            if args.hosts:
                reports = probe.probe_hosts(args.hosts, timeout_s=10 if args.timeout is None else args.timeout)
                data = {"hosts": reports}
                code = int(any("error" in report for report in reports))
            else:
                data = probe.probe_local(3 if args.timeout is None else args.timeout)
                code = int("error" in data)
            if args.share:
                data = redact.redact_payload(data, policy=policy)
        elif args.command == "doctor":
            if args.apply and not args.fix:
                raise ValueError("doctor --apply requires --fix")
            data, hints = _cmd_doctor(policy, db_path)
            code = int(data["status"] == "CRITICAL")
            if args.fix:
                from disk_os.doctor_fix import repair
                data["fix"] = repair(policy, apply=args.apply)
        elif args.command == "space":
            spaces = _lazy("spaces")
            opts = dict(spaces_root=args.spaces_root, state_db=state_db)
            if args.space_action == "list":
                rows = spaces.list_spaces(**opts, all=args.all)
            elif args.space_action == "reconcile":
                rows = spaces.reconcile_spaces(**opts, apply=args.apply, policy=policy)
            elif args.space_action == "undo":
                rows = [spaces.undo_space(args.space_id, **opts, policy=policy)]
            else:
                argv = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
                row = spaces.run_space(argv, **opts, label=args.label, seed_from=args.seed_from, repo=args.repo,
                                       hold_seconds=args.hold_seconds, immediate=args.immediate, slice=args.slice,
                                       mem_max=args.mem_max, policy=policy, json_output=args.json)
                code = row["exit_code"]
                rows = [row]
            data = {"spaces": rows}
        elif args.command == "inject":
            data = _lazy("inject")(args, policy)
        elif args.command == "scan":
            data = _lazy("run_scan")(
                policy,
                db_path=db_path,
                budget_per_region_s=args.budget,
                scan_worktrees=not args.no_worktrees,
                fast=args.fast,
                use_cache=not args.no_cache,
                whole=args.whole,
            )
        elif args.command == "top":
            data, hints = _cmd_top(db_path, args.limit)
        elif args.command == "blame":
            data, hints = _cmd_blame(db_path, args.since, args.limit, policy)
        elif args.command == "dirty":
            data, hints = _cmd_dirty(db_path)
        elif args.command == "plan":
            data, hints = _cmd_plan(db_path, policy=policy, min_idle_hours=args.min_idle_hours)
        elif args.command == "scratch":
            store = _lazy("LeaseStore")(state_db)
            if getattr(args, "scratch_cmd", None) == "adopt":
                with _lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")):
                    data = _lazy("adopt_scratch")(args.path, policy, store, archive=args.archive)
            else:
                if args.apply and policy.policy_source == "builtin-default":
                    raise _lazy("SafetyRefusal")("refused scratch --apply without an explicit policy.json", 2)
                with (_lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")) if args.apply else contextlib.nullcontext()):
                    data = _lazy("sweep_scratch")(policy, store, apply=args.apply, max_entries=args.max_entries)
        elif args.command == "tmp":
            if args.apply and policy.policy_source == "builtin-default":
                raise _lazy("SafetyRefusal")("refused tmp --apply without an explicit policy.json", 2)
            store = _lazy("LeaseStore")(state_db)
            with (_lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")) if args.apply else contextlib.nullcontext()):
                browser_reap = _lazy("reap_orphaned_headless_browsers")(store=store, min_age_s=600, dry_run=not args.apply)
                data = _lazy("sweep_tmp")(policy, store, apply=args.apply, pressure=args.pressure)
                zone_reap = _lazy("reap_zones")(apply=args.apply)
            if zone_reap["reaped_count"] > 0 or zone_reap["held_count"] > 0:
                data["zone_sessions"] = zone_reap
                data["reaped_bytes"] = int(data.get("reaped_bytes", 0)) + int(zone_reap["reaped_bytes"])
            if browser_reap["detected_count"] > 0:
                data["orphaned_browsers"] = browser_reap
            data["health"] = []
            th_fn = _lazy("tmpfs_health")
            for tp in policy.tmp_roots:
                try:
                    data["health"].append(th_fn(tp))
                except OSError:
                    continue
            if not policy.tmp_roots:
                hints.append("No tmp_roots in policy: nothing is swept. Add them (see install-agent template).")
        elif args.command == "lease":
            store = _lazy("LeaseStore")(state_db)
            if args.lease_cmd == "acquire":
                data = store.acquire(
                    args.path, args.owner_kind, args.owner_id, args.ttl, args.tenant, pid=args.pid
                )
            elif args.lease_cmd == "renew":
                data = store.renew(args.token, args.ttl)
            elif args.lease_cmd == "settle":
                data = store.settle(token=args.token)
            elif args.lease_cmd == "list":
                data = {"path": os.path.realpath(args.path), "owners": store.active_owners_for_path(args.path)}
            else:
                return 2
        elif args.command == "hibernate":
            store = _lazy("LeaseStore")(state_db)
            with _lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")):
                data = _lazy("hibernate_worktree")(args.path, policy, store, tenant=args.tenant, dry_run=args.dry_run)
        elif args.command == "quarantine":
            store = _lazy("LeaseStore")(state_db)
            with _lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")):
                data = _lazy("quarantine_worktree")(args.path, policy, store, tenant=args.tenant, hold_seconds=args.hold_seconds)
        elif args.command == "undo":
            store = _lazy("LeaseStore")(state_db)
            with _lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")):
                intent = store.get_intent(args.op_id) or {}
                fin_mod = _lazy("finished")
                bring_back = fin_mod.bring_back if intent.get("action") == fin_mod.ACTION else _lazy("undo_quarantine")
                data = bring_back(args.op_id, store)
        elif args.command == "purge":
            store = _lazy("LeaseStore")(state_db)
            with _lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")):
                data = _lazy("purge_quarantine")(args.op_id, store, policy=policy)
        elif args.command == "reconcile":
            store = _lazy("LeaseStore")(state_db)
            with _lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")):
                data = {"reconciled": store.reconcile_crashed_intents(min_age_s=args.min_age)}
        elif args.command == "update":
            data = _lazy("update").run(args)
        elif args.command == "release-manifest":
            data = _lazy("release").manifest()
            if args.json:
                print(json.dumps(data, sort_keys=True, separators=(",", ":")))
                return 0
        elif args.command == "fingerprint":
            data = _lazy("fingerprint").fingerprint(policy, args.path, state_db)
        elif args.command == "learn":
            data = _lazy("telemetry").learn(policy.tenant, args.apply, state_db=state_db)
        elif args.command == "move-guard":
            from disk_os import move_guard
            verdict = move_guard.check(args.path)
            data = verdict.as_dict()
            code = 0 if verdict.ok else 4
        elif args.command == "offload":
            store = _lazy("LeaseStore")(state_db)
            with _lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")):
                data = _lazy("tiering").offload(args.path, policy, store, args.apply)
        elif args.command == "preserve":
            tenant = args.tenant or policy.tenant
            if tenant == "default":
                from disk_os.scratch import house_for_path, house_label
                tenant = house_label(house_for_path(os.path.realpath(args.path)))
            data = _lazy("preserve")(args.path, policy, _lazy("LeaseStore")(state_db), tenant, args.include)
        elif args.command == "archive-ref":
            store = _lazy("LeaseStore")(state_db)
            data = _lazy("archive_git_ref")(args.path, store, tenant=args.tenant, remote=args.remote, slug=args.slug, policy=policy)
        elif args.command == "autopilot":
            store = _lazy("LeaseStore")(state_db)
            data = _lazy("run_autopilot")(
                policy,
                store,
                apply=args.apply,
                min_idle_hours=args.min_idle_hours,
                min_hib_bytes=args.min_hib_mib * 1024 * 1024,
                cache_age_hours=args.cache_age_hours,
                max_lanes_per_run=args.max_lanes,
                machine=args.machine,
                file_issues=not args.no_issues,
                git_garbage_age_hours=args.git_garbage_age_hours,
                dedupe_budget_s=args.dedupe_budget,
                floor_bytes=int(_lazy("GUARD_FLOOR_GIB")[_lazy("installed_profile")()] * 1024**3),
            )
        elif args.command == "guard" and args.survey is not None:
            data = {"snapshot": _lazy("refresh_snapshot")(policy, db_path, every_s=args.survey)}
            if data["snapshot"]["taken"]:
                data["big_folders"] = _lazy("report_big_folders")(db_path, policy, _lazy("LeaseStore")(state_db))
        elif args.command == "guard":
            data = _cmd_guard(args, policy, db_path, state_db, hints)
        elif args.command == "unique":
            data = _lazy("unique_usage")(
                args.roots, depth=args.depth, min_bytes=args.min_kib * 1024, budget_s=args.budget
            )
            data["regions"] = data["regions"][: args.limit]
        elif args.command == "dedupe":
            store = _lazy("LeaseStore")(state_db)
            lock = os.path.join(os.path.dirname(store.db_path), "run.lock")
            det_engine = _lazy("detect_engine")
            free_before = det_engine("/").fs_health("/").df_free_bytes
            if args.apply and policy.policy_source == "builtin-default":
                raise _lazy("SafetyRefusal")("refused dedupe --apply without an explicit policy.json", 2)
            with (_lazy("run_lock")(lock) if args.apply else contextlib.nullcontext()):
                if args.members:
                    data = _lazy("dedupe_group")(
                        args.members, policy, dep_dirs=tuple(args.dirs), apply=args.apply,
                        min_bytes=args.min_kib * 1024, budget_s=args.budget,
                    )
                else:
                    data = _lazy("dedupe_policy_groups")(policy, apply=args.apply, budget_s=args.budget)
            data["free_delta_bytes"] = det_engine("/").fs_health("/").df_free_bytes - free_before
        elif args.command == "save":
            data = _lazy("save_unsaved")(policy, _lazy("LeaseStore")(state_db), args.apply)
            if not data["enabled"]:
                hints.append("Set `saved_hours` under `finished_copies` in the policy to switch this on.")
        elif args.command == "share":
            sh_mod = _lazy("share")
            if args.hook:
                data = {"hook": sh_mod.hook(args.hook == "on")
                        or "Git calls nothing after a checkout."}
            else:
                det_engine = _lazy("detect_engine")
                free_before = det_engine("/").fs_health("/").df_free_bytes
                data = (sh_mod.anywhere(policy, args.apply, args.budget) if args.anywhere else
                        sh_mod.sweep(policy, _lazy("LeaseStore")(state_db), args.apply, only=args.paths, budget_s=args.budget))
                data["free_delta_bytes"] = det_engine("/").fs_health("/").df_free_bytes - free_before
                if data.get("off"):
                    hints.append(f"Set `share.{'folders' if args.anywhere else 'roots'}` in the policy to switch this on.")
        elif args.command == "finished":
            store = _lazy("LeaseStore")(state_db)
            with (_lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")) if args.apply else contextlib.nullcontext()):
                data = _lazy("sweep_finished")(policy, store, args.apply)
            if not data["enabled"]:
                hints.append("Set `finished_copies` in the policy to switch this on.")
        elif args.command == "git-garbage":
            store = _lazy("LeaseStore")(state_db)
            if args.apply and policy.policy_source == "builtin-default":
                raise _lazy("SafetyRefusal")("refused git-garbage --apply without an explicit policy.json", 2)
            with (_lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")) if args.apply else contextlib.nullcontext()):
                data = _lazy("prune_git_garbage")(policy, store, min_age_hours=args.min_age_hours, dry_run=not args.apply)
                data["packs"] = _lazy("merge_small_packs")(policy, store, dry_run=not args.apply)
                data["thin"] = _lazy("thin_clones")(policy, store, dry_run=not args.apply)
        elif args.command == "compress":
            store = _lazy("LeaseStore")(state_db)
            with (_lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")) if args.apply else contextlib.nullcontext()):
                data = _lazy("compress_folders")(policy, store, dry_run=not args.apply)
            if not policy.compress_folders:
                hints.append("Name folders of installed programs in the policy's `compress_folders` to switch this on.")
        elif args.command == "duplicate-repos":
            if args.apply and policy.policy_source == "builtin-default":
                raise _lazy("SafetyRefusal")("refused duplicate-repos --apply without an explicit policy.json", 2)
            if args.apply:
                store = _lazy("LeaseStore")(state_db)
                with _lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")):
                    data = _lazy("audit_duplicate_repos")(policy, apply=True)
            else:
                data = _lazy("audit_duplicate_repos")(policy)
        elif args.command == "optimize-audit":
            data = _lazy("optimize_audit")(policy, usage_folder=os.path.dirname(_lazy("LeaseStore")(state_db).db_path))
        elif args.command == "issue":
            if args.issue_cmd == "list":
                data = {"issues": _lazy("list_issues")(status=args.status, scope=args.scope)}
            elif args.issue_cmd == "open":
                data = _lazy("open_or_bump_issue")(
                    title=args.title,
                    severity=args.severity,
                    category=args.category,
                    detail=args.detail,
                    fingerprint=args.fingerprint,
                    recommended_fix=args.fix,
                )
            elif args.issue_cmd == "solve":
                data = _lazy("solve_issue")(args.issue_id, args.resolution, proof=args.proof, regression_test=args.test)
            else:
                return 2
        elif args.command == "task":
            if args.task_cmd == "list":
                data = {"tasks": _lazy("list_tasks")(status=args.status)}
            elif args.task_cmd == "add":
                data = _lazy("add_task")(args.title, priority=args.priority, category=args.category, acceptance=args.acceptance)
            elif args.task_cmd == "done":
                data = _lazy("complete_task")(args.task_id, proof=args.proof)
            else:
                return 2
        elif args.command == "install-agent":
            data = _lazy("install_agent")(
                args.profile,
                home_dir=args.home,
                enable_schedulers=not args.no_enable,
                stage_only=args.stage_only,
                overwrite_policy=args.force_policy,
                dry_run=args.dry_run,
                merge_existing_policy=args.merge_policy,
                refresh_units=args.refresh_units,
            )
        elif args.command == "seed":
            seeds = _lazy("seeds")
            if args.seed_action == "status":
                data = seeds.seed_status(args.seeds_root)
            elif args.seed_action == "prune":
                data = seeds.prune_seeds(args.max_age_days, args.apply, seeds_root=args.seeds_root, policy=policy)
            else:
                operation = seeds.ensure_seed if args.seed_action == "create" else seeds.clone_from_seed
                data = operation(args.project_dir, args.directory, args.seeds_root, allow_copy=args.allow_copy)
        elif args.command == "tune":
            tune = _lazy("tune")
            data = tune.emit_dropins(args.emit_dir) if args.emit_dir else tune.audit_tune(args.path)
        elif args.command == "clone-deps":
            data = _lazy("clone_deps")(
                args.src,
                args.dst,
                target=args.target,
                force_stale=args.force_stale,
                dry_run=args.dry_run,
            )
        elif args.command == "compact-sqlite":
            store = _lazy("LeaseStore")(state_db) if args.apply else None
            data = _lazy("compact_sqlite")(args.path, policy=policy, store=store, apply=args.apply, tenant=args.tenant)
        elif args.command in ("capacity", "run"):
            profile = args.profile or _lazy("installed_profile")()
            floor = _lazy("GUARD_FLOOR_GIB")[profile] if args.floor is None else args.floor
            gb_fn = _lazy("gib_bytes")
            th_fn = _lazy("thousandths")
            disk, ram = gb_fn(args.disk_gib), gb_fn(args.ram_gib)
            millicores = 0 if args.cores is None else th_fn(args.cores)
            key = None
            if args.task_class or getattr(args, "track", False):
                tel_mod = _lazy("telemetry")
                task = args.task_class or (os.path.basename(args.argv[1]) if len(args.argv) > 1 else "default")
                key = tel_mod.workload_key(policy.tenant, profile, args.path, task)
                budgets = tel_mod.learned(key, state_db)
                if budgets:
                    disk = max(disk, math.ceil(budgets[0] * tel_mod.MIB))
                    ram = max(ram, math.ceil(budgets[1] * tel_mod.MIB))
                if args.task_class and args.cores is None:
                    cores = tel_mod.recent(key, state_db)[0]
                    millicores = th_fn(cores) if cores else 0
            job = _lazy("Workload")(args.jobs, disk, ram, gb_fn(floor), millicores)
            if args.command == "run":
                if args.json or args.argv[:1] != ["--"]:
                    raise ValueError("run requires -- COMMAND and passes through command output without --json")
                return _lazy("run_budgeted")(job, args.path, args.argv[1:], track_key=key if args.track else None, state_db=state_db)
            data = _lazy("capacity")(job, args.path, args.replay, sample_cpu=not args.no_cpu)
            if data["decision"] != "ready":
                code = 3
                hints.append("Reduce concurrency or defer and recheck. Inspect pressure for RAM and processors, and blame for disk growth.")
        elif args.command == "usage":
            usage_folder = os.path.dirname(_lazy("LeaseStore")(state_db).db_path)
            u_mod = _lazy("usage")
            if args.take_burst:
                row = u_mod.take_burst(usage_folder)
                data = {"reading": row, "source": "burst"}
                if args.json:
                    print(dump_json_envelope(True, int((time.monotonic() - t0) * 1000), data, hints))
                    return 0
                print("burst sample recorded" if row else "burst baseline saved (second sample needed)")
                return 0
            data = u_mod.burst_summary(usage_folder, args.hours) if args.burst else u_mod.summary(usage_folder, args.hours)
            data["jobs"] = data["jobs"][:args.limit]
        elif args.command == "route":
            store = _lazy("LeaseStore")(state_db)
            fl = _lazy("collect_fleet")(policy, store=store, fleet_config_path=args.config)
            data = _lazy("router").route(
                policy,
                need=args.need,
                fleet_config_path=args.config,
                fleet_data=fl,
                local_pressure=_lazy("collect_pressure")(),
                ci_hold_path=args.ci_hold_file,
                ci_command=args.ci_command,
            )
            if data["decision"] == "wait":
                code = 3
        elif args.command == "propose-policy":
            usage_folder = os.path.dirname(state_db)
            idle_ram = _lazy("usage").idle_ram_hogs(usage_folder)
            tmp_report = None
            if policy.tmp_roots:
                # The native tmp probe builds a binary on cache miss. Keep previews read-only.
                previous = os.environ.get("SISO_DISK_NATIVE_DISABLE")
                os.environ["SISO_DISK_NATIVE_DISABLE"] = "1"
                try:
                    tmp_report = _lazy("sweep_tmp")(policy, None, apply=False, preview=True)
                finally:
                    if previous is None:
                        os.environ.pop("SISO_DISK_NATIVE_DISABLE", None)
                    else:
                        os.environ["SISO_DISK_NATIVE_DISABLE"] = previous
            data = _lazy("propose").propose_policy(
                policy,
                issues=_lazy("list_issues")(status="all", scope="local"),
                tmp_report=tmp_report,
                idle_ram_findings=idle_ram,
            )
        elif args.command == "pressure":
            data = _lazy("collect_pressure")(deep=args.deep)
        elif args.command == "heartbeat":
            if args.floor is not None:
                _lazy("gib_bytes")(args.floor)
            data = _lazy("build_heartbeat")(
                policy,
                node_id=args.node,
                role=args.role or _lazy("installed_profile")(),
                floor_gb=args.floor,
                record_history=not args.no_record,
                strict_numeric=args.strict_numeric,
                index_db_path=db_path,
            )
            if data.get("v") == 2:
                print(json.dumps(data, separators=(",", ":")))
                return 0
        elif args.command == "fleet":
            if args.patterns:
                sources: list[str | tuple[str, str]] = []
                if args.pattern_files:
                    for item in args.pattern_files:
                        if "=" in item and not item.startswith(("/", ".", "~")):
                            node_lbl, path_str = item.split("=", 1)
                            sources.append((node_lbl.strip(), os.path.expanduser(path_str.strip())))
                        else:
                            sources.append(os.path.expanduser(item))
                else:
                    state_home = os.environ.get("XDG_STATE_HOME", os.path.join(os.path.expanduser("~"), ".local", "state"))
                    local_ec = os.path.join(state_home, "siso-disk", "atlas", "edge-cases.jsonl")
                    if os.path.isfile(local_ec):
                        sources.append(("local", local_ec))
                    fleet_dir = os.path.join(state_home, "siso-disk", "fleet-patterns")
                    if os.path.isdir(fleet_dir):
                        for fn in sorted(os.listdir(fleet_dir)):
                            if fn.endswith(".jsonl"):
                                sources.append((os.path.splitext(fn)[0], os.path.join(fleet_dir, fn)))
                data = _lazy("rollup_fleet_patterns")(sources)
                if args.out:
                    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
                    with open(args.out, "w", encoding="utf-8") as fh:
                        json.dump(data, fh, indent=2, sort_keys=True)
            else:
                store = _lazy("LeaseStore")(state_db)
                fl = _lazy("collect_fleet")(policy, store=store, fleet_config_path=args.config)
                if args.notify_below:
                    hints += _lazy("notify_low_disks")(fl, args.notify_below, _lazy("node_labels")(args.config), _lazy("default_notice_path")(), time.time())
                if args.html:
                    rendered = _lazy("render_fleet_html")(fl)
                    if args.out:
                        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
                        with open(args.out, "w", encoding="utf-8") as fh:
                            fh.write(rendered)
                        data = {"written": os.path.abspath(args.out), "online_count": fl["online_count"], "node_count": fl["node_count"]}
                    else:
                        data = {"html": rendered, "online_count": fl["online_count"], "node_count": fl["node_count"]}
                else:
                    data = fl
        elif args.command == "fast-audit":
            nf = _lazy("native_fast")
            fa_fn = getattr(nf, "native_fast_audit", None)
            res = fa_fn(extra_roots=args.roots) if callable(fa_fn) else None
            if res is None:
                res = _lazy("atlas_mod").python_fast_audit_cli(policy, extra_roots=args.roots)
            data = res
        elif args.command == "atlas":
            store = _lazy("LeaseStore")(state_db)
            atl_mod = _lazy("atlas_mod")
            data = atl_mod.generate_atlas(
                policy,
                store=store,
                use_native=not args.no_native,
                write_files=not args.no_write,
                out_dir=args.out_dir,
                include_walk=not args.no_walk,
                walk_root=args.walk_root,
            )
            if args.brief:
                cd = _lazy("core_reset").compute_core_diff(policy, atlas=data, store=store)
                data["brief"] = atl_mod.format_brief(data, cd)
        elif args.command == "brief":
            store = _lazy("LeaseStore")(state_db)
            atl_mod = _lazy("atlas_mod")
            atl = atl_mod.generate_atlas(
                policy,
                store=store,
                use_native=not args.no_native,
                write_files=not args.no_write,
                out_dir=args.out_dir,
                include_walk=not args.no_walk,
                walk_root=args.walk_root,
            )
            cd = _lazy("core_reset").compute_core_diff(policy, atlas=atl, store=store)
            brief_text = atl_mod.format_brief(atl, cd)
            data = {
                "schema": "disk-os.brief.v4",
                "role": atl.get("role"),
                "local_only": atl.get("local_only", False),
                "brief": brief_text,
                "word_count": len(brief_text.split()),
                "files": atl.get("files"),
            }
        elif args.command == "core-diff":
            store = _lazy("LeaseStore")(state_db)
            atl = _lazy("atlas_mod").generate_atlas(
                policy,
                store=store,
                use_native=not args.no_native,
                write_files=False,
                include_walk=not args.no_walk,
            )
            data = _lazy("core_reset").compute_core_diff(policy, atlas=atl, store=store)
        elif args.command == "reset-to-core":
            if args.apply and policy.policy_source == "builtin-default":
                raise _lazy("SafetyRefusal")("refused reset-to-core --apply without an explicit policy.json", 2)
            store = _lazy("LeaseStore")(state_db)
            # Keep read-only planning (atlas + core-diff) outside run_lock so it never blocks behind guard.
            atl = _lazy("atlas_mod").generate_atlas(
                policy,
                store=store,
                use_native=not args.no_native,
                write_files=False,
                include_walk=not args.no_walk,
            )
            cr_mod = _lazy("core_reset")
            diff = cr_mod.compute_core_diff(policy, atlas=atl, store=store)
            if args.apply:
                with _lazy("run_lock")(os.path.join(os.path.dirname(store.db_path), "run.lock")):
                    data = cr_mod.reset_to_core(
                        policy,
                        store=store,
                        apply=True,
                        tier=args.tier,
                        max_actions=args.max_actions,
                        atlas=atl,
                        diff=diff,
                    )
            else:
                data = cr_mod.reset_to_core(
                    policy,
                    store=store,
                    apply=False,
                    tier=args.tier,
                    max_actions=args.max_actions,
                    atlas=atl,
                    diff=diff,
                )
        else:
            return 2
        if measured and measures[args.command] in data:
            after = os.statvfs(target)
            delta = after.f_frsize * after.f_bavail - before.f_frsize * before.f_bavail
            data.update(_lazy("telemetry").disposition(policy.tenant, args.command, target,
                        data[measures[args.command]], 0, delta, state_db))
    except Exception as exc:
        if not isinstance(exc, _handled_exceptions()):
            raise
        if args.command == "heartbeat" and (args.strict_numeric or
                LOCAL_ONLY in (args.role, _lazy("installed_profile")(), policy.profile)):
            return 2
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        code = getattr(exc, "exit_code", 2)
        if args.json:
            print(dump_json_envelope(False, elapsed_ms, {"error": str(exc), "exit_code": code}, []))
        else:
            print(f"REFUSED ({code}): {exc}")
        return code

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if args.json:
        print(dump_json_envelope(code == 0, elapsed_ms, data, hints))
    else:
        _print_human(args.command, data, hints, elapsed_ms)
    return code
