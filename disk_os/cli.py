"""Command-line interface for SISO Disk OS (Phase 1 read-only observability)."""
from __future__ import annotations

import argparse
import os
import sqlite3
import time
from typing import Any

from disk_os.archive import ArchiveError, archive_git_ref
from disk_os.btrfs import detect_engine
from disk_os.fs_ops import FsOpError
from disk_os.leases import LeaseError, LeaseStore, default_lease_db
from disk_os.mutator import (
    SafetyRefusal,
    hibernate_worktree,
    purge_quarantine,
    quarantine_worktree,
    undo_quarantine,
)
from disk_os.policy import Policy
from disk_os.scanner import (
    default_state_db,
    dump_json_envelope,
    format_bytes,
    init_db,
    inspect_sqlite_db,
    parse_duration_seconds,
    query_latest_snapshot_id,
    run_scan,
)

GIB = 1024**3


def _cmd_doctor(policy: Policy, db_path: str) -> tuple[dict[str, Any], list[str]]:
    health = detect_engine("/").fs_health("/")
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
    for watch in policy.sqlite_watches:
        info = inspect_sqlite_db(watch)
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
            snap_id = query_latest_snapshot_id(conn)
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

    score = max(0, min(100, score))
    status = "HEALTHY" if score >= 85 else ("DEGRADED" if score >= 60 else "CRITICAL")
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
            "sqlite_dbs": dbs,
            "findings": findings,
        },
        hints,
    )


def _cmd_top(db_path: str, limit: int) -> tuple[dict[str, Any], list[str]]:
    if not os.path.isfile(db_path):
        return ({"items": [], "snapshot_id": None}, ["Run `siso-disk scan` first."])
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        snap_id = query_latest_snapshot_id(conn)
        if snap_id is None:
            return ({"items": [], "snapshot_id": None}, ["Run `siso-disk scan` first."])
        rows = conn.execute(
            "SELECT path, bytes, file_count, level, reason FROM regions "
            "WHERE snapshot_id=? ORDER BY bytes DESC LIMIT ?",
            (snap_id, limit),
        ).fetchall()
    finally:
        conn.close()
    items = [
        {"path": p, "bytes": b, "files": c, "level": l, "reason": r} for (p, b, c, l, r) in rows
    ]
    return ({"snapshot_id": snap_id, "items": items}, [])


def _cmd_blame(db_path: str, since: str, limit: int) -> tuple[dict[str, Any], list[str]]:
    if not os.path.isfile(db_path):
        return ({"deltas": []}, ["Run `siso-disk scan` at least twice to track growth deltas."])
    window_s = parse_duration_seconds(since)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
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
        snap_id = query_latest_snapshot_id(conn)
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


def _cmd_plan(db_path: str) -> tuple[dict[str, Any], list[str]]:
    if not os.path.isfile(db_path):
        return ({"tiers": {}}, ["Run `siso-disk scan` first."])
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
    try:
        snap_id = query_latest_snapshot_id(conn)
        if snap_id is None:
            return ({"tiers": {}}, ["Run `siso-disk scan` first."])
        reg_rows = conn.execute(
            "SELECT level, COUNT(*), COALESCE(SUM(bytes),0) FROM regions "
            "WHERE snapshot_id=? GROUP BY level",
            (snap_id,),
        ).fetchall()
        wt_l2 = conn.execute(
            "SELECT COUNT(*) FROM worktrees WHERE snapshot_id=? AND level='L2'", (snap_id,)
        ).fetchone()[0]
        hib_row = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(hibernatable_bytes),0) FROM worktrees "
            "WHERE snapshot_id=? AND hibernatable_bytes > 0 AND live_proc=0",
            (snap_id,),
        ).fetchone()
    finally:
        conn.close()

    tiers = {lvl: {"regions": int(cnt), "bytes": int(b)} for (lvl, cnt, b) in reg_rows}
    tiers["L1.5"] = {
        "idle_worktrees": int(hib_row[0]),
        "hibernatable_bytes": int(hib_row[1]),
        "note": "Strict git-ls-files-verified build dirs only; leaves .git, edits, and .env untouched",
    }
    tiers["L2_clean_worktrees"] = {"count": int(wt_l2)}
    return (
        {
            "mode": "read-only-dry-run",
            "snapshot_id": snap_id,
            "tiers": tiers,
        },
        ["Phase 1 is strictly read-only; no files are modified by `plan`."],
    )


def _print_human(cmd: str, data: dict[str, Any], hints: list[str], elapsed_ms: int) -> None:
    if cmd == "doctor":
        h = data["health"]
        print(f"HEALTH SCORE: {data['score']}/100 ({data['status']})  [{elapsed_ms}ms]")
        print(
            f"  Engine: {h['engine']} ({h['mount']})  |  Free: {format_bytes(h['df_free_bytes'])}  |  "
            f"Unallocated: {format_bytes(h['unallocated_bytes'])}"
        )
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
    elif cmd == "scan":
        print(
            f"SCAN #{data['snapshot_id']} complete [{elapsed_ms}ms]: "
            f"{data['regions_indexed']} regions, {data['worktrees_indexed']} worktrees, "
            f"{data['sqlite_dbs_indexed']} SQLite DBs -> {data['db_path']}"
        )
    elif cmd == "top":
        print(f"TOP REGIONS (snapshot #{data.get('snapshot_id')}, {elapsed_ms}ms):")
        for item in data["items"]:
            print(
                f"  {item['level']:4s}  {format_bytes(item['bytes']):>11s}  "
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
    elif cmd == "dirty":
        print(f"L4 WORKTREE BLOCKERS ({data.get('count', 0)} found, {elapsed_ms}ms):")
        for b in data.get("blockers", [])[:25]:
            print(
                f"  L4  {b['blocker']:24s}  hib={format_bytes(b['hibernatable_bytes']):>10s}  "
                f"{b['branch']}  {b['path']}"
            )
    elif cmd == "plan":
        print(f"DRY-RUN RECLAMATION PLAN (snapshot #{data.get('snapshot_id')}, {elapsed_ms}ms):")
        for tier, info in sorted(data.get("tiers", {}).items()):
            print(f"  {tier:20s}  {info}")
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

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor", parents=[common], help="1-second storage and metadata health audit")

    p_scan = sub.add_parser("scan", parents=[common], help="Read-only index scan into local SQLite")
    p_scan.add_argument("--budget", type=float, default=2.0, help="Seconds per top-level region")
    p_scan.add_argument("--no-worktrees", action="store_true", help="Skip git worktree proofs")

    p_top = sub.add_parser("top", parents=[common], help="Top space consumers from latest snapshot")
    p_top.add_argument("--limit", type=int, default=15)

    p_blame = sub.add_parser("blame", parents=[common], help="Growth delta between indexed snapshots")
    p_blame.add_argument("--since", default="24h")
    p_blame.add_argument("--limit", type=int, default=15)

    sub.add_parser("dirty", parents=[common], help="List L4 worktree blockers and ignored secret traps")
    sub.add_parser("plan", parents=[common], help="Read-only 6-tier cleanup and hibernation plan")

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

    sub.add_parser("reconcile", parents=[common], help="Reconcile any crashed PENDING/MOVED intents")

    p_ar = sub.add_parser("archive-ref", parents=[common], help="Push verified same-repo refs/archive/* with gitleaks + fetch proof")
    p_ar.add_argument("path")
    p_ar.add_argument("--tenant", required=True)
    p_ar.add_argument("--remote", default="origin")
    p_ar.add_argument("--slug", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    t0 = time.monotonic()
    parser = build_parser()
    args = parser.parse_args(argv)
    policy = Policy.load(args.policy)
    db_path = args.db or default_state_db()
    state_db = args.state_db or default_lease_db()
    init_db(db_path).close() if args.command == "scan" else None

    try:
        hints: list[str] = []
        if args.command == "doctor":
            data, hints = _cmd_doctor(policy, db_path)
        elif args.command == "scan":
            data = run_scan(
                policy,
                db_path=db_path,
                budget_per_region_s=args.budget,
                scan_worktrees=not args.no_worktrees,
            )
        elif args.command == "top":
            data, hints = _cmd_top(db_path, args.limit)
        elif args.command == "blame":
            data, hints = _cmd_blame(db_path, args.since, args.limit)
        elif args.command == "dirty":
            data, hints = _cmd_dirty(db_path)
        elif args.command == "plan":
            data, hints = _cmd_plan(db_path)
        elif args.command == "lease":
            store = LeaseStore(state_db)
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
            store = LeaseStore(state_db)
            data = hibernate_worktree(args.path, policy, store, tenant=args.tenant, dry_run=args.dry_run)
        elif args.command == "quarantine":
            store = LeaseStore(state_db)
            data = quarantine_worktree(args.path, policy, store, tenant=args.tenant, hold_seconds=args.hold_seconds)
        elif args.command == "undo":
            store = LeaseStore(state_db)
            data = undo_quarantine(args.op_id, store)
        elif args.command == "purge":
            store = LeaseStore(state_db)
            data = purge_quarantine(args.op_id, store, policy=policy)
        elif args.command == "reconcile":
            store = LeaseStore(state_db)
            data = {"reconciled": store.reconcile_crashed_intents()}
        elif args.command == "archive-ref":
            store = LeaseStore(state_db)
            data = archive_git_ref(args.path, store, tenant=args.tenant, remote=args.remote, slug=args.slug)
        else:
            return 2
    except (SafetyRefusal, LeaseError, ArchiveError, FsOpError) as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if args.json:
            print(dump_json_envelope(False, elapsed_ms, {"error": str(exc), "exit_code": exc.exit_code}, []))
        else:
            print(f"REFUSED ({exc.exit_code}): {exc}")
        return exc.exit_code

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if args.json:
        print(dump_json_envelope(True, elapsed_ms, data, hints))
    else:
        _print_human(args.command, data, hints, elapsed_ms)
    return 0
