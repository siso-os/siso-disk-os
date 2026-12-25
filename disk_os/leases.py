"""SQLite WAL multi-owner leases, write-ahead intent journal, and per-tenant receipts."""
from __future__ import annotations

import hashlib
import json
import os
import socket
import sqlite3
import time
import uuid
from typing import Any
from urllib.parse import quote

from disk_os.fs_ops import statx_info

FENCED_STATES = ("QUARANTINING", "QUARANTINED", "UNDOING", "PURGING", "HIBERNATING", "COMPACTING", "HOLD_AMBIGUOUS")


class LeaseError(RuntimeError):
    def __init__(self, message: str, exit_code: int = 3) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def default_lease_db() -> str:
    state_home = os.environ.get(
        "XDG_STATE_HOME", os.path.join(os.path.expanduser("~"), ".local", "state")
    )
    return os.path.join(state_home, "siso-disk", "state.sqlite")


def current_boot_id() -> str:
    try:
        with open("/proc/sys/kernel/random/boot_id", "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return "non-linux"


def pid_start_ticks(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as fh:
            raw = fh.read()
        rparen = raw.rfind(")")
        if rparen < 0:
            return None
        fields = raw[rparen + 2 :].split()
        return int(fields[19])
    except (OSError, IndexError, ValueError):
        return None


def is_pid_alive(pid: int | None, boot_id: str | None, expected_ticks: int | None) -> bool:
    if pid is None or pid <= 0:
        return False
    if boot_id and boot_id != current_boot_id():
        return False
    if os.path.isdir("/proc"):
        ticks = pid_start_ticks(pid)
        if ticks is None:
            return False
        if expected_ticks is not None and ticks != expected_ticks:
            return False
        return True
    # macOS / non-Linux POSIX liveness check (P0-1): kill(pid, 0) succeeds or raises EPERM if alive.
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def _lease_row_is_live(
    pid: Any,
    boot_id: str | None,
    ticks: Any,
    ttl_s: Any,
    heartbeat_at: Any,
    now: int,
    has_proc: bool,
) -> bool:
    ttl_alive = now <= int(heartbeat_at) + int(ttl_s)
    if pid is not None:
        pid_ok = is_pid_alive(int(pid), boot_id, int(ticks) if ticks is not None else None)
        # On Linux with /proc start-ticks we can verify exact PID identity; on non-Linux without
        # start-ticks, treat alive if kill(pid, 0) succeeds and within TTL (fail closed while live).
        return pid_ok and (has_proc or ttl_alive)
    return ttl_alive


def _workspace_id(dev: int, ino: int, btime_ns: str | None, real_path: str) -> str:
    seed = f"{dev}:{ino}:{btime_ns or 'nobtime'}:{real_path}"
    return "ws_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


class LeaseStore:
    """Transactional multi-owner lease store and crash-recoverable intent journal."""

    def __init__(self, db_path: str | None = None, ledger_dir: str | None = None) -> None:
        self.db_path = db_path or default_lease_db()
        state_dir = os.path.dirname(self.db_path)
        self.ledger_dir = ledger_dir or os.path.join(state_dir, "ledger")
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        os.makedirs(self.ledger_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(state_dir, 0o700)
            os.chmod(self.ledger_dir, 0o700)
        except OSError:
            pass
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _connect_ro(self) -> sqlite3.Connection | None:
        if not os.path.exists(self.db_path):
            return None
        uri = f"file:{quote(self.db_path, safe='/')}?mode=ro"
        return sqlite3.connect(uri, uri=True, timeout=10.0, isolation_level=None)

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS workspaces (
                    workspace_id TEXT PRIMARY KEY,
                    path TEXT NOT NULL UNIQUE,
                    dev INTEGER NOT NULL,
                    ino INTEGER NOT NULL,
                    btime_ns TEXT,
                    tenant TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    state TEXT NOT NULL,
                    generation INTEGER NOT NULL DEFAULT 1,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS leases (
                    token TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
                    owner_kind TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    pid INTEGER,
                    boot_id TEXT,
                    pid_start_ticks INTEGER,
                    ttl_s INTEGER NOT NULL,
                    heartbeat_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS intents (
                    op_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
                    action TEXT NOT NULL,
                    tenant TEXT NOT NULL,
                    src_path TEXT NOT NULL,
                    dst_path TEXT,
                    dev INTEGER NOT NULL,
                    ino INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    expected_gen INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS offload_events (
                    op_id TEXT REFERENCES intents(op_id), state TEXT, ts INTEGER, ref TEXT,
                    PRIMARY KEY(op_id,state)
                );
                CREATE TRIGGER IF NOT EXISTS offload_transition AFTER UPDATE OF state ON intents
                WHEN NEW.state IN ('QUARANTINED','PURGED') AND EXISTS
                    (SELECT 1 FROM offload_events WHERE op_id=NEW.op_id AND state='RESTORE_VERIFIED')
                BEGIN
                    INSERT OR IGNORE INTO offload_events VALUES(NEW.op_id,
                        CASE NEW.state WHEN 'QUARANTINED' THEN 'LOCAL_QUARANTINE' ELSE 'PURGED' END,
                        NEW.updated_at, '');
                END;
                CREATE TABLE IF NOT EXISTS receipts (
                    receipt_id TEXT PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    machine_id TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    level TEXT NOT NULL,
                    path TEXT NOT NULL,
                    head_oid TEXT,
                    dest_kind TEXT,
                    dest_ref TEXT,
                    restore_cmd TEXT,
                    proofs_json TEXT NOT NULL,
                    intent_id TEXT
                );
                """
            )
        finally:
            conn.close()

    def acquire(
        self,
        path: str,
        owner_kind: str,
        owner_id: str,
        ttl_s: int = 3600,
        tenant: str = "default",
        kind: str = "git-worktree",
        pid: int | None = None,
    ) -> dict[str, Any]:
        real_path = os.path.realpath(path)
        stx = statx_info(real_path)
        now = int(time.time())
        bid = current_boot_id() if pid else None
        ticks = pid_start_ticks(pid) if pid else None
        token = f"lse_{uuid.uuid4().hex[:20]}"

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT workspace_id, state, generation FROM workspaces WHERE path=?",
                (real_path,),
            ).fetchone()
            if row:
                ws_id, state, gen = row[0], row[1], int(row[2])
                if state in FENCED_STATES:
                    conn.execute("ROLLBACK")
                    raise LeaseError(
                        f"cannot acquire lease while workspace is {state} (generation fence)", 3
                    )
                conn.execute(
                    "UPDATE workspaces SET dev=?, ino=?, btime_ns=?, state='ACTIVE', "
                    "generation=?, updated_at=? WHERE workspace_id=? AND generation=?",
                    (stx.dev, stx.ino, stx.btime_ns, gen + 1, now, ws_id, gen),
                )
            else:
                ws_id = _workspace_id(stx.dev, stx.ino, stx.btime_ns, real_path)
                conn.execute(
                    "INSERT INTO workspaces VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 1, ?)",
                    (ws_id, real_path, stx.dev, stx.ino, stx.btime_ns, tenant, kind, now),
                )

            conn.execute(
                "INSERT INTO leases VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                (token, ws_id, owner_kind, owner_id, pid, bid, ticks, ttl_s, now, now),
            )
            conn.execute("COMMIT")
            return {
                "token": token,
                "workspace_id": ws_id,
                "path": real_path,
                "dev": stx.dev,
                "ino": stx.ino,
                "btime_ns": stx.btime_ns,
                "owner": f"{owner_kind}:{owner_id}",
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def renew(self, token: str, ttl_s: int | None = None) -> dict[str, Any]:
        now = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT l.workspace_id, l.ttl_s, l.active, w.state FROM leases l "
                "JOIN workspaces w ON w.workspace_id = l.workspace_id WHERE l.token=?",
                (token,),
            ).fetchone()
            if not row or int(row[2]) != 1 or row[3] in FENCED_STATES:
                conn.execute("ROLLBACK")
                raise LeaseError(f"lease token inactive, unknown, or workspace fenced: {token}", 3)
            new_ttl = ttl_s if ttl_s is not None else int(row[1])
            conn.execute(
                "UPDATE leases SET heartbeat_at=?, ttl_s=? WHERE token=? AND active=1",
                (now, new_ttl, token),
            )
            conn.execute("COMMIT")
            return {"token": token, "workspace_id": row[0], "heartbeat_at": now, "ttl_s": new_ttl}
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def settle(self, token: str | None = None, cwd: str | None = None) -> dict[str, Any]:
        """Require caller's active token (refuse cwd-only hijack & replay over mutation fence)."""
        if not token:
            raise LeaseError("settle requires caller's --token (cwd-only settle refused)", 3)
        now = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT l.workspace_id, l.active, w.state, w.generation FROM leases l "
                "JOIN workspaces w ON w.workspace_id = l.workspace_id WHERE l.token=?",
                (token,),
            ).fetchone()
            if not row:
                conn.execute("ROLLBACK")
                raise LeaseError(f"unknown lease token: {token}", 3)
            ws_id, active, ws_state, ws_gen = row[0], int(row[1]), row[2], int(row[3])
            if active != 1:
                conn.execute("ROLLBACK")
                raise LeaseError(f"lease token already settled: {token}", 3)

            conn.execute("UPDATE leases SET active=0 WHERE token=? AND active=1", (token,))
            remaining = self._count_live_owners_conn(conn, ws_id, now)
            # Only transition ACTIVE -> SETTLED conditioned on expected generation; never overwrite fences.
            if remaining == 0 and ws_state == "ACTIVE":
                conn.execute(
                    "UPDATE workspaces SET state='SETTLED', generation=?, updated_at=? "
                    "WHERE workspace_id=? AND state='ACTIVE' AND generation=?",
                    (ws_gen + 1, now, ws_id, ws_gen),
                )
            conn.execute("COMMIT")
            return {"workspace_id": ws_id, "settled_token": token, "remaining_active_owners": remaining}
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _count_live_owners_conn(self, conn: sqlite3.Connection, ws_id: str, now: int) -> int:
        rows = conn.execute(
            "SELECT token, pid, boot_id, pid_start_ticks, ttl_s, heartbeat_at "
            "FROM leases WHERE workspace_id=? AND active=1",
            (ws_id,),
        ).fetchall()
        has_proc = os.path.isdir("/proc")
        live = 0
        for tok, pid, bid, ticks, ttl_s, hb in rows:
            if _lease_row_is_live(pid, bid, ticks, ttl_s, hb, now, has_proc):
                live += 1
            else:
                conn.execute("UPDATE leases SET active=0 WHERE token=?", (tok,))
        return live

    def active_paths(self) -> set[str]:
        """Return every currently live leased workspace path using a single read-only query."""
        conn = self._connect_ro()
        if conn is None:
            return set()
        now = int(time.time())
        has_proc = os.path.isdir("/proc")
        try:
            rows = conn.execute(
                "SELECT w.path, l.pid, l.boot_id, l.pid_start_ticks, l.ttl_s, l.heartbeat_at "
                "FROM leases l JOIN workspaces w ON w.workspace_id = l.workspace_id "
                "WHERE l.active = 1"
            ).fetchall()
        finally:
            conn.close()
        return {
            r[0]
            for r in rows
            if _lease_row_is_live(r[1], r[2], r[3], r[4], r[5], now, has_proc)
        }

    def active_owners_for_path(self, path: str) -> list[dict[str, Any]]:
        real_path = os.path.realpath(path)
        now = int(time.time())
        has_proc = os.path.isdir("/proc")
        ro_conn = self._connect_ro()
        if ro_conn is None:
            return []
        try:
            ro_rows = ro_conn.execute(
                "SELECT l.token, l.owner_kind, l.owner_id, l.pid, l.boot_id, "
                "l.pid_start_ticks, l.ttl_s, l.heartbeat_at "
                "FROM leases l JOIN workspaces w ON w.workspace_id = l.workspace_id "
                "WHERE w.path=? AND l.active=1",
                (real_path,),
            ).fetchall()
        finally:
            ro_conn.close()
        if not ro_rows:
            return []
        if all(_lease_row_is_live(r[3], r[4], r[5], r[6], r[7], now, has_proc) for r in ro_rows):
            return [
                {
                    "token": r[0],
                    "owner_kind": r[1],
                    "owner_id": r[2],
                    "pid": r[3],
                    "heartbeat_at": r[7],
                    "ttl_s": r[6],
                }
                for r in ro_rows
            ]

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            ws = conn.execute(
                "SELECT workspace_id FROM workspaces WHERE path=?", (real_path,)
            ).fetchone()
            if not ws:
                conn.execute("COMMIT")
                return []
            ws_id = ws[0]
            self._count_live_owners_conn(conn, ws_id, now)
            rows = conn.execute(
                "SELECT token, owner_kind, owner_id, pid, heartbeat_at, ttl_s "
                "FROM leases WHERE workspace_id=? AND active=1",
                (ws_id,),
            ).fetchall()
            conn.execute("COMMIT")
            return [
                {
                    "token": r[0],
                    "owner_kind": r[1],
                    "owner_id": r[2],
                    "pid": r[3],
                    "heartbeat_at": r[4],
                    "ttl_s": r[5],
                }
                for r in rows
            ]
        finally:
            conn.close()

    def begin_intent(
        self,
        action: str,
        tenant: str,
        src_path: str,
        dst_path: str | None,
        dev: int,
        ino: int,
        payload: dict[str, Any],
        workspace_state: str,
        btime_ns: str | None = None,
    ) -> tuple[str, int]:
        """Atomically register/fence the workspace and journal PENDING intent before any disk mutation."""
        op_id = f"op_{uuid.uuid4().hex[:16]}"
        now = int(time.time())
        real_src = os.path.realpath(src_path) if os.path.exists(src_path) else os.path.normpath(src_path)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            ws = conn.execute(
                "SELECT workspace_id, state, generation FROM workspaces WHERE path=?",
                (real_src,),
            ).fetchone()
            if ws:
                ws_id, cur_state, cur_gen = ws[0], ws[1], int(ws[2])
                if cur_state in FENCED_STATES:
                    conn.execute("ROLLBACK")
                    raise LeaseError(f"workspace {real_src} already fenced in state {cur_state}", 3)
                if self._count_live_owners_conn(conn, ws_id, now) > 0:
                    conn.execute("ROLLBACK")
                    raise LeaseError(f"workspace {real_src} still has active lease owners", 3)
                new_gen = cur_gen + 1
                cur = conn.execute(
                    "UPDATE workspaces SET state=?, generation=?, updated_at=? "
                    "WHERE workspace_id=? AND generation=?",
                    (workspace_state, new_gen, now, ws_id, cur_gen),
                )
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise LeaseError("concurrent workspace generation conflict", 3)
            else:
                # Register and claim unregistered paths in the same transaction so no mutation is unfenced.
                ws_id = _workspace_id(dev, ino, btime_ns, real_src)
                new_gen = 1
                conn.execute(
                    "INSERT INTO workspaces VALUES (?, ?, ?, ?, ?, ?, 'git-worktree', ?, 1, ?)",
                    (ws_id, real_src, dev, ino, btime_ns, tenant, workspace_state, now),
                )

            conn.execute(
                "INSERT INTO intents VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?)",
                (
                    op_id,
                    ws_id,
                    action,
                    tenant,
                    real_src,
                    dst_path,
                    dev,
                    ino,
                    new_gen,
                    json.dumps(payload, sort_keys=True),
                    now,
                    now,
                ),
            )
            conn.execute("COMMIT")
            return (op_id, new_gen)
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def claim_intent_transition(
        self,
        op_id: str,
        from_state: str,
        to_state: str,
        workspace_state: str,
    ) -> dict[str, Any]:
        """Atomically claim a state transition (blocks concurrent undo/purge races!)."""
        now = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT op_id, workspace_id, action, tenant, src_path, dst_path, dev, ino, state, "
                "expected_gen, payload_json, created_at, updated_at FROM intents WHERE op_id=?",
                (op_id,),
            ).fetchone()
            if not row or row[8] != from_state:
                conn.execute("ROLLBACK")
                cur_s = row[8] if row else "MISSING"
                raise LeaseError(f"cannot claim {op_id}: expected {from_state}, got {cur_s}", 3)
            ws_id, exp_gen = row[1], int(row[9])
            new_gen = exp_gen + 1
            cur_i = conn.execute(
                "UPDATE intents SET state=?, expected_gen=?, updated_at=? WHERE op_id=? AND state=?",
                (to_state, new_gen, now, op_id, from_state),
            )
            cur_w = conn.execute(
                "UPDATE workspaces SET state=?, generation=?, updated_at=? "
                "WHERE workspace_id=? AND generation=?",
                (workspace_state, new_gen, now, ws_id, exp_gen),
            )
            if cur_i.rowcount != 1 or cur_w.rowcount != 1:
                conn.execute("ROLLBACK")
                raise LeaseError(f"concurrent transition race blocked on {op_id}", 3)
            conn.execute("COMMIT")
            return {
                "op_id": row[0],
                "workspace_id": ws_id,
                "action": row[2],
                "tenant": row[3],
                "src_path": row[4],
                "dst_path": row[5],
                "dev": int(row[6]),
                "ino": int(row[7]),
                "state": to_state,
                "expected_gen": new_gen,
                "payload": json.loads(row[10]),
                "created_at": int(row[11]),
                "updated_at": now,
            }
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def update_intent(
        self,
        op_id: str,
        expected_state: str,
        new_state: str,
        workspace_state: str,
        dst_path: str | None = None,
    ) -> None:
        now = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT workspace_id, expected_gen FROM intents WHERE op_id=? AND state=?",
                (op_id, expected_state),
            ).fetchone()
            if not row:
                conn.execute("ROLLBACK")
                raise LeaseError(f"intent {op_id} state changed unexpectedly (expected {expected_state})", 3)
            ws_id, exp_gen = row[0], int(row[1])
            new_gen = exp_gen + 1
            if dst_path is not None:
                conn.execute(
                    "UPDATE intents SET state=?, dst_path=?, expected_gen=?, updated_at=? "
                    "WHERE op_id=? AND state=?",
                    (new_state, dst_path, new_gen, now, op_id, expected_state),
                )
            else:
                conn.execute(
                    "UPDATE intents SET state=?, expected_gen=?, updated_at=? "
                    "WHERE op_id=? AND state=?",
                    (new_state, new_gen, now, op_id, expected_state),
                )
            conn.execute(
                "UPDATE workspaces SET state=?, generation=?, updated_at=? "
                "WHERE workspace_id=? AND generation=?",
                (workspace_state, new_gen, now, ws_id, exp_gen),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def set_intent_dst(self, op_id: str, dst_path: str) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE intents SET dst_path=? WHERE op_id=? AND state='PENDING'", (dst_path, op_id))
            conn.execute("COMMIT")
        finally:
            conn.close()

    def get_intent(self, op_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT op_id, workspace_id, action, tenant, src_path, dst_path, dev, ino, state, "
                "expected_gen, payload_json, created_at, updated_at FROM intents WHERE op_id=?",
                (op_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "op_id": row[0],
                "workspace_id": row[1],
                "action": row[2],
                "tenant": row[3],
                "src_path": row[4],
                "dst_path": row[5],
                "dev": int(row[6]),
                "ino": int(row[7]),
                "state": row[8],
                "expected_gen": int(row[9]),
                "payload": json.loads(row[10]),
                "created_at": int(row[11]),
                "updated_at": int(row[12]),
            }
        finally:
            conn.close()

    def list_intents(self, state: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if state:
                rows = conn.execute(
                    "SELECT op_id, workspace_id, action, tenant, src_path, dst_path, dev, ino, state, "
                    "expected_gen, payload_json, created_at, updated_at FROM intents WHERE state=? ORDER BY created_at ASC",
                    (state,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT op_id, workspace_id, action, tenant, src_path, dst_path, dev, ino, state, "
                    "expected_gen, payload_json, created_at, updated_at FROM intents ORDER BY created_at ASC"
                ).fetchall()
            return [
                {
                    "op_id": r[0],
                    "workspace_id": r[1],
                    "action": r[2],
                    "tenant": r[3],
                    "src_path": r[4],
                    "dst_path": r[5],
                    "dev": int(r[6]),
                    "ino": int(r[7]),
                    "state": r[8],
                    "expected_gen": int(r[9]),
                    "payload": json.loads(r[10]),
                    "created_at": int(r[11]),
                    "updated_at": int(r[12]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def verify_archive_receipt(
        self, receipt_id: str, tenant: str, head_oid: str, path: str
    ) -> bool:
        """Verify receipt exists in SQLite bound to exact (tenant, full head_oid, path)."""
        real_path = os.path.realpath(path)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT tenant, head_oid, path, action FROM receipts WHERE receipt_id=?",
                (receipt_id,),
            ).fetchone()
            if not row:
                return False
            return (
                row[0] == tenant
                and row[1] == head_oid
                and os.path.realpath(row[2]) == real_path
                and row[3] in ("ARCHIVE_GITHUB_REF", "OFFLOAD_VAULT_RESTIC")
            )
        finally:
            conn.close()

    def verify_scratch_proof(self, receipt_id: str, tenant: str, path: str) -> dict[str, Any] | None:
        """INV-24: the SCRATCH_PROOF receipt bound to exactly (tenant, path), with its proofs, or None."""
        real_path = os.path.realpath(path)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT tenant, path, action, proofs_json, dest_kind, dest_ref FROM receipts WHERE receipt_id=?",
                (receipt_id,),
            ).fetchone()
        finally:
            conn.close()
        if not row or row[2] != "SCRATCH_PROOF" or row[0] != tenant or os.path.realpath(row[1]) != real_path:
            return None
        return {"tenant": row[0], "path": row[1], "proofs": json.loads(row[3]), "dest_kind": row[4], "dest_ref": row[5]}

    def record_receipt(
        self,
        tenant: str,
        action: str,
        level: str,
        path: str,
        proofs: list[dict[str, Any]],
        head_oid: str | None = None,
        dest_kind: str | None = None,
        dest_ref: str | None = None,
        restore_cmd: str | None = None,
        intent_id: str | None = None,
    ) -> dict[str, Any]:
        """Commit receipt in SQLite and append strictly into tenant-private NDJSON ledger (INV-06)."""
        rcpt_id = f"rcpt_{uuid.uuid4().hex[:16]}"
        now = int(time.time())
        machine_id = socket.gethostname()
        safe_tenant = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in tenant) or "default"

        entry = {
            "schema": "receipt.v1",
            "receipt_id": rcpt_id,
            "tenant": safe_tenant,
            "machine_id": machine_id,
            "ts": now,
            "action": action,
            "level": level,
            "path": path,
            "head_oid": head_oid,
            "dest_kind": dest_kind,
            "dest_ref": dest_ref,
            "restore_cmd": restore_cmd,
            "proofs": proofs,
            "intent_id": intent_id,
        }

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO receipts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    rcpt_id,
                    safe_tenant,
                    machine_id,
                    now,
                    action,
                    level,
                    path,
                    head_oid,
                    dest_kind,
                    dest_ref,
                    restore_cmd,
                    json.dumps(proofs, sort_keys=True),
                    intent_id,
                ),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

        tenant_dir = os.path.join(self.ledger_dir, safe_tenant)
        os.makedirs(tenant_dir, exist_ok=True)
        ndjson_path = os.path.join(tenant_dir, f"{machine_id}.ndjson")
        line = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(ndjson_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        return entry

    def reconcile_crashed_intents(self, min_age_s: int = 0) -> list[dict[str, Any]]:
        """Reconcile abandoned PENDING/UNDOING/PURGING intents against actual on-disk (dev, ino)."""
        reconciled: list[dict[str, Any]] = []
        now = int(time.time())
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT op_id, action, tenant, src_path, dst_path, dev, ino, state, updated_at, payload_json "
                "FROM intents WHERE state IN ('PENDING', 'UNDOING', 'PURGING')"
            ).fetchall()
        finally:
            conn.close()

        for op_id, action, tenant, src_path, dst_path, dev, ino, state, updated_at, payload_json in rows:
            if now - int(updated_at) < min_age_s:
                continue
            try:
                payload = json.loads(payload_json or "{}")
            except json.JSONDecodeError:
                payload = {}
            src_matches = False
            dst_matches = False
            if os.path.exists(src_path):
                st = os.lstat(src_path)
                src_matches = (st.st_dev == int(dev) and st.st_ino == int(ino))
            if dst_path and os.path.exists(dst_path):
                st = os.lstat(dst_path)
                dst_matches = (st.st_dev == int(dev) and st.st_ino == int(ino))

            if state == "PENDING" and action == "HIBERNATE_L1_5":
                # P2-8: Crashed/OOM'd hibernation releases HIBERNATING fence cleanly instead of wedging workspace forever.
                self.update_intent(op_id, "PENDING", "ABORTED_PARTIAL", "ACTIVE")
                reconciled.append({"op_id": op_id, "resolution": "RELEASED_CRASHED_HIBERNATION"})
            elif action == "FINISHED_COPY":  # git has the commit either way, so what is on the disk decides
                if dst_path and os.path.lexists(dst_path):  # half gone: the next `finished` sweep ends it
                    continue
                gone = not os.path.lexists(src_path)
                self.update_intent(op_id, state, "REMOVED" if gone else "ABORTED_PARTIAL", "REMOVED" if gone else "ACTIVE")
                reconciled.append({"op_id": op_id, "resolution": "COPY_GONE" if gone else "COPY_STILL_THERE"})
            elif state == "PENDING" and action == "COMPACT_SQLITE":
                bak_path = payload.get("backup")
                if src_matches:
                    # Original inode still live: restore any sidecars moved aside before crash, remove staging file.
                    if bak_path:
                        for suffix in ("-wal", "-shm"):
                            moved = bak_path + suffix
                            orig = src_path + suffix
                            if os.path.exists(moved) and not os.path.exists(orig):
                                try:
                                    os.replace(moved, orig)
                                except OSError:
                                    pass
                    if dst_path and os.path.exists(dst_path) and os.path.basename(os.path.dirname(dst_path)) == ".siso-compact":
                        try:
                            os.unlink(dst_path)
                        except OSError:
                            pass
                    self.update_intent(op_id, "PENDING", "ROLLED_BACK", "ACTIVE")
                    reconciled.append({"op_id": op_id, "resolution": "ROLLED_BACK_COMPACT_SQLITE"})
                elif os.path.exists(src_path):
                    # New compacted inode already swapped in atomically at src_path!
                    self.update_intent(op_id, "PENDING", "DONE", "ACTIVE")
                    reconciled.append({"op_id": op_id, "resolution": "FINALIZED_COMPACT_SQLITE"})
                else:
                    self.update_intent(op_id, "PENDING", "HOLD_AMBIGUOUS", "HOLD_AMBIGUOUS")
                    reconciled.append({"op_id": op_id, "resolution": "HOLD_AMBIGUOUS"})
            elif state == "PENDING" and action == "QUARANTINE":
                if dst_matches and not src_matches:
                    self.update_intent(op_id, "PENDING", "QUARANTINED", "QUARANTINED")
                    rcpt = self.record_receipt(
                        tenant=tenant,
                        action="QUARANTINE_RECOVERED",
                        level="L2",
                        path=src_path,
                        dest_kind="quarantine",
                        dest_ref=dst_path,
                        restore_cmd=f"siso-disk undo {op_id}",
                        proofs=[{"check": "crash-reconcile", "prev_state": state, "dst_verified": True}],
                        intent_id=op_id,
                    )
                    reconciled.append({"op_id": op_id, "resolution": "FINALIZED_QUARANTINE", "receipt_id": rcpt["receipt_id"]})
                elif src_matches and not dst_matches:
                    self.update_intent(op_id, "PENDING", "ROLLED_BACK", "ACTIVE")
                    reconciled.append({"op_id": op_id, "resolution": "ABORTED_BEFORE_MOVE"})
                else:
                    self.update_intent(op_id, "PENDING", "HOLD_AMBIGUOUS", "HOLD_AMBIGUOUS")
                    reconciled.append({"op_id": op_id, "resolution": "HOLD_AMBIGUOUS"})
            elif state == "UNDOING":
                if src_matches and not dst_matches:
                    self.update_intent(op_id, "UNDOING", "UNDONE", "ACTIVE")
                    reconciled.append({"op_id": op_id, "resolution": "FINALIZED_UNDO"})
                elif dst_matches and not src_matches:
                    self.update_intent(op_id, "UNDOING", "QUARANTINED", "QUARANTINED")
                    reconciled.append({"op_id": op_id, "resolution": "RESTORED_QUARANTINED"})
                else:
                    self.update_intent(op_id, "UNDOING", "HOLD_AMBIGUOUS", "HOLD_AMBIGUOUS")
                    reconciled.append({"op_id": op_id, "resolution": "HOLD_AMBIGUOUS"})
            elif state == "PURGING":
                if not dst_matches:
                    self.update_intent(op_id, "PURGING", "PURGED", "PURGED")
                    reconciled.append({"op_id": op_id, "resolution": "FINALIZED_PURGE"})
                else:
                    self.update_intent(op_id, "PURGING", "HOLD_AMBIGUOUS", "HOLD_AMBIGUOUS")
                    reconciled.append({"op_id": op_id, "resolution": "HOLD_PARTIAL_PURGE"})
        return reconciled
