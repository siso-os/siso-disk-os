"""Compounding Issues, Tasks, and Telemetry Tracker for SISO Disk OS."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import socket
import time
import uuid
from collections.abc import Iterator
from typing import Any


def _state_dir() -> str:
    state_home = os.environ.get(
        "XDG_STATE_HOME", os.path.join(os.path.expanduser("~"), ".local", "state")
    )
    return os.path.join(state_home, "siso-disk")


def default_local_issues_path() -> str:
    return os.path.join(_state_dir(), "issues.jsonl")


def default_local_tasks_path() -> str:
    return os.path.join(_state_dir(), "tasks.jsonl")


def default_runs_log_path() -> str:
    return os.path.join(_state_dir(), "autopilot-runs.jsonl")


def repo_ops_dir() -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ops")


def _read_jsonl(path: str) -> list[dict[str, Any]]:
    if not os.path.isfile(path):
        return []
    rows: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            try:
                rows.append(json.loads(s))
            except json.JSONDecodeError:
                continue
    return rows


def _write_jsonl_atomic(path: str, rows: list[dict[str, Any]]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


@contextlib.contextmanager
def _jsonl_lock(path: str) -> Iterator[None]:
    """Serialize concurrent JSONL read-modify-write cycles across timers/agents (P2-6)."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    lock_p = f"{path}.lock"
    fd = os.open(lock_p, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _append_jsonl(path: str, row: dict[str, Any]) -> None:
    with _jsonl_lock(path):
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())


def list_issues(
    status: str | None = None,
    scope: str = "all",
    local_path: str | None = None,
) -> list[dict[str, Any]]:
    """Return issues across universal repo ledger (`ops/ISSUES.jsonl`) and/or machine-local ledger."""
    out: list[dict[str, Any]] = []
    if scope in ("all", "repo"):
        repo_path = os.path.join(repo_ops_dir(), "ISSUES.jsonl")
        for r in _read_jsonl(repo_path):
            item = dict(r)
            item.setdefault("scope", "repo")
            out.append(item)
    if scope in ("all", "local"):
        lp = local_path or default_local_issues_path()
        for r in _read_jsonl(lp):
            item = dict(r)
            item.setdefault("scope", "local")
            out.append(item)
    if status and status != "all":
        out = [r for r in out if r.get("status") == status]
    return out


_SEV_RANK = {"INFO": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}


def open_or_bump_issue(
    title: str,
    severity: str = "WARN",
    category: str = "storage",
    detail: str = "",
    fingerprint: str | None = None,
    recommended_fix: str = "",
    machine: str | None = None,
    opened_by: str = "human",
    local_path: str | None = None,
) -> dict[str, Any]:
    """Open a new tracked issue or increment `seen_count` if an open issue shares `fingerprint`."""
    lp = local_path or default_local_issues_path()
    now = int(time.time())
    host = machine or socket.gethostname()
    fp = fingerprint or f"{category}:{title.lower().strip()}"
    sev = severity.upper()

    with _jsonl_lock(lp):
        rows = _read_jsonl(lp)
        for row in rows:
            if row.get("status") == "open" and row.get("fingerprint") == fp:
                row["seen_count"] = int(row.get("seen_count", 1)) + 1
                row["last_seen_ts"] = now
                row["title"] = title  # its numbers say what holds now, not what held when it opened
                if _SEV_RANK.get(sev, 1) > _SEV_RANK.get(str(row.get("severity", "INFO")).upper(), 0):
                    row["severity"] = sev
                if detail:
                    row["detail"] = detail
                if recommended_fix:
                    row["recommended_fix"] = recommended_fix
                _write_jsonl_atomic(lp, rows)
                return dict(row, deduplicated=True)

        issue = {
            "id": f"iss_{uuid.uuid4().hex[:10]}",
            "fingerprint": fp,
            "status": "open",
            "severity": sev,
            "category": category,
            "title": title,
            "detail": detail,
            "recommended_fix": recommended_fix,
            "machine": host,
            "opened_by": opened_by,
            "opened_ts": now,
            "last_seen_ts": now,
            "seen_count": 1,
            "resolution": None,
            "proof": None,
            "regression_test": None,
        }
        rows.append(issue)
        _write_jsonl_atomic(lp, rows)
        return dict(issue, deduplicated=False)


def solve_issue(
    issue_id: str,
    resolution: str,
    proof: str = "",
    regression_test: str = "",
    local_path: str | None = None,
) -> dict[str, Any]:
    """Mark a tracked issue solved with explicit proof & regression-test reference."""
    lp = local_path or default_local_issues_path()
    now = int(time.time())
    with _jsonl_lock(lp):
        rows = _read_jsonl(lp)
        for row in rows:
            if row.get("id") == issue_id or row.get("fingerprint") == issue_id:
                row["status"] = "solved"
                row["solved_ts"] = now
                row["resolution"] = resolution
                row["proof"] = proof
                row["regression_test"] = regression_test
                _write_jsonl_atomic(lp, rows)
                return dict(row)
    raise KeyError(f"issue not found: {issue_id}")


def unreported_issues(local_path: str | None = None, seen: int = 5, again_s: float = 7 * 86400.0, limit: int = 15) -> list[dict[str, Any]]:
    """Open issues of this machine that keep coming back or are severe, and were not told in the last week. Worst first."""
    now = time.time()
    rows = [r for r in _read_jsonl(local_path or default_local_issues_path())
            if r.get("status") == "open" and now - r.get("reported_ts", 0) > again_s
            and (_SEV_RANK.get(str(r.get("severity")).upper(), 1) >= 2 or int(r.get("seen_count", 1)) >= seen)]
    rows.sort(key=lambda r: (-_SEV_RANK.get(str(r.get("severity")).upper(), 1), -int(r.get("seen_count", 1))))
    return rows[:limit]


def mark_reported(ids: list[str], local_path: str | None = None) -> None:
    lp = local_path or default_local_issues_path()
    with _jsonl_lock(lp):
        rows = _read_jsonl(lp)
        for row in rows:
            if row.get("id") in ids:
                row["reported_ts"] = int(time.time())
        _write_jsonl_atomic(lp, rows)


def auto_resolve_cleared_fingerprints(
    active_fingerprints: set[str],
    managed_prefixes: tuple[str, ...] = ("kernel:", "optimize:", "sqlite:"),
    local_path: str | None = None,
) -> list[str]:
    """Resolve open alerts of the autopilot or the guard whose condition no longer fires (never closes human issues)."""
    lp = local_path or default_local_issues_path()
    now = int(time.time())
    resolved: list[str] = []
    with _jsonl_lock(lp):
        rows = _read_jsonl(lp)
        changed = False
        for row in rows:
            fp = str(row.get("fingerprint", ""))
            if (
                row.get("status") == "open"
                and row.get("opened_by") in ("autopilot", "guard")
                and fp.startswith(managed_prefixes)
                and fp not in active_fingerprints
            ):
                row["status"] = "solved"
                row["solved_ts"] = now
                row["resolution"] = "Auto-resolved: condition cleared on subsequent autopilot check"
                resolved.append(row["id"])
                changed = True
        if changed:
            _write_jsonl_atomic(lp, rows)
    return resolved


def list_tasks(status: str | None = None, local_path: str | None = None) -> list[dict[str, Any]]:
    lp = local_path or default_local_tasks_path()
    rows = _read_jsonl(lp)
    if status and status != "all":
        rows = [r for r in rows if r.get("status") == status]
    return rows


def add_task(
    title: str,
    priority: str = "P1",
    category: str = "kernel-opt",
    acceptance: str = "",
    local_path: str | None = None,
) -> dict[str, Any]:
    lp = local_path or default_local_tasks_path()
    now = int(time.time())
    with _jsonl_lock(lp):
        rows = _read_jsonl(lp)
        task = {
            "id": f"tsk_{uuid.uuid4().hex[:8]}",
            "priority": priority.upper(),
            "category": category,
            "status": "open",
            "title": title,
            "acceptance": acceptance,
            "created_ts": now,
            "completed_ts": None,
            "proof": None,
        }
        rows.append(task)
        _write_jsonl_atomic(lp, rows)
        return task


def complete_task(task_id: str, proof: str = "", local_path: str | None = None) -> dict[str, Any]:
    lp = local_path or default_local_tasks_path()
    now = int(time.time())
    with _jsonl_lock(lp):
        rows = _read_jsonl(lp)
        for row in rows:
            if row.get("id") == task_id:
                row["status"] = "done"
                row["completed_ts"] = now
                row["proof"] = proof
                _write_jsonl_atomic(lp, rows)
                return dict(row)
    raise KeyError(f"task not found: {task_id}")


def record_autopilot_run(summary: dict[str, Any], runs_path: str | None = None) -> None:
    _append_jsonl(runs_path or default_runs_log_path(), summary)
