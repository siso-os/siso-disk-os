"""Who holds the disk, what grows fastest, and whether another emergency clean-up could free anything.

All of it is read from the whole-disk surveys (`disk_os.sight`), so asking costs milliseconds, not another walk.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import time
from collections import defaultdict
from typing import Any

from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.sight import explain

LITTLE = 256 * 1024 * 1024  # a clean-up that freed less than this freed next to nothing
MUCH = 1024 * 1024 * 1024  # this much new material is worth another clean-up
AT_LEAST_EVERY_S = 43200
NEEDS_AN_OWNER = 2 * 1024**3  # a folder this big has somebody to ask


def surveys(conn: sqlite3.Connection) -> list[tuple[int, int]]:
    """(id, time) of every whole-disk survey, oldest first."""
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='usage'").fetchone():
        return []
    return conn.execute("SELECT id, ts FROM snapshots WHERE id IN (SELECT snapshot_id FROM usage) ORDER BY id").fetchall()


def rows_of(conn: sqlite3.Connection, survey: int) -> list[tuple[str, str, int]]:
    return conn.execute("SELECT kind, path, bytes FROM usage WHERE snapshot_id=?", (survey,)).fetchall()


def _newest_by(taken: list[tuple[int, int]], at: float) -> int | None:
    return next((one for one, ts in reversed(taken) if ts <= at), None)


def _inside(path: str, roots: tuple[str, ...]) -> str | None:
    """The deepest of `roots` that is `path` or a folder above it."""
    return max((root for root in roots if path == root or path.startswith(root + os.sep)), key=len, default=None)


def owner_of(path: str, policy: Policy, store: LeaseStore | None = None) -> str | None:
    """The name the policy gives this path, else whoever leased it or a folder above it."""
    named = dict(policy.owners)
    root = _inside(path, tuple(named))
    if root:
        return named[root]
    home = os.path.expanduser("~")
    while store and path.startswith(home + os.sep):
        for lease in store.active_owners_for_path(path):
            return str(lease["owner_id"])
        path = os.path.dirname(path)
    return None


def _group(kind: str, path: str, policy: Policy) -> str:
    """The entry a row is added to: the policy's own one, else two folders below the home or the top."""
    if kind != "folder":
        return path
    root = _inside(path, tuple(root for root, _ in policy.owners))
    if root:
        return root
    home = os.path.expanduser("~")
    base = home if path.startswith(home + os.sep) else ""
    return base + "/".join(path[len(base):].split("/")[:3])


def sizes_of(rows: list[tuple[str, str, int]], policy: Policy) -> dict[str, int]:
    sizes: dict[str, int] = defaultdict(int)
    for kind, path, size in rows:
        if kind not in ("free", "unseen", "unread"):
            sizes[_group(kind, path, policy)] += size
    return sizes


def too_big(conn: sqlite3.Connection, policy: Policy, store: LeaseStore | None = None) -> list[dict[str, Any]]:
    """Folders over the size agreed for them, then the big ones without an owner or a limit. Largest first."""
    taken = surveys(conn)
    if not taken:
        return []
    sizes, limits = sizes_of(rows_of(conn, taken[-1][0]), policy), dict(policy.limits)
    found = []
    for path, size in sorted(sizes.items(), key=lambda row: row[1], reverse=True):
        limit = limits.get(path)
        if size > (NEEDS_AN_OWNER if limit is None else limit * 1024**3) and path.startswith("/"):
            owner = owner_of(path, policy, store)
            reason = "over_limit" if limit is not None else ("no_limit" if owner else "unowned")
            found.append({"path": path, "bytes": size, "owner": owner, "limit_gib": limit, "reason_code": reason})
    return sorted(found, key=lambda row: row["limit_gib"] is None)


def holders(conn: sqlite3.Connection, policy: Policy, store: LeaseStore | None = None, since_s: float = 3 * 3600,
            top: int = 5) -> dict[str, Any] | None:
    """The biggest holders of the disk now, and what grew most since `since_s` ago. None without a survey."""
    taken = surveys(conn)
    if not taken:
        return None
    last, last_ts = taken[-1]
    now = rows_of(conn, last)
    big = sorted(sizes_of(now, policy).items(), key=lambda row: row[1], reverse=True)[:top]
    first = _newest_by(taken, last_ts - since_s) or taken[0][0]
    grew = [] if first == last else [row for row in explain(rows_of(conn, first), now)["deltas"]
                                     if row["delta_bytes"] > 0][:top]
    return {
        "survey": last, "hours": round((last_ts - dict(taken)[first]) / 3600, 1),
        "biggest": [{"path": path, "bytes": size, "owner": owner_of(path, policy, store)} for path, size in big],
        "growing": [{"path": row["path"], "bytes": row["delta_bytes"], "owner": owner_of(row["path"], policy, store)}
                    for row in grew],
    }


def in_words(found: dict[str, Any] | None) -> str:
    if not found:
        return "Nobody can say who holds the disk: there is no whole-disk snapshot yet."
    home = os.path.expanduser("~")

    def line(row: dict[str, Any], sign: str = "") -> str:
        path = "~" + row["path"][len(home):] if row["path"].startswith(home) else row["path"]
        return f"{sign}{row['bytes'] / 1024**3:.1f} GiB {path} ({row['owner'] or 'no owner on record'})"

    text = "Biggest: " + "; ".join(line(row) for row in found["biggest"]) + "."
    if found["growing"]:
        text += f" Grew most in {found['hours']} h: " + "; ".join(line(row, "+") for row in found["growing"]) + "."
    return text


def _new_material(conn: sqlite3.Connection, roots: tuple[str, ...], start: float, end: float) -> int | None:
    """Bytes under `roots` that may have become old enough: folders whose last write lies between the two moments, and
    what the others gained. None when a date is missing, or the surveys do not reach from before the first to after the
    second."""
    taken = surveys(conn)
    first = _newest_by(taken, start)
    last = next((one for one, ts in taken if ts >= end), None)
    if first is None or last is None:
        return None
    roots = tuple(os.path.realpath(root) for root in roots)
    dated = [row for row in conn.execute("SELECT path, bytes, written FROM usage WHERE snapshot_id=? AND kind='folder'",
                                         (taken[-1][0],)) if _inside(row[0], roots)]
    if any(size and not written for _, size, written in dated):  # from an older survey, which noted no dates
        return None
    quiet = {path: size for path, size, written in dated if start < written <= end}
    return sum(quiet.values()) + sum(
        row["delta_bytes"] for row in explain(rows_of(conn, first), rows_of(conn, last))["deltas"]
        if row["delta_bytes"] > 0 and row["kind"] == "folder" and row["path"] not in quiet and _inside(row["path"], roots))


def nothing_to_free(db_path: str, policy: Policy, runs: list[dict[str, Any]], cache_hours: float, idle_hours: float,
                    memory_is_short: bool, now: float | None = None) -> str | None:
    """Why another emergency clean-up would free nothing, or None. A fact that is missing always means: run it.

    A clean-up may only touch what has been idle for `cache_hours` or `idle_hours`. So what counts is the material
    that has become that old since the last one began, not what is being written now. A small part of a busy folder
    can go quiet unseen, so twice a day it runs anyway.
    """
    now = time.time() if now is None else now
    last = next((run for run in reversed(runs) if run.get("escalated") and run.get("mode") == "apply"), None)
    if not last or now - last["ts"] >= AT_LEAST_EVERY_S or last["total_reclaimed_bytes"] >= LITTLE:
        return None
    if last.get("step_errors") or (last.get("dedupe_deferred_for") and not memory_is_short):
        return None
    if not os.path.isfile(db_path):
        return None
    began, new = last["ts"] - last["elapsed_ms"] / 1000, 0
    with contextlib.closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)) as conn:
        for roots, hours in ((policy.cache_paths + policy.tmp_roots, cache_hours),
                             (policy.worktree_roots + policy.scratch_roots + policy.ephemeral_roots, idle_hours)):
            found = _new_material(conn, roots, began - hours * 3600, now - hours * 3600)
            if found is None:
                return None
            new += found
    if new >= MUCH:
        return None
    return (f"The clean-up {(now - last['ts']) / 3600:.1f} h ago took {last['elapsed_ms'] / 60000:.0f} min and freed "
            f"{last['total_reclaimed_bytes'] / 1024**2:.0f} MiB. Only {new / 1024**2:.0f} MiB more has become old enough "
            "to touch since.")
