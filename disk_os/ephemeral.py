"""L1 ephemeral agent-session scratch: guarded reaping of idle per-session tmp dirs.

Agent harnesses (Claude Code, Codex, ...) give every session a scratch dir under a
persistent tmp root. Nothing reaps them, so throwaway repo clones and dependency
installs pile up for weeks. Declared `ephemeral_roots` are globs matching the
directories whose children are single sessions. A session is reaped only when:

- it is not L0 (INV-01 still wins: declare narrow sacred paths, not whole seat dirs),
- no file outside dependency/build dirs changed for `min_idle_hours`,
- no live process, lease or installed service references it (INV-10),
- no git repo inside has uncommitted tracked changes, untracked non-ignored files,
  stash entries, unpushed commits (from any branch, tag or a detached HEAD), or
  commits with no remote at all,
- no sensitive ignored file (.env*, .db, .sqlite, keys) sits inside (INV-02).

Small notes and scripts (<1 MiB, outside dependency/build/.git dirs) are kept in a
per-session tar.gz beside the reaped dirs, so the reap never crosses a seat's wall.
"""
from __future__ import annotations

import glob
import os
import subprocess
import tarfile
import time
from typing import Any

from disk_os.fs_ops import FsOpError, safe_rmdir_beneath
from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.scanner import (
    _is_sensitive_ignored,
    discover_live_proc_paths,
    discover_service_referenced_paths,
)

NOTES_DIRNAME = ".siso-notes"
# Never a session: quarantine slots (a scratch root may also be an ephemeral root) and other tool dirs.
RESERVED_CHILDREN = frozenset({NOTES_DIRNAME, ".siso-quarantine"})
NOTE_MAX_BYTES = 1024 * 1024
# Dirs whose mtimes reflect installs/builds, not a person's or agent's work.
BULK_DIRS = frozenset(
    {"node_modules", ".git", ".next", "dist", "target", ".turbo", ".pnpm-store", ".venv", "build", ".cache", "__pycache__"}
)


def _git(repo: str, *args: str) -> str:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    try:
        out = subprocess.run(
            ["git", "-C", repo, *args], capture_output=True, text=True, env=env, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return "\0error"
    if out.returncode != 0:
        return "\0error"
    return out.stdout.strip()


def _repo_hold_reason(repo: str) -> str | None:
    """None only when everything recoverable in `repo` already lives on a remote (INV-15).

    Holds on: tracked changes, untracked non-ignored files, any stash, and commits reachable from HEAD (even
    detached), any branch or any tag but from no remote-tracking ref.
    """
    if _git(repo, "rev-parse", "--git-dir") == "\0error":
        return None  # broken or foreign .git: nothing recoverable through git
    status = _git(repo, "status", "--porcelain", "--untracked-files=normal")
    if status == "\0error":
        return "git-status-failed"
    lines = [ln for ln in status.splitlines() if ln.strip()]
    if any(not ln.startswith("??") for ln in lines):
        return "dirty-tracked-changes"
    if lines:
        return "untracked-files"
    stash = _git(repo, "stash", "list")
    if stash == "\0error":
        return "git-stash-list-failed"
    if stash:
        return "stash-entries"
    has_head = _git(repo, "rev-parse", "--verify", "-q", "HEAD") not in ("", "\0error")
    has_refs = _git(repo, "for-each-ref", "--count=1", "refs/heads", "refs/tags") not in ("", "\0error")
    if not has_head and not has_refs:
        return None
    if not _git(repo, "remote"):
        return "commits-without-remote"
    # HEAD covers a detached checkout; --tags covers a local tag on a commit no remote has.
    revs = ["HEAD"] if has_head else []
    unpushed = _git(repo, "log", *revs, "--branches", "--tags", "--not", "--remotes", "--oneline", "-1")
    if unpushed == "\0error":
        return "git-log-failed"
    if unpushed:
        return "unpushed-commits"
    return None


def _inspect_session(path: str, root_dev: int, cutoff: float) -> tuple[str | None, int, list[str]]:
    """Walk one session: (hold_reason or None, apparent bytes, note files to keep)."""
    total = 0
    notes: list[str] = []
    repos: list[str] = []
    failed = False

    def _on_err(_err: OSError) -> None:
        nonlocal failed
        failed = True

    for cur, dirs, files in os.walk(path, topdown=True, followlinks=False, onerror=_on_err):
        in_bulk = any(part in BULK_DIRS for part in os.path.relpath(cur, path).split(os.sep))
        if not in_bulk:
            # A dir's mtime moves when entries are added or removed: an empty, freshly made
            # scratchpad is activity even with no files in it.
            try:
                if os.lstat(cur).st_mtime > cutoff:
                    return ("recent-activity", 0, [])
            except OSError:
                return ("unreadable-subdir", 0, [])
        if not in_bulk and (".git" in dirs or ".git" in files):
            repos.append(cur)
        for d in dirs:
            dp = os.path.join(cur, d)
            try:
                dst = os.lstat(dp)
            except OSError:
                return ("unreadable-subdir", 0, [])
            if dst.st_dev != root_dev or os.path.ismount(dp):
                return ("nested-mount", 0, [])
        for fn in files:
            fp = os.path.join(cur, fn)
            try:
                fst = os.lstat(fp)
            except OSError:
                return ("unreadable-file", 0, [])
            if not in_bulk and _is_sensitive_ignored(fn):
                return (f"sensitive-file:{fn}", 0, [])
            total += fst.st_size
            if in_bulk:
                continue
            if fst.st_mtime > cutoff:
                return ("recent-activity", 0, [])
            if fst.st_size <= NOTE_MAX_BYTES and not os.path.islink(fp):
                notes.append(fp)
    if failed:
        return ("unreadable-dir-fail-closed", 0, [])
    for repo in repos:
        why = _repo_hold_reason(repo)
        if why:
            return (f"{why}:{os.path.relpath(repo, path)}", 0, [])
    return (None, total, notes)


def _keep_notes(session: str, notes: list[str]) -> str | None:
    if not notes:
        return None
    keep_dir = os.path.join(os.path.dirname(session), NOTES_DIRNAME)
    os.makedirs(keep_dir, mode=0o700, exist_ok=True)
    dest = os.path.join(keep_dir, f"{os.path.basename(session)}.tar.gz")
    tmp = dest + ".partial"
    with tarfile.open(tmp, "w:gz") as tar:
        for fp in notes:
            tar.add(fp, arcname=os.path.relpath(fp, os.path.dirname(session)), recursive=False)
    os.replace(tmp, dest)
    return dest


def discover_sessions(policy: Policy) -> list[str]:
    sessions: list[str] = []
    # INV-24 takes precedence over L1 ephemeral reaping: any container declared in `scratch_roots`
    # gets rescue-pack + 72h quarantine + unbacked-HOLD instead of direct L1 deletion.
    scratch_real = {os.path.realpath(r) for r in policy.scratch_roots}
    for pattern in policy.ephemeral_roots:
        for container in sorted(glob.glob(pattern)):
            if os.path.islink(container) or not os.path.isdir(container):
                continue
            if os.path.realpath(container) in scratch_real:
                continue
            try:
                entries = list(os.scandir(container))
            except OSError:
                continue
            for entry in entries:
                if entry.name in RESERVED_CHILDREN or not entry.is_dir(follow_symlinks=False):
                    continue
                sessions.append(entry.path)
    return sessions


def prune_ephemeral_sessions(
    policy: Policy,
    store: LeaseStore,
    min_idle_hours: float = 48.0,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Reap idle agent-session scratch dirs under declared `ephemeral_roots`."""
    cutoff = time.time() - min_idle_hours * 3600.0
    my_uid = os.getuid()
    service_refs = discover_service_referenced_paths()
    live = discover_live_proc_paths()
    pruned: list[dict[str, Any]] = []
    held: list[dict[str, str]] = []
    reclaimed = 0

    for session in discover_sessions(policy):
        real = os.path.realpath(session)
        level, why = policy.classify(real)
        if level == "L0":
            held.append({"path": session, "reason": f"L0:{why}"})
            continue
        try:
            st = os.lstat(real)
            parent_st = os.lstat(os.path.dirname(real))
        except OSError:
            continue
        if st.st_uid != my_uid:
            held.append({"path": session, "reason": "not-owned-by-uid"})
            continue
        if st.st_dev != parent_st.st_dev:
            held.append({"path": session, "reason": "mountpoint-or-xdev"})
            continue
        if any(p == real or p.startswith(real + os.sep) for p in live):
            held.append({"path": session, "reason": "live-process"})
            continue
        if any(p == real or p.startswith(real + os.sep) for p in service_refs):
            held.append({"path": session, "reason": "service-referenced"})
            continue
        if store.active_owners_for_path(real):
            held.append({"path": session, "reason": "active-lease"})
            continue

        hold, size, notes = _inspect_session(real, st.st_dev, cutoff)
        if hold == "recent-activity":
            continue
        if hold:
            held.append({"path": session, "reason": hold})
            continue

        kept: str | None = None
        if not dry_run:
            # Re-check liveness right before the irreversible step.
            if any(p == real or p.startswith(real + os.sep) for p in discover_live_proc_paths()):
                held.append({"path": session, "reason": "live-process"})
                continue
            try:
                kept = _keep_notes(real, notes)
                safe_rmdir_beneath(os.path.dirname(real), os.path.basename(real), st.st_dev, st.st_ino)
            except (OSError, FsOpError, tarfile.TarError) as exc:
                held.append({"path": session, "reason": f"reap-failed:{exc}"})
                continue
            store.record_receipt(
                tenant="default",
                action="REAP_EPHEMERAL_SESSION",
                level="L1",
                path=real,
                dest_kind="notes-tarball" if kept else "dropped-scratch",
                dest_ref=kept,
                proofs=[
                    {"check": "declared-ephemeral-root"},
                    {"check": "idle-gt-hours", "hours": min_idle_hours},
                    {"check": "git-clean-and-pushed"},
                    {"check": "zero-live-lease-service-sensitive"},
                    {"check": "notes-kept", "count": len(notes)},
                ],
            )
        reclaimed += size
        pruned.append({"path": session, "bytes": size, "notes": len(notes), "kept": kept})

    return {
        "dry_run": dry_run,
        "pruned_count": len(pruned),
        "reclaimed_bytes": reclaimed,
        "pruned": pruned[:50],
        "held": held[:50],
        "held_count": len(held),
    }
