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
- no sensitive ignored file (.env*, .db, .sqlite, keys) sits inside (INV-02). A public
  certificate and a browser profile's lists of rules and warnings are not sensitive.

Every file that would be gone for good is kept in a per-session tar.gz beside the reaped
dirs, so the reap never crosses a seat's wall: all but dependencies, builds, caches and what
a remote holds. When large ones (1 MiB and more) are over half the session, it stays.

Under the policy's `rescue_sessions`, a session held only for unsaved git work goes too once it has been idle for
`RESCUE_IDLE_H`: that work is packed beside the reaped dirs, and the pack is restored once before anything is removed.
"""
from __future__ import annotations

import contextlib
import glob
import os
import shutil
import stat
import subprocess
import sys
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
RESCUE_IDLE_H = 72.0
RESCUE_BUDGET_S = 300.0  # A run starts no new pack after this long.
LIVE_REFRESH_S = 1.0  # Throttle macOS lsof refreshes inside the deletion loop.
RESCUABLE = ("dirty-tracked-changes", "untracked-files", "stash-entries", "unpushed-commits", "commits-without-remote")
# Dirs whose mtimes reflect installs/builds, not a person's or agent's work. The last two rows: a test browser's caches.
BULK_DIRS = frozenset(
    {"node_modules", ".git", ".next", "dist", "target", ".turbo", ".pnpm-store", ".venv", "build", ".cache", "__pycache__",
     "GPUPersistentCache", "GPUCache", "GrShaderCache", "GraphiteDawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
     "ShaderCache", "Code Cache", "Cache_Data"}
)


# Strictly regenerable dep/build/browser cache dirs safe to hibernate inside idle HELD sessions (never .git).
HIBERNATABLE_SESSION_BULK_DIRS = frozenset(
    {"node_modules", ".next", ".turbo", ".pnpm-store", ".venv", ".cache", "__pycache__",
     "GPUPersistentCache", "GPUCache", "GrShaderCache", "GraphiteDawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
     "ShaderCache", "Code Cache", "Cache_Data"}
)
MIN_HELD_BULK_BYTES = 1024 * 1024  # 1 MiB minimum before hibernating a held session's bulk cache dir.
DEFAULT_EPHEMERAL_BUDGET_S = 45.0


def _is_bare_git_repo(path: str) -> bool:
    """True for a standalone bare git repository dir (not a `.git` subdir inside a worktree)."""
    if os.path.basename(path) == ".git":
        return False
    return (
        os.path.isfile(os.path.join(path, "HEAD"))
        and os.path.isdir(os.path.join(path, "objects"))
        and os.path.isdir(os.path.join(path, "refs"))
    )


def _bare_repo_has_external_remote(repo: str, session_real: str) -> bool:
    """True iff `repo` has at least one configured remote outside `session_real`."""
    remotes = [r.strip() for r in _git(repo, "remote").splitlines() if r.strip()]
    if not remotes or remotes == ["\0error"]:
        return False
    sess_prefix = session_real.rstrip(os.sep) + os.sep
    for remote in remotes:
        url = _git(repo, "remote", "get-url", remote)
        if not url or url == "\0error":
            continue
        if "://" in url and not url.startswith("file://"):
            return True
        if ":" in url and not url.startswith("/") and not url.startswith("."):
            return True  # SCP-style SSH remote (e.g. git@host:org/repo.git)
        local = url[len("file://"):] if url.startswith("file://") else url
        resolved = os.path.realpath(local if os.path.isabs(local) else os.path.join(repo, local))
        if resolved != session_real and not resolved.startswith(sess_prefix):
            return True
    return False


# What Chromium writes into every new profile. Nothing a person typed, and no sign-in.
BROWSER_LISTS = frozenset({"first_party_sets.db", "heavy_ad_intervention_opt_out.db", "declarative_performance_observer.db"})


def _git(repo: str, *args: str) -> str:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    env.update(GIT_ASKPASS="true", GIT_SSH_COMMAND="ssh -o BatchMode=yes -o ConnectTimeout=10")  # Never a window.
    try:
        out = subprocess.run(
            ["git", "-C", repo, *args], capture_output=True, text=True, errors="surrogateescape", env=env, timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "\0error"
    if out.returncode != 0:
        return "\0error"
    return out.stdout.strip()


def _repo_hold_reason(repo: str, *, is_bare: bool = False) -> str | None:
    """None only when everything recoverable in `repo` already lives on a remote (INV-15).

    Holds on: tracked changes, untracked non-ignored files, any stash, and commits reachable from HEAD (even
    detached), any branch or any tag but from no remote-tracking ref.
    """
    if _git(repo, "rev-parse", "--git-dir") == "\0error":
        return None  # broken or foreign .git: nothing recoverable through git
    if not is_bare:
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
        # A stand-in made by a test: commits, and never a file in any of them.
        return "commits-without-remote" if _git(repo, "log", "--all", "--reflog", *(["HEAD"] if has_head else []), "-1",
                                                "--format=%h", "--", ".") else None
    # HEAD covers a detached checkout; --tags covers a local tag on a commit no remote has.
    revs = ["HEAD"] if has_head else []
    unpushed = _git(repo, "log", *revs, "--branches", "--tags", "--not", "--remotes", "--oneline", "-1")
    if unpushed and unpushed != "\0error":
        # The branch of a release is often gone while its tag stays: no remote branch leads there, but the tag does.
        unpushed = _git(repo, "log", *revs, "--branches", "--tags", "--not", "--remotes", *_tags_on_a_remote(repo),
                        "--oneline", "-1")
    if unpushed == "\0error":
        return "git-log-failed"
    if unpushed:
        return "unpushed-commits"
    return None


def _tags_on_a_remote(repo: str) -> list[str]:
    """The tags a remote has at the same commit, asked of the remotes themselves. One that does not answer has none."""
    there: set[str] = set()
    for remote in _git(repo, "remote").splitlines():
        there.update(_git(repo, "ls-remote", "--tags", remote).replace("\t", " ").splitlines())
    here = _git(repo, "for-each-ref", "--format=%(objectname) %(refname)", "refs/tags").splitlines()
    return [row.split(" ", 1)[1] for row in here if " " in row and row in there]


def _is_secret(path: str, st: os.stat_result) -> bool:
    name = os.path.basename(path)
    if not _is_sensitive_ignored(name) or name in BROWSER_LISTS or st.st_size <= 2:  # Two bytes hold no secret.
        return False
    if not name.lower().endswith(".pem") or not stat.S_ISREG(st.st_mode) or st.st_size > 4 * NOTE_MAX_BYTES:
        return True
    try:
        with open(path, "rb") as fh:
            text = fh.read()
    except OSError:
        return True
    return b"-----BEGIN CERTIFICATE-----" not in text or b"PRIVATE" in text


def _on_a_remote(repo: str) -> set[str]:
    """The files of a clean, pushed repo that a new clone brings back: not the ignored ones, nor those git was told to
    overlook."""
    listed = _git(repo, "ls-files", "-v", "-z")
    return {os.path.join(repo, row[2:]) for row in listed.split("\0") if row.startswith("H ")}


def _inspect_session(path: str, root_dev: int, cutoff: float) -> tuple[str | None, int, list[str]]:
    """Walk one session: (hold_reason or None, apparent bytes, files to keep)."""
    total = 0
    found: dict[str, int] = {}
    repos: list[str] = []
    bare_repos: list[str] = []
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
        elif not in_bulk and cur != path and _is_bare_git_repo(cur) and _bare_repo_has_external_remote(cur, path):
            bare_repos.append(cur)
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
            if not in_bulk and _is_secret(fp, fst):
                return (f"sensitive-file:{fn}", 0, [])
            total += fst.st_size
            if in_bulk:
                continue
            if fst.st_mtime > cutoff:
                return ("recent-activity", 0, [])
            found[fp] = fst.st_size
    if failed:
        return ("unreadable-dir-fail-closed", 0, [])
    for repo in repos:
        why = _repo_hold_reason(repo)
        if why:
            return (f"{why}:{os.path.relpath(repo, path)}", 0, [])
    for bare in bare_repos:
        why = _repo_hold_reason(bare, is_bare=True)
        if why:
            return (f"{why}:{os.path.relpath(bare, path)}", 0, [])
    for repo in repos:
        for fp in _on_a_remote(repo):
            found.pop(fp, None)
    if bare_repos:
        bare_prefixes = tuple(b.rstrip(os.sep) + os.sep for b in bare_repos)
        for fp in [k for k in found if k.startswith(bare_prefixes)]:
            found.pop(fp, None)
    large = sum(size for size in found.values() if size >= NOTE_MAX_BYTES)
    if large * 2 > total:
        return (f"large-files-nowhere-else:{large // NOTE_MAX_BYTES} MiB", 0, [])
    return (None, total, list(found))


def _hibernate_held_session_bulk(
    session_real: str,
    root_dev: int,
    my_uid: int,
    policy: Policy,
    store: LeaseStore,
    service_refs: set[str],
    live: set[str],
    live_refreshed_at: float,
    dry_run: bool,
    min_bulk_bytes: int = MIN_HELD_BULK_BYTES,
    deadline: float | None = None,
) -> tuple[int, list[dict[str, Any]], set[str], float]:
    """Safely hibernate regenerable `HIBERNATABLE_SESSION_BULK_DIRS` inside an idle HELD session.

    Preserves every non-bulk file, `.git` directory, `.env`/secret, and dirty checkout intact.
    """
    reclaimed = 0
    hibernated: list[dict[str, Any]] = []
    for cur, dirs, _files in os.walk(session_real, topdown=True, followlinks=False):
        if deadline is not None and time.monotonic() > deadline:
            break
        keep_dirs: list[str] = []
        for d in dirs:
            if d == ".git":
                continue
            dp = os.path.join(cur, d)
            if d not in HIBERNATABLE_SESSION_BULK_DIRS:
                keep_dirs.append(d)
                continue
            if deadline is not None and time.monotonic() > deadline:
                break
            try:
                dst = os.lstat(dp)
            except OSError:
                continue
            if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
                continue
            if dst.st_uid != my_uid or dst.st_dev != root_dev or os.path.ismount(dp):
                continue
            if policy.classify(dp)[0] == "L0":
                continue
            if any(p == dp or p.startswith(dp + os.sep) or dp.startswith(p + os.sep) for p in service_refs):
                continue
            # Fail-closed walk of the bulk dir: zero .git, zero nested mounts, zero sensitive files.
            safe = True
            sz = 0
            walk_err = False

            def _on_bulk_err(_err: OSError) -> None:
                nonlocal walk_err
                walk_err = True

            for bcur, bdirs, bfiles in os.walk(dp, topdown=True, followlinks=False, onerror=_on_bulk_err):
                if walk_err or (deadline is not None and time.monotonic() > deadline):
                    safe = False
                    break
                if ".git" in bdirs or ".git" in bfiles:
                    safe = False
                    break
                for bd in bdirs:
                    bdp = os.path.join(bcur, bd)
                    try:
                        bst = os.lstat(bdp)
                    except OSError:
                        safe = False
                        break
                    if not stat.S_ISLNK(bst.st_mode) and (bst.st_dev != root_dev or os.path.ismount(bdp)):
                        safe = False
                        break
                if not safe:
                    break
                for bf in bfiles:
                    bfp = os.path.join(bcur, bf)
                    try:
                        fst = os.lstat(bfp)
                    except OSError:
                        safe = False
                        break
                    if _is_secret(bfp, fst):
                        safe = False
                        break
                    sz += int(getattr(fst, "st_blocks", 0)) * 512 or fst.st_size
                if not safe:
                    break
            if not safe or walk_err or sz < min_bulk_bytes:
                continue
            if not dry_run:
                if sys.platform != "darwin" or (time.monotonic() - live_refreshed_at) >= LIVE_REFRESH_S:
                    live = discover_live_proc_paths()
                    live_refreshed_at = time.monotonic()
                if any(p == dp or p.startswith(dp + os.sep) for p in live):
                    continue
                try:
                    safe_rmdir_beneath(cur, d, root_dev, dst.st_ino)
                except (OSError, FsOpError):
                    continue
                if store is not None and hasattr(store, "record_receipt"):
                    store.record_receipt(
                        tenant="default",
                        action="HIBERNATE_EPHEMERAL_BULK",
                        level="L1",
                        path=dp,
                        dest_kind="hibernated-session-bulk",
                        dest_ref=session_real,
                        proofs=[
                            {"check": "idle-held-ephemeral-session"},
                            {"check": "allowlisted-bulk-dir", "name": d},
                            {"check": "zero-git-secret-mount-live", "bytes": sz},
                        ],
                    )
            reclaimed += sz
            hibernated.append({"path": dp, "bytes": sz, "kind": d})
        dirs[:] = keep_dirs
    return reclaimed, hibernated, live, live_refreshed_at


def _keep_notes(session: str, notes: list[str]) -> str | None:
    if not notes:
        return None
    keep_dir = os.path.join(os.path.dirname(session), NOTES_DIRNAME)
    os.makedirs(keep_dir, mode=0o700, exist_ok=True)
    first = dest = os.path.join(keep_dir, f"{os.path.basename(session)}.tar.gz")
    again = 1
    while os.path.lexists(dest):  # The same session was here before, and came back.
        again += 1
        dest = f"{first[:-len('.tar.gz')]}.{again}.tar.gz"
    tmp = dest + ".partial"
    try:
        with tarfile.open(tmp, "w:gz") as tar:
            for fp in notes:
                tar.add(fp, arcname=os.path.relpath(fp, os.path.dirname(session)), recursive=False)
        os.replace(tmp, dest)
    except BaseException:  # A full disk: what is left of the archive goes, the session stays.
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return dest


def _copies_elsewhere(repo: str, session: str) -> bool:
    """Whether a working copy outside the session keeps its history in this repo, or one that does cannot be ruled out."""
    listed = _git(repo, "worktree", "list", "--porcelain")
    copies = [os.path.realpath(row[9:]) for row in listed.splitlines() if row.startswith("worktree ")]
    return not copies or any(os.path.isdir(c) and not (c + os.sep).startswith(session + os.sep) for c in copies)


def _rescue(session: str, st: os.stat_result, policy: Policy, live: dict[str, Any], dry_run: bool) -> dict[str, Any]:
    """Pack what exists only in this session's repos beside the reaped dirs, and restore the pack once to prove it."""
    from disk_os import scratch  # It imports this module.

    found = scratch.inspect_entry(session, st.st_dev, time.time() - RESCUE_IDLE_H * 3600.0)
    if found["hold"]:
        return {"ok": False, "reason": found["hold"]}
    proofs = []
    for repo in found["repos"]:
        linked = os.path.isfile(os.path.join(repo, ".git"))
        if linked and _git(repo, "rev-list", "--count", "HEAD", "--not", "--branches", "--tags", "--remotes") != "0":
            return {"ok": False, "reason": "commits-on-no-branch"}
        if not linked and _copies_elsewhere(repo, session):
            return {"ok": False, "reason": "working-copies-elsewhere"}
        proof = scratch.repo_proof(repo, policy, live)
        if linked:  # Its history is in a repo elsewhere, under a name, and stays there. Only its files need the pack.
            proof["live_local"] = sorted({*proof["live_local"], *proof["refs"].values(), proof["head"]})
        proofs.append(proof)
    cap = found["bytes"] // 2  # A pack nearly as large as the session frees nothing.
    if dry_run:
        loose = 0
        for f in found["loose"]:
            try:
                loose += os.lstat(f).st_size
            except OSError:
                continue
        fits = scratch.estimate_pack_bytes(proofs, loose) <= cap
        return {"ok": fits, "reason": "rescue-over-cap", "bytes": found["bytes"], "pack": None}
    keep = os.path.join(os.path.dirname(session), NOTES_DIRNAME)
    os.makedirs(keep, mode=0o700, exist_ok=True)
    dest = scratch.unique_dir(keep, f"{os.path.basename(session)}.rescue")
    return {**scratch.rescue_and_verify(session, proofs, found["loose"], dest, cap), "bytes": found["bytes"]}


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
    budget_s: float | None = DEFAULT_EPHEMERAL_BUDGET_S,
) -> dict[str, Any]:
    """Reap idle agent-session scratch dirs under declared `ephemeral_roots`."""
    sessions = discover_sessions(policy)
    if not sessions:
        return {
            "dry_run": dry_run,
            "pruned_count": 0,
            "reclaimed_bytes": 0,
            "pruned": [],
            "held": [],
            "held_count": 0,
            "hibernated_bulk_count": 0,
            "hibernated_bulk_bytes": 0,
            "hibernated_bulk": [],
            "truncated": False,
        }
    cutoff = time.time() - min_idle_hours * 3600.0
    deadline = (time.monotonic() + budget_s) if (budget_s is not None and budget_s > 0) else None
    my_uid = os.getuid()
    service_refs = discover_service_referenced_paths()
    live = discover_live_proc_paths()
    live_refreshed_at = time.monotonic()
    leased: set[str] | None = store.active_paths() if store is not None and hasattr(store, "active_paths") else None
    pruned: list[dict[str, Any]] = []
    held: list[dict[str, str]] = []
    hibernated_bulk: list[dict[str, Any]] = []
    hibernated_bulk_bytes = 0
    reclaimed = 0
    truncated = False
    containers = {os.path.realpath(c) for pattern in policy.rescue_sessions for c in glob.glob(os.path.expanduser(pattern))}
    remotes: dict[str, Any] = {}
    stop = time.monotonic() + RESCUE_BUDGET_S

    for session in sessions:
        if deadline is not None and time.monotonic() > deadline:
            truncated = True
            break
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
        if (leased is None or any(real == lp or real.startswith(lp + os.sep) or lp.startswith(real + os.sep) for lp in leased)) and store.active_owners_for_path(real):
            held.append({"path": session, "reason": "active-lease"})
            continue

        hold, size, notes = _inspect_session(real, st.st_dev, cutoff)
        if hold == "recent-activity":
            continue
        kept: str | None = None
        rescued = bool(hold and hold.split(":", 1)[0] in RESCUABLE and os.path.dirname(real) in containers
                       and time.monotonic() < stop)
        if rescued:
            pack = _rescue(real, st, policy, remotes, dry_run)
            if not pack["ok"]:
                if pack["reason"] != "recent-activity":
                    hold = f"{hold} ({pack['reason']})"
                rescued = False
            else:
                hold, size, notes, kept = None, pack["bytes"], [], pack["pack"]
        if hold:
            # Session stays held, but still hibernate regenerable bulk cache dirs inside it when safe.
            if not hold.startswith(("unreadable-", "nested-mount")):
                hb_bytes, hb_items, live, live_refreshed_at = _hibernate_held_session_bulk(
                    real,
                    st.st_dev,
                    my_uid,
                    policy,
                    store,
                    service_refs,
                    live,
                    live_refreshed_at,
                    dry_run=dry_run,
                    deadline=deadline,
                )
                if hb_items:
                    hibernated_bulk_bytes += hb_bytes
                    reclaimed += hb_bytes
                    hibernated_bulk.extend(hb_items)
            held.append({"path": session, "reason": hold})
            continue

        if not dry_run:
            # Re-check liveness right before the irreversible step (throttled on macOS to avoid per-dir lsof storms).
            if sys.platform != "darwin" or (time.monotonic() - live_refreshed_at) >= LIVE_REFRESH_S:
                live = discover_live_proc_paths()
                live_refreshed_at = time.monotonic()
            if any(p == real or p.startswith(real + os.sep) for p in live):
                held.append({"path": session, "reason": "live-process"})
                if rescued and kept:
                    shutil.rmtree(kept, ignore_errors=True)
                continue
            try:
                kept = kept or _keep_notes(real, notes)
                safe_rmdir_beneath(os.path.dirname(real), os.path.basename(real), st.st_dev, st.st_ino)
            except (OSError, FsOpError, tarfile.TarError) as exc:
                held.append({"path": session, "reason": f"reap-failed:{exc}"})
                continue
            store.record_receipt(
                tenant="default",
                action="REAP_EPHEMERAL_SESSION",
                level="L1",
                path=real,
                dest_kind="rescue-pack" if rescued else "notes-tarball" if kept else "dropped-scratch",
                dest_ref=kept,
                proofs=[
                    {"check": "declared-ephemeral-root"},
                    {"check": "idle-gt-hours", "hours": min_idle_hours},
                    {"check": "rescue-restored-once" if rescued else "git-clean-and-pushed"},
                    {"check": "zero-live-lease-service-sensitive"},
                    {"check": "notes-kept", "count": len(notes)},
                ],
            )
        reclaimed += size
        pruned.append({"path": session, "bytes": size, "notes": len(notes), "kept": kept, "rescued": rescued})

    return {
        "dry_run": dry_run,
        "pruned_count": len(pruned),
        "reclaimed_bytes": reclaimed,
        "pruned": pruned[:50],
        "held": held[:50],
        "held_count": len(held),
        "hibernated_bulk_count": len(hibernated_bulk),
        "hibernated_bulk_bytes": hibernated_bulk_bytes,
        "hibernated_bulk": hibernated_bulk[:50],
        "truncated": truncated,
    }
