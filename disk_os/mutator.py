"""Fail-closed two-phase atomic quarantine, instant undo, purge, and L1.5 hibernation."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import time
from typing import Any

from disk_os import move_guard
from disk_os.fs_ops import FsOpError, safe_rename, safe_rmdir_beneath, safe_rmdir_tree, statx_info
from disk_os.leases import LeaseError, LeaseStore
from disk_os.policy import Policy
from disk_os.scanner import _is_sensitive_ignored, discover_live_proc_paths, discover_service_referenced_paths

QUARANTINE_HOLD_S = 24 * 3600
SCRATCH_QUARANTINE_HOLD_S = 72 * 3600
PRIMARY_PROTECTED_NAMES = frozenset({"main", "live", "lander", "read-trunk", "ci-runner"})


class SafetyRefusal(RuntimeError):
    def __init__(self, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def _git_strict(repo: str, args: list[str], binary: bool = False, timeout: float = 15.0) -> bytes | str:
    """Fail-closed git helper: raises SafetyRefusal on any non-zero exit or timeout."""
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", "-C", repo, "--no-optional-locks", *args],
            capture_output=True,
            text=not binary,
            timeout=timeout,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SafetyRefusal(f"git preflight failed ({args[0]}): {exc}", 4) from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace") if binary else str(proc.stderr)
        raise SafetyRefusal(f"git preflight error ({args[0]}): {err.strip()}", 4)
    return proc.stdout


def _exhaustive_secret_and_l0_scan(root: str, policy: Policy) -> tuple[int, str | None]:
    """Full-depth descriptor walk (fail-closed on unreadable dirs, P2-10) detecting secrets/DBs and L0 paths."""
    secrets = 0
    l0_hit: str | None = None

    def _on_walk_err(err: OSError) -> None:
        raise SafetyRefusal(f"fail-closed: unreadable directory during safety scan: {err}", 4)

    for cur, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=_on_walk_err):
        if cur != root and (".git" in dirs or ".git" in files):
            dirs[:] = [d for d in dirs if d != ".git"]
        else:
            dirs[:] = [d for d in dirs if d != ".git"]
        for d in dirs:
            dp = os.path.join(cur, d)
            if policy.classify(dp)[0] == "L0":
                l0_hit = dp
                return (secrets, l0_hit)
        for fn in files:
            fp = os.path.join(cur, fn)
            if policy.classify(fp)[0] == "L0":
                l0_hit = fp
                return (secrets, l0_hit)
            if _is_sensitive_ignored(fn):
                secrets += 1
    return (secrets, l0_hit)


def _mutation_preflight(
    real_path: str,
    policy: Policy,
    require_linked_worktree: bool = True,
) -> dict[str, Any]:
    """Exhaustive fail-closed preflight for quarantine and pre-purge revalidation (INV-01/02)."""
    lvl, reason = policy.classify(real_path)
    if lvl == "L0" or os.path.basename(real_path) in PRIMARY_PROTECTED_NAMES:
        raise SafetyRefusal(f"L0 sacred/primary refusal: {real_path} ({reason})", 2)
    if lvl != "L2":
        raise SafetyRefusal(f"{lvl} refusal: mutation requires eligible L2 worktree root ({reason})", 2)
    if not os.path.isdir(real_path):
        raise SafetyRefusal(f"target missing or not a directory: {real_path}", 2)

    dot_git = os.path.join(real_path, ".git")
    if not os.path.exists(dot_git):
        raise SafetyRefusal(f"L4 refusal: {real_path} is not a git checkout", 4)
    if require_linked_worktree and os.path.isdir(dot_git):
        # Standalone clone holds its own refs/branches/stashes inside .git; refuse unless explicitly archived.
        raise SafetyRefusal(
            f"L4 refusal: {real_path} is a standalone clone (.git dir), not a linked worktree", 4
        )

    head_oid = str(_git_strict(real_path, ["rev-parse", "HEAD"])).strip()
    branch = str(_git_strict(real_path, ["rev-parse", "--abbrev-ref", "HEAD"])).strip() or "DETACHED"

    # Fail-closed status check using NUL-delimited output.
    st_raw = _git_strict(real_path, ["status", "--porcelain=v1", "-z", "--ignored=no"], binary=True)
    assert isinstance(st_raw, bytes)
    dirty_entries = [item for item in st_raw.split(b"\x00") if item]
    if dirty_entries:
        raise SafetyRefusal(f"L4 refusal: {len(dirty_entries)} dirty/untracked item(s) in {real_path}", 4)

    secrets, l0_hit = _exhaustive_secret_and_l0_scan(real_path, policy)
    if l0_hit:
        raise SafetyRefusal(f"L0 descendant refusal: {l0_hit}", 2)
    if secrets > 0:
        raise SafetyRefusal(
            f"L4 refusal (INV-02): {secrets} ignored secret/DB file(s) in {real_path}", 4
        )

    # P2-1: Refuse quarantine if git reports ANY ignored file outside allowlisted regenerable build dirs!
    ign_raw = _git_strict(real_path, ["status", "--porcelain=v1", "--ignored=matching", "-z"], binary=True)
    assert isinstance(ign_raw, bytes)
    hib_allow = set(policy.hibernation_dirs)
    for item in ign_raw.split(b"\x00"):
        if not item.startswith(b"!! "):
            continue
        rel_ign = item[3:].decode("utf-8", errors="surrogateescape").strip("/")
        top = rel_ign.split("/", 1)[0]
        if top not in hib_allow and os.path.basename(rel_ign) not in hib_allow:
            raise SafetyRefusal(
                f"L4 refusal (P2-1): non-allowlist ignored path {rel_ign!r} in {real_path}", 4
            )

    unp_str = str(_git_strict(real_path, ["rev-list", "--count", "HEAD", "--not", "--remotes"])).strip()
    unpushed = int(unp_str)
    return {"head_oid": head_oid, "branch": branch, "unpushed": unpushed}


def _scratch_preflight(real_path: str, policy: Policy) -> dict[str, Any]:
    """INV-24 preflight for a proof-carrying scratch entry (no L2 requirement, never L0, never outside a root)."""
    lvl, reason = policy.classify(real_path)
    if lvl == "L0":
        raise SafetyRefusal(f"L0 sacred refusal: {real_path} ({reason})", 2)
    parent = os.path.dirname(real_path)
    if not any(parent == root for root in policy.scratch_roots):
        raise SafetyRefusal(f"scratch refusal: {real_path} is not a top-level child of a declared scratch root", 2)
    if not os.path.isdir(real_path) or os.path.islink(real_path):
        raise SafetyRefusal(f"target missing or not a real directory: {real_path}", 2)
    secrets, l0_hit = _exhaustive_secret_and_l0_scan(real_path, policy)
    if l0_hit:
        raise SafetyRefusal(f"L0 descendant refusal: {l0_hit}", 2)
    if secrets > 0:
        raise SafetyRefusal(f"L4 refusal (INV-02): {secrets} ignored secret/DB file(s) in {real_path}", 4)
    return {"head_oid": None, "branch": "SCRATCH", "unpushed": 0}


def _quarantine_dir_for(target_path: str, quarantine_root: str | None = None) -> str:
    parent = os.path.dirname(os.path.realpath(target_path))
    return quarantine_root or os.path.join(parent, ".siso-quarantine")


def quarantine_worktree(
    wt_path: str,
    policy: Policy,
    store: LeaseStore,
    tenant: str = "default",
    quarantine_root: str | None = None,
    hold_seconds: int = QUARANTINE_HOLD_S,
    allow_unpushed_with_receipt: str | None = None,
    require_linked_worktree: bool = True,
    simulate_crash_after_move: bool = False,
    _allow_short_hold_for_test: bool = False,
    *,
    require_l2: bool = True,
    scratch_proof: str | None = None,
    extra_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Two-phase atomic quarantine pinned by openat2 + fstat + renameat2(RENAME_NOREPLACE).

    `require_l2=False` is only for INV-24 scratch entries: it needs a SCRATCH_PROOF receipt bound to this exact
    (tenant, path) and swaps the worktree preflight for the scratch preflight (L0, root, secrets).
    """
    if hold_seconds < QUARANTINE_HOLD_S and not _allow_short_hold_for_test:
        raise SafetyRefusal(
            f"minimum quarantine hold is {QUARANTINE_HOLD_S}s (24h); got {hold_seconds}s", 2
        )
    if os.path.islink(os.path.abspath(wt_path)):
        raise SafetyRefusal("symlink quarantine refused", 2)
    real_path = os.path.realpath(wt_path)

    # Check active leases and live /proc before preflight.
    owners = store.active_owners_for_path(real_path)
    if owners:
        raise LeaseError(f"active lease owners ({len(owners)}) hold {real_path}", 3)
    live_paths = discover_live_proc_paths()
    if any(lp == real_path or lp.startswith(real_path + os.sep) for lp in live_paths):
        raise LeaseError(f"live process holds open fd/cwd in {real_path}", 3)
    service_refs = discover_service_referenced_paths()
    if any(sp == real_path or sp.startswith(real_path + os.sep) for sp in service_refs):
        raise LeaseError(f"installed systemd/LaunchAgent service references {real_path}", 3)
    move_guard.require(real_path)  # a decision pin or a worktree's git store in here: never move it

    proof_rcpt: dict[str, Any] | None = None
    if require_l2:
        if scratch_proof is not None:
            raise SafetyRefusal("scratch_proof is only valid with require_l2=False", 2)
        pre = _mutation_preflight(real_path, policy, require_linked_worktree=require_linked_worktree)
    else:
        proof_rcpt = store.verify_scratch_proof(scratch_proof, tenant, real_path) if scratch_proof else None
        if proof_rcpt is None:
            raise SafetyRefusal(f"L4 refusal: require_l2=False needs a SCRATCH_PROOF receipt bound to ({tenant}, {real_path})", 4)
        pre = _scratch_preflight(real_path, policy)
    if pre["unpushed"] > 0:
        if not allow_unpushed_with_receipt or not store.verify_archive_receipt(
            allow_unpushed_with_receipt, tenant, pre["head_oid"], real_path
        ):
            raise SafetyRefusal(
                f"L4 refusal: {pre['unpushed']} unpushed commit(s) with no verified receipt bound to ({tenant}, {pre['head_oid']})",
                4,
            )

    stx = statx_info(real_path)
    q_base = _quarantine_dir_for(real_path, quarantine_root)
    os.makedirs(q_base, exist_ok=True)
    if os.path.islink(q_base) or os.lstat(q_base).st_dev != stx.dev:
        raise SafetyRefusal("quarantine directory must be on the same subvolume/device (EXDEV)", 2)

    now = int(time.time())
    purge_after = now + hold_seconds
    src_parent = os.path.dirname(real_path)
    src_name = os.path.basename(real_path)

    op_id, _gen = store.begin_intent(
        action="QUARANTINE",
        tenant=tenant,
        src_path=real_path,
        dst_path=None,
        dev=stx.dev,
        ino=stx.ino,
        btime_ns=stx.btime_ns,
        payload={
            "head_oid": pre["head_oid"],
            "branch": pre["branch"],
            "hold_seconds": hold_seconds,
            "purge_after": purge_after,
            "archive_receipt": allow_unpushed_with_receipt,
            "require_linked_worktree": require_linked_worktree,
            "scratch_proof": scratch_proof,
            **(extra_payload or {}),
        },
        workspace_state="QUARANTINING",
    )

    slot_dir = os.path.join(q_base, op_id)
    os.makedirs(slot_dir, exist_ok=False)
    dst_payload = os.path.join(slot_dir, "payload")
    store.set_intent_dst(op_id, dst_payload)

    try:
        safe_rename(src_parent, src_name, slot_dir, "payload", stx.dev, stx.ino)
    except FsOpError as exc:
        if exc.exit_code == 4:
            # Post-move verification failed: NEVER mark ROLLED_BACK; hold for reconciliation!
            store.update_intent(op_id, "PENDING", "HOLD_AMBIGUOUS", "HOLD_AMBIGUOUS")
            raise SafetyRefusal(f"uncertain post-move state held for recovery: {exc}", 4) from exc
        store.update_intent(op_id, "PENDING", "ROLLED_BACK", "ACTIVE")
        try:
            os.rmdir(slot_dir)
        except OSError:
            pass
        raise SafetyRefusal(f"atomic quarantine rename failed: {exc}", exc.exit_code) from exc

    if simulate_crash_after_move:
        raise RuntimeError(f"SIMULATED_CRASH_AFTER_MOVE:{op_id}")

    meta = {
        "op_id": op_id,
        "tenant": tenant,
        "src_path": real_path,
        "dst_payload": dst_payload,
        "dev": stx.dev,
        "ino": stx.ino,
        "head_oid": pre["head_oid"],
        "branch": pre["branch"],
        "quarantined_at": now,
        "purge_after": purge_after,
        "archive_receipt": allow_unpushed_with_receipt,
        "scratch_proof": scratch_proof,
    }
    meta_path = os.path.join(slot_dir, "quarantine.json")
    with open(meta_path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())

    store.update_intent(op_id, "PENDING", "QUARANTINED", "QUARANTINED")
    proofs: list[dict[str, Any]] = [
        {"check": "exhaustive-preflight", "dirty": 0, "ignored_secrets": 0},
        {"check": "unpushed", "count": pre["unpushed"], "archive_receipt": allow_unpushed_with_receipt},
        {"check": "renameat2-noreplace", "dev": stx.dev, "ino": stx.ino},
    ]
    if proof_rcpt is not None:
        proofs.append({"check": "scratch-proof", "receipt_id": scratch_proof, "hold_seconds": hold_seconds})
    rcpt = store.record_receipt(
        tenant=tenant,
        action="QUARANTINE",
        level="L2" if require_l2 else "L4-scratch",
        path=real_path,
        head_oid=pre["head_oid"],
        dest_kind="quarantine",
        dest_ref=dst_payload,
        restore_cmd=f"siso-disk undo {op_id}",
        proofs=proofs,
        intent_id=op_id,
    )
    return {"op_id": op_id, "receipt_id": rcpt["receipt_id"], "quarantine_path": dst_payload, "purge_after": purge_after}


WORKTREE_LOCK_REASON = "siso-disk-quarantine"


def lock_linked_worktree(wt_path: str) -> dict[str, Any] | None:
    """Lock a linked worktree's admin dir so `git worktree prune --expire=now` after ANOTHER lane's purge never
    drops this lane's metadata while it sits in quarantine (undo must keep working). Returns payload keys or None."""
    dot_git = os.path.join(wt_path, ".git")
    if not os.path.isfile(dot_git):
        return None
    try:
        with open(dot_git, "r", encoding="utf-8", errors="ignore") as fh:
            line = fh.readline().strip()
    except OSError:
        return None
    if not line.startswith("gitdir:"):
        return None
    admin = line.split(":", 1)[1].strip()
    if not os.path.isabs(admin):
        admin = os.path.normpath(os.path.join(wt_path, admin))
    common_f = os.path.join(admin, "commondir")
    if not os.path.isfile(common_f):
        return None
    with open(common_f, "r", encoding="utf-8", errors="ignore") as fh:
        common = os.path.normpath(os.path.join(admin, fh.readline().strip()))
    lock_f = os.path.join(admin, "locked")
    if os.path.exists(lock_f):
        return {"worktree_admin_dir": admin, "worktree_common_dir": common, "worktree_locked_by_us": False}
    with open(lock_f, "w", encoding="utf-8") as fh:
        fh.write(WORKTREE_LOCK_REASON + "\n")
    return {"worktree_admin_dir": admin, "worktree_common_dir": common, "worktree_locked_by_us": True}


def release_worktree_lock(payload: dict[str, Any]) -> None:
    """Remove only a lock this tool wrote (content check), never a person's own `git worktree lock`."""
    admin = payload.get("worktree_admin_dir")
    if not admin or not payload.get("worktree_locked_by_us"):
        return
    lock_f = os.path.join(str(admin), "locked")
    try:
        with open(lock_f, "r", encoding="utf-8", errors="ignore") as fh:
            if fh.read().strip() != WORKTREE_LOCK_REASON:
                return
        os.unlink(lock_f)
    except OSError:
        pass


def undo_quarantine(op_id: str, store: LeaseStore) -> dict[str, Any]:
    """Atomically claim UNDOING from QUARANTINED (blocks concurrent purge!) and restore in <10ms."""
    intent = store.claim_intent_transition(op_id, "QUARANTINED", "UNDOING", "UNDOING")
    src_path = intent["src_path"]
    dst_payload = intent["dst_path"]
    if not dst_payload or not os.path.isdir(dst_payload):
        store.update_intent(op_id, "UNDOING", "HOLD_AMBIGUOUS", "HOLD_AMBIGUOUS")
        raise SafetyRefusal(f"quarantine payload missing for {op_id}", 2)
    if os.path.exists(src_path):
        store.update_intent(op_id, "UNDOING", "QUARANTINED", "QUARANTINED")
        raise SafetyRefusal(f"original path already occupied: {src_path}", 2)

    try:
        safe_rename(
            os.path.dirname(dst_payload),
            os.path.basename(dst_payload),
            os.path.dirname(src_path),
            os.path.basename(src_path),
            intent["dev"],
            intent["ino"],
        )
    except FsOpError as exc:
        if exc.exit_code == 4:
            store.update_intent(op_id, "UNDOING", "HOLD_AMBIGUOUS", "HOLD_AMBIGUOUS")
        else:
            store.update_intent(op_id, "UNDOING", "QUARANTINED", "QUARANTINED")
        raise SafetyRefusal(f"undo rename failed: {exc}", exc.exit_code) from exc

    slot_dir = os.path.dirname(dst_payload)
    meta_file = os.path.join(slot_dir, "quarantine.json")
    if os.path.isfile(meta_file):
        os.unlink(meta_file)
    try:
        os.rmdir(slot_dir)
    except OSError:
        pass

    store.update_intent(op_id, "UNDOING", "UNDONE", "ACTIVE")
    release_worktree_lock(intent.get("payload", {}))
    rcpt = store.record_receipt(
        tenant=intent["tenant"],
        action="UNDO",
        level="L2",
        path=src_path,
        dest_kind="restored-local",
        dest_ref=src_path,
        proofs=[{"check": "renameat2-restore", "dev": intent["dev"], "ino": intent["ino"]}],
        intent_id=op_id,
    )
    return {"op_id": op_id, "restored_path": src_path, "receipt_id": rcpt["receipt_id"]}


def purge_quarantine(
    op_id: str,
    store: LeaseStore,
    policy: Policy | None = None,
    now_override: int | None = None,
    *, in_window: bool = False,
) -> dict[str, Any]:
    """Atomically claim PURGING from QUARANTINED, check SQLite-journaled hold deadline, revalidate, and unlink."""
    intent_peek = store.get_intent(op_id)
    if not intent_peek or intent_peek["state"] != "QUARANTINED":
        raise SafetyRefusal(f"operation {op_id} is not in QUARANTINED state", 2)

    # Check the authoritative journaled deadline in SQLite (NOT editable quarantine.json!).
    purge_after = int(intent_peek["payload"]["purge_after"])
    now = now_override if now_override is not None else int(time.time())
    if now < purge_after:
        raise SafetyRefusal(
            f"quarantine hold active ({purge_after - now}s remaining); refusing early purge", 2
        )

    cold = intent_peek["payload"].get("offload")
    if cold:
        from disk_os.tiering import verify_purge
        verify_purge(intent_peek, store, policy)
    # Atomically claim PURGING (blocks concurrent undo_quarantine!).
    intent = store.claim_intent_transition(op_id, "QUARANTINED", "PURGING", "PURGING")
    dst_payload = intent["dst_path"]
    if not dst_payload or not os.path.isdir(dst_payload):
        store.update_intent(op_id, "PURGING", "HOLD_AMBIGUOUS", "HOLD_AMBIGUOUS")
        raise SafetyRefusal(f"quarantine payload missing: {dst_payload}", 2)

    # Revalidate staged payload for any secrets/L0 files before irreversible unlink.
    if policy is not None:
        secrets, l0_hit = _exhaustive_secret_and_l0_scan(dst_payload, policy)
        if l0_hit or secrets > 0:
            store.update_intent(op_id, "PURGING", "QUARANTINED", "QUARANTINED")
            raise SafetyRefusal(
                f"pre-purge revalidation failed: l0={l0_hit}, secrets={secrets}", 4
            )

    if cold:
        before = os.statvfs(dst_payload)
    safe_rmdir_tree(
        os.path.dirname(dst_payload),
        os.path.basename(dst_payload),
        intent["dev"],
        intent["ino"],
    )
    slot_dir = os.path.dirname(dst_payload)
    meta_file = os.path.join(slot_dir, "quarantine.json")
    if os.path.isfile(meta_file):
        os.unlink(meta_file)
    try:
        os.rmdir(slot_dir)
    except OSError:
        pass

    store.update_intent(op_id, "PURGING", "PURGED", "PURGED")
    if cold and not in_window:
        from disk_os.telemetry import disposition
        parent = os.path.dirname(slot_dir)
        after = os.statvfs(parent)
        disposition(intent["tenant"], "purge", parent, cold["logical"], cold["exclusive"],
                    (after.f_bavail - before.f_bavail) * after.f_frsize, store.db_path)
    rcpt = store.record_receipt(
        tenant=intent["tenant"],
        action="PURGE",
        level="L3" if cold else "L2",
        path=intent["src_path"],
        head_oid=intent["payload"].get("head_oid"),
        dest_kind="purged",
        dest_ref=cold["digest"] if cold else intent["payload"].get("archive_receipt") or "github-merged",
        proofs=[{"check": "journaled-hold-expired", "purge_after": purge_after, "purged_at": now}],
        intent_id=op_id,
    )
    result = {"op_id": op_id, "purged": True, "receipt_id": rcpt["receipt_id"]}
    if cold:
        result.update(logical_bytes=cold["logical"], estimated_exclusive_bytes=cold["exclusive"])
    return result


def _git_tracked_and_gitlinks(real_path: str) -> tuple[set[bytes], set[bytes]]:
    """Read raw NUL-delimited tracked files (`ls-files -z`) and committed gitlinks (`160000`)."""
    ls_raw = _git_strict(real_path, ["ls-files", "-z"], binary=True)
    assert isinstance(ls_raw, bytes)
    tracked = {p for p in ls_raw.split(b"\x00") if p}

    tree_raw = _git_strict(real_path, ["ls-tree", "-r", "-z", "HEAD"], binary=True)
    assert isinstance(tree_raw, bytes)
    gitlinks: set[bytes] = set()
    for entry in tree_raw.split(b"\x00"):
        if not entry or b"\t" not in entry:
            continue
        meta, path_b = entry.split(b"\t", 1)
        if meta.startswith(b"160000 "):
            gitlinks.add(path_b)
    return (tracked, gitlinks)


def _git_is_ignored_and_no_untracked(real_path: str, rel_str: str, untracked_b: set[bytes]) -> tuple[bool, str]:
    """P1-2: Candidate build dir MUST be explicitly gitignored and contain zero non-ignored untracked files."""
    rel_b = rel_str.encode("utf-8", errors="surrogateescape")
    rel_prefix_b = rel_b + b"/"
    if rel_b in untracked_b or any(u.startswith(rel_prefix_b) for u in untracked_b):
        return (False, "contains-untracked-non-ignored-files")
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", "-C", real_path, "--no-optional-locks", "check-ignore", "-q", "--", rel_str],
            capture_output=True,
            timeout=5.0,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return (False, "check-ignore-failed")
    if proc.returncode != 0:
        return (False, "not-gitignored")
    return (True, "ok")


def _git_untracked_paths(real_path: str) -> set[bytes]:
    st_raw = _git_strict(real_path, ["status", "--porcelain=v1", "-z", "-uall"], binary=True)
    assert isinstance(st_raw, bytes)
    out: set[bytes] = set()
    for item in st_raw.split(b"\x00"):
        if item.startswith(b"?? "):
            out.add(item[3:])
    return out


def _discover_safe_hibernation_candidates(
    real_path: str, policy: Policy, tracked: set[bytes], gitlinks: set[bytes]
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    wt_dev = os.lstat(real_path).st_dev
    untracked_b = _git_untracked_paths(real_path)
    candidates: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    for root, dirs, files in os.walk(real_path, topdown=True, followlinks=False):
        # P0 fix: prune EVERY nested git checkout (.git dir OR .git file) and gitlink at its root!
        if root != real_path:
            rel_root_b = os.path.relpath(root, real_path).replace(os.sep, "/").encode("utf-8", errors="surrogateescape")
            if ".git" in dirs or ".git" in files or rel_root_b in gitlinks:
                skipped.append({"path": root, "reason": "nested-git-checkout-or-submodule"})
                dirs[:] = []
                continue
            if policy.classify(root)[0] == "L0":
                skipped.append({"path": root, "reason": "l0-sacred-subtree"})
                dirs[:] = []
                continue

        # Filter out .git and any child directory that is itself a nested repo, gitlink, mount, or L0.
        pruned_dirs: list[str] = []
        matched: list[str] = []
        for d in list(dirs):
            if d == ".git":
                continue
            cand = os.path.join(root, d)
            try:
                cst = os.lstat(cand)
            except OSError:
                continue
            # os.walk lists directory symlinks even with followlinks=False. Never start a new walk at one.
            if stat.S_ISLNK(cst.st_mode):
                skipped.append({"path": cand, "reason": "symlink"})
                continue
            if cst.st_dev != wt_dev:
                skipped.append({"path": cand, "reason": "different-device-or-mount"})
                continue
            if policy.classify(cand)[0] == "L0":
                skipped.append({"path": cand, "reason": "l0-sacred-path"})
                continue
            rel_b = os.path.relpath(cand, real_path).replace(os.sep, "/").encode("utf-8", errors="surrogateescape")
            if rel_b in gitlinks or os.path.exists(os.path.join(cand, ".git")):
                skipped.append({"path": cand, "reason": "nested-git-checkout-or-submodule"})
                continue
            if d in policy.hibernation_dirs:
                matched.append(d)
            else:
                pruned_dirs.append(d)
        dirs[:] = pruned_dirs

        for d in matched:
            cand = os.path.join(root, d)
            rel_str = os.path.relpath(cand, real_path).replace(os.sep, "/")
            rel_b = rel_str.encode("utf-8", errors="surrogateescape")
            rel_prefix_b = rel_b + b"/"
            # Raw byte comparison against NUL-delimited ls-files -z (immune to git quoting!).
            if rel_b in tracked or any(tf.startswith(rel_prefix_b) for tf in tracked):
                skipped.append({"path": cand, "reason": "contains-tracked-files"})
                continue

            # P1-2: Must be explicitly gitignored and contain zero non-ignored untracked work!
            ok_ign, ign_why = _git_is_ignored_and_no_untracked(real_path, rel_str, untracked_b)
            if not ok_ign:
                skipped.append({"path": cand, "reason": ign_why})
                continue

            cand_st = os.lstat(cand)
            if not stat.S_ISDIR(cand_st.st_mode):
                skipped.append({"path": cand, "reason": "no-longer-directory"})
                continue
            safe = True
            skip_reason = ""
            total_bytes = 0
            walk_failed = False

            def _cand_err(_err: OSError) -> None:
                nonlocal walk_failed
                walk_failed = True

            for sr, sds, sfs in os.walk(cand, topdown=True, followlinks=False, onerror=_cand_err):
                if ".git" in sds or ".git" in sfs:
                    safe = False
                    skip_reason = "contains-nested-git"
                    break
                for sd in sds:
                    sdp = os.path.join(sr, sd)
                    if policy.classify(sdp)[0] == "L0":
                        safe = False
                        skip_reason = "contains-l0-path"
                        break
                    try:
                        if os.lstat(sdp).st_dev != wt_dev:
                            safe = False
                            skip_reason = "nested-mountpoint"
                            break
                    except OSError:
                        safe = False
                        skip_reason = "unreadable-descendant"
                        break
                if not safe:
                    break
                for fn in sfs:
                    fp = os.path.join(sr, fn)
                    if policy.classify(fp)[0] == "L0":
                        safe = False
                        skip_reason = "contains-l0-path"
                        break
                    if _is_sensitive_ignored(fn):
                        safe = False
                        skip_reason = f"contains-sensitive-file:{fn}"
                        break
                    try:
                        fst = os.lstat(fp)
                        if fst.st_dev != wt_dev:
                            safe = False
                            skip_reason = "nested-mountpoint"
                            break
                        total_bytes += fst.st_size
                    except OSError:
                        safe = False
                        skip_reason = "unreadable-descendant"
                        break
                if not safe:
                    break

            if walk_failed:
                skipped.append({"path": cand, "reason": "unreadable-descendant"})
                continue
            if not safe:
                skipped.append({"path": cand, "reason": skip_reason})
                continue

            candidates.append(
                {
                    "path": cand,
                    "rel_path": rel_str,
                    "dev": cand_st.st_dev,
                    "ino": cand_st.st_ino,
                    "bytes": total_bytes,
                }
            )
    return (candidates, skipped)


def hibernate_worktree(
    wt_path: str,
    policy: Policy,
    store: LeaseStore,
    tenant: str = "default",
    dry_run: bool = False,
    *,
    min_bytes: int = 0,
) -> dict[str, Any]:
    """L1.5 Workspace Hibernation: fenced, anchored at worktree FD, zero tracked/secret/nested-repo loss."""
    real_path = os.path.realpath(wt_path)
    lvl, reason = policy.classify(real_path)
    if lvl == "L0" or os.path.basename(real_path) in PRIMARY_PROTECTED_NAMES:
        raise SafetyRefusal(f"L0 sacred/primary refusal: {real_path} ({reason})", 2)
    if lvl != "L2":
        raise SafetyRefusal(f"{lvl} refusal: hibernate requires eligible L2 worktree root ({reason})", 2)
    if not os.path.exists(os.path.join(real_path, ".git")):
        raise SafetyRefusal(f"L4 refusal: {real_path} is not a git checkout", 4)

    owners = store.active_owners_for_path(real_path)
    if owners:
        raise LeaseError(f"active lease owners ({len(owners)}) hold {real_path}", 3)
    live_paths = discover_live_proc_paths()
    if any(lp == real_path or lp.startswith(real_path + os.sep) for lp in live_paths):
        raise LeaseError(f"live process holds open fd/cwd in {real_path}", 3)
    service_refs = discover_service_referenced_paths()
    if any(sp == real_path or sp.startswith(real_path + os.sep) for sp in service_refs):
        raise LeaseError(f"installed systemd/LaunchAgent service references {real_path}", 3)

    tracked, gitlinks = _git_tracked_and_gitlinks(real_path)
    candidates, skipped = _discover_safe_hibernation_candidates(real_path, policy, tracked, gitlinks)

    planned_bytes = sum(c["bytes"] for c in candidates)
    if planned_bytes < min_bytes:
        return {"path": real_path, "dry_run": dry_run, "shed_dirs": [], "reclaimed_bytes": 0,
                "skipped": skipped, "below_minimum": True}
    if dry_run:
        return {
            "path": real_path,
            "dry_run": True,
            "shed_dirs": [c["path"] for c in candidates],
            "reclaimed_bytes": planned_bytes,
            "skipped": skipped,
        }

    # Fence workspace transactionally BEFORE unlinking any build dir!
    stx = statx_info(real_path)
    op_id, _gen = store.begin_intent(
        action="HIBERNATE_L1_5",
        tenant=tenant,
        src_path=real_path,
        dst_path=None,
        dev=stx.dev,
        ino=stx.ino,
        btime_ns=stx.btime_ns,
        payload={"candidates": [c["rel_path"] for c in candidates]},
        workspace_state="HIBERNATING",
    )

    reclaimed_bytes = 0
    removed_paths: list[str] = []
    try:
        # Re-verify live /proc right after acquiring transactional HIBERNATING fence.
        live_now = discover_live_proc_paths()
        if any(lp == real_path or lp.startswith(real_path + os.sep) for lp in live_now):
            raise LeaseError(f"writer entered {real_path} during hibernation fence", 3)
        # Re-discover safely under the fence so a newly written .env inside a candidate is caught.
        tracked2, gitlinks2 = _git_tracked_and_gitlinks(real_path)
        candidates2, skipped2 = _discover_safe_hibernation_candidates(real_path, policy, tracked2, gitlinks2)
        skipped = skipped2
        if sum(c["bytes"] for c in candidates2) < min_bytes:
            raise SafetyRefusal("hibernation candidates fell below the minimum after fencing", 3)

        for item in candidates2:
            # Anchor full relative-path traversal at pinned worktree root FD (RESOLVE_NO_XDEV).
            safe_rmdir_beneath(real_path, item["rel_path"], item["dev"], item["ino"])
            reclaimed_bytes += item["bytes"]
            removed_paths.append(item["path"])

        store.update_intent(op_id, "PENDING", "DONE", "ACTIVE")
    except Exception:
        if removed_paths:
            # P2-8: Partial deletion already happened; record partial receipt and do NOT label ROLLED_BACK!
            store.update_intent(op_id, "PENDING", "PARTIAL_FAIL", "ACTIVE")
            try:
                store.record_receipt(
                    tenant=tenant,
                    action="HIBERNATE_L1_5_PARTIAL",
                    level="L1.5",
                    path=real_path,
                    dest_kind="regenerable-build-dirs",
                    dest_ref=f"{len(removed_paths)} dirs ({reclaimed_bytes} B) before error",
                    restore_cmd=f"cd {real_path} && pnpm install",
                    proofs=[{"check": "partial-hibernation", "removed": removed_paths}],
                    intent_id=op_id,
                )
            except Exception:
                pass
        else:
            store.update_intent(op_id, "PENDING", "ROLLED_BACK", "ACTIVE")
        raise

    receipt_id = None
    if removed_paths:
        receipt = store.record_receipt(
            tenant=tenant,
            action="HIBERNATE_L1_5",
            level="L1.5",
            path=real_path,
            dest_kind="regenerable-build-dirs",
            dest_ref=f"{len(removed_paths)} dirs ({reclaimed_bytes} B)",
            restore_cmd=f"cd {real_path} && pnpm install",
            proofs=[{"check": "git-ls-files-z-fenced", "skipped": skipped}],
            intent_id=op_id,
        )
        receipt_id = receipt["receipt_id"]

    return {
        "path": real_path,
        "dry_run": False,
        "shed_dirs": removed_paths,
        "reclaimed_bytes": reclaimed_bytes,
        "receipt_id": receipt_id,
        "skipped": skipped,
    }
