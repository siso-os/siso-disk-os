"""A working copy whose work is on its remote goes by itself, and one command brings it back.

Quarantine holds a copy for a day because it may be the only one. A copy goes this way only when the remote itself
says it has the commit and nothing else is in the folder, so there is nothing to hold: it is deleted, a little at a
time, and the space is back. `finished_copies` in the policy turns it on. Any doubt keeps the copy.
"""
from __future__ import annotations

import contextlib
import os
import random
import sqlite3
import subprocess
import sys
import time
from dataclasses import replace
from typing import Any

from disk_os import move_guard, saves
from disk_os.archive import same_files
from disk_os.fs_ops import FsOpError, _posix_safe_rmdir_beneath, safe_rmdir_beneath
from disk_os.leases import LeaseError, LeaseStore
from disk_os.mutator import PRIMARY_PROTECTED_NAMES, SafetyRefusal
from disk_os.policy import Policy
from disk_os.scanner import (
    ProbeError,
    _darwin_argv_paths,
    _is_sensitive_ignored,
    discover_live_proc_paths,
    discover_service_referenced_paths,
    discover_worktrees,
)
from disk_os.scratch import _present_locally, git_run, is_regenerable_rel

ACTION = "FINISHED_COPY"
HOURS = ("landed_hours", "joined_hours", "pushed_hours", "saved_hours")
UNSAVED = frozenset({"unsaved-work-was-set-aside", "unsaved-work", "not-on-the-remote"})
INSTALLED = frozenset({"node_modules", ".venv", "__pycache__"})  # a package manager's own files: names mean nothing there
MIDWAY = ("MERGE_HEAD", "MERGE_AUTOSTASH", "CHERRY_PICK_HEAD", "REVERT_HEAD", "BISECT_LOG", "sequencer", "rebase-merge",
          "rebase-apply", "index.lock")


class Keep(Exception):
    """Why this copy stays."""


def _git(copy: str, *args: str, timeout: float = 120.0) -> str:
    rc, out, err = git_run(copy, list(args), timeout=timeout)
    if rc:
        raise Keep(f"git-cannot-say:{args[0]} {err.strip()[:120]}")
    return out.decode("utf-8", "surrogateescape")


def in_use() -> set[str]:
    """Every path a process has open, runs in or was started with. A reading that fails raises: it is not "none"."""
    if os.path.isdir("/proc"):
        return discover_live_proc_paths(strict=True)
    files, running = (
        subprocess.run(ask, capture_output=True, timeout=120, check=True).stdout.decode("utf-8", "surrogateescape")
        for ask in (["/usr/sbin/lsof", "-nP", "-u", str(os.getuid()), "-Fn"], ["/bin/ps", "-axww", "-o", "pid=,ppid=,args="]))
    held = {line[1:] for line in files.splitlines() if line.startswith("n/")}
    if not held or not running:
        raise OSError("lsof or ps listed nothing at all")
    return held | _darwin_argv_paths(running, os.path.expanduser("~"))


def open_sessions(policy: Policy) -> set[str]:
    """Folders an open session works in: the policy names a database and the question to ask it."""
    ask = policy.finished_copies.get("open_sessions")
    if not ask:
        return set()
    where = f"file:{os.path.expanduser(ask['db'])}?mode=ro"
    with contextlib.closing(sqlite3.connect(where, uri=True, timeout=20.0)) as conn:
        return {os.path.realpath(os.path.expanduser(row[0])) for row in conn.execute(ask["query"]) if row[0]}


def _ancestor_set(names: set[str]) -> set[str]:
    """Every path in `names` and all of its directory ancestors for O(1) subtree checks."""
    ancestors: set[str] = set()
    for name in names:
        cur = name.rstrip(os.sep) or os.sep
        while cur not in ancestors:
            ancestors.add(cur)
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    return ancestors


class _IndexedPaths(set[str]):
    """Set of paths with a precomputed ancestor index for O(1) `_under()` lookups."""

    def __init__(self, names: set[str]) -> None:
        super().__init__(names)
        self.ancestors = _ancestor_set(self)


def _under(path: str, names: set[str]) -> bool:
    if not names:
        return False
    target = path.rstrip(os.sep) or os.sep
    if isinstance(names, _IndexedPaths):
        return target in names.ancestors
    prefix = target + os.sep if target != os.sep else os.sep
    return any((name.rstrip(os.sep) or os.sep) == target or name.startswith(prefix) for name in names)


def _only_rebuilt(copy: str, policy: Policy, saved: bool = False) -> None:
    """Nothing changed, nothing new (or all of it `saved`), and every ignored entry is a folder a build or an installer
    makes again."""
    allow = {*policy.hibernation_dirs, *policy.finished_copies.get("rebuilt", ())}
    listed = _git(copy, "status", "--porcelain=v1", "-z", "--untracked-files=normal", "--ignored=matching",
                  "--no-renames")
    for item in filter(None, listed.split("\0")):
        if not item.startswith("!! "):
            if saved:
                continue
            raise Keep("unsaved-work")
        name = item[3:]
        if not is_regenerable_rel(name, allow):
            raise Keep(f"ignored-file:{name[:80]}")
        entry = os.path.join(copy, name.rstrip("/"))
        if not INSTALLED.isdisjoint(name.split("/")):
            continue
        if os.path.isdir(entry) and not os.path.islink(entry):
            _nothing_private(entry)
        elif _is_sensitive_ignored(os.path.basename(entry)):
            raise Keep(f"may-hold-a-secret:{name[:80]}")
    for row in filter(None, _git(copy, "ls-files", "-v", "-s", "-z").split("\0")):
        (flag, mode, *_), name = row.split("\t", 1)[0].split(" "), row.split("\t", 1)[1]
        if mode == "160000":  # `git status` hides what lies in its folder, and git moves no such copy
            raise Keep(f"submodule:{name[:80]}")
        # `S` also marks what a sparse checkout leaves out, so it means a hidden edit only when the file is here.
        if flag.islower() or (flag == "S" and os.path.lexists(os.path.join(copy, name))):
            raise Keep("git-was-told-to-overlook-a-file")


def _nothing_private(folder: str) -> None:
    def unreadable(error: OSError) -> None:
        raise Keep(f"unreadable:{error}")

    for cur, dirs, files in os.walk(folder, onerror=unreadable):
        if ".git" in dirs or ".git" in files or ({"objects", "refs"} <= set(dirs) and "HEAD" in files):
            raise Keep("another-repository-inside")
        dirs[:] = [name for name in dirs if name not in INSTALLED]
        for name in files:
            if _is_sensitive_ignored(name):
                raise Keep(f"may-hold-a-secret:{name[:80]}")


def _remote_says(copy: str, branch: str, asked: dict[str, dict[str, str]]) -> tuple[str, dict[str, str]]:
    """The remote this copy belongs to, and what that remote lists right now. Each address is asked once a run."""
    remote = git_run(copy, ["config", f"branch.{branch}.remote"])[1].decode().strip() if branch else ""
    remote = remote if remote not in ("", ".") else "origin"
    url = _git(copy, "remote", "get-url", remote).strip()
    if url not in asked:
        rc, out, _ = git_run(copy, ["ls-remote", "--symref", remote], timeout=60)
        rows = [line.split("\t", 1) for line in out.decode("utf-8", "replace").splitlines() if "\t" in line]
        asked[url] = {} if rc else {("default" if what.startswith("ref: ") else name): what.replace("ref: ", "", 1)
                                    for what, name in rows}
    if not asked[url]:
        raise Keep("the-remote-did-not-answer")
    return remote, asked[url]


def _landed(copy: str, branch: str, head: str, remote: str, listed: dict[str, str]) -> bool:
    """In the default branch, or no branch on the remote leads to it any more, which is what a merge leaves behind.

    It only chooses the shorter wait. That the remote has the commit is proved apart from this.
    """
    main = listed.get("default", "refs/heads/main").replace("refs/heads/", f"refs/remotes/{remote}/", 1)
    if git_run(copy, ["merge-base", "--is-ancestor", head, main])[0] == 0:
        return True
    tips = {commit for name, commit in listed.items() if name.startswith("refs/heads/")}
    return f"refs/heads/{branch}" not in listed and head not in tips


def _joined(copy: str, branch: str, head: str, remote: str, listed: dict[str, str]) -> bool:
    """Taken into a later branch: another branch the remote still lists goes on from this commit. As above, only the wait."""
    said = _git(copy, "for-each-ref", f"--contains={head}", "--format=%(objectname) %(refname:lstrip=3)", f"refs/remotes/{remote}")
    rows = (row.split(" ", 1) for row in said.splitlines())
    return any(tip != head and name != branch and f"refs/heads/{name}" in listed for tip, name in rows)


def judge(copy: str, policy: Policy, store: LeaseStore, busy: set[str], sessions: set[str], services: set[str],
          asked: dict[str, dict[str, str]], leased: set[str] | None = None) -> dict[str, Any]:
    """What to write down before the copy goes. Raises `Keep` with the reason when it must stay."""
    from disk_os.autopilot import lane_dirty_save_files  # it imports this module

    at = _left_alone(copy, policy, store, busy, sessions, services, leased=leased)
    try:
        if lane_dirty_save_files(copy, policy):
            raise Keep("unsaved-work-was-set-aside")
        return _on_its_remote(copy, policy, asked, *at)
    except Keep as why:
        if str(why) not in UNSAVED or "saved_hours" not in policy.finished_copies:
            raise
        return _on_a_save(copy, policy, store, str(why), *at)


def _left_alone(copy: str, policy: Policy, store: LeaseStore, busy: set[str], sessions: set[str],
                services: set[str], leased: set[str] | None = None) -> tuple[str, str, int]:
    """Nobody uses this copy. Its repository, its commit and when it was last touched."""
    from disk_os.autopilot import _worktree_newest_activity

    if policy.classify(copy)[0] != "L2" or os.path.basename(copy) in PRIMARY_PROTECTED_NAMES:
        raise Keep("protected")
    if not os.path.isfile(os.path.join(copy, ".git")):
        raise Keep("its-own-repository")
    if _under(copy, busy):
        raise Keep("a-process-uses-it")
    if _under(copy, sessions):
        raise Keep("an-open-session-uses-it")
    if _under(copy, services):
        raise Keep("a-service-names-it")
    is_leased = (os.path.realpath(copy) in leased) if leased is not None else bool(store.active_owners_for_path(copy))
    if is_leased:
        raise Keep("leased")
    gitdir, common, head = _git(copy, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir",
                                "HEAD").split("\n")[:3]
    if os.path.exists(os.path.join(gitdir, "locked")):
        raise Keep("locked")
    if any(os.path.exists(os.path.join(gitdir, name)) for name in MIDWAY):
        raise Keep("mid-merge")
    soonest = time.time() - float(policy.finished_copies["landed_hours"]) * 3600
    newest, source = _worktree_newest_activity(copy, policy, int(soonest * 1e9))
    if newest is None or newest > soonest * 1e9:
        raise Keep(f"used-lately:{source}")
    return common, head, newest


def _on_a_save(copy: str, policy: Policy, store: LeaseStore, why: str, common: str, head: str, newest: int) -> dict[str, Any]:
    """The same for a copy whose unsaved work `saves` has put on GitHub, all of it and as it is now."""
    now = time.time()
    try:
        kept = saves.proof(copy, store)
    except saves.NotSaved as exc:
        raise Keep(f"{why}:{exc}") from exc
    if newest > (now - float(policy.finished_copies["saved_hours"]) * 3600) * 1e9:
        raise Keep("saved-but-too-new")
    _only_rebuilt(copy, policy, saved=True)
    if not same_files(copy, kept["tree"]):
        raise Keep(f"{why}:the-save-is-not-what-is-here")
    branch = _git(copy, "rev-parse", "--abbrev-ref", "HEAD").strip()
    return {"head_oid": head, "branch": "" if branch == "HEAD" else branch, "remote": kept["url"], "common": common,
            "landed": False, "idle_hours": round((now - newest / 1e9) / 3600, 1), "saved": kept}


def _on_its_remote(copy: str, policy: Policy, asked: dict[str, dict[str, str]], common: str, head: str,
                   newest: int) -> dict[str, Any]:
    rule, now = policy.finished_copies, time.time()
    branch = _git(copy, "rev-parse", "--abbrev-ref", "HEAD").strip()
    branch = "" if branch == "HEAD" else branch
    remote, listed = _remote_says(copy, branch, asked)
    live = {commit for name, commit in listed.items() if name != "default"}
    if head not in live and _git(copy, "rev-list", "--count", head, "--not", *_present_locally(copy, live),
                                 "--").strip() != "0":
        raise Keep("not-on-the-remote")
    landed = _landed(copy, branch, head, remote, listed)
    joined = not landed and "joined_hours" in rule and _joined(copy, branch, head, remote, listed)
    hours = float(rule["joined_hours"] if joined else rule.get("pushed_hours", "inf"))
    if not landed and newest > (now - hours * 3600) * 1e9:
        raise Keep("joined-but-not-landed" if joined else "pushed-but-not-landed")
    _only_rebuilt(copy, policy)
    return {"head_oid": head, "branch": branch, "remote": remote, "common": common, "landed": landed,
            "idle_hours": round((now - newest / 1e9) / 3600, 1)}


def _fast_git_common_dir(path: str) -> tuple[str | None, str | None]:
    """Resolve `(common_dir, fallback_cache_key)` from `.git`/`commondir` without spawning git.

    `fallback_cache_key` is only returned when `.git` clearly points into a shared `<repo>/.git/worktrees/<name>`
    directory, so sibling unrelated repos under the same parent folder never share a cache entry.
    """
    dot_git = os.path.join(path, ".git")
    cache_key: str | None = None
    try:
        if os.path.isdir(dot_git) and not os.path.islink(dot_git):
            return os.path.realpath(dot_git), None
        if os.path.isfile(dot_git):
            with open(dot_git, "r", encoding="utf-8", errors="ignore") as fh:
                line = fh.readline().strip()
            if not line.startswith("gitdir:"):
                return None, None
            gd = line[7:].strip()
            if not gd:
                return None, None
            if not os.path.isabs(gd):
                gd = os.path.join(path, gd)
            gd = os.path.realpath(gd)
            parent = os.path.dirname(gd)
            if os.path.basename(parent) == "worktrees":
                cache_key = parent
            commondir_file = os.path.join(gd, "commondir")
            if os.path.isfile(commondir_file):
                with open(commondir_file, "r", encoding="utf-8", errors="ignore") as fh:
                    cd = fh.readline().strip()
                if cd:
                    if not os.path.isabs(cd):
                        cd = os.path.join(gd, cd)
                    return os.path.realpath(cd), cache_key
    except OSError:
        return None, cache_key
    return None, cache_key


def _copies(roots: tuple[str, ...]) -> list[str]:
    """Every copy under the roots: those a short walk meets, and those their repositories list, however deep."""
    found = {os.path.realpath(path) for path in discover_worktrees(roots)}
    inside = tuple(os.path.realpath(root) + os.sep for root in roots)
    stores: set[str] = set()
    cached_by_wt_dir: dict[str, str] = {}
    for path in found:
        common, cache_key = _fast_git_common_dir(path)
        if common is None:
            if cache_key and cache_key in cached_by_wt_dir:
                common = cached_by_wt_dir[cache_key]
            else:
                common = git_run(path, ["rev-parse", "--path-format=absolute", "--git-common-dir"])[1].decode().strip()
                if common and cache_key:
                    cached_by_wt_dir[cache_key] = common
        if common:
            stores.add(common)
    for store in stores:
        listed = git_run(store, ["worktree", "list", "--porcelain", "-z"])[1].decode("utf-8", "surrogateescape")
        paths = (os.path.realpath(row[9:]) for row in listed.split("\0") if row.startswith("worktree "))
        found.update(path for path in paths if path.startswith(inside) and os.path.isdir(path))
    return sorted(found)


def sooner(policy: Policy) -> Policy:
    """The rule for a machine short of space: a third of the quiet hours. What keeps work safe is the proof, not the wait."""
    rule = policy.finished_copies
    return replace(policy, finished_copies={**rule, **{k: rule[k] / 3 for k in HOURS if k in rule}})


def _everywhere(policy: Policy) -> Policy:
    more = tuple(os.path.realpath(os.path.expanduser(root)) for root in policy.finished_copies.get("more_roots", ()))
    return replace(policy, worktree_roots=policy.worktree_roots + more + policy.primary_repo_roots)


def save_all(policy: Policy, store: LeaseStore, apply: bool = False) -> dict[str, Any]:
    """`saves.sweep` over every copy that `sweep` looks at, and the main checkouts too."""
    if "saved_hours" not in policy.finished_copies:
        return saves.sweep([], policy, store, apply)
    lanes = policy.worktree_roots + policy.primary_repo_roots
    policy = _everywhere(policy)
    inside = tuple(os.path.realpath(root) + os.sep for root in lanes)
    # A whole clone among the scratch folders is a test's or somebody else's: `sweep_scratch` looks after those.
    copies = [path for path in _copies(policy.worktree_roots) if ".siso-quarantine" not in path
              and (path.startswith(inside) or os.path.isfile(os.path.join(path, ".git")))]
    return saves.sweep(copies, policy, store, apply)


def sweep(policy: Policy, store: LeaseStore, apply: bool = False, limit: int = 40, budget_s: float = 300.0) -> dict[str, Any]:
    """Remove every finished copy, or only say which. One at a time, and git looks once more before each.

    It starts no copy after `budget_s` and says so in `stopped`. The order is random, so the next run meets the others.
    """
    out: dict[str, Any] = {"enabled": bool(policy.finished_copies), "apply": apply, "removed": [], "kept": {}, "why": []}
    if not policy.finished_copies:
        return out
    policy = _everywhere(policy)
    try:
        sessions = _IndexedPaths(open_sessions(policy))
        services = _IndexedPaths(discover_service_referenced_paths(strict=True))
        busy = _IndexedPaths(in_use())
        leased = store.active_paths()
    except (OSError, KeyError, ProbeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        return {**out, "error": f"Nothing was touched: what is in use is unknown ({exc})."}
    until = time.monotonic() + budget_s
    if apply:
        out["why"] += _finish_cut_off(store, busy)
    asked: dict[str, dict[str, str]] = {}
    copies = _copies(policy.worktree_roots)
    for copy in random.sample(copies, len(copies)):
        if len(out["removed"]) >= limit or time.monotonic() > until:
            out["stopped"] = True
            break
        try:
            proof = judge(copy, policy, store, busy, sessions, services, asked, leased=leased)
            if apply:
                if _under(copy, in_use()) or _under(copy, open_sessions(policy)):
                    raise Keep("a-process-uses-it")
                proof["op_id"] = _remove(copy, proof, policy, store)
            out["removed"].append({"path": copy, **proof})
        except (Keep, SafetyRefusal, LeaseError, OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
            why = str(exc)
            key = why.split(":", 1)[0]
            out["kept"][key] = out["kept"].get(key, 0) + 1
            out["why"].append({"path": copy, "reason": why})
    return out


def _remove(copy: str, proof: dict[str, Any], policy: Policy, store: LeaseStore) -> str:
    """Renamed first and deleted under the new name, so a crash never leaves half a copy where a whole one was."""
    move_guard.require(copy)
    st = os.lstat(copy)
    aside, common = f"{copy}.going-{proof['head_oid'][:12]}", proof["common"]
    op, _ = store.begin_intent(ACTION, policy.tenant, copy, aside, st.st_dev, st.st_ino, proof, "PURGING")
    said = git_run(common, ["worktree", "move", copy, aside])[2]
    if not os.path.lexists(copy):
        said = _delete(common, aside, (proof.get("saved") or {}).get("tree"), begun=False)
        if os.path.lexists(aside):
            git_run(common, ["worktree", "move", aside, copy])
    if os.path.lexists(copy):
        store.update_intent(op, "PENDING", "ABORTED_PARTIAL", "ACTIVE")
        raise Keep(f"git-refused:{said.strip()[:160]}")
    if os.path.lexists(aside):
        raise Keep(f"half-removed:{aside}")
    _record(store.get_intent(op), store)
    return op


def _delete(common: str, aside: str, tree: str | None = None, begun: bool = True) -> str:
    """Delete a copy that was put aside, unless git finds something new in it; what git said. A tracked file already
    missing means that an earlier delete was cut off after git had looked, so the rest goes too. Unsaved work goes only
    when it is still the `tree` that was saved."""
    if os.path.lexists(os.path.join(aside, ".git")):
        rc, out, err = git_run(aside, ["status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=normal",
                                       "--ignore-submodules=none"], timeout=120)
        rows = out.decode("utf-8", "surrogateescape").split("\0")
        cut_off = begun and any(row.startswith(" D ") for row in rows)
        if rc or any(rows) and not cut_off and not (tree and same_files(aside, tree)):
            return err or rows[0]
    st = os.lstat(aside)
    try:
        if sys.platform == "linux":
            safe_rmdir_beneath(os.path.dirname(aside), os.path.basename(aside), st.st_dev, st.st_ino)
        else:
            _posix_safe_rmdir_beneath(os.path.dirname(aside), os.path.basename(aside), st.st_dev, st.st_ino)
    except FsOpError as exc:
        raise Keep(f"half-removed:{aside} {exc}") from exc
    return git_run(common, ["worktree", "remove", aside])[2]


def _finish_cut_off(store: LeaseStore, busy: set[str]) -> list[dict[str, str]]:
    """Removals that a crash or a refusal left half done: finished now, or named again."""
    left = []
    for intent in store.list_intents("PENDING"):
        copy, aside = intent["src_path"], intent["dst_path"]
        if intent["action"] != ACTION:
            continue
        begun = os.path.lexists(aside) or not os.path.lexists(copy)
        try:
            if os.path.lexists(aside) and not _under(aside, busy):
                _delete(intent["payload"]["common"], aside, (intent["payload"].get("saved") or {}).get("tree"))
        except (Keep, OSError) as exc:
            left.append({"path": aside, "reason": f"half-removed:{exc}"})
            continue
        if os.path.lexists(aside):
            left.append({"path": aside, "reason": "half-removed:in use or refused by git"})
        elif begun:
            _record(intent, store)
        else:
            store.update_intent(intent["op_id"], "PENDING", "ABORTED_PARTIAL", "ACTIVE")
    return left


def _record(intent: dict[str, Any], store: LeaseStore) -> None:
    op, proof = intent["op_id"], intent["payload"]
    store.update_intent(op, "PENDING", "REMOVED", "REMOVED")
    store.record_receipt(tenant=intent["tenant"], action=ACTION, level="L2", path=intent["src_path"], head_oid=proof["head_oid"],
                         dest_kind="git-remote", dest_ref=(proof.get("saved") or {}).get("ref") or proof["branch"] or proof["head_oid"],
                         restore_cmd=f"siso-disk undo {op}",
                         proofs=[{"check": "on-the-live-remote", "landed": proof["landed"]}], intent_id=op)


def bring_back(op: str, store: LeaseStore) -> dict[str, Any]:
    """The same commit in the same place, on its branch when the branch is still there, with its unsaved work as it was."""
    intent = store.claim_intent_transition(op, "REMOVED", "UNDOING", "UNDOING")
    copy, proof = intent["src_path"], intent["payload"]
    common, head, branch = proof["common"], proof["head_oid"], proof["branch"]
    saved = proof.get("saved")
    if saved:
        rc, _, err = git_run(common, ["fetch", "--quiet", "--no-tags", saved["url"], saved["ref"]], timeout=600)
        if rc and git_run(common, ["cat-file", "-e", saved["commit"]])[0]:
            store.update_intent(op, "UNDOING", "REMOVED", "REMOVED")
            raise SafetyRefusal(f"the saved work of {copy} could not be fetched: {err.strip()[:200]}", 2)
    if git_run(common, ["cat-file", "-e", head])[0]:
        git_run(common, ["fetch", "--quiet", "--no-tags", proof["remote"], head], timeout=600)
    at = git_run(common, ["rev-parse", "--verify", "--quiet", f"refs/heads/{branch}"])[1].decode().strip() if branch else ""
    how = [copy, branch] if at == head else ["--detach", copy, head]
    rc, _, err = git_run(common, ["worktree", "add", *how], timeout=900, download=True)
    if rc and at == head:  # the branch is open in another copy
        rc, _, err = git_run(common, ["worktree", "add", "--detach", copy, head], timeout=900, download=True)
    if rc:
        store.update_intent(op, "UNDOING", "REMOVED", "REMOVED")
        raise SafetyRefusal(f"git could not bring {copy} back: {err.strip()[:200]}", 2)
    if saved:
        rc, _, err = git_run(copy, ["restore", f"--source={saved['commit']}", "--worktree", "--", "."], timeout=900, download=True)
        if rc:
            raise SafetyRefusal(f"{copy} is back without its unsaved work, which is {saved['commit']}: {err.strip()[:200]}", 2)
    store.update_intent(op, "UNDOING", "UNDONE", "ACTIVE")
    receipt = store.record_receipt(tenant=intent["tenant"], action="UNDO", level="L2", path=copy, head_oid=head,
                                   dest_kind="restored-local", dest_ref=copy, proofs=[{"check": "git-worktree-add"}],
                                   intent_id=op)
    return {"op_id": op, "restored_path": copy, "receipt_id": receipt["receipt_id"]}
