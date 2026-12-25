"""Work that is not on GitHub yet goes there by itself, so no copy is the only one and a quiet copy can go.

`archive.preserve` pushes the unsaved files and unpushed commits of a copy to a hidden ref of its own private
repository, reads it back and writes a receipt. It touches no file, index or branch of the copy, so a copy that is in
use is saved too. This module says which copies need it and remembers what was saved. `saved_hours` in the policy's
`finished_copies` turns it on. A repository that the public can read never receives work: `save_to` names a private
one for it, or for every public one of an owner (`owner/*`). A repository named in full always saves there: GitHub
refuses every push to one that is archived.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import sqlite3
import subprocess
import time
from typing import Any

from disk_os.archive import MAX_FILE_BYTES, ArchiveError, SecretFound, preserve
from disk_os.fleet import LOCAL_ONLY, installed_profile
from disk_os.fs_ops import FsOpError
from disk_os.house import HOUSE, TENANTS
from disk_os.leases import LeaseError, LeaseStore
from disk_os.policy import Policy
from disk_os.scanner import _is_sensitive_ignored
from disk_os.scratch import _present_locally, git_run, house_for_path, house_label

FILE = "saves.json"
QUIET_S = 3600.0  # changed work is saved once nobody has written for this long
LONGEST_S = 12 * 3600.0  # and at least this often while somebody keeps writing
MOST_NEW_FILES = 2000
GITHUB = re.compile(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([\w.-]+/[\w.-]+?)(?:\.git)?/?")
# New files of these kinds are data, recordings or records of talks. They stay here, and so does their copy.
DATA = re.compile(r"\.(jsonl|ndjson|log|csv|tsv|xlsx?|parquet|arrow|sql|dump|bak|zip|t?gz|tar|zst|7z|dmg|iso|bin|mp[34]|mov|m4a|wav|webm)$"
                  r"|(^|/)[^/]*(transcript|whatsapp)[^/]*(/|$)", re.I)


class NotSaved(Exception):
    """Why this work is still only here."""


def _git(copy: str, *args: str, timeout: float = 120.0) -> str:
    rc, out, err = git_run(copy, list(args), timeout=timeout)
    if rc:
        raise NotSaved(f"git-cannot-say:{args[0]} {err.strip()[:120]}")
    return out.decode("utf-8", "surrogateescape")


def is_private(url: str) -> bool:
    """GitHub refuses to show it to a stranger. Any other answer, or none, counts as public."""
    name = GITHUB.fullmatch(url)
    if not name:
        return False
    env = {"PATH": os.environ.get("PATH", ""), "HOME": "/nonexistent", "LC_ALL": "C", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    try:
        said = subprocess.run(["git", "ls-remote", f"https://github.com/{name[1]}", "HEAD"], cwd="/", env=env,
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return said.returncode != 0 and "could not read Username" in said.stderr


def _state(store: LeaseStore) -> str:
    return os.path.join(os.path.dirname(store.db_path), FILE)


def load(store: LeaseStore) -> dict[str, dict[str, Any]]:
    try:
        with open(_state(store), encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}


def _write(store: LeaseStore, saved: dict[str, dict[str, Any]]) -> None:
    path = _state(store)
    with open(f"{path}.new", "w", encoding="utf-8") as fh:
        json.dump(saved, fh, indent=1, sort_keys=True)
    os.chmod(f"{path}.new", 0o600)
    os.replace(f"{path}.new", path)


def look(copy: str) -> dict[str, Any]:
    """What is unsaved here, without reading a file's content: names, sizes and times decide if it changed."""
    head = _git(copy, "rev-parse", "HEAD").strip()
    rows = list(filter(None, _git(copy, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames").split("\0")))
    shape, newest = hashlib.sha256(head.encode()), 0.0
    for row in rows:
        try:
            st = os.lstat(os.path.join(copy, row[3:]))
            seen = f"{st.st_mtime_ns}:{st.st_size}:{st.st_mode}"
            newest = max(newest, st.st_mtime)
        except OSError:
            seen = "missing"
        shape.update(f"{row}\0{seen}\0".encode("utf-8", "surrogateescape"))
    return {"head": head, "rows": rows, "new": [row[3:] for row in rows if row.startswith("?? ")],
            "shape": shape.hexdigest(), "newest": newest}


def _may_leave(copy: str, name: str, policy: Policy) -> bool:
    full = os.path.join(copy, name)
    return (os.path.isfile(full) and os.path.realpath(full) == full and os.path.getsize(full) <= MAX_FILE_BYTES
            and not DATA.search(name) and not _is_sensitive_ignored(name) and policy.classify(full)[0] != "L0")


def _on_remote(copy: str, head: str, url: str, asked: dict[str, set[str]]) -> bool:
    if url not in asked:
        rc, out, _ = git_run(copy, ["ls-remote", url], timeout=60)
        asked[url] = set() if rc else {line.split("\t")[0] for line in out.decode("utf-8", "replace").splitlines()}
    live = asked[url]
    if not live:
        raise NotSaved("the-remote-did-not-answer")
    return head in live or _git(copy, "rev-list", "--count", head, "--not", *_present_locally(copy, live), "--").strip() == "0"


def save(copy: str, policy: Policy, store: LeaseStore, saved: dict[str, dict[str, Any]], asked: dict[str, set[str]],
         private: dict[str, bool], apply: bool) -> str:
    """Save one copy when it needs it: "nothing", "current", "waits" or "saved". `NotSaved` when it should and cannot."""
    rule = policy.finished_copies
    now = look(copy)
    if git_run(copy, ["remote", "get-url", "origin"])[0]:
        if now["rows"]:
            raise NotSaved("no-remote")
        return "nothing"
    url = _git(copy, "remote", "get-url", "origin").strip()
    common = _git(copy, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    houses = {house_label(house_for_path(path)) for path in (copy, common)} - {"default"}
    if houses - set(TENANTS) or any(name.lower() in url.lower() for name in HOUSE.get("save_never", ())):
        return "nothing"  # another company's work: its own machines keep it
    if not now["rows"] and _on_remote(copy, now["head"], url, asked):
        saved.pop(copy, None)
        return "nothing"
    last = saved.get(copy)
    if last and last["shape"] == now["shape"]:
        return "current"
    clock = time.time()
    if last and clock - now["newest"] < QUIET_S and clock - last["at"] < LONGEST_S:
        return "waits"
    name, places = GITHUB.fullmatch(url), rule.get("save_to", {})
    to = places.get(name[1]) if name else None
    if not to:
        if url not in private:
            private[url] = is_private(url)
        if not private[url]:
            to = places.get(name[1].split("/")[0] + "/*") if name else None
            if not to:
                raise NotSaved("its-repository-is-public" if name else "not-on-github")
    if to:
        if to not in private:
            private[to] = is_private(to)
        if not private[to]:
            raise NotSaved("save_to-is-not-private")
    if len(now["new"]) > MOST_NEW_FILES:
        raise NotSaved(f"too-many-new-files:{len(now['new'])}")
    leave = [name for name in now["new"] if _may_leave(copy, name, policy)]
    if not apply:
        return "saved"
    own = house_label(house_for_path(copy) or house_for_path(common))
    tenant = own if own in TENANTS else TENANTS[0]
    try:
        done = preserve(copy, policy, store, tenant, leave, to=to)
    except SecretFound as found:
        # A new file that looks like it holds a secret stays here, and so does its copy. The rest is scanned again and goes.
        if not found.files or not found.files <= set(leave):
            raise
        leave = [name for name in leave if name not in found.files]
        done = preserve(copy, policy, store, tenant, leave, to=to)
    if look(copy)["shape"] != now["shape"]:
        return "waits"  # written to meanwhile: what went up is safe there, and the next run saves the rest
    saved[copy] = {"at": clock, "shape": now["shape"], "commit": done["head_oid"], "tree": done["tree"],
                   "ref": done["archive_ref"], "url": done["remote_url"], "held": sorted(set(now["new"]) - set(leave))[:50]}
    _write(store, saved)
    return "saved"


def sweep(copies: list[str], policy: Policy, store: LeaseStore, apply: bool = False, budget_s: float = 240.0) -> dict[str, Any]:
    """Save every copy that needs it, or only say which. The order is random, so a run that stops leaves none behind for good."""
    out: dict[str, Any] = {"enabled": "saved_hours" in policy.finished_copies and installed_profile() != LOCAL_ONLY
                           and policy.profile != LOCAL_ONLY, "apply": apply, "saved": [], "not_saved": [], "counts": {}}
    if not out["enabled"]:
        return out
    until, saved = time.monotonic() + budget_s, load(store)
    asked: dict[str, set[str]] = {}
    private: dict[str, bool] = {}
    for copy in random.sample(copies, len(copies)):
        if time.monotonic() > until:
            out["stopped"] = True
            break
        if policy.classify(copy)[0] == "L0":
            continue
        try:
            what = save(copy, policy, store, saved, asked, private, apply)
        except (NotSaved, ArchiveError, FsOpError, LeaseError, OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
            what = "not-saved"
            out["not_saved"].append({"path": copy, "reason": str(exc)[:200]})
        out["counts"][what] = out["counts"].get(what, 0) + 1
        if what == "saved":
            out["saved"].append({"path": copy, **({"ref": saved[copy]["ref"]} if apply else {})})
    if apply:
        _write(store, {copy: row for copy, row in saved.items() if os.path.isdir(copy)})
    return out


def proof(copy: str, store: LeaseStore) -> dict[str, Any]:
    """The save that holds all that is here now, asked for on GitHub just now. `NotSaved` when there is none."""
    row = load(store).get(copy)
    if not row or row["shape"] != look(copy)["shape"]:
        raise NotSaved("no-save-of-what-is-here-now")
    if row["held"]:
        raise NotSaved(f"holds-a-file-that-may-not-leave:{row['held'][0][:80]}")
    if _git(copy, "ls-remote", row["url"], row["ref"], timeout=60).split("\t")[0].strip() != row["commit"]:
        raise NotSaved("the-save-is-not-on-the-remote")
    return {key: row[key] for key in ("commit", "tree", "ref", "url")}
