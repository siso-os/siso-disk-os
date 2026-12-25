"""INV-24 scratch & test-clone lifecycle: prove, rescue, then quarantine; never delete unbacked work.

Children of declared `scratch_roots` (throwaway clones, verification checkouts, ad-hoc test trees) pile up
because nothing owns them. Each top-level child gets exactly one of three outcomes once it has been idle for
`scratch_idle_days` (activity is judged like INV-15: dependency/build dirs do not count, sensitive files,
nested mounts and unreadable dirs hold):

1. **Clean & live-pushed git** (every repo at any depth: no tracked change, no untracked file, no stash, every
   `refs/heads/*`, `refs/tags/*` and `HEAD` an ancestor of an OID the remote reports *right now* through
   `git ls-remote`, every ignored file regenerable) -> SCRATCH_PROOF receipt -> 72h quarantine -> purge.
2. **Unique git state** -> a rescue pack in `<house>/_data/rescue/scratch/<date>/<slug>/` (`repo.bundle` of
   everything the live remote lacks, `worktree.diff`, `untracked.tgz`, `MANIFEST.json` with SHA-256 per file),
   a real `mktemp` restore drill, then quarantine. Over `rescue_max_mib` or a failed drill -> HOLD.
3. **No git** -> shed only lockfile-backed `node_modules`/`target` plus `__pycache__`, `.turbo`, `.next/cache`.
   Anything left is `L4 HOLD: unbacked` and opens issue `scratch:unbacked:<house>`. Never deletes artifacts.

The house is derived only from the scratch root, so the rescues of two companies never mix (INV-06).
"""
from __future__ import annotations

import fnmatch
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from typing import Any

from disk_os import move_guard
from disk_os.ephemeral import BULK_DIRS, _is_secret
from disk_os.fs_ops import FsOpError, safe_rename, safe_rmdir_beneath
from disk_os.leases import LeaseError, LeaseStore
from disk_os.mutator import SCRATCH_QUARANTINE_HOLD_S, SafetyRefusal, quarantine_worktree
from disk_os.policy import Policy
from disk_os.scanner import discover_live_proc_paths, discover_service_referenced_paths

RESERVED_PREFIX = ".siso-"
LOCKFILES = {
    "node_modules": ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock"),
    "target": ("Cargo.lock",),
}
ALWAYS_SHED = frozenset({"__pycache__", ".turbo"})
TEST_CACHES = frozenset({".pytest_cache", ".mypy_cache", ".ruff_cache"})
EMPTY_BUNDLE = "Refusing to create empty bundle"


# --------------------------------------------------------------------------------------------- houses & git

def house_for_path(path: str) -> str | None:
    """`~/<Name>_Workspace` (or the dir above `_data`) that owns `path`; None when no house can be proven."""
    norm = os.path.normpath(os.path.abspath(path))
    parts = norm.split(os.sep)
    # Nested houses must never spill rescue material into an outer workspace.
    for i in range(len(parts) - 1, 0, -1):
        if parts[i].endswith("_Workspace"):
            return os.sep.join(parts[: i + 1]) or os.sep
    if "_data" in parts[1:]:
        idx = parts.index("_data", 1)
        return os.sep.join(parts[:idx]) or None
    return None


def house_label(house: str | None) -> str:
    if not house:
        return "default"
    base = os.path.basename(house.rstrip(os.sep)).lower()
    if base.endswith("_workspace"):
        base = base[: -len("_workspace")]
    clean = "".join(ch if (ch.isalnum() or ch in "-_") else "-" for ch in base).strip("-")
    return clean or "default"


def slugify(text: str, limit: int = 60) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._-") or "entry"
    return slug[:limit]


def _git_env() -> dict[str, str]:
    # GIT_NO_LAZY_FETCH=1 prevents partial/promisor clones from hitting GitHub during cat-file/rev-list probes.
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", LC_ALL="C")
    env.setdefault("GIT_SSH_COMMAND", "ssh -o BatchMode=yes -o ConnectTimeout=10")
    return env


def git_run(repo: str | None, args: list[str], timeout: float = 60.0, input_bytes: bytes | None = None,
            download: bool = False) -> tuple[int, bytes, str]:
    """(rc, stdout bytes, stderr text). Never prompts; rc 124 on timeout or spawn failure. `download` lets a partial
    clone fetch what a checkout needs."""
    cmd = ["git"] + (["-C", repo] if repo else []) + ["--no-optional-locks", *args]
    env = _git_env()
    if download:
        env.pop("GIT_NO_LAZY_FETCH", None)
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, input=input_bytes, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (124, b"", str(exc))
    return (proc.returncode, proc.stdout, proc.stderr.decode("utf-8", errors="replace"))


def _git_text(repo: str, args: list[str], timeout: float = 60.0) -> str | None:
    rc, out, _ = git_run(repo, args, timeout=timeout)
    return out.decode("utf-8", errors="surrogateescape").strip() if rc == 0 else None


def _z(raw: bytes) -> list[str]:
    return [p.decode("utf-8", errors="surrogateescape") for p in raw.split(b"\0") if p]


def is_regenerable_rel(rel: str, allow: frozenset[str] | set[str]) -> bool:
    """Same rule as the worktree preflight (P2-1): top-level component or basename is a build dir."""
    rel = rel.strip("/")
    if not TEST_CACHES.isdisjoint(rel.split("/")):  # each brings a .gitignore of its own, which git then lists by itself
        return True
    return rel.split("/", 1)[0] in allow or os.path.basename(rel) in allow or rel.endswith(".next/cache")


def live_remote_oids(repo: str, cache: dict[str, set[str] | None]) -> tuple[set[str], list[str], int]:
    """OIDs every remote advertises *now* (`git ls-remote`), errors per remote, and the remote count."""
    names = _git_text(repo, ["remote"])
    if names is None:
        return (set(), ["git-remote-failed"], 0)
    remotes = [n for n in names.splitlines() if n.strip()]
    oids: set[str] = set()
    errors: list[str] = []
    for name in remotes:
        url = _git_text(repo, ["remote", "get-url", name]) or name
        if url not in cache:
            rc, out, _ = git_run(repo, ["ls-remote", name], timeout=30.0)
            cache[url] = (
                {ln.split("\t", 1)[0] for ln in out.decode("ascii", errors="ignore").splitlines() if "\t" in ln}
                if rc == 0 else None
            )
        got = cache[url]
        if got is None:
            errors.append(f"ls-remote-failed:{name}")
        else:
            oids |= got
    return (oids, errors, len(remotes))


def _present_locally(repo: str, oids: set[str]) -> list[str]:
    """Live OIDs this repo has (commits or tags) — only those can serve as `--not` boundaries."""
    if not oids:
        return []
    ordered = sorted(oids)
    rc, out, _ = git_run(repo, ["cat-file", "--batch-check"], input_bytes=("\n".join(ordered) + "\n").encode())
    if rc != 0:
        return []
    present = []
    for line in out.decode("ascii", errors="ignore").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] in ("commit", "tag"):
            present.append(parts[0])
    return present


def repo_proof(repo: str, policy: Policy, cache: dict[str, set[str] | None]) -> dict[str, Any]:
    """Prove whether everything in `repo` is regenerable from a live remote. Read-only."""
    out: dict[str, Any] = {
        "repo": repo, "clean": False, "reasons": [], "head": None, "refs": {}, "live_local": [],
        "untracked": [], "ignored_unsafe": [], "has_stash": False, "dirty": False, "remotes": 0,
    }
    if _git_text(repo, ["rev-parse", "--git-dir"]) is None:
        out["reasons"].append("git-unreadable")
        return out
    rc, st_raw, _ = git_run(repo, ["status", "--porcelain=v1", "-z", "--untracked-files=no"])
    if rc != 0:
        out["reasons"].append("git-status-failed")
        return out
    out["dirty"] = bool([e for e in st_raw.split(b"\0") if e])
    rc, unt_raw, _ = git_run(repo, ["ls-files", "--others", "--exclude-standard", "-z"])
    if rc != 0:
        out["reasons"].append("git-ls-files-failed")
        return out
    # A nested repo shows as an untracked `sub/`; it gets its own proof, never a copy inside this pack.
    out["untracked"] = [p for p in _z(unt_raw) if not (p.endswith("/") and os.path.exists(os.path.join(repo, p, ".git")))]
    rc, ign_raw, _ = git_run(repo, ["ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"])
    if rc != 0:
        out["reasons"].append("git-ls-ignored-failed")
        return out
    allow = set(policy.hibernation_dirs) | {".next"}
    out["ignored_unsafe"] = [p for p in _z(ign_raw) if not is_regenerable_rel(p, allow)
                             and not os.path.exists(os.path.join(repo, p.rstrip("/"), ".git"))]
    out["has_stash"] = _git_text(repo, ["rev-parse", "-q", "--verify", "refs/stash"]) not in (None, "")
    out["head"] = _git_text(repo, ["rev-parse", "-q", "--verify", "HEAD"]) or None
    refs_txt = _git_text(repo, ["for-each-ref", "--format=%(objectname) %(refname)", "refs/heads", "refs/tags"]) or ""
    out["refs"] = {ln.split(" ", 1)[1]: ln.split(" ", 1)[0] for ln in refs_txt.splitlines() if " " in ln}
    tips = sorted(set(out["refs"].values()) | ({out["head"]} if out["head"] else set()))

    live, errors, n_remotes = live_remote_oids(repo, cache)
    out["remotes"] = n_remotes
    out["reasons"].extend(errors)
    out["live_local"] = _present_locally(repo, live)
    if tips:
        if n_remotes == 0:
            out["reasons"].append("no-remote")
        rc, cnt, _ = git_run(repo, ["rev-list", "--count", *tips, "--not", *out["live_local"], "--"])
        if rc != 0:
            out["reasons"].append("rev-list-failed")
        elif cnt.strip() != b"0":
            out["reasons"].append("not-on-live-remote")
    if out["dirty"]:
        out["reasons"].append("tracked-changes")
    if out["untracked"]:
        out["reasons"].append("untracked-files")
    if out["has_stash"]:
        out["reasons"].append("stash")
    if out["ignored_unsafe"]:
        out["reasons"].append("ignored-not-regenerable")
    out["clean"] = not out["reasons"]
    return out


# --------------------------------------------------------------------------------------------- inspection

def inspect_entry(path: str, root_dev: int, cutoff: float) -> dict[str, Any]:
    """INV-15 walk semantics: bulk dirs never count as activity; sensitive files, mounts, unreadable dirs hold."""
    total = 0
    repos: list[str] = []
    loose: list[str] = []
    failed = False

    def _on_err(_err: OSError) -> None:
        nonlocal failed
        failed = True

    def _hold(reason: str) -> dict[str, Any]:
        return {"hold": reason, "bytes": 0, "repos": [], "loose": []}

    for cur, dirs, files in os.walk(path, topdown=True, followlinks=False, onerror=_on_err):
        rel = os.path.relpath(cur, path)
        in_bulk = any(part in BULK_DIRS for part in rel.split(os.sep))
        if not in_bulk:
            try:
                if os.lstat(cur).st_mtime > cutoff:
                    return _hold("recent-activity")
            except OSError:
                return _hold("unreadable-subdir")
            if ".git" in dirs or ".git" in files:
                repos.append(cur)
        for d in dirs:
            dp = os.path.join(cur, d)
            try:
                dst = os.lstat(dp)
            except OSError:
                return _hold("unreadable-subdir")
            if dst.st_dev != root_dev or os.path.ismount(dp):
                return _hold("nested-mount")
        under_repo = any(cur == r or cur.startswith(r + os.sep) for r in repos)
        for fn in files:
            fp = os.path.join(cur, fn)
            try:
                fst = os.lstat(fp)
            except OSError:
                return _hold("unreadable-file")
            if not in_bulk and _is_secret(fp, fst):
                return _hold(f"sensitive-file:{fn}")
            total += fst.st_size
            if in_bulk:
                continue
            if fst.st_mtime > cutoff:
                return _hold("recent-activity")
            if not under_repo:
                loose.append(fp)
    if failed:
        return _hold("unreadable-dir-fail-closed")
    return {"hold": None, "bytes": total, "repos": repos, "loose": loose}


def _safe_subtree(path: str, dev: int, policy: Policy) -> tuple[bool, str, int]:
    """A dir about to be shed: no nested repo, mount, sensitive file, L0 path or unreadable entry."""
    total = 0
    bad = ""

    def _on_err(_err: OSError) -> None:
        nonlocal bad
        bad = "unreadable-descendant"

    for cur, dirs, files in os.walk(path, topdown=True, followlinks=False, onerror=_on_err):
        if ".git" in dirs or ".git" in files:
            return (False, "contains-nested-git", 0)
        if policy.classify(cur)[0] == "L0":
            return (False, "contains-l0-path", 0)
        for name in dirs + files:
            fp = os.path.join(cur, name)
            try:
                st = os.lstat(fp)
            except OSError:
                return (False, "unreadable-descendant", 0)
            if st.st_dev != dev:
                return (False, "nested-mountpoint", 0)
            if name in files and _is_secret(fp, st):
                return (False, f"contains-sensitive-file:{name}", 0)
            if name in files:
                total += st.st_size
    if bad:
        return (False, bad, 0)
    return (True, "ok", total)


def shed_candidates(entry: str, dev: int, policy: Policy) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Lockfile-backed node_modules/target plus __pycache__, .turbo and .next/cache inside a no-git entry."""
    found: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for cur, dirs, files in os.walk(entry, topdown=True, followlinks=False):
        keep: list[str] = []
        for d in dirs:
            dp = os.path.join(cur, d)
            if os.path.islink(dp):
                continue
            kind = None
            if d in LOCKFILES and any(lf in files for lf in LOCKFILES[d]):
                kind = f"lockfile-backed-{d}"
            elif d in ALWAYS_SHED:
                kind = d
            elif d == "cache" and os.path.basename(cur) == ".next":
                kind = ".next/cache"
            if kind is None:
                if d in BULK_DIRS and d != ".next":
                    continue  # never descend into unbacked dependency trees: they stay, reported as unbacked
                keep.append(d)
                continue
            ok, why, size = _safe_subtree(dp, dev, policy)
            if not ok:
                skipped.append({"path": dp, "reason": why})
                continue
            try:
                st = os.lstat(dp)
            except OSError:
                continue
            found.append({"path": dp, "rel": os.path.relpath(dp, entry), "kind": kind, "bytes": size,
                          "dev": st.st_dev, "ino": st.st_ino})
        dirs[:] = keep
    return (found, skipped)


def discover_scratch_entries(
    policy: Policy,
    store: LeaseStore | None = None,
    live: set[str] | None = None,
) -> list[dict[str, str]]:
    """Top-level children of `scratch_roots`, minus keep globs, tool dirs, leased and live-process paths."""
    live_paths = discover_live_proc_paths() if live is None else live
    out: list[dict[str, str]] = []
    for root in policy.scratch_roots:
        if os.path.islink(root) or not os.path.isdir(root):
            continue
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for name in names:
            if name.startswith(RESERVED_PREFIX) or any(fnmatch.fnmatchcase(name, pat) for pat in policy.scratch_keep):
                continue
            real = os.path.join(root, name)
            if store is not None and store.active_owners_for_path(real):
                continue
            if any(lp == real or lp.startswith(real + os.sep) for lp in live_paths):
                continue
            out.append({"path": real, "root": root})
    return out


# --------------------------------------------------------------------------------------------- rescue packs

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _expand_files(base: str, rels: list[str]) -> list[str]:
    """Files (and symlinks) under the given repo-relative paths, never crossing into a nested repo."""
    files: list[str] = []
    for rel in rels:
        top = os.path.join(base, rel.rstrip("/"))
        if os.path.islink(top) or os.path.isfile(top):
            files.append(os.path.relpath(top, base))
            continue
        for cur, dirs, fnames in os.walk(top, topdown=True, followlinks=False):
            dirs[:] = [d for d in dirs if d != ".git" and not os.path.exists(os.path.join(cur, d, ".git"))]
            for fn in fnames:
                files.append(os.path.relpath(os.path.join(cur, fn), base))
    return sorted(set(files))


def _write_tgz(dest: str, base: str, rels: list[str]) -> dict[str, str]:
    """Tar the files; returns {arcname: sha256} for regular members (symlinks are kept as links)."""
    members: dict[str, str] = {}
    with tarfile.open(dest, "w:gz") as tar:
        for rel in rels:
            fp = os.path.join(base, rel)
            tar.add(fp, arcname=rel, recursive=False)
            if os.path.isfile(fp) and not os.path.islink(fp):
                members[rel] = sha256_file(fp)
    return members


def estimate_pack_bytes(proofs: list[dict[str, Any]], loose_bytes: int) -> int:
    """Upper-bound estimate before writing anything: unique objects on disk plus unbacked files."""
    total = loose_bytes
    for pr in proofs:
        repo = pr["repo"]
        rc, out, _ = git_run(repo, ["rev-list", "--objects", "--all", "--disk-usage", "--not", *pr["live_local"], "--"])
        total += int(out.strip() or 0) if rc == 0 and out.strip().isdigit() else 1 << 40
        for rel in _expand_files(repo, pr["untracked"] + pr["ignored_unsafe"]):
            try:
                total += os.lstat(os.path.join(repo, rel)).st_size
            except OSError:
                pass
    return total


def build_rescue_pack(entry: str, proofs: list[dict[str, Any]], loose: list[str], dest: str) -> dict[str, Any]:
    """Write repo.bundle / worktree.diff / untracked.tgz per repo + MANIFEST.json (SHA-256 per file)."""
    os.makedirs(dest, mode=0o700, exist_ok=False)
    manifest: dict[str, Any] = {"schema": "siso-rescue.v1", "source": entry, "created_ts": int(time.time()),
                                "repos": [], "files": {}, "members": {}}
    single_root = len(proofs) == 1 and proofs[0]["repo"] == entry and not loose
    for pr in proofs:
        repo = pr["repo"]
        rel_repo = os.path.relpath(repo, entry)
        sub = dest if single_root else os.path.join(dest, "repos", slugify(rel_repo if rel_repo != "." else "root"))
        os.makedirs(sub, mode=0o700, exist_ok=True)
        rec: dict[str, Any] = {"rel": rel_repo, "head": pr["head"], "refs": pr["refs"], "prerequisites": pr["live_local"],
                               "bundle": None, "diff": None, "untracked": None, "stash": pr["has_stash"]}
        bundle = os.path.join(sub, "repo.bundle")
        rc, _, err = git_run(repo, ["bundle", "create", bundle, "--all", "--not", *pr["live_local"], "--"], timeout=600.0)
        if rc == 0:
            rec["bundle"] = os.path.relpath(bundle, dest)
        elif EMPTY_BUNDLE not in err:
            raise SafetyRefusal(f"git bundle failed for {repo}: {err.strip()[:200]}", 4)
        if pr["head"]:
            rc, diff, err = git_run(repo, ["diff", "HEAD", "--binary"], timeout=300.0)
            if rc != 0:
                raise SafetyRefusal(f"git diff failed for {repo}: {err.strip()[:200]}", 4)
            if diff:
                dpath = os.path.join(sub, "worktree.diff")
                with open(dpath, "wb") as fh:
                    fh.write(diff)
                rec["diff"] = os.path.relpath(dpath, dest)
        elif pr["dirty"]:
            raise SafetyRefusal(f"staged changes in an unborn repo cannot be packed: {repo}", 4)
        rels = _expand_files(repo, pr["untracked"] + pr["ignored_unsafe"])
        if rels:
            tpath = os.path.join(sub, "untracked.tgz")
            members = _write_tgz(tpath, repo, rels)
            rec["untracked"] = os.path.relpath(tpath, dest)
            manifest["members"][rec["untracked"]] = members
        manifest["repos"].append(rec)
    if loose:
        tpath = os.path.join(dest, "untracked.tgz")
        members = _write_tgz(tpath, entry, sorted(os.path.relpath(f, entry) for f in loose))
        manifest["members"]["untracked.tgz"] = members
        manifest["loose"] = "untracked.tgz"
    for cur, _dirs, files in os.walk(dest):
        for fn in files:
            fp = os.path.join(cur, fn)
            manifest["files"][os.path.relpath(fp, dest)] = {"sha256": sha256_file(fp), "bytes": os.lstat(fp).st_size}
    with open(os.path.join(dest, "MANIFEST.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    return manifest


def _git_objects_dir(repo: str) -> str | None:
    common = _git_text(repo, ["rev-parse", "--path-format=absolute", "--git-common-dir"])
    return os.path.join(common, "objects") if common else None


def restore_drill(pack: str, proofs: list[dict[str, Any]], drill_parent: str | None = None) -> dict[str, Any]:
    """Copy the pack into a fresh `mktemp` dir and prove it restores: every file's SHA-256 matches MANIFEST,
    every bundle fetches into an empty repo (prerequisites are live-remote commits, borrowed read-only through
    alternates) with every ref at the recorded OID, every diff applies to its HEAD, every tar member hashes."""
    try:
        with open(os.path.join(pack, "MANIFEST.json"), "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError) as exc:
        return {"ok": False, "reason": f"manifest-unreadable:{exc}"}
    work = tempfile.mkdtemp(prefix=".siso-drill-", dir=drill_parent)
    try:
        copy = os.path.join(work, "pack")
        shutil.copytree(pack, copy, symlinks=True)
        checked = 0
        for rel, meta in manifest["files"].items():
            if sha256_file(os.path.join(copy, rel)) != meta["sha256"]:
                return {"ok": False, "reason": f"sha256-mismatch:{rel}"}
            checked += 1
        on_disk = {os.path.relpath(os.path.join(c, f), copy) for c, _d, fs in os.walk(copy) for f in fs}
        if on_disk - set(manifest["files"]) - {"MANIFEST.json"}:
            return {"ok": False, "reason": "unlisted-file-in-pack"}
        by_rel = {os.path.relpath(p["repo"], manifest["source"]): p for p in proofs}
        for idx, rec in enumerate(manifest["repos"]):
            drill = os.path.join(work, f"repo-{idx}.git")
            git_run(None, ["init", "-q", "--bare", drill])
            src = by_rel.get(rec["rel"])
            if rec["prerequisites"]:
                objects = _git_objects_dir(src["repo"]) if src else None
                if not objects:
                    return {"ok": False, "reason": f"prerequisites-unavailable:{rec['rel']}"}
                with open(os.path.join(drill, "objects", "info", "alternates"), "w", encoding="utf-8") as fh:
                    fh.write(objects + "\n")
            if rec["bundle"]:
                bpath = os.path.join(copy, rec["bundle"])
                rc, _, err = git_run(drill, ["fetch", "-q", bpath, "refs/*:refs/rescued/*"], timeout=600.0)
                if rc != 0:
                    return {"ok": False, "reason": f"bundle-fetch-failed:{err.strip()[:160]}"}
                rc, heads, _ = git_run(None, ["bundle", "list-heads", bpath])
                for line in heads.decode("ascii", errors="ignore").splitlines():
                    oid, _, ref = line.partition(" ")
                    if not ref.startswith("refs/"):
                        continue
                    got = _git_text(drill, ["rev-parse", "-q", "--verify", "refs/rescued/" + ref[len("refs/"):]])
                    if got != oid or (ref in rec["refs"] and rec["refs"][ref] != oid):
                        return {"ok": False, "reason": f"ref-mismatch:{ref}"}
            if rec["diff"]:
                wt = os.path.join(work, f"wt-{idx}")
                os.makedirs(wt)
                env_args = ["--git-dir", drill, "--work-tree", wt]
                rc1, _, _ = git_run(None, [*env_args, "read-tree", rec["head"]])
                rc2, _, _ = git_run(None, [*env_args, "checkout-index", "-a"])
                rc3, _, err = git_run(wt, [*env_args, "apply", "--check", "--binary", os.path.join(copy, rec["diff"])])
                if rc1 or rc2 or rc3:
                    return {"ok": False, "reason": f"diff-does-not-apply:{err.strip()[:160]}"}
        for tar_rel, members in manifest["members"].items():
            # Read every member back out of the copied archive (no extraction to disk, so no path tricks).
            with tarfile.open(os.path.join(copy, tar_rel), "r:gz") as tar:
                for arc, digest in members.items():
                    fh = tar.extractfile(tar.getmember(arc))
                    if fh is None:
                        return {"ok": False, "reason": f"member-unreadable:{arc}"}
                    h = hashlib.sha256()
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                    if h.hexdigest() != digest:
                        return {"ok": False, "reason": f"member-sha256-mismatch:{arc}"}
                    checked += 1
        return {"ok": True, "checked": checked, "drill_dir": work}
    except (OSError, ValueError, KeyError, tarfile.TarError, json.JSONDecodeError) as exc:
        return {"ok": False, "reason": f"drill-error:{exc}"}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _remove_tree(path: str) -> None:
    shutil.rmtree(path, ignore_errors=True)


def _pack_bytes(pack: str) -> int:
    return sum(os.lstat(os.path.join(c, f)).st_size for c, _d, fs in os.walk(pack) for f in fs)


def rescue_and_verify(
    entry: str, proofs: list[dict[str, Any]], loose: list[str], dest: str, cap_bytes: int,
) -> dict[str, Any]:
    """Build + drill a pack; on over-cap or failed drill delete the pack and report why (caller HOLDs)."""
    loose_bytes = sum(os.lstat(f).st_size for f in loose if os.path.lexists(f))
    est = estimate_pack_bytes(proofs, loose_bytes)
    if est > cap_bytes:
        return {"ok": False, "reason": "rescue-over-cap", "estimate_bytes": est}
    try:
        manifest = build_rescue_pack(entry, proofs, loose, dest)
    except (SafetyRefusal, OSError, tarfile.TarError) as exc:
        _remove_tree(dest)
        return {"ok": False, "reason": f"pack-failed:{exc}"}
    size = _pack_bytes(dest)
    if size > cap_bytes:
        _remove_tree(dest)
        return {"ok": False, "reason": "rescue-over-cap", "pack_bytes": size}
    drill = restore_drill(dest, proofs, drill_parent=os.path.dirname(dest))
    if not drill["ok"]:
        _remove_tree(dest)
        return {"ok": False, "reason": f"drill-failed:{drill['reason']}"}
    return {"ok": True, "pack": dest, "pack_bytes": size, "manifest_sha256": sha256_file(os.path.join(dest, "MANIFEST.json")),
            "files": len(manifest["files"]), "drill_checked": drill["checked"]}


def unique_dir(parent: str, name: str) -> str:
    cand = os.path.join(parent, name)
    n = 2
    while os.path.lexists(cand):
        cand = os.path.join(parent, f"{name}-{n}")
        n += 1
    return cand


# --------------------------------------------------------------------------------------------- the stage

def _cursor_path(store: LeaseStore) -> str:
    return os.path.join(os.path.dirname(store.db_path), "scratch-cursor")


def _next_batch(entries: list[dict[str, str]], policy: Policy, store: LeaseStore, size: int) -> list[dict[str, str]]:
    """Up to `size` entries after the last one a real run examined, wrapping round. Held entries stay in place for
    ever, so always starting at the first name would mean the rest is never read."""
    def rank(path: str) -> tuple[int, str]:
        root, name = os.path.split(path)
        return (policy.scratch_roots.index(root), name) if root in policy.scratch_roots else (-1, "")

    try:
        with open(_cursor_path(store), encoding="utf-8") as fh:
            last = rank(fh.read())
    except OSError:
        last = (-1, "")
    start = next((i for i, e in enumerate(entries) if rank(e["path"]) > last), 0)
    return (entries[start:] + entries[:start])[: max(0, size)]


def sweep_scratch(
    policy: Policy,
    store: LeaseStore,
    apply: bool = False,
    now: float | None = None,
    max_entries: int = 50,
    file_issues: bool = True,
    issues_path: str | None = None,
    machine: str | None = None,
) -> dict[str, Any]:
    """One INV-24 pass over every scratch root. Dry-run proves and plans; apply writes packs and quarantines."""
    from disk_os.tracker import open_or_bump_issue  # local: tracker is optional for library callers

    now = time.time() if now is None else now
    cutoff = now - policy.scratch_idle_days * 86400.0
    cap = int(policy.rescue_max_mib) * 1024 * 1024
    my_uid = os.getuid()
    live = discover_live_proc_paths()
    service_refs = discover_service_referenced_paths()
    ls_cache: dict[str, set[str] | None] = {}
    reaped: list[dict[str, Any]] = []
    rescued: list[dict[str, Any]] = []
    held: list[dict[str, Any]] = []
    shed_bytes = 0
    active = 0
    unbacked: dict[str, int] = {}
    date = time.strftime("%Y-%m-%d", time.localtime(now))

    batch = _next_batch(discover_scratch_entries(policy, store=store, live=live), policy, store, max_entries)
    for item in batch:
        real, root = item["path"], item["root"]
        house = house_for_path(root)
        tenant = house_label(house)
        level, why = policy.classify(real)
        if level == "L0":
            held.append({"path": real, "reason": f"L0:{why}"})
            continue
        try:
            st = os.lstat(real)
            root_st = os.lstat(root)
        except OSError:
            continue
        if st.st_uid != my_uid:
            held.append({"path": real, "reason": "not-owned-by-uid"})
            continue
        if st.st_dev != root_st.st_dev:
            held.append({"path": real, "reason": "mountpoint-or-xdev"})
            continue
        if any(sp == real or sp.startswith(real + os.sep) for sp in service_refs):
            held.append({"path": real, "reason": "service-referenced"})
            continue
        if not os.path.isdir(real) or os.path.islink(real):
            held.append({"path": real, "reason": "L4 HOLD: unbacked", "bytes": st.st_size})
            unbacked[tenant] = unbacked.get(tenant, 0) + 1
            continue
        insp = inspect_entry(real, st.st_dev, cutoff)
        if insp["hold"] == "recent-activity":
            active += 1
            continue
        if insp["hold"]:
            held.append({"path": real, "reason": insp["hold"]})
            continue

        if not insp["repos"]:
            # Outcome 3: no git. Shed only what a lockfile or the tool itself regenerates; keep everything else.
            cands, _skipped = shed_candidates(real, st.st_dev, policy)
            done: list[dict[str, Any]] = []
            for c in cands:
                if apply:
                    try:
                        safe_rmdir_beneath(real, c["rel"], c["dev"], c["ino"])
                    except (OSError, FsOpError):
                        continue
                done.append({"rel": c["rel"], "kind": c["kind"], "bytes": c["bytes"]})
                shed_bytes += c["bytes"]
            if apply and done:
                store.record_receipt(
                    tenant=tenant, action="SHED_SCRATCH_REGENERABLE", level="L1.5", path=real,
                    dest_kind="regenerable-build-dirs", dest_ref=f"{len(done)} dirs",
                    proofs=[{"check": "no-git-entry"}, {"check": "lockfile-backed-or-tool-cache", "dirs": done[:20]},
                            {"check": "idle-gt-days", "days": policy.scratch_idle_days}],
                )
            remaining = True
            if apply:
                try:
                    remaining = bool(os.listdir(real))
                    if not remaining:
                        os.rmdir(real)
                except OSError:
                    remaining = True
            else:
                remaining = insp["bytes"] - sum(d["bytes"] for d in done) > 0 or bool(insp["loose"])
            if remaining:
                held.append({"path": real, "reason": "L4 HOLD: unbacked", "shed": done})
                unbacked[tenant] = unbacked.get(tenant, 0) + 1
            else:
                reaped.append({"path": real, "outcome": "emptied", "bytes": insp["bytes"], "shed": done})
            continue

        proofs = [repo_proof(r, policy, ls_cache) for r in insp["repos"]]
        if any("git-unreadable" in p["reasons"] for p in proofs):
            held.append({"path": real, "reason": "git-unreadable"})
            continue
        clean = all(p["clean"] for p in proofs) and not insp["loose"]
        proof_summary = [{"repo": os.path.relpath(p["repo"], real), "head": p["head"], "refs": len(p["refs"]),
                          "reasons": p["reasons"]} for p in proofs]
        if clean:
            outcome: dict[str, Any] = {"path": real, "outcome": "clean-live-pushed", "bytes": insp["bytes"],
                                       "repos": proof_summary}
            if apply:
                rcpt = store.record_receipt(
                    tenant=tenant, action="SCRATCH_PROOF", level="L4", path=real,
                    head_oid=proofs[0]["head"], dest_kind="live-remote", dest_ref=None,
                    proofs=[{"check": "clean-and-live-pushed", "repos": proof_summary},
                            {"check": "idle-gt-days", "days": policy.scratch_idle_days}],
                )
                try:
                    q = quarantine_worktree(real, policy, store, tenant=tenant, hold_seconds=SCRATCH_QUARANTINE_HOLD_S,
                                            require_l2=False, scratch_proof=rcpt["receipt_id"],
                                            extra_payload={"scratch_outcome": "clean-live-pushed"})
                except (SafetyRefusal, LeaseError, FsOpError, OSError) as exc:
                    held.append({"path": real, "reason": f"quarantine-refused:{exc}"})
                    continue
                outcome.update(op_id=q["op_id"], purge_after=q["purge_after"])
            reaped.append(outcome)
            continue

        # Outcome 2: unique state. Rescue into this house only, drill, then quarantine.
        if house is None:
            held.append({"path": real, "reason": "no-house-for-rescue", "repos": proof_summary})
            continue
        dest = unique_dir(os.path.join(house, "_data", "rescue", "scratch", date), slugify(os.path.basename(real)))
        if not apply:
            loose_bytes = sum(os.lstat(f).st_size for f in insp["loose"] if os.path.lexists(f))
            est = estimate_pack_bytes(proofs, loose_bytes)
            if est > cap:
                held.append({"path": real, "reason": "rescue-over-cap", "estimate_bytes": est, "repos": proof_summary})
            else:
                rescued.append({"path": real, "outcome": "would-rescue", "estimate_bytes": est, "pack": dest,
                                "repos": proof_summary})
            continue
        os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
        res = rescue_and_verify(real, proofs, insp["loose"], dest, cap)
        if not res["ok"]:
            held.append({"path": real, "reason": res["reason"], "repos": proof_summary})
            continue
        rcpt = store.record_receipt(
            tenant=tenant, action="SCRATCH_PROOF", level="L4", path=real, head_oid=proofs[0]["head"],
            dest_kind="rescue-pack", dest_ref=res["pack"],
            restore_cmd=f"git clone <remote> r && git -C r fetch {res['pack']}/repo.bundle 'refs/*:refs/rescued/*'",
            proofs=[{"check": "rescue-pack", "bytes": res["pack_bytes"], "manifest_sha256": res["manifest_sha256"]},
                    {"check": "mktemp-restore-drill", "verified": res["drill_checked"]},
                    {"check": "unique-state", "repos": proof_summary}],
        )
        entry_out = {"path": real, "outcome": "rescued", "pack": res["pack"], "pack_bytes": res["pack_bytes"],
                     "bytes": insp["bytes"], "receipt_id": rcpt["receipt_id"]}
        try:
            q = quarantine_worktree(real, policy, store, tenant=tenant, hold_seconds=SCRATCH_QUARANTINE_HOLD_S,
                                    require_l2=False, scratch_proof=rcpt["receipt_id"],
                                    extra_payload={"scratch_outcome": "rescued", "rescue_pack": res["pack"]})
        except (SafetyRefusal, LeaseError, FsOpError, OSError) as exc:
            entry_out["quarantine_refused"] = str(exc)
            rescued.append(entry_out)
            held.append({"path": real, "reason": f"quarantine-refused:{exc}"})
            continue
        entry_out.update(op_id=q["op_id"], purge_after=q["purge_after"])
        rescued.append(entry_out)
        reaped.append({"path": real, "outcome": "rescued-then-quarantined", "bytes": insp["bytes"], "op_id": q["op_id"]})

    if apply and batch:
        with open(f"{_cursor_path(store)}.tmp", "w", encoding="utf-8") as fh:
            fh.write(batch[-1]["path"])
        os.replace(f"{_cursor_path(store)}.tmp", _cursor_path(store))
    issues: list[str] = []
    if file_issues and apply:
        for label, count in sorted(unbacked.items()):
            iss = open_or_bump_issue(
                title=f"{count} scratch entr{'y' if count == 1 else 'ies'} in {label} hold work with no git backing",
                severity="WARN", category="scratch", fingerprint=f"scratch:unbacked:{label}",
                detail="INV-24 never deletes unbacked scratch artifacts. Adopt or delete them by hand.",
                recommended_fix="`siso-disk scratch` to list them, then `siso-disk scratch adopt <path> --archive`.",
                machine=machine, opened_by="autopilot", local_path=issues_path,
            )
            issues.append(iss["id"])
    return {
        "dry_run": not apply,
        "reaped_count": len(reaped),
        "rescued_count": len(rescued),
        "held_count": len(held),
        "active_count": active,
        "shed_bytes": shed_bytes,
        # Quarantined bytes come back only at purge (72h); report them apart from what was really shed now.
        "reclaimed_bytes": shed_bytes,
        "quarantined_bytes": sum(int(r.get("bytes", 0)) for r in reaped if r.get("op_id")),
        "unbacked": unbacked,
        "issues": issues,
        "reaped": reaped[:50],
        "rescued": rescued[:50],
        "held": held[:50],
    }


def adopt_scratch(path: str, policy: Policy, store: LeaseStore, archive: bool = True) -> dict[str, Any]:
    """`siso-disk scratch adopt <path> --archive`: move one entry into `<house>/_data/archive/YYYY-MM-DD-<slug>/`."""
    if not archive:
        raise SafetyRefusal("only `--archive` adoption is supported", 2)
    real = os.path.realpath(path)
    parent = os.path.dirname(real)
    if parent not in policy.scratch_roots:
        raise SafetyRefusal(f"{real} is not a top-level child of a declared scratch root", 2)
    level, why = policy.classify(real)
    if level == "L0":
        raise SafetyRefusal(f"L0 sacred refusal: {real} ({why})", 2)
    if store.active_owners_for_path(real):
        raise LeaseError(f"active lease holds {real}", 3)
    if any(lp == real or lp.startswith(real + os.sep) for lp in discover_live_proc_paths()):
        raise LeaseError(f"live process holds {real}", 3)
    house = house_for_path(parent)
    if house is None:
        raise SafetyRefusal(f"no house owns scratch root {parent}", 2)
    move_guard.require(real)
    st = os.lstat(real)
    archive_root = os.path.join(house, "_data", "archive")
    os.makedirs(archive_root, mode=0o755, exist_ok=True)
    if os.lstat(archive_root).st_dev != st.st_dev:
        raise SafetyRefusal("archive root is on a different device (EXDEV)", 2)
    dest = unique_dir(archive_root, f"{time.strftime('%Y-%m-%d')}-{slugify(os.path.basename(real))}")
    safe_rename(parent, os.path.basename(real), archive_root, os.path.basename(dest), st.st_dev, st.st_ino)
    rcpt = store.record_receipt(
        tenant=house_label(house), action="ADOPT_SCRATCH_ARCHIVE", level="L3", path=real,
        dest_kind="house-archive", dest_ref=dest, restore_cmd=f"mv {dest} {real}",
        proofs=[{"check": "declared-scratch-root"}, {"check": "no-lease-no-live-process"},
                {"check": "renameat2-noreplace", "dev": st.st_dev, "ino": st.st_ino}],
    )
    return {"path": real, "archived_to": dest, "receipt_id": rcpt["receipt_id"]}


def scratch_summary_text(res: dict[str, Any]) -> str:
    buf = io.StringIO()
    mode = "dry-run" if res["dry_run"] else "applied"
    buf.write(f"reaped={res['reaped_count']} rescued={res['rescued_count']} held={res['held_count']} "
              f"active={res['active_count']} ({mode})")
    return buf.getvalue()
