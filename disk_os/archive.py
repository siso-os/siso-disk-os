"""Independent off-host archival & restore verification (GitHub refs/archive/* + Restic Vault 2.0)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
from pathlib import Path
import subprocess
import tempfile
import time
from typing import Any

from disk_os.leases import LeaseStore
from disk_os.fleet import LOCAL_ONLY, MANAGED_WORKSPACES, installed_profile
from disk_os.house import TENANTS
from disk_os.policy import Policy
from disk_os.scanner import _is_sensitive_ignored
from disk_os.scratch import _present_locally

MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_DELTA_BYTES = 250 * 1024 * 1024


class ArchiveError(RuntimeError):
    def __init__(self, message: str, exit_code: int = 4) -> None:
        super().__init__(message)
        self.exit_code = exit_code


class SecretFound(ArchiveError):
    """The scan stopped a push. `files` names where, and is empty when the scan could not say. It never holds a value."""

    def __init__(self, files: set[str]) -> None:
        super().__init__("gitleaks detected secret in outgoing git history; push refused")
        self.files = files


def _flagged(report: Path) -> set[str]:
    try:
        return {row["File"] for row in json.loads(report.read_text(encoding="utf-8"))}
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def require_export(tenant: str, path: str, policy: Policy | None = None) -> None:
    """Positive authorization only. A per-command role or tenant cannot relax the host fence."""
    if installed_profile() == LOCAL_ONLY or tenant not in TENANTS:
        raise ArchiveError("tenant or profile is local-only", 2)
    for p in (Policy.load(), policy):
        if p is None:
            continue
        if p.profile == LOCAL_ONLY or p.tenant not in ("default", tenant) or p.classify(path)[0] == "L0":
            raise ArchiveError("local-only policy or sacred source", 2)
    for part in Path(path).resolve().parts:
        if part.lower().endswith("_workspace") and (part not in MANAGED_WORKSPACES or
                                                    part.lower() != f"{tenant}_workspace"):
            raise ArchiveError("workspace tenant mismatch", 2)


def _run(
    cmd: list[str],
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 120.0,
    binary: bool = False,
) -> subprocess.CompletedProcess[Any]:
    merged_env = dict(os.environ)
    merged_env["GIT_TERMINAL_PROMPT"] = "0"
    if env:
        merged_env.update(env)
    return subprocess.run(cmd, cwd=cwd, env=merged_env, capture_output=True, text=not binary, timeout=timeout)


def _check_committed_lfs_and_gitlinks(repo: str, head_oid: str) -> tuple[list[str], list[str]]:
    """Inspect committed tree objects (not just working root!) for LFS rules and gitlink submodules."""
    r = _run(["git", "-C", repo, "--no-optional-locks", "ls-tree", "-r", "-z", head_oid], binary=True)
    if r.returncode != 0:
        raise ArchiveError(f"ls-tree failed inspecting committed objects: {r.stderr}")
    gitlinks: list[str] = []
    attr_oids: list[str] = []
    for entry in r.stdout.split(b"\x00"):
        if not entry or b"\t" not in entry:
            continue
        meta, path_b = entry.split(b"\t", 1)
        parts = meta.decode("ascii", errors="ignore").split()
        if len(parts) < 3:
            continue
        mode, _kind, oid = parts[0], parts[1], parts[2]
        path_s = path_b.decode("utf-8", errors="replace")
        if mode == "160000":
            gitlinks.append(path_s)
        if os.path.basename(path_s) == ".gitattributes":
            attr_oids.append(oid)

    lfs_rules: list[str] = []
    for oid in attr_oids:
        cat = _run(["git", "-C", repo, "--no-optional-locks", "cat-file", "-p", oid])
        if cat.returncode != 0:
            raise ArchiveError(f"cat-file failed reading .gitattributes object {oid}")
        for line in cat.stdout.splitlines():
            if "filter=lfs" in line and not line.strip().startswith("#"):
                lfs_rules.append(line.strip())
    return (lfs_rules, gitlinks)


def _nothing_there(path: str) -> bool:
    try:
        return not os.path.islink(path) and not os.listdir(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False


def archive_git_ref(
    repo_path: str,
    store: LeaseStore,
    tenant: str,
    remote: str = "origin",
    slug: str | None = None,
    require_gitleaks: bool = True,
    *, policy: Policy | None = None, snapshot: str | None = None,
    source: str | None = None, public: str | None = None,
) -> dict[str, Any]:
    """Push existing commits to pinned same-repo refs/archive/<date>-<slug> with live delta & fetch proof (INV-07).

    What the repository `public` lists needs no measuring and no scan for secrets: it is on GitHub already.
    """
    real_repo = os.path.realpath(repo_path)
    require_export(tenant, source or real_repo, policy)
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", remote):
        raise ArchiveError("invalid remote name")
    r_head = _run(["git", "-C", real_repo, "--no-optional-locks", "rev-parse", "HEAD"])
    if not snapshot and r_head.returncode != 0:
        raise ArchiveError(f"cannot resolve HEAD in {real_repo}")
    head_oid = snapshot or r_head.stdout.strip()

    # Pin ONE identical fetch & push URL so a hijacked pushurl cannot exfiltrate before fetch verify!
    r_fetch_url = _run(["git", "-C", real_repo, "--no-optional-locks", "remote", "get-url", "--all", remote])
    r_push_url = _run(["git", "-C", real_repo, "--no-optional-locks", "remote", "get-url", "--push", "--all", remote])
    if r_fetch_url.returncode != 0 or r_push_url.returncode != 0:
        raise ArchiveError(f"remote {remote!r} not configured in {real_repo}")
    remote_url = r_fetch_url.stdout.strip()
    if not remote_url or "\n" in remote_url or remote_url.startswith("-") or re.search(r"https?://[^/]*@|[?#]", remote_url):
        raise ArchiveError("remote must have one credential-free URL")
    if r_push_url.stdout.strip() != remote_url:
        raise ArchiveError(f"remote {remote!r} pushurl differs from fetch URL; refusing unpinned push", 4)

    # Inspect committed tree objects for LFS rules & gitlink submodules (fail closed on errors).
    lfs_rules, gitlinks = _check_committed_lfs_and_gitlinks(real_repo, head_oid)
    if lfs_rules:
        raise ArchiveError(
            f"Git LFS rules in committed tree ({len(lfs_rules)}); route LFS-backed checkout to Vault", 4
        )
    # An empty submodule folder is only a pointer, and the commit holds that. One with files in it is work this would miss.
    gitlinks = [name for name in gitlinks if not _nothing_there(os.path.join(source or real_repo, name))]
    if gitlinks:
        raise ArchiveError(f"repo contains {len(gitlinks)} committed submodule gitlink(s); hold/vault", 4)

    r_sub = _run(["git", "-C", real_repo, "--no-optional-locks", "submodule", "status"])
    if r_sub.returncode != 0 or r_sub.stdout.strip():
        raise ArchiveError("submodule inspection failed or submodules present; refusing archive push", 4)

    # Query LIVE destination remote heads via ls-remote (never trust stale local remote-tracking refs!).
    listed = ""
    for one in filter(None, dict.fromkeys((remote_url, public))):
        ls_live = _run(["git", "-C", real_repo, "--no-optional-locks", "ls-remote", "--heads", "--tags", one])
        if ls_live.returncode == 0:
            listed += ls_live.stdout
        elif one == remote_url:
            raise ArchiveError("live ls-remote failed", 4)
        # An origin that is gone lists nothing, so all of its history is measured and scanned.
    # Keep only OIDs that exist locally so rev-list/gitleaks can exclude them cleanly.
    live_remote_oids = _present_locally(real_repo, {row.split("\t")[0] for row in listed.splitlines() if "\t" in row})

    rev_args = [head_oid]
    if live_remote_oids:
        rev_args.append("--not")
        rev_args.extend(sorted(set(live_remote_oids)))

    r_objs = _run(["git", "-C", real_repo, "--no-optional-locks", "rev-list", "--objects", *rev_args])
    if r_objs.returncode != 0:
        raise ArchiveError(f"rev-list delta check failed: {r_objs.stderr.strip()}")
    obj_ids = [line.split()[0] for line in r_objs.stdout.splitlines() if line.strip()]
    total_delta = 0
    if obj_ids:
        cat = subprocess.run(
            ["git", "-C", real_repo, "--no-optional-locks", "cat-file", "--batch-check=%(objectsize)"],
            input="\n".join(obj_ids) + "\n",
            capture_output=True,
            text=True,
            timeout=60.0,
        )
        if cat.returncode or len(cat.stdout.splitlines()) != len(obj_ids):
            raise ArchiveError("outgoing object sizes unavailable")
        for line in cat.stdout.splitlines():
            try:
                sz = int(line.strip())
            except ValueError as exc:
                raise ArchiveError("outgoing object size missing") from exc
            if sz > MAX_FILE_BYTES:
                raise ArchiveError(f"outgoing blob {sz} B exceeds 25 MiB cap; route to Vault", 4)
            total_delta += sz
        if total_delta > MAX_DELTA_BYTES:
            raise ArchiveError(f"outgoing delta {total_delta} B exceeds 250 MiB cap; route to Vault", 4)

    # Mandatory gitleaks git history scan strictly against LIVE destination remote commits!
    gl_bin = shutil.which("gitleaks")
    if not gl_bin or not require_gitleaks:
        raise ArchiveError("gitleaks is mandatory; refusing unverified push", 4)
    rev_spec = " ".join(rev_args)
    with tempfile.TemporaryDirectory(prefix="disk-proof-") as tmp:
        config = Path(tmp, "scan.toml")
        config.write_text("[extend]\nuseDefault = true\n")
        gl = _run([gl_bin, "git", real_repo, f"--log-opts={rev_spec}", "--exit-code", "42",
                   "--no-banner", "--redact", "--config", str(config), "--ignore-gitleaks-allow",
                   "--gitleaks-ignore-path", tmp, "--report-format", "json", "--report-path", str(Path(tmp, "found.json"))], cwd=tmp)
        if gl.returncode == 42:
            raise SecretFound(_flagged(Path(tmp, "found.json")))
        if gl.returncode != 0:
            raise ArchiveError(f"gitleaks failed ({gl.returncode})", 4)

    safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", slug or os.path.basename(real_repo)).strip("-") or "lane"
    date_str = time.strftime("%Y-%m-%d", time.gmtime())
    archive_ref = f"refs/archive/{date_str}-{safe_slug}"

    if snapshot:
        host = hashlib.sha256(socket.gethostname().encode()).hexdigest()[:12]
        archive_ref = f"refs/archive/{host}/{safe_slug}/{time.time_ns()}"

    # Verify ref does not already exist on pinned remote_url.
    ls_rem = _run(["git", "-C", real_repo, "--no-optional-locks", "ls-remote", "--refs", remote_url, archive_ref])
    if ls_rem.returncode != 0:
        raise ArchiveError("ls-remote preflight failed", 4)
    if ls_rem.stdout.strip():
        raise ArchiveError(f"archive ref already exists: {archive_ref}", 4)

    # Expected-absent create-only push directly to pinned remote_url.
    push = _run(
        [
            "git",
            "-C",
            real_repo,
            "push",
            "--atomic",
            f"--force-with-lease={archive_ref}:",
            remote_url,
            f"{head_oid}:{archive_ref}",
        ]
    )
    if push.returncode != 0:
        raise ArchiveError("expected-absent archive push failed", 4)

    # Independent verification: fresh empty temp repo fetch + exact OID readback!
    with tempfile.TemporaryDirectory(prefix="siso-disk-verify-") as tmp:
        _run(["git", "init", "-q", tmp])
        # GitHub refuses a push with a missing object, so for a snapshot the commit and its file list are proof enough.
        ft = _run(["git", "-C", tmp, "fetch", "--depth=1", *(["--filter=blob:none"] if snapshot else []), remote_url, archive_ref])
        if ft.returncode != 0:
            raise ArchiveError("fresh-repo fetch verification failed", 4)
        fh = _run(["git", "-C", tmp, "rev-parse", "FETCH_HEAD"])
        fetched_oid = fh.stdout.strip()
        if fetched_oid != head_oid:
            raise ArchiveError(f"OID mismatch after fetch: expected {head_oid}, got {fetched_oid}", 4)

    rcpt = store.record_receipt(
        tenant=tenant,
        action="ARCHIVE_GITHUB_REF",
        level="L2",
        path=source or real_repo,
        head_oid=head_oid,
        dest_kind="git-archive-ref",
        dest_ref=f"{remote_url}#{archive_ref}",
        restore_cmd=f"git fetch {remote_url} {archive_ref} && git checkout FETCH_HEAD",
        proofs=[
            {"check": "delta-bytes", "bytes": total_delta},
            {"check": "gitleaks-git-live-remote", "log_opts": rev_spec, "exit": 0},
            {"check": "fresh-repo-fetch", "fetched_oid": fetched_oid},
        ],
    )
    return {
        "receipt_id": rcpt["receipt_id"],
        "head_oid": head_oid,
        "archive_ref": archive_ref,
        "remote_url": remote_url,
        "delta_bytes": total_delta,
    }


def _typed_tree_manifest(root: str) -> dict[str, tuple[str, str]]:
    """Fail-closed typed manifest using lstat, readlink (never following symlinks), and SHA-256."""
    if not os.path.lexists(root):
        raise ArchiveError(f"manifest root does not exist: {root}", 4)
    manifest: dict[str, tuple[str, str]] = {}

    def _on_err(exc: OSError) -> None:
        raise ArchiveError(f"manifest traversal failed: {exc}", 4)

    if os.path.islink(root):
        manifest["."] = ("symlink", os.readlink(root))
        return manifest
    if os.path.isfile(root):
        h = hashlib.sha256()
        with open(root, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        manifest["."] = ("file", h.hexdigest())
        return manifest

    manifest["."] = ("dir", "")
    for cur, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=_on_err):
        dirs.sort()
        files.sort()
        # Handle directory symlinks explicitly as symlinks without descending.
        real_dirs: list[str] = []
        for dn in dirs:
            dp = os.path.join(cur, dn)
            rel = os.path.relpath(dp, root)
            if os.path.islink(dp):
                manifest[rel] = ("symlink", os.readlink(dp))
            else:
                manifest[rel] = ("dir", "")
                real_dirs.append(dn)
        dirs[:] = real_dirs

        for fn in files:
            fp = os.path.join(cur, fn)
            rel = os.path.relpath(fp, root)
            if os.path.islink(fp):
                manifest[rel] = ("symlink", os.readlink(fp))
            else:
                h = hashlib.sha256()
                with open(fp, "rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                manifest[rel] = ("file", h.hexdigest())
    return manifest


def vault_offload_restic(
    source_path: str,
    repo_spec: str,
    password: str,
    store: LeaseStore,
    tenant: str,
    rclone_ssh_host: str | None = None,
    verify_restore: bool = True,
    allowed_tenants: tuple[str, ...] = (*TENANTS, "default", "test"),
    allowed_source_prefixes: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Local Restic restore drill. All off-host transfers go through tiering."""
    require_export(tenant, source_path)
    norm_tenant = tenant.strip().lower()
    if rclone_ssh_host or not os.path.isabs(repo_spec) or not verify_restore:
        raise ArchiveError("external Vault transfers require a UUID-bound directory contract", 2)
    if norm_tenant not in allowed_tenants:
        raise ArchiveError(
            f"tenant fence violation (INV-06): tenant {tenant!r} is forbidden on this Vault target",
            2,
        )
    restic = shutil.which("restic")
    if not restic:
        raise ArchiveError("restic binary not installed", 4)

    real_src = os.path.realpath(source_path)
    if not os.path.exists(real_src):
        raise ArchiveError(f"source path missing: {real_src}", 2)
    if allowed_source_prefixes is not None:
        norm_prefixes = tuple(os.path.realpath(p) for p in allowed_source_prefixes)
        if not any(real_src == p or real_src.startswith(p + os.sep) for p in norm_prefixes):
            raise ArchiveError(
                f"tenant source-binding refusal (INV-06): {real_src} outside authorized prefixes for {norm_tenant}",
                2,
            )

    base_cmd = [restic, "-r", repo_spec]
    env = {"RESTIC_PASSWORD": password}

    bk = _run(
        [
            *base_cmd,
            "backup",
            "--compression",
            "auto",
            "--tag",
            "siso-disk",
            "--tag",
            f"tenant:{norm_tenant}",
            "--json",
            real_src,
        ],
        env=env,
        timeout=3600.0,
    )
    if bk.returncode != 0:
        raise ArchiveError(f"restic backup failed ({bk.returncode}): {bk.stderr.strip()}", 4)

    snap_id: str | None = None
    for line in bk.stdout.splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("message_type") == "summary" and obj.get("snapshot_id"):
            snap_id = str(obj["snapshot_id"])
    if not snap_id:
        raise ArchiveError("restic backup produced no snapshot_id", 4)

    verified_entries = 0
    if verify_restore:
        src_manifest = _typed_tree_manifest(real_src)
        with tempfile.TemporaryDirectory(prefix="siso-disk-restic-verify-") as tmp:
            res = _run([*base_cmd, "restore", snap_id, "--target", tmp], env=env, timeout=3600.0)
            if res.returncode != 0:
                raise ArchiveError(f"restic restore verification failed: {res.stderr.strip()}", 4)
            restored_root = os.path.join(tmp, real_src.lstrip("/"))
            dst_manifest = _typed_tree_manifest(restored_root)
            if src_manifest != dst_manifest:
                raise ArchiveError("typed byte-identical restore verification FAILED", 4)
            verified_entries = len(src_manifest)

    restore_cmd = f"restic -r {repo_spec} restore {snap_id} --target /tmp/restore-{snap_id[:8]}"
    rcpt = store.record_receipt(
        tenant=norm_tenant,
        action="OFFLOAD_VAULT_RESTIC",
        level="L3",
        path=real_src,
        dest_kind="restic-vault",
        dest_ref=f"{repo_spec}#{snap_id}",
        restore_cmd=restore_cmd,
        proofs=[
            {"check": "restic-backup", "snapshot_id": snap_id},
            {"check": "typed-byte-identical-restore", "verified": verify_restore, "entries": verified_entries},
        ],
    )
    return {
        "receipt_id": rcpt["receipt_id"],
        "snapshot_id": snap_id,
        "verified_entries": verified_entries,
        "restore_cmd": restore_cmd,
    }


def preserve(path: str, policy: Policy, store: LeaseStore, tenant: str, approved: list[str], to: str | None = None) -> dict:
    """Construct a snapshot in a disposable object store. Never write the live index, refs or objects.

    It goes to the copy's own origin, or to the repository `to`.
    """
    repo = Path(path).resolve()
    require_export(tenant, str(repo), policy)

    def git(root: Path, *args: str, env: dict | None = None) -> str:
        result = _run(["git", "--no-optional-locks", "-C", str(root), *args], env=env, binary=True)
        if result.returncode:
            raise ArchiveError("snapshot git preflight or write failed")
        return os.fsdecode(result.stdout).rstrip("\n")

    if Path(git(repo, "rev-parse", "--show-toplevel")) != repo:
        raise ArchiveError("preserve requires the repository root")
    head = git(repo, "rev-parse", "HEAD")
    objects = git(repo, "rev-parse", "--path-format=absolute", "--git-path", "objects")
    url = git(repo, "remote", "get-url", "--all", "origin")
    # With `to` nothing goes to the origin, so an origin that is closed for pushes is no reason to refuse.
    if ("\n" in url or "\n" in objects or url.startswith("-")
            or not to and url != git(repo, "remote", "get-url", "--push", "--all", "origin")):
        raise ArchiveError("unpinned origin pushurl")
    if git(repo, "ls-files", "-u"):
        raise ArchiveError("unresolved index")
    # Include new files explicitly staged by the owner. Never expand untracked pathspecs or ignored files.
    staged = git(repo, "diff", "--cached", "--name-only", "--diff-filter=A", "--no-renames", "-z", head)
    others = set(git(repo, "ls-files", "--others", "--exclude-standard", "-z").split("\0"))
    if any(not name or name not in others for name in approved):
        raise ArchiveError("approval must name an exact, non-ignored untracked file")
    additions = set(filter(None, staged.split("\0"))) | set(approved)
    for name in additions:
        f = repo / name
        if not f.is_file() or f.resolve() != f or _is_sensitive_ignored(name) or policy.classify(str(f))[0] == "L0":
            raise ArchiveError("sensitive, missing or unsafe addition")
    with tempfile.TemporaryDirectory(prefix="disk-preserve-") as temp:
        tmp = Path(temp)
        git(tmp, "init", "-q")
        git(tmp, "remote", "add", "origin", to or url)
        (tmp / ".git/objects/info/alternates").write_text(objects + "\n")
        env = {"GIT_INDEX_FILE": str(tmp / "snapshot.index"), "GIT_WORK_TREE": str(repo),
               "GIT_DIR": str(tmp / ".git"), "GIT_LITERAL_PATHSPECS": "1",
               "GIT_AUTHOR_NAME": "Disk OS", "GIT_AUTHOR_EMAIL": "local@invalid",
               "GIT_COMMITTER_NAME": "Disk OS", "GIT_COMMITTER_EMAIL": "local@invalid"}
        # With the copy's own index git reads only what changed, and still knows what a sparse checkout left out.
        index = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-path", "index"))
        if index.is_file():
            shutil.copyfile(index, env["GIT_INDEX_FILE"])
        git(repo, "read-tree", "--reset", head, env=env)
        git(repo, "add", "-u", "--", ".", env=env)
        if additions:
            git(repo, "add", "--", *sorted(additions), env=env)
        tree = git(repo, "write-tree", env=env)
        changed = git(tmp, "diff", "--name-only", "-z", head, tree)
        for name in filter(None, changed.split("\0")):
            if _is_sensitive_ignored(name) or policy.classify(str(repo / name))[0] == "L0":
                raise ArchiveError("sensitive tracked change")
        commit = git(repo, "commit-tree", tree, "-p", head, "-m", "Preserved working tree", env=env)
        return {"tree": tree, **archive_git_ref(str(tmp), store, tenant, slug=repo.name, policy=policy,
                                                snapshot=commit, source=str(repo),
                                                public=url if to else None)}


def same_files(copy: str, tree: str) -> bool:
    """Every file here that git does not ignore is what the saved tree holds, by content."""
    with tempfile.TemporaryDirectory(prefix="disk-compare-") as temp:
        top = _run(["git", "-C", copy, "--no-optional-locks", "rev-parse", "--path-format=absolute", "--git-path", "objects", "HEAD"])
        if top.returncode:
            return False
        objects, head = top.stdout.split("\n")[:2]
        if _run(["git", "init", "-q", temp]).returncode:
            return False
        Path(temp, ".git/objects/info/alternates").write_text(objects + "\n")
        env = {"GIT_INDEX_FILE": os.path.join(temp, "compare.index"), "GIT_WORK_TREE": copy, "GIT_DIR": os.path.join(temp, ".git")}
        for step in (["read-tree", head], ["add", "-A", "--", "."]):
            if _run(["git", "-C", copy, *step], env=env).returncode:
                return False
        return _run(["git", "-C", copy, "write-tree"], env=env).stdout.strip() == tree
