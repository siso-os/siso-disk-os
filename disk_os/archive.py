"""Independent off-host archival & restore verification (GitHub refs/archive/* + Restic Vault 2.0)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any

from disk_os.leases import LeaseStore

MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_DELTA_BYTES = 250 * 1024 * 1024


class ArchiveError(RuntimeError):
    def __init__(self, message: str, exit_code: int = 4) -> None:
        super().__init__(message)
        self.exit_code = exit_code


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


def archive_git_ref(
    repo_path: str,
    store: LeaseStore,
    tenant: str,
    remote: str = "origin",
    slug: str | None = None,
    require_gitleaks: bool = True,
) -> dict[str, Any]:
    """Push existing commits to pinned same-repo refs/archive/<date>-<slug> with live delta & fetch proof (INV-07)."""
    real_repo = os.path.realpath(repo_path)
    r_head = _run(["git", "-C", real_repo, "--no-optional-locks", "rev-parse", "HEAD"])
    if r_head.returncode != 0:
        raise ArchiveError(f"cannot resolve HEAD in {real_repo}")
    head_oid = r_head.stdout.strip()

    # Pin ONE identical fetch & push URL so a hijacked pushurl cannot exfiltrate before fetch verify!
    r_fetch_url = _run(["git", "-C", real_repo, "--no-optional-locks", "remote", "get-url", remote])
    r_push_url = _run(["git", "-C", real_repo, "--no-optional-locks", "remote", "get-url", "--push", remote])
    if r_fetch_url.returncode != 0 or r_push_url.returncode != 0:
        raise ArchiveError(f"remote {remote!r} not configured in {real_repo}")
    remote_url = r_fetch_url.stdout.strip()
    if r_push_url.stdout.strip() != remote_url:
        raise ArchiveError(f"remote {remote!r} pushurl differs from fetch URL; refusing unpinned push", 4)

    # Inspect committed tree objects for LFS rules & gitlink submodules (fail closed on errors).
    lfs_rules, gitlinks = _check_committed_lfs_and_gitlinks(real_repo, head_oid)
    if lfs_rules:
        raise ArchiveError(
            f"Git LFS rules in committed tree ({len(lfs_rules)}); route LFS-backed checkout to Vault", 4
        )
    if gitlinks:
        raise ArchiveError(f"repo contains {len(gitlinks)} committed submodule gitlink(s); hold/vault", 4)

    r_sub = _run(["git", "-C", real_repo, "--no-optional-locks", "submodule", "status"])
    if r_sub.returncode != 0 or r_sub.stdout.strip():
        raise ArchiveError("submodule inspection failed or submodules present; refusing archive push", 4)

    # Query LIVE destination remote heads via ls-remote (never trust stale local remote-tracking refs!).
    ls_live = _run(["git", "-C", real_repo, "--no-optional-locks", "ls-remote", "--heads", "--tags", remote_url])
    if ls_live.returncode != 0:
        raise ArchiveError(f"live ls-remote failed on {remote_url}: {ls_live.stderr.strip()}", 4)
    live_remote_oids: list[str] = []
    for line in ls_live.stdout.splitlines():
        parts = line.split()
        if parts and len(parts[0]) == 40:
            # Keep only OIDs that exist locally so rev-list/gitleaks can exclude them cleanly.
            chk = _run(["git", "-C", real_repo, "--no-optional-locks", "cat-file", "-e", f"{parts[0]}^{{commit}}"])
            if chk.returncode == 0:
                live_remote_oids.append(parts[0])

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
        for line in cat.stdout.splitlines():
            try:
                sz = int(line.strip())
            except ValueError:
                continue
            if sz > MAX_FILE_BYTES:
                raise ArchiveError(f"outgoing blob {sz} B exceeds 25 MiB cap; route to Vault", 4)
            total_delta += sz
        if total_delta > MAX_DELTA_BYTES:
            raise ArchiveError(f"outgoing delta {total_delta} B exceeds 250 MiB cap; route to Vault", 4)

    # Mandatory gitleaks git history scan strictly against LIVE destination remote commits!
    gl_bin = shutil.which("gitleaks")
    if require_gitleaks and not gl_bin:
        raise ArchiveError("gitleaks binary missing; refusing unverified push", 4)
    rev_spec = " ".join(rev_args)
    if gl_bin:
        gl = _run(
            [gl_bin, "git", real_repo, f"--log-opts={rev_spec}", "--exit-code", "42", "--no-banner", "--redact"]
        )
        if gl.returncode == 42:
            raise ArchiveError("gitleaks detected secret in outgoing git history; push refused", 4)
        if gl.returncode != 0:
            raise ArchiveError(f"gitleaks failed ({gl.returncode}): {gl.stderr.strip()}", 4)

    safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", slug or os.path.basename(real_repo)).strip("-") or "lane"
    date_str = time.strftime("%Y-%m-%d", time.gmtime())
    archive_ref = f"refs/archive/{date_str}-{safe_slug}"

    # Verify ref does not already exist on pinned remote_url.
    ls_rem = _run(["git", "-C", real_repo, "--no-optional-locks", "ls-remote", "--refs", remote_url, archive_ref])
    if ls_rem.returncode != 0:
        raise ArchiveError(f"ls-remote preflight failed: {ls_rem.stderr.strip()}", 4)
    if ls_rem.stdout.strip():
        raise ArchiveError(f"archive ref already exists on {remote_url}: {archive_ref}", 4)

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
        raise ArchiveError(f"expected-absent archive push failed: {push.stderr.strip()}", 4)

    # Independent verification: fresh empty temp repo fetch + exact OID readback!
    with tempfile.TemporaryDirectory(prefix="siso-disk-verify-") as tmp:
        _run(["git", "init", "-q", tmp])
        ft = _run(["git", "-C", tmp, "fetch", "--depth=1", remote_url, archive_ref])
        if ft.returncode != 0:
            raise ArchiveError(f"fresh-repo fetch verification failed: {ft.stderr.strip()}", 4)
        fh = _run(["git", "-C", tmp, "rev-parse", "FETCH_HEAD"])
        fetched_oid = fh.stdout.strip()
        if fetched_oid != head_oid:
            raise ArchiveError(f"OID mismatch after fetch: expected {head_oid}, got {fetched_oid}", 4)

    rcpt = store.record_receipt(
        tenant=tenant,
        action="ARCHIVE_GITHUB_REF",
        level="L2",
        path=real_repo,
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
    allowed_tenants: tuple[str, ...] = ("siso", "halo", "default", "test"),
    allowed_source_prefixes: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Offload a path to per-tenant Restic Vault (local or SSH rclone --append-only) + typed restore check."""
    norm_tenant = tenant.strip().lower()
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
    if rclone_ssh_host:
        base_cmd.extend(["-o", f"rclone.program=ssh {rclone_ssh_host}"])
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

    rclone_flag = f"-o rclone.program='ssh {rclone_ssh_host}' " if rclone_ssh_host else ""
    restore_cmd = f"restic {rclone_flag}-r {repo_spec} restore {snap_id} --target /tmp/restore-{snap_id[:8]}"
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
