"""Opt-in L3 directory contracts. A remote copy alone is never permission to unlink."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

from disk_os import move_guard
from disk_os.archive import ArchiveError, require_export
from disk_os.clones import physical_key_fd
from disk_os.fs_ops import safe_rename, statx_info
from disk_os.house import TENANTS
from disk_os.leases import LeaseStore
from disk_os.mutator import QUARANTINE_HOLD_S, SafetyRefusal
from disk_os.policy import Policy
from disk_os.scanner import discover_live_proc_paths, discover_service_referenced_paths, _is_sensitive_ignored
from disk_os.fleet import GUARD_FLOOR_GIB, installed_profile

FREE_BUCKET_BYTES = 100_000_000_000
STATES = ("CLASSIFIED", "DEST_VERIFIED", "COPIED", "RESTORE_VERIFIED", "LOCAL_QUARANTINE", "PURGED")


def _require(ok, why: str) -> None:
    if not ok:
        raise SafetyRefusal(why, 4)


def _run(*cmd: str, cwd=None, env=None) -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, cwd=cwd, env=env)
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise SafetyRefusal(f"{Path(cmd[0]).name} unavailable or timed out", 4) from exc
    _require(result.returncode == 0, f"{Path(cmd[0]).name} verification or transfer failed")
    return result.stdout


def sparse_guard(st: os.stat_result) -> None:
    # st_blocks is a count of 512-byte sectors, whereas st_size is bytes.
    _require(st.st_size <= 4 * st.st_blocks * 512, "sparse file requires a sparse-aware destination")


def _contract(source: Path, policy: Policy) -> dict:
    matches = [c for c in policy.directory_contracts if Path(c.get("path", "")).expanduser() == source]
    _require(not any(source == Path(a) for a in policy.archive_roots), "cannot offload the archive root itself")
    _require(len(matches) == 1 and source.is_absolute() and source.resolve() == source, "missing or ambiguous contract")
    c = matches[0]
    _require(c.get("tenant") == policy.tenant and isinstance(c.get("owner"), str) and c["owner"].strip()
             and c.get("class") == "L3"
             and policy.classify(str(source))[0] == "L3", "only explicitly owned L3 archives qualify")
    _require(all(type(c.get(k)) is int and c[k] > 0 for k in ("ttl", "quota")), "invalid contract ttl or quota")
    _require(c.get("cold_tier") in ("vault", "hf"), "unknown or secondary-only destination")
    _require(c.get("secondary") in (None, "drive"), "unsupported secondary tier")
    require_export(c["tenant"], str(source), policy)
    return c


def _idle(root: Path, store: LeaseStore) -> None:
    _require(not store.active_owners_for_path(str(root)), "leased directory")
    for p in (*discover_live_proc_paths(), *discover_service_referenced_paths()):
        _require(not Path(p).is_relative_to(root), "live process or service reference")


def _pack(root: Path, policy: Policy, target: Path | None, original: Path | None = None) -> dict:
    """Build a deterministic tar from pinned descriptors, refusing loss of links or special metadata."""
    logical = exclusive = entries = 0
    st = root.lstat()
    newest = st.st_mtime
    _require(stat.S_ISDIR(st.st_mode) and not root.is_mount(), "expected real unmounted directory")
    offsets = set()

    def fail(exc):
        raise exc

    context = tarfile.open(target, "w", format=tarfile.PAX_FORMAT) if target else contextlib.nullcontext()
    with context as tar:
        for cur, dirs, files, fd in os.fwalk(root, onerror=fail):
            dirs.sort()
            for name in [".", *sorted(files)]:
                entries += 1
                path = Path(cur) / name
                original_path = (original or root) / path.relative_to(root)
                _require(policy.classify(str(original_path))[0] != "L0" and
                         policy.classify(str(path))[0] != "L0" and not _is_sensitive_ignored(path.name)
                         and path.name != ".git", "sacred, sensitive or repository contents")
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                _require(info.st_dev == st.st_dev and info.st_uid == os.geteuid()
                         and not getattr(info, "st_flags", 0) and not info.st_mode & 0o7000, "unsafe metadata")
                _require(not hasattr(os, "listxattr") or not os.listxattr(path, follow_symlinks=False),
                         "extended attributes need a metadata-preserving destination")
                newest = max(newest, info.st_mtime)
                entry = tarfile.TarInfo(str(Path("payload") / path.relative_to(root)))
                entry.mode, entry.mtime = stat.S_IMODE(info.st_mode), info.st_mtime
                entry.uid, entry.gid = info.st_uid, info.st_gid
                if name == ".":
                    entry.type = tarfile.DIRTYPE
                    if tar:
                        tar.addfile(entry)
                    continue
                _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "special or linked file")
                sparse_guard(info)
                logical += info.st_size
                if tar is None:
                    continue
                with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as f:
                    _require(os.path.samestat(info, os.fstat(f.fileno())), "file changed during read")
                    offset = physical_key_fd(f.fileno())
                    if offset is not None and offset not in offsets:
                        exclusive += info.st_blocks * 512
                        offsets.add(offset)
                    entry.size = info.st_size
                    tar.addfile(entry, f)
                    _require(info.st_mtime_ns == os.fstat(f.fileno()).st_mtime_ns, "file changed during copy")
            for name in dirs:
                p = Path(cur, name)
                _require(not p.is_symlink() and not p.is_mount(), "link or nested mount")
    return {"digest": _digest(target) if target else None, "logical": logical, "exclusive": exclusive,
            "newest": newest, "entries": entries}


def _digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify_volume(mount: Path, expected: str) -> None:
    _require(mount.is_absolute() and mount.resolve() == mount and mount.is_mount() and mount != Path("/"),
             "missing external Vault mount")
    _require(isinstance(expected, str) and re.fullmatch("[0-9a-fA-F-]{8,64}", expected), "missing Volume UUID")
    if sys.platform == "darwin":
        import plistlib
        actual = plistlib.loads(_run("/usr/sbin/diskutil", "info", "-plist", str(mount)).encode()).get("VolumeUUID")
    else:
        actual = _run("findmnt", "-n", "-o", "UUID", "--mountpoint", str(mount)).strip()
    _require(actual and actual.lower() == expected.lower(), "Vault Volume UUID mismatch")


def serve_vault() -> None:
    """Transport launched by restic. Verify the volume again for every connection."""
    mount = Path(os.environ["SISO_VAULT_MOUNT"])
    verify_volume(mount, os.environ["SISO_VAULT_UUID"])
    tenant = os.environ["SISO_VAULT_TENANT"]
    _require(tenant in TENANTS, "unsupported tenant")
    os.chdir(mount)
    fd = os.open(tenant, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    _require(os.fstat(fd).st_dev == os.stat(".").st_dev, "Vault repository crossed a mount")
    os.fchdir(fd)
    os.close(fd)
    os.execvp("rclone", ["rclone", "serve", "restic", "--stdio", "--append-only", "."])


class Destination:
    def __init__(self, policy: Policy, contract: dict, op: str, *, secondary: bool = False):
        self.kind = "drive" if secondary else contract["cold_tier"]
        _require(self.kind in (("drive",) if secondary else ("vault", "hf")), "unsupported tier")
        self.cfg = cfg = policy.cold_tiers.get(self.kind)
        self.op = op
        tenant = contract["tenant"]
        require_export(tenant, contract["path"], policy)
        _require(isinstance(cfg, dict) and cfg.get("tenant") == tenant, "missing dedicated tier for tenant")
        if self.kind == "vault":
            mount = Path(cfg.get("mount", ""))
            verify_volume(mount, cfg.get("volume_uuid"))
            _require(os.environ.get("RESTIC_PASSWORD_FILE"), "set RESTIC_PASSWORD_FILE locally")
            wrapper = Path(__file__).resolve().parents[1] / "bin/siso-vault-serve"
            self.env = {**os.environ, "SISO_VAULT_MOUNT": str(mount), "SISO_VAULT_UUID": cfg["volume_uuid"],
                        "SISO_VAULT_TENANT": tenant}
            self.cmd = ["restic", "--no-cache", "-r", "rclone:local:", "-o", f"rclone.program={wrapper}"]
            _run(*self.cmd, "cat", "config", env=self.env)
        elif self.kind == "hf":
            _require(tenant == "siso" and contract.get("public") is True and cfg.get("free_only") is True,
                     "HF requires explicitly public SISO data and a free-only account")
            bucket = cfg.get("bucket", "")
            _require(re.fullmatch(r"[\w-]+/[\w-]+", bucket), "invalid bucket")
            self.remote = f"hf://buckets/{bucket}/{op}"
            rows = json.loads(_run("hf", "buckets", "list", bucket.split("/")[0], "--format", "json"))
            _require(isinstance(rows, list) and any(r["id"] == bucket for r in rows)
                     and all(type(r["size"]) is int and r["size"] >= 0 for r in rows), "unknown free quota")
            self.remaining = FREE_BUCKET_BYTES - sum(r["size"] for r in rows)
        else:
            _require(secondary and cfg.get("free_only") is True, "Drive is secondary and free-only")
            name = cfg.get("remote", "")
            _require(re.fullmatch(r"[\w-]+", name), "invalid Drive remote")
            # Inspect only redacted config. No plain Drive or unencrypted fallback.
            crypt = _run("rclone", "config", "redacted", name)
            backend = re.search(r"(?m)^remote = ([\w-]+):", crypt)
            _require(backend and "type = crypt" in crypt.splitlines() and
                     "type = drive" in _run("rclone", "config", "redacted", backend[1]).splitlines(),
                     "encrypted Drive remote required")
            self.remote = f"{name}:{tenant}/{op}"
            self.remaining = json.loads(_run("rclone", "about", f"{name}:", "--json"))["free"]

    def copy(self, folder: Path) -> str:
        if self.kind == "vault":
            result = _run(*self.cmd, "backup", "--json", "--tag", self.op, "payload.tar", cwd=folder, env=self.env)
            for line in result.splitlines():
                obj = json.loads(line)
                if obj.get("message_type") == "summary" and re.fullmatch("[a-f0-9]{8,64}", obj.get("snapshot_id", "")):
                    return obj["snapshot_id"]
            raise SafetyRefusal("missing Vault snapshot")
        _require((folder / "payload.tar").stat().st_size <= self.remaining, "free quota exceeded")
        if self.kind == "hf":
            _run("hf", "sync", str(folder), self.remote)
        else:
            _run("rclone", "copy", "--immutable", str(folder), self.remote)
        return self.remote

    def restore(self, ref: str, folder: Path, digest: str) -> None:
        folder.mkdir()
        if self.kind == "vault":
            _run(*self.cmd, "restore", ref, "--target", str(folder), env=self.env)
        else:
            _require(ref == self.remote, "destination changed")
            _run(*(["hf", "sync"] if self.kind == "hf" else ["rclone", "copy"]), ref, str(folder))
        restored = folder / "payload.tar"
        _require(not restored.is_symlink() and restored.is_file() and _digest(restored) == digest,
                 "restore digest mismatch")


def _event(store: LeaseStore, op: str, state: str, ref: str = "") -> None:
    with contextlib.closing(store._connect()) as db:
        db.execute("BEGIN IMMEDIATE")
        n = db.execute("SELECT count(*) FROM offload_events WHERE op_id=?", (op,)).fetchone()[0]
        _require(STATES.index(state) == n, "out-of-order offload")
        db.execute("INSERT INTO offload_events VALUES(?,?,?,?)", (op, state, int(time.time()), ref))
        db.commit()


def offload(path: str, policy: Policy, store: LeaseStore, apply: bool = False) -> dict:
    source = Path(path).absolute()
    c = _contract(source, policy)
    _idle(source, store)
    move_guard.require(str(source))
    info = statx_info(str(source))
    state = Path(store.db_path).resolve().parent
    _require(not state.is_relative_to(source), "offload includes its own state")
    estimate = _pack(source, policy, None)
    eligible = time.time() - estimate["newest"] >= c["ttl"] or estimate["logical"] > c["quota"]
    if not apply:
        return {"eligible": eligible, "tier": c["cold_tier"], "logical_bytes": estimate["logical"]}
    _require(eligible, "within quota and TTL")
    floor = GUARD_FLOOR_GIB[installed_profile()] * 2**30
    staging = estimate["logical"] + 8192 * estimate["entries"] + 10240
    _require(shutil.disk_usage(state).free > floor + 3 * staging, "insufficient staging headroom")
    with tempfile.TemporaryDirectory(prefix="disk-offload-", dir=state) as temp:
        tmp = Path(temp)
        sending = tmp / "out"
        sending.mkdir()
        archive = sending / "payload.tar"
        data = _pack(source, policy, archive)
        _require(all(data[k] == estimate[k] for k in ("logical", "newest", "entries")), "source changed")
        _require(shutil.disk_usage(tmp).free > floor + 2 * archive.stat().st_size, "insufficient restore headroom")
        with tarfile.open(archive) as tar:
            tar.extractall(tmp / "scan", filter="data")
        _run("gitleaks", "dir", str(tmp / "scan"), "--redact", "--no-banner", cwd=tmp)
        shutil.rmtree(tmp / "scan")
        payload = {"offload": data, "contract": c, "purge_after": int(time.time()) + QUARANTINE_HOLD_S}
        op, _ = store.begin_intent("QUARANTINE", c["tenant"], str(source), None, info.dev, info.ino,
                                   payload, "QUARANTINING", info.btime_ns)
        moved = False
        try:
            _event(store, op, "CLASSIFIED")
            dest = Destination(policy, c, op)
            _event(store, op, "DEST_VERIFIED")
            ref = dest.copy(sending)
            _event(store, op, "COPIED", ref)
            dest.restore(ref, tmp / "restore", data["digest"])
            shutil.rmtree(tmp / "restore")
            if c.get("secondary") == "drive":
                secondary = Destination(policy, c, op, secondary=True)
                secondary.restore(secondary.copy(sending), tmp / "secondary", data["digest"])
                shutil.rmtree(tmp / "secondary")
            _event(store, op, "RESTORE_VERIFIED", ref)
            _idle(source, store)
            _require(_pack(source, policy, tmp / "check.tar")["digest"] == data["digest"], "source changed after snapshot")
            base = source.parent / ".siso-quarantine"
            base.mkdir(mode=0o700, exist_ok=True)
            _require(base.resolve() == base and policy.classify(str(base))[0] != "L0", "unsafe quarantine")
            slot = base / op
            slot.mkdir(mode=0o700)
            store.set_intent_dst(op, str(slot / "payload"))
            # A large transfer must never eat into the 24-hour quarantine.
            with contextlib.closing(store._connect()) as db:
                payload["purge_after"] = int(time.time()) + QUARANTINE_HOLD_S
                db.execute("UPDATE intents SET payload_json=? WHERE op_id=?", (json.dumps(payload), op))
            moved = True  # even an ambiguous post-rename failure must go through reconcile
            safe_rename(str(source.parent), source.name, str(slot), "payload", info.dev, info.ino)
            store.update_intent(op, "PENDING", "QUARANTINED", "QUARANTINED")
        except Exception:
            if not moved:
                store.update_intent(op, "PENDING", "ROLLED_BACK", "ACTIVE")
            raise
    return {"op_id": op, "state": "LOCAL_QUARANTINE", "ref": ref, "sha256": data["digest"],
            "purge_after": payload["purge_after"], "undo": f"siso-disk undo {op}"}


def verify_purge(intent: dict, store: LeaseStore, policy: Policy | None) -> None:
    """An old readback cannot prove the backup still exists or that quarantine stayed unchanged."""
    op = intent["op_id"]
    payload = intent["payload"]
    _require(policy is not None, "purge needs the original policy")
    c = _contract(Path(intent["src_path"]), policy)
    _require(c == payload["contract"] and c["tenant"] == intent["tenant"], "contract changed")
    root = Path(intent["dst_path"])
    _idle(root, store)
    with contextlib.closing(store._connect()) as db:
        events = db.execute("SELECT state,ref FROM offload_events WHERE op_id=? ORDER BY rowid", (op,)).fetchall()
    _require(tuple(r[0] for r in events) == STATES[:-1], "missing restore evidence")
    with tempfile.TemporaryDirectory(prefix="disk-verify-", dir=Path(store.db_path).parent) as temp:
        tmp = Path(temp)
        digest = payload["offload"]["digest"]
        _require(shutil.disk_usage(tmp).free > payload["offload"]["logical"] * 2 +
                 GUARD_FLOOR_GIB[installed_profile()] * 2**30, "insufficient verification headroom")
        Destination(policy, c, op).restore(events[2][1], tmp / "restore", digest)
        _idle(root, store)
        data = _pack(root, policy, tmp / "check.tar", Path(intent["src_path"]))
        _require(data["digest"] == digest, "quarantine changed")


def automatic(policy: Policy, store: LeaseStore, apply: bool) -> list[dict]:
    """Executed inside the autopilot lock. Only explicitly opted-in contracts participate."""
    results = []
    for c in policy.directory_contracts:
        if c.get("auto") is not True or not c.get("path"):
            continue
        path = os.path.expanduser(c["path"])
        if not os.path.lexists(path):
            continue
        try:
            results.append(offload(path, policy, store, apply))
        except (ArchiveError, SafetyRefusal, OSError, ValueError, KeyError) as exc:
            results.append({"state": "HOLD", "reason": type(exc).__name__})
    return results
