"""Zero-copy project kernels (CoW reflink/clonefile dep cloning + safe local SQLite compaction)."""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import fcntl
import hashlib
import os
import platform
import shutil
import sqlite3
import subprocess
import time
import uuid
from typing import Any

from disk_os.btrfs import detect_engine
from disk_os.fs_ops import FsOpError, run_lock, safe_rename, safe_rmdir_beneath
from disk_os.leases import LeaseStore
from disk_os.mutator import SafetyRefusal
from disk_os.policy import Policy
from disk_os.scanner import _bounded_tree_size

SF_DATALESS = 0x40000000
CLONE_NOFOLLOW = 0x0001
F_FULLFSYNC = 51  # Darwin fcntl F_FULLFSYNC
ALLOWED_CLONE_TARGETS = frozenset({"node_modules", "target"})
ALLOWED_COMPACT_FS_TYPES = frozenset({"btrfs", "apfs", "ext4", "xfs"})


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_dataless(path: str) -> bool:
    """Detect macOS iCloud/File Provider dataless placeholders so we never trigger downloads or corrupt clones."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_flags", 0) & SF_DATALESS)


def _has_linux_nocow(path: str) -> bool:
    """Check Linux ext/btrfs NOCOW (`C`) file attribute via lsattr (Btrfs refuses reflink across COW/NOCOW)."""
    if platform.system() != "Linux":
        return False
    lsattr = shutil.which("lsattr")
    if not lsattr:
        return False
    try:
        r = subprocess.run([lsattr, "-d", path], capture_output=True, text=True, timeout=2.0)
        if r.returncode != 0 or not r.stdout.strip():
            return False
        attrs = r.stdout.strip().split(None, 1)[0]
        return "C" in attrs
    except (OSError, subprocess.SubprocessError):
        return False


def _mark_nocow_dir(dir_path: str, fs_type: str) -> bool:
    """Best-effort `chattr +C` on an empty Linux Btrfs staging dir: files created inside inherit NOCOW, so the
    `VACUUM INTO` copy is written once instead of fragmenting under copy-on-write. Never fatal."""
    if platform.system() != "Linux" or fs_type != "btrfs":
        return False
    chattr = shutil.which("chattr")
    if not chattr:
        return False
    try:
        if os.listdir(dir_path):
            return _has_linux_nocow(dir_path)  # +C only applies to files created afterwards
        r = subprocess.run([chattr, "+C", dir_path], capture_output=True, text=True, timeout=2.0)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and _has_linux_nocow(dir_path)


def _detect_local_fs_type(path: str) -> str:
    """Determine exact mount filesystem type via /proc/mounts (Linux) or statfs/df (Darwin); rejects tmpfs/nfs/fuse."""
    real = os.path.realpath(path)
    if platform.system() == "Linux" and os.path.isfile("/proc/mounts"):
        best_mp = ""
        best_fs = "unknown"
        try:
            with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    mp = parts[1].replace("\\040", " ")
                    fstype = parts[2].lower()
                    if real == mp or real.startswith(mp.rstrip("/") + "/") or mp == "/":
                        if len(mp) >= len(best_mp):
                            best_mp = mp
                            best_fs = fstype
        except OSError:
            return "unknown"
        return best_fs

    if platform.system() == "Darwin":
        try:
            r = subprocess.run(["df", "-T", real], capture_output=True, text=True, timeout=2.0)
            if r.returncode == 0:
                lines = r.stdout.splitlines()
                if len(lines) >= 2:
                    cols = lines[-1].split()
                    if len(cols) >= 2:
                        return cols[1].lower()
        except (OSError, subprocess.SubprocessError):
            pass
    return "unknown"


def _fsync_file(path: str) -> None:
    """Force file data to durable storage (F_FULLFSYNC on Darwin, os.fsync on Linux)."""
    fd = os.open(path, os.O_RDONLY)
    try:
        if platform.system() == "Darwin":
            try:
                fcntl.fcntl(fd, F_FULLFSYNC)
            except OSError:
                os.fsync(fd)
        else:
            os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(dir_path: str) -> None:
    fd = os.open(dir_path, os.O_RDONLY)
    try:
        if platform.system() == "Darwin":
            try:
                fcntl.fcntl(fd, F_FULLFSYNC)
            except OSError:
                os.fsync(fd)
        else:
            os.fsync(fd)
    finally:
        os.close(fd)


def _pnpm_store_dir(path: str) -> str | None:
    """Read storeDir from node_modules/.modules.yaml if present."""
    mod_yaml = os.path.join(path, "node_modules", ".modules.yaml")
    if not os.path.isfile(mod_yaml):
        return None
    try:
        with open(mod_yaml, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                s = line.strip()
                if s.startswith("storeDir:"):
                    val = s.split(":", 1)[1].strip().strip("'\"")
                    return os.path.realpath(val) if val else None
    except OSError:
        return None
    return None


def _resolve_target_pnpm_store(dst_root: str) -> str | None:
    pnpm = shutil.which("pnpm")
    if not pnpm:
        return None
    try:
        r = subprocess.run(
            [pnpm, "store", "path"],
            cwd=dst_root,
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        if r.returncode == 0 and r.stdout.strip():
            return os.path.realpath(r.stdout.strip().splitlines()[-1].strip())
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _verify_lockfile_match(src_root: str, dst_root: str, target: str) -> tuple[bool, str, dict[str, str]]:
    """Compare destination's declared lockfile against source's INSTALLED lockfile (never declared-vs-declared)."""
    meta: dict[str, str] = {}
    if target == "node_modules":
        pnpm_inst = os.path.join(src_root, "node_modules", ".pnpm", "lock.yaml")
        pnpm_decl = os.path.join(dst_root, "pnpm-lock.yaml")
        npm_inst = os.path.join(src_root, "node_modules", ".package-lock.json")
        npm_decl = os.path.join(dst_root, "package-lock.json")

        if os.path.isfile(pnpm_decl):
            if not os.path.isfile(pnpm_inst):
                return (False, "source-missing-installed-pnpm-lock", meta)
            h_src = _sha256_file(pnpm_inst)
            h_dst = _sha256_file(pnpm_decl)
            meta = {"kind": "pnpm", "src_installed_sha": h_src[:16], "dst_declared_sha": h_dst[:16]}
            if h_src != h_dst:
                return (False, "lockfile-sha256-mismatch:pnpm", meta)
            src_store = _pnpm_store_dir(src_root)
            dst_store = _resolve_target_pnpm_store(dst_root)
            if src_store and dst_store and src_store != dst_store:
                meta["src_store"] = src_store
                meta["dst_store"] = dst_store
                return (False, "pnpm-store-dir-mismatch", meta)
            return (True, "ok:pnpm", meta)

        if os.path.isfile(npm_decl):
            if not os.path.isfile(npm_inst):
                return (False, "source-missing-installed-npm-lock", meta)
            h_src = _sha256_file(npm_inst)
            h_dst = _sha256_file(npm_decl)
            meta = {"kind": "npm", "src_installed_sha": h_src[:16], "dst_declared_sha": h_dst[:16]}
            if h_src != h_dst:
                return (False, "lockfile-sha256-mismatch:npm", meta)
            return (True, "ok:npm", meta)

        return (False, "no-supported-lockfile-in-destination", meta)

    if target == "target":
        src_lock = os.path.join(src_root, "Cargo.lock")
        dst_lock = os.path.join(dst_root, "Cargo.lock")
        if not (os.path.isfile(src_lock) and os.path.isfile(dst_lock)):
            return (False, "missing-Cargo.lock", meta)
        h_src = _sha256_file(src_lock)
        h_dst = _sha256_file(dst_lock)
        rustc_ver = ""
        rustc = shutil.which("rustc")
        if rustc:
            try:
                rustc_ver = subprocess.check_output([rustc, "-vV"], text=True, timeout=2.0).strip()
            except (OSError, subprocess.SubprocessError):
                pass
        meta = {
            "kind": "cargo",
            "src_lock_sha": h_src[:16],
            "dst_lock_sha": h_dst[:16],
            "rustc_sha": hashlib.sha256(rustc_ver.encode("utf-8")).hexdigest()[:12] if rustc_ver else "unknown",
        }
        if h_src != h_dst:
            return (False, "lockfile-sha256-mismatch:cargo", meta)
        return (True, "ok:cargo", meta)

    return (False, f"unsupported-target:{target}", meta)


def _macos_clonefile(src_path: str, dst_path: str) -> None:
    """Invoke macOS clonefile(2) directly with CLONE_NOFOLLOW (never cp -c which silently falls back)."""
    libc_name = ctypes.util.find_library("System") or "/usr/lib/libSystem.B.dylib"
    libc = ctypes.CDLL(libc_name, use_errno=True)
    libc.clonefile.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
    libc.clonefile.restype = ctypes.c_int
    rc = libc.clonefile(os.fsencode(src_path), os.fsencode(dst_path), CLONE_NOFOLLOW)
    if rc != 0:
        err = ctypes.get_errno()
        msg = os.strerror(err) if err else "unknown"
        if err in (errno.EXDEV, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL, errno.EEXIST):
            raise SafetyRefusal(f"clonefile(2) refused ({errno.errorcode.get(err, err)}: {msg}); zero-copy unavailable", 3)
        raise FsOpError(f"clonefile(2) failed ({err}: {msg})", 4)


def _linux_reflink_clone(src_path: str, dst_path: str) -> None:
    """Invoke GNU cp -a --reflink=always (never --reflink=auto which silently falls back to full byte copy)."""
    cp_bin = shutil.which("cp") or "/usr/bin/cp"
    try:
        r = subprocess.run(
            [cp_bin, "-a", "--reflink=always", "--", src_path, dst_path],
            capture_output=True,
            text=True,
            timeout=180.0,
        )
    except subprocess.TimeoutExpired:
        raise SafetyRefusal("reflink clone timed out after 180s", 4)
    if r.returncode != 0:
        err = (r.stderr or r.stdout or "cp failed").strip().splitlines()[-1]
        raise SafetyRefusal(f"reflink clone refused ({err}); zero-copy unavailable", 3)


def clone_deps(
    src_root: str,
    dst_root: str,
    target: str = "node_modules",
    force_stale: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Fail-closed zero-copy dependency clone (stages into unique temp dir, atomic RENAME_NOREPLACE into target)."""
    if target == ".venv" or target.endswith(".venv"):
        raise SafetyRefusal(
            "refused cloning .venv (shebangs & activate hold absolute paths); run `UV_LINK_MODE=clone uv sync` instead",
            2,
        )
    if target not in ALLOWED_CLONE_TARGETS:
        raise SafetyRefusal(
            f"target '{target}' not in zero-copy allowlist {sorted(ALLOWED_CLONE_TARGETS)}",
            2,
        )

    src_real = os.path.realpath(src_root)
    dst_real = os.path.realpath(dst_root)
    if src_real == dst_real:
        raise SafetyRefusal("source and destination project roots are identical", 2)
    src_dep = os.path.join(src_real, target)
    dst_dep = os.path.join(dst_real, target)

    if not os.path.isdir(src_dep) or os.path.islink(src_dep):
        raise SafetyRefusal(f"source dependency dir missing or symlink: {src_dep}", 2)
    if not os.path.isdir(dst_real) or os.path.islink(dst_real):
        raise SafetyRefusal(f"destination project root missing or symlink: {dst_real}", 2)
    if os.path.lexists(dst_dep):
        raise SafetyRefusal(f"destination dependency dir already exists: {dst_dep}", 3)
    if _is_dataless(src_dep):
        raise SafetyRefusal(f"source is macOS SF_DATALESS placeholder (cloud-only): {src_dep}", 2)

    src_st = os.lstat(src_dep)
    dst_st = os.lstat(dst_real)
    src_fs = _detect_local_fs_type(src_dep)
    dst_fs = _detect_local_fs_type(dst_real)
    eng_dst = detect_engine(dst_real)
    eng_dst_name = eng_dst.fs_health(dst_real).engine

    if src_st.st_dev != dst_st.st_dev and not (src_fs == "btrfs" and dst_fs == "btrfs"):
        raise SafetyRefusal(
            f"cross-device clone refused (src={src_fs}/{src_st.st_dev}, dst={dst_fs}/{dst_st.st_dev}); same filesystem required",
            3,
        )
    if _has_linux_nocow(dst_real) or _has_linux_nocow(src_dep):
        raise SafetyRefusal("NOCOW (+C) attribute detected on source or target; Btrfs reflink requires COW", 3)

    lock_ok, lock_reason, lock_meta = _verify_lockfile_match(src_real, dst_real, target)
    if not lock_ok and not force_stale:
        raise SafetyRefusal(f"lockfile gate refused clone ({lock_reason}); pass --force-stale to override", 3)

    logical_bytes, _, _ = _bounded_tree_size(src_dep, time.monotonic() + 2.0)
    if dry_run:
        return {
            "dry_run": True,
            "src": src_dep,
            "dst": dst_dep,
            "engine": eng_dst_name,
            "logical_bytes": logical_bytes,
            "lock_check": lock_reason,
            "lock_meta": lock_meta,
            "stale": not lock_ok,
        }

    # P2-race fix: Clone into a private unique staging path and atomically swap with RENAME_NOREPLACE
    # so we NEVER nest inside or clean up a concurrent `pnpm install`'s `dst/node_modules`!
    stage_name = f".siso-clone-{uuid.uuid4().hex[:12]}"
    stage_path = os.path.join(dst_real, stage_name)

    def _cleanup_stage() -> None:
        if os.path.isdir(stage_path) and not os.path.islink(stage_path):
            try:
                sst = os.lstat(stage_path)
                safe_rmdir_beneath(dst_real, stage_name, dst_st.st_dev, sst.st_ino)
            except Exception:
                pass

    free_before = eng_dst.fs_health(dst_real).df_free_bytes
    t0 = time.monotonic()
    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            _macos_clonefile(src_dep, stage_path)
        elif sys_name == "Linux":
            _linux_reflink_clone(src_dep, stage_path)
        else:
            raise SafetyRefusal(f"unsupported OS for zero-copy clone: {sys_name}", 2)

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        free_after = eng_dst.fs_health(dst_real).df_free_bytes
        free_drop = max(0, free_before - free_after)
        allowed_drop = max(int(logical_bytes * 0.02), 32 * 1024 * 1024)
        if logical_bytes >= 64 * 1024 * 1024 and free_drop > allowed_drop:
            _cleanup_stage()
            raise SafetyRefusal(
                f"clone:fallback-detected (free dropped {free_drop} B for {logical_bytes} B source); rolled back",
                4,
            )

        # Atomic no-replace move into dst/<target>; fails closed if target appeared concurrently.
        try:
            sst = os.lstat(stage_path)
            if sys_name == "Linux":
                safe_rename(dst_real, stage_name, dst_real, target, sst.st_dev, sst.st_ino)
            elif sys_name == "Darwin":
                libc_name = ctypes.util.find_library("System") or "/usr/lib/libSystem.B.dylib"
                libc = ctypes.CDLL(libc_name, use_errno=True)
                libc.renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
                libc.renamex_np.restype = ctypes.c_int
                rc = libc.renamex_np(os.fsencode(stage_path), os.fsencode(dst_dep), 0x00000004)  # RENAME_EXCL
                if rc != 0:
                    err = ctypes.get_errno()
                    raise FsOpError(f"renamex_np(RENAME_EXCL) failed: {os.strerror(err)}", 3)
            else:
                if os.path.lexists(dst_dep):
                    raise FsOpError("destination exists", 3)
                os.rename(stage_path, dst_dep)
        except (FsOpError, OSError) as exc:
            _cleanup_stage()
            raise SafetyRefusal(f"destination appeared concurrently during clone ({exc})", 3)
    except Exception:
        _cleanup_stage()
        raise

    if not lock_ok and force_stale:
        marker = os.path.join(dst_real, ".siso-clone-stale")
        try:
            with open(marker, "w", encoding="utf-8") as fh:
                fh.write(f"reason={lock_reason}\nts={int(time.time())}\n")
        except OSError:
            pass

    return {
        "dry_run": False,
        "src": src_dep,
        "dst": dst_dep,
        "engine": eng_dst_name,
        "elapsed_ms": elapsed_ms,
        "logical_bytes": logical_bytes,
        "free_drop_bytes": free_drop,
        "lock_check": lock_reason,
        "lock_meta": lock_meta,
        "stale": not lock_ok,
    }


def _proc_is_hidepid() -> bool:
    if not os.path.isfile("/proc/mounts"):
        return False
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 4 and parts[1] == "/proc":
                    opts = parts[3].split(",")
                    for opt in opts:
                        if opt.startswith("hidepid=") and opt != "hidepid=0":
                            return True
    except OSError:
        return True
    return False


def _open_holders_for_sqlite(db_real: str, db_stat: os.stat_result) -> tuple[bool, list[str]]:
    """Fail-closed check that ZERO processes hold open FDs or mmaps on db, -wal, or -shm.

    P1 hardened: refuses when non-root on another UID's or group/world-writable DB, refuses on
    Linux hidepid=/proc or same-UID EACCES, and requires strict ownership/lsof exit-1 on Darwin.
    """
    my_uid = os.geteuid()
    is_root = my_uid == 0
    if not is_root:
        if db_stat.st_uid != my_uid:
            return (False, [f"db-owned-by-other-uid:{db_stat.st_uid}-requires-root"])
        if db_stat.st_mode & 0o022:
            return (False, ["db-group-or-world-writable-requires-root-for-open-holder-proof"])

    targets = {db_real, db_real + "-wal", db_real + "-shm"}
    holders: list[str] = []

    non_dumpable_sys_comms = frozenset(
        {
            "systemd",
            "(sd-pam)",
            "ssh-agent",
            "gpg-agent",
            "gnome-keyring-d",
            "dbus-daemon",
            "dbus-broker",
            "polkit-agent-he",
            "swaylock",
            "hyprlock",
            "keyboxd",
        }
    )

    if os.path.isdir("/proc"):
        if not is_root and _proc_is_hidepid():
            return (False, ["proc-hidepid-active-requires-root"])
        try:
            for pid in os.listdir("/proc"):
                if not pid.isdigit() or int(pid) == os.getpid():
                    continue
                pdir = f"/proc/{pid}"
                try:
                    pst = os.stat(pdir)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    return (False, [f"proc-stat-refused:pid:{pid}:{exc.errno}"])
                if not is_root and pst.st_uid != my_uid:
                    continue

                comm = ""
                try:
                    with open(f"{pdir}/comm", "r", encoding="utf-8", errors="ignore") as cfh:
                        comm = cfh.read().strip()
                except OSError:
                    pass
                is_sys_nondumpable = comm in non_dumpable_sys_comms

                fddir = f"{pdir}/fd"
                try:
                    for fd_name in os.listdir(fddir):
                        try:
                            link = os.path.realpath(os.readlink(os.path.join(fddir, fd_name)))
                            if link in targets:
                                holders.append(f"pid:{pid}:fd:{os.path.basename(link)}")
                        except FileNotFoundError:
                            pass
                        except PermissionError:
                            if not is_sys_nondumpable:
                                return (False, [f"proc-fd-eacces:pid:{pid}:{comm}"])
                        except OSError:
                            pass
                except FileNotFoundError:
                    continue
                except PermissionError:
                    if not is_sys_nondumpable:
                        return (False, [f"proc-fddir-eacces:pid:{pid}:{comm}"])
                except OSError:
                    pass

                try:
                    with open(f"{pdir}/maps", "r", encoding="utf-8", errors="ignore") as mfh:
                        for line in mfh:
                            for t in targets:
                                if t in line:
                                    holders.append(f"pid:{pid}:map:{os.path.basename(t)}")
                                    break
                except FileNotFoundError:
                    continue
                except PermissionError:
                    if not is_sys_nondumpable:
                        return (False, [f"proc-maps-eacces:pid:{pid}:{comm}"])
                except OSError:
                    pass
        except OSError as exc:
            return (False, [f"proc-scan-error:{exc}"])
        return (len(holders) == 0, sorted(set(holders)))

    if platform.system() == "Darwin":
        if not is_root and (db_stat.st_mode & 0o066):
            parent_ok = False
            try:
                pst = os.stat(os.path.dirname(db_real))
                parent_ok = (pst.st_uid == my_uid) and ((pst.st_mode & 0o077) == 0)
            except OSError:
                parent_ok = False
            if not parent_ok:
                return (False, ["darwin-non-root-requires-0600-db-or-root-for-lsof-proof"])
        lsof = shutil.which("lsof") or "/usr/sbin/lsof"
        existing = [p for p in sorted(targets) if os.path.exists(p)]
        if not existing:
            return (True, [])
        try:
            r = subprocess.run(
                [lsof, "-nP", "-Fp", "--", *existing],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            if r.returncode == 1 and not r.stdout.strip():
                return (True, [])
            if r.returncode == 0:
                pids = [ln[1:] for ln in r.stdout.splitlines() if ln.startswith("p") and ln[1:] != str(os.getpid())]
                if not pids:
                    return (True, [])
                return (False, [f"pid:{p}" for p in sorted(set(pids))])
            return (False, [f"lsof-rc:{r.returncode}"])
        except (OSError, subprocess.SubprocessError) as exc:
            return (False, [f"lsof-error:{exc}"])

    return (False, ["unsupported-os-for-open-fd-check"])


def _sqlite_table_signature(conn: sqlite3.Connection) -> dict[str, Any]:
    """Capture user_version, application_id, page_size, journal_mode, and exact per-table row counts."""
    user_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
    app_id = int(conn.execute("PRAGMA application_id").fetchone()[0])
    page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
    jmode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    tables = [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    ]
    counts: dict[str, int] = {}
    for tbl in tables:
        safe_tbl = tbl.replace('"', '""')
        counts[tbl] = int(conn.execute(f'SELECT COUNT(*) FROM "{safe_tbl}"').fetchone()[0])
    return {
        "user_version": user_ver,
        "application_id": app_id,
        "page_size": page_size,
        "journal_mode": jmode,
        "table_counts": counts,
    }


def _stat_sig(path: str) -> tuple[int, int, int] | None:
    try:
        st = os.lstat(path)
        return (st.st_ino, st.st_size, st.st_mtime_ns)
    except OSError:
        return None


def compact_sqlite(
    db_path: str,
    policy: Policy,
    store: LeaseStore | None = None,
    apply: bool = False,
    tenant: str = "local",
) -> dict[str, Any]:
    """Fail-closed local-only SQLite compaction via VACUUM INTO on an allowlisted local FS.

    P0/P1 hardened:
    - Requires explicit declaration in `policy.sqlite_watches` (refuses arbitrary or VPS DB paths).
    - Requires allowlisted local filesystem {btrfs, apfs, ext4, xfs} (rejects tmpfs, nfs, smb, fuse).
    - Keeps PRAGMA locking_mode=EXCLUSIVE connection OPEN through verify, fsync, backup, sidecar move,
      and atomic os.replace so NO late writer can slip into the old inode before swap!
    - Fsyncs (F_FULLFSYNC on Darwin) both new_db and bak_db before os.replace + fsyncs parent dir.
    """
    if not os.path.exists(db_path) or os.path.islink(db_path):
        raise SafetyRefusal(f"SQLite file missing or symlink: {db_path}", 2)
    db_real = os.path.realpath(db_path)
    db_dir = os.path.dirname(db_real)
    db_name = os.path.basename(db_real)

    # P1: Enforce policy allowlist (`sqlite_watches`) — never compact arbitrary production/VPS DBs!
    watched_real = {os.path.realpath(w) for w in policy.sqlite_watches}
    if db_real not in watched_real:
        raise SafetyRefusal(
            f"SQLite path is not explicitly declared in policy.sqlite_watches: {db_real}",
            2,
        )

    # P1: Enforce local filesystem allowlist via real mount table (no tmpfs, NFS, SMB, FUSE, no env backdoor!).
    fs_type = _detect_local_fs_type(db_real)
    if fs_type not in ALLOWED_COMPACT_FS_TYPES:
        raise SafetyRefusal(
            f"refused compacting SQLite on non-allowlisted filesystem '{fs_type}' (allowed: {sorted(ALLOWED_COMPACT_FS_TYPES)})",
            2,
        )

    main_st = os.lstat(db_real)
    wal_path = db_real + "-wal"
    shm_path = db_real + "-shm"
    wal_bytes = os.lstat(wal_path).st_size if os.path.isfile(wal_path) else 0
    total_before = main_st.st_size + wal_bytes

    # 1. Fail-closed open-FD / mmap check.
    no_holders, holders = _open_holders_for_sqlite(db_real, main_st)
    if not no_holders:
        raise SafetyRefusal(f"SQLite DB is open or unverifiable: {', '.join(holders[:6])}", 3)

    # 2. Check free space (>= 2.2x main+wal; uses Btrfs unallocated when on Btrfs).
    eng = detect_engine(db_real)
    health = eng.fs_health(db_real)
    headroom_bytes = health.unallocated_bytes if health.engine == "btrfs" and health.unallocated_bytes > 0 else health.df_free_bytes
    required_bytes = int(total_before * 2.2) + 16 * 1024 * 1024
    if headroom_bytes < required_bytes:
        raise SafetyRefusal(
            f"insufficient local headroom for safe VACUUM INTO: have {headroom_bytes} B, need {required_bytes} B (2.2x DB+WAL)",
            4,
        )

    # Read-only inspection for --check.
    try:
        ro_conn = sqlite3.connect(f"file:{db_real}?mode=ro", uri=True, timeout=1.0)
        try:
            ro_conn.execute("PRAGMA query_only=ON")
            ps = int(ro_conn.execute("PRAGMA page_size").fetchone()[0])
            fl = int(ro_conn.execute("PRAGMA freelist_count").fetchone()[0])
            jmode_orig = str(ro_conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            freelist_bytes = ps * fl
        finally:
            ro_conn.close()
    except sqlite3.OperationalError as exc:
        raise SafetyRefusal(f"SQLite database locked or unreadable ({exc})", 3)

    if not apply:
        return {
            "mode": "check",
            "path": db_real,
            "engine": health.engine,
            "fs_type": fs_type,
            "main_bytes": main_st.st_size,
            "wal_bytes": wal_bytes,
            "freelist_bytes": freelist_bytes,
            "journal_mode": jmode_orig,
            "headroom_bytes": headroom_bytes,
            "required_bytes": required_bytes,
            "open_holders": [],
            "safe_to_apply": True,
        }

    lock_file = os.path.join(db_dir, f".{db_name}.compact.lock")
    with run_lock(lock_file):
        df_free_before = eng.fs_health(db_real).df_free_bytes
        no_holders, holders = _open_holders_for_sqlite(db_real, os.lstat(db_real))
        if not no_holders:
            raise SafetyRefusal(f"SQLite DB opened while acquiring compaction lock: {', '.join(holders[:6])}", 3)

        stage_dir = os.path.join(db_dir, ".siso-compact")
        os.makedirs(stage_dir, mode=0o700, exist_ok=True)
        if os.lstat(stage_dir).st_dev != main_st.st_dev:
            raise SafetyRefusal("staging dir is on a different st_dev than SQLite DB", 4)
        staging_nocow = _mark_nocow_dir(stage_dir, _detect_local_fs_type(stage_dir))

        ts = int(time.time())
        new_db = os.path.join(stage_dir, f"{db_name}.{ts}.new")
        bak_db = os.path.join(db_dir, f"{db_name}.pre-compact-{ts}.bak")
        if os.path.lexists(new_db):
            os.unlink(new_db)

        op_id = None
        if store is not None:
            op_id, _ = store.begin_intent(
                action="COMPACT_SQLITE",
                tenant=tenant,
                src_path=db_real,
                dst_path=new_db,
                dev=main_st.st_dev,
                ino=main_st.st_ino,
                payload={"backup": bak_db, "bytes_before": total_before},
                workspace_state="COMPACTING",
            )

        prev_tmpdir = os.environ.get("SQLITE_TMPDIR")
        os.environ["SQLITE_TMPDIR"] = stage_dir
        conn: sqlite3.Connection | None = None
        try:
            # 3. Acquire EXCLUSIVE lock and KEEP IT OPEN until AFTER atomic os.replace (closes P0 race window!).
            try:
                conn = sqlite3.connect(db_real, timeout=1.0, isolation_level=None)
                conn.execute("PRAGMA locking_mode=EXCLUSIVE").fetchall()
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("COMMIT")
                ck = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                if ck and int(ck[0]) != 0:
                    raise SafetyRefusal(f"wal_checkpoint(TRUNCATE) returned busy={ck[0]}", 3)
                sig_before = _sqlite_table_signature(conn)
                db_sig_locked = _stat_sig(db_real)
                wal_sig_locked = _stat_sig(wal_path)
                escaped_new = new_db.replace("'", "''")
                conn.execute(f"VACUUM INTO '{escaped_new}'")
            except sqlite3.OperationalError as exc:
                raise SafetyRefusal(f"SQLite locked during EXCLUSIVE compaction ({exc})", 3)

            # 4. Verify compacted DB: integrity_check, pragma parity, exact table row counts, restore journal_mode.
            vconn = sqlite3.connect(new_db, timeout=2.0, isolation_level=None)
            try:
                ic_rows = vconn.execute("PRAGMA integrity_check").fetchall()
                if len(ic_rows) != 1 or str(ic_rows[0][0]).lower() != "ok":
                    raise FsOpError(f"compacted DB failed integrity_check: {ic_rows}", 4)
                if sig_before["journal_mode"] == "wal":
                    vconn.execute("PRAGMA journal_mode=WAL").fetchall()
                sig_after = _sqlite_table_signature(vconn)
                for key in ("user_version", "application_id", "page_size", "table_counts"):
                    if sig_after[key] != sig_before[key]:
                        raise FsOpError(
                            f"compacted DB parity mismatch on {key}: before={sig_before[key]} after={sig_after[key]}",
                            4,
                        )
            finally:
                vconn.close()
            for suffix in ("-wal", "-shm"):
                sp = new_db + suffix
                if os.path.exists(sp):
                    os.unlink(sp)

            # P1: Fsync new_db data to durable media BEFORE rename (F_FULLFSYNC on Darwin)!
            _fsync_file(new_db)

            # 5. Reflink/clone backup of original DB and fsync it before swap.
            if platform.system() == "Darwin":
                try:
                    _macos_clonefile(db_real, bak_db)
                except (SafetyRefusal, FsOpError):
                    shutil.copy2(db_real, bak_db)
            elif platform.system() == "Linux":
                cp_bin = shutil.which("cp") or "/usr/bin/cp"
                r = subprocess.run([cp_bin, "--reflink=auto", "-p", "--", db_real, bak_db], capture_output=True)
                if r.returncode != 0:
                    shutil.copy2(db_real, bak_db)
            else:
                shutil.copy2(db_real, bak_db)
            _fsync_file(bak_db)

            # P0: Re-verify ZERO external holders & unchanged (ino, size, mtime_ns) while STILL holding EXCLUSIVE lock!
            no_holders2, holders2 = _open_holders_for_sqlite(db_real, os.lstat(db_real))
            if not no_holders2:
                raise SafetyRefusal(f"external process opened SQLite DB during compaction: {', '.join(holders2[:6])}", 3)
            if _stat_sig(db_real) != db_sig_locked or _stat_sig(wal_path) != wal_sig_locked:
                raise SafetyRefusal("SQLite DB or WAL changed during compaction; aborted safely", 3)

            # 6. Move old -wal and -shm aside BEFORE swapping new_db in (prevents WAL replay corruption!),
            #    atomically replace db_real while EXCLUSIVE lock is STILL held on old inode, fsync dir, THEN close!
            for suffix in ("-wal", "-shm"):
                old_sidecar = db_real + suffix
                if os.path.exists(old_sidecar):
                    os.replace(old_sidecar, bak_db + suffix)

            os.replace(new_db, db_real)
            _fsync_dir(db_dir)
            conn.close()
            conn = None

            after_bytes = os.lstat(db_real).st_size
            logical_reclaimed = max(0, total_before - after_bytes)
            df_free_after = eng.fs_health(db_real).df_free_bytes
            actual_df_delta = df_free_after - df_free_before

            if store is not None and op_id is not None:
                store.update_intent(op_id, "PENDING", "DONE", workspace_state="ACTIVE", dst_path=bak_db)
                store.record_receipt(
                    tenant=tenant,
                    action="COMPACT_SQLITE",
                    level="L3",
                    path=db_real,
                    dest_kind="local-backup",
                    dest_ref=bak_db,
                    proofs=[
                        {"check": "exclusive-lock-held-through-swap"},
                        {"check": "fsync-new-and-backup-before-rename"},
                        {"check": "integrity-and-row-parity", "tables": len(sig_before["table_counts"])},
                        {"check": "wal-sidecars-moved-before-swap"},
                        {
                            "check": "sizes",
                            "before": total_before,
                            "after": after_bytes,
                            "logical_reclaimed": logical_reclaimed,
                            "actual_df_delta": actual_df_delta,
                        },
                    ],
                )

            return {
                "mode": "apply",
                "path": db_real,
                "backup_path": bak_db,
                "bytes_before": total_before,
                "bytes_after": after_bytes,
                "logical_reclaimed_bytes": logical_reclaimed,
                "actual_df_delta_bytes": actual_df_delta,
                "tables_verified": len(sig_before["table_counts"]),
                "journal_mode": sig_before["journal_mode"],
                "staging_nocow": staging_nocow,
                "note": "Delete backup_path after confirming app startup to release pinned CoW/backup extents.",
            }
        except Exception:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
            if os.path.exists(new_db):
                try:
                    os.unlink(new_db)
                except OSError:
                    pass
            if store is not None and op_id is not None:
                try:
                    store.update_intent(op_id, "PENDING", "FAILED", workspace_state="ACTIVE")
                except Exception:
                    pass
            raise
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            if prev_tmpdir is None:
                os.environ.pop("SQLITE_TMPDIR", None)
            else:
                os.environ["SQLITE_TMPDIR"] = prev_tmpdir
            try:
                if os.path.isdir(stage_dir) and not os.listdir(stage_dir):
                    os.rmdir(stage_dir)
            except OSError:
                pass
