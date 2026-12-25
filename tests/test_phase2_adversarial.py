"""35-case real-filesystem adversarial integration suite for SISO Disk OS Phase 2A (Codex-hardened)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from disk_os.archive import ArchiveError, archive_git_ref, vault_offload_restic
from disk_os.fs_ops import FsOpError, ensure_fs_helper, safe_rename, safe_rmdir_beneath, statx_info
from disk_os.leases import LeaseError, LeaseStore
from disk_os.mutator import (
    SafetyRefusal,
    hibernate_worktree,
    purge_quarantine,
    quarantine_worktree,
    undo_quarantine,
)
from disk_os.policy import Policy


def _git(cwd: str, *args: str) -> str:
    proc = subprocess.run(["git", "-C", cwd, *args], check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def _make_linked_worktree(base: str, name: str = "lane-1") -> tuple[str, str, str]:
    """Create a primary repo + bare remote + linked git worktree (.git file, not standalone clone)."""
    remote = os.path.join(base, f"{name}-remote.git")
    primary = os.path.join(base, f"{name}-primary")
    wt = os.path.join(base, name)
    os.makedirs(remote)
    os.makedirs(primary)
    _git(remote, "init", "--bare", "-q")
    _git(primary, "init", "-q")
    _git(primary, "config", "user.email", "test@example.com")
    _git(primary, "config", "user.name", "Tester")
    with open(os.path.join(primary, ".gitignore"), "w") as fh:
        fh.write(".env\n.env.*\n*.sqlite\nnode_modules/\n.next/\ndist/\n__pycache__/\n")
    with open(os.path.join(primary, "app.py"), "w") as fh:
        fh.write("print('ok')\n")
    _git(primary, "add", ".gitignore", "app.py")
    _git(primary, "commit", "-q", "-m", "initial commit")
    _git(primary, "remote", "add", "origin", remote)
    _git(primary, "push", "-q", "-u", "origin", "HEAD")
    _git(primary, "worktree", "add", "-q", "-b", f"feat/{name}", wt, "HEAD")
    _git(wt, "config", "user.email", "test@example.com")
    _git(wt, "config", "user.name", "Tester")
    return (wt, primary, remote)


@unittest.skipUnless(sys.platform == "linux", "Linux syscall helper tests require Linux")
class Phase2AdversarialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="siso-disk-adv-")
        self.lanes = os.path.join(self.tmp, "lanes")
        os.makedirs(self.lanes)
        self.store = LeaseStore(
            db_path=os.path.join(self.tmp, "state.sqlite"),
            ledger_dir=os.path.join(self.tmp, "ledger"),
        )
        self.policy = Policy(
            sacred_paths=(os.path.join(self.tmp, "sacred"),),
            worktree_roots=(self.lanes,),
        )
        ensure_fs_helper()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    # 1. L0 sacred & L4 unclassified & primary lane refusal
    def test_01_l0_l4_and_primary_refusals(self) -> None:
        sacred = os.path.join(self.tmp, "sacred")
        os.makedirs(sacred)
        with self.assertRaises(SafetyRefusal):
            quarantine_worktree(sacred, self.policy, self.store)
        with self.assertRaises(SafetyRefusal):
            hibernate_worktree(sacred, self.policy, self.store)

        # Unclassified L4 root (outside worktree_roots) MUST refuse both quarantine & hibernate!
        unclass = os.path.join(self.tmp, "random-l4")
        os.makedirs(unclass)
        with self.assertRaises(SafetyRefusal):
            quarantine_worktree(unclass, self.policy, self.store)
        with self.assertRaises(SafetyRefusal):
            hibernate_worktree(unclass, self.policy, self.store)

        # Primary branch folder name (`main`) inside worktree root MUST refuse hibernate & quarantine!
        wt_main, _, _ = _make_linked_worktree(self.lanes, "main")
        with self.assertRaises(SafetyRefusal):
            hibernate_worktree(wt_main, self.policy, self.store)
        with self.assertRaises(SafetyRefusal):
            quarantine_worktree(wt_main, self.policy, self.store)

    # 2. Standalone clone (.git dir) refused by quarantine; non-git dir refused
    def test_02_standalone_clone_and_non_git_refused(self) -> None:
        wt, primary, remote = _make_linked_worktree(self.lanes, "linked-1")
        self.assertTrue(os.path.isfile(os.path.join(wt, ".git")))
        self.assertTrue(os.path.isdir(os.path.join(primary, ".git")))
        with self.assertRaises(SafetyRefusal) as ctx:
            quarantine_worktree(primary, self.policy, self.store)
        self.assertIn("must not move", str(ctx.exception), "its linked worktree would break")
        alone = os.path.join(self.lanes, "alone")
        _git(self.lanes, "clone", "-q", remote, alone)
        with self.assertRaises(SafetyRefusal) as ctx:
            quarantine_worktree(alone, self.policy, self.store)
        self.assertIn("standalone clone", str(ctx.exception))

        raw = os.path.join(self.lanes, "plain-scratch")
        os.makedirs(raw)
        with self.assertRaises(SafetyRefusal):
            quarantine_worktree(raw, self.policy, self.store)

    # 3-4. Ignored .env & .sqlite (including deep nested >5 levels!) block quarantine (INV-02)
    def test_03_04_deep_ignored_env_and_sqlite_block_quarantine(self) -> None:
        wt, _, _ = _make_linked_worktree(self.lanes, "env-lane")
        deep = os.path.join(wt, "a", "b", "c", "d", "e", "f")
        os.makedirs(deep)
        with open(os.path.join(deep, ".env"), "w") as fh:
            fh.write("SYNTHETIC_KEY=value\n")
        with self.assertRaises(SafetyRefusal) as ctx:
            quarantine_worktree(wt, self.policy, self.store)
        self.assertIn("INV-02", str(ctx.exception))
        self.assertTrue(os.path.exists(os.path.join(deep, ".env")))

        wt2, _, _ = _make_linked_worktree(self.lanes, "db-lane")
        with open(os.path.join(wt2, "local.sqlite"), "wb") as fh:
            fh.write(b"sqlite-data")
        with self.assertRaises(SafetyRefusal):
            quarantine_worktree(wt2, self.policy, self.store)
        self.assertTrue(os.path.exists(os.path.join(wt2, "local.sqlite")))

    # 5. L1.5 preserves tracked fixtures + quoted UTF-8 filenames + nested repo dist/ + L0 .credentials/dist!
    def test_05_hibernate_preserves_tracked_quoted_nested_and_l0(self) -> None:
        wt, _, _ = _make_linked_worktree(self.lanes, "tracked-fixtures")
        # Tracked fixtures including non-ASCII filename that `git ls-files` without -z quotes!
        for rel in (
            "tests/node_modules/fix/a.js",
            "dist/caf\u00e9.js",
            "pkg/__pycache__/x.pyc",
        ):
            full = os.path.join(wt, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as fh:
                fh.write(b"tracked")
            _git(wt, "add", "-f", rel)
        _git(wt, "commit", "-q", "-m", "add tracked and utf8 fixtures")

        # P0 Codex catch: nested git checkout with its OWN tracked dist/ MUST be pruned & untouched!
        nested = os.path.join(wt, "vendor", "sub-repo")
        os.makedirs(os.path.join(nested, "dist"))
        _git(nested, "init", "-q")
        _git(nested, "config", "user.email", "test@example.invalid")
        _git(nested, "config", "user.name", "T")
        with open(os.path.join(nested, "dist", "owned.js"), "w") as fh:
            fh.write("nested-owned")
        _git(nested, "add", "dist/owned.js")
        _git(nested, "commit", "-q", "-m", "nested")

        # P1 Codex catch: L0 sacred subtree (.credentials/dist) MUST be untouched!
        l0_dist = os.path.join(wt, ".credentials", "dist")
        os.makedirs(l0_dist)
        with open(os.path.join(l0_dist, "secret.txt"), "w") as fh:
            fh.write("sacred")

        res = hibernate_worktree(wt, self.policy, self.store)
        self.assertEqual(res["shed_dirs"], [])
        self.assertTrue(os.path.exists(os.path.join(wt, "dist", "caf\u00e9.js")))
        self.assertTrue(os.path.exists(os.path.join(nested, "dist", "owned.js")))
        self.assertTrue(os.path.exists(os.path.join(l0_dist, "secret.txt")))

    # 6. L1.5 on dirty worktree sheds ONLY untracked node_modules/.next & preserves edits + .env!
    def test_06_hibernate_dirty_lane_keeps_edits_and_env(self) -> None:
        wt, _, _ = _make_linked_worktree(self.lanes, "dirty-hib")
        with open(os.path.join(wt, "app.py"), "a") as fh:
            fh.write("# unsaved edit\n")
        with open(os.path.join(wt, ".env"), "w") as fh:
            fh.write("SYNTHETIC_SECRET=keepme\n")
        nm = os.path.join(wt, "node_modules", "bigpkg")
        nxt = os.path.join(wt, ".next", "cache")
        os.makedirs(nm)
        os.makedirs(nxt)
        with open(os.path.join(nm, "lib.js"), "wb") as fh:
            fh.write(b"A" * 50000)
        with open(os.path.join(nxt, "chunk.bin"), "wb") as fh:
            fh.write(b"B" * 30000)

        res = hibernate_worktree(wt, self.policy, self.store)
        self.assertEqual(res["reclaimed_bytes"], 80000)
        self.assertFalse(os.path.exists(os.path.join(wt, "node_modules")))
        self.assertFalse(os.path.exists(os.path.join(wt, ".next")))
        self.assertTrue(os.path.exists(os.path.join(wt, ".env")))
        with open(os.path.join(wt, "app.py"), "r", encoding="utf-8") as fh:
            self.assertIn("unsaved edit", fh.read())

    # 7-8. L1.5 refuses build dir holding nested .git OR hidden .env
    def test_07_08_hibernate_refuses_nested_git_and_env(self) -> None:
        wt, _, _ = _make_linked_worktree(self.lanes, "nested-git")
        sub = os.path.join(wt, "dist", "subrepo")
        os.makedirs(sub)
        _git(sub, "init", "-q")
        res = hibernate_worktree(wt, self.policy, self.store)
        self.assertEqual(res["shed_dirs"], [])
        self.assertTrue(os.path.isdir(sub))

        wt2, _, _ = _make_linked_worktree(self.lanes, "env-in-dist")
        d = os.path.join(wt2, "dist")
        os.makedirs(d)
        with open(os.path.join(d, ".env.local"), "w") as fh:
            fh.write("SYNTHETIC=1\n")
        res2 = hibernate_worktree(wt2, self.policy, self.store)
        self.assertEqual(res2["shed_dirs"], [])
        self.assertTrue(os.path.exists(os.path.join(d, ".env.local")))

    # 9-12. Multi-owner leases, token-only settle, replay cannot clobber fence, generation fence
    def test_09_to_12_multi_owner_leases_token_only_and_fence(self) -> None:
        wt, _, _ = _make_linked_worktree(self.lanes, "multi-owner")
        la = self.store.acquire(wt, "t3-thread", "t-1", ttl_s=3600)
        lb = self.store.acquire(wt, "claude-session", "c-1", ttl_s=3600)

        # CWD-only settle MUST refuse even with 1 or 2 owners!
        with self.assertRaises(LeaseError):
            self.store.settle(cwd=wt)

        # Owner A settles by token -> Owner B STILL locks the workspace!
        s1 = self.store.settle(token=la["token"])
        self.assertEqual(s1["remaining_active_owners"], 1)
        with self.assertRaises(LeaseError):
            quarantine_worktree(wt, self.policy, self.store)

        # Owner B settles -> quarantine succeeds!
        s2 = self.store.settle(token=lb["token"])
        self.assertEqual(s2["remaining_active_owners"], 0)
        q = quarantine_worktree(wt, self.policy, self.store)
        self.assertTrue(os.path.isdir(q["quarantine_path"]))

        # Replaying settled token MUST fail and MUST NOT overwrite QUARANTINED fence!
        with self.assertRaises(LeaseError):
            self.store.settle(token=la["token"])
        os.makedirs(wt)
        with self.assertRaises(LeaseError):
            self.store.acquire(wt, "human", "u2", ttl_s=3600)

    # 13. Dead PID expires cleanly while live PID locks
    def test_13_pid_liveness(self) -> None:
        wt, _, _ = _make_linked_worktree(self.lanes, "pid-lane")
        self.store.acquire(wt, "claude-session", "live-me", ttl_s=3600, pid=os.getpid())
        self.assertEqual(len(self.store.active_owners_for_path(wt)), 1)
        p = subprocess.Popen(["true"])
        dead_pid = p.pid
        p.wait()
        wt2, _, _ = _make_linked_worktree(self.lanes, "dead-pid-lane")
        self.store.acquire(wt2, "claude-session", "dead", ttl_s=3600, pid=dead_pid)
        self.assertEqual(len(self.store.active_owners_for_path(wt2)), 0)

    # 14-17. Native C helper statx, symlink escape refusal, TOCTOU inode swap, RENAME_NOREPLACE, rmdir-beneath
    def test_14_to_17_native_helper_security(self) -> None:
        src = os.path.join(self.tmp, "real-dir")
        os.makedirs(src)
        stx = statx_info(src)
        self.assertGreater(stx.ino, 0)

        link = os.path.join(self.tmp, "sym-dir")
        os.symlink(src, link)
        dst_parent = os.path.join(self.tmp, "dst")
        os.makedirs(dst_parent)
        with self.assertRaises(FsOpError):
            safe_rename(self.tmp, "sym-dir", dst_parent, "moved", stx.dev, stx.ino)
        # rmdir-beneath refuses symlink component in relative path!
        with self.assertRaises(FsOpError):
            safe_rmdir_beneath(self.tmp, "sym-dir", stx.dev, stx.ino)
        # rmdir-beneath refuses .. traversal!
        with self.assertRaises(FsOpError):
            safe_rmdir_beneath(dst_parent, "../real-dir", stx.dev, stx.ino)

        with self.assertRaises(FsOpError) as ctx_ino:
            safe_rename(self.tmp, "real-dir", dst_parent, "moved", stx.dev, stx.ino + 999)
        self.assertEqual(ctx_ino.exception.exit_code, 3)

        existing = os.path.join(dst_parent, "occupied")
        os.makedirs(existing)
        with self.assertRaises(FsOpError) as ctx_ex:
            safe_rename(self.tmp, "real-dir", dst_parent, "occupied", stx.dev, stx.ino)
        self.assertEqual(ctx_ex.exception.exit_code, 17)

    # 18-21. Hold >=24h enforcement, SQLite deadline tamper immunity, atomic undo/purge exclusivity, crash recovery
    def test_18_to_21_quarantine_hold_tamper_race_and_crash(self) -> None:
        wt, _, _ = _make_linked_worktree(self.lanes, "q-hold")
        # Short hold <24h MUST fail without internal test override!
        with self.assertRaises(SafetyRefusal):
            quarantine_worktree(wt, self.policy, self.store, hold_seconds=0)
        with self.assertRaises(SafetyRefusal):
            quarantine_worktree(wt, self.policy, self.store, hold_seconds=-10)

        orig_ino = os.lstat(wt).st_ino
        q = quarantine_worktree(wt, self.policy, self.store)

        # Tampering with quarantine.json purge_after=0 MUST NOT bypass SQLite journaled 24h hold!
        meta_path = os.path.join(os.path.dirname(q["quarantine_path"]), "quarantine.json")
        with open(meta_path, "r+", encoding="utf-8") as fh:
            m = json.load(fh)
            m["purge_after"] = 0
            fh.seek(0)
            json.dump(m, fh)
            fh.truncate()
        with self.assertRaises(SafetyRefusal):
            purge_quarantine(q["op_id"], self.store, policy=self.policy)

        # Unpushed fake receipt string MUST NOT authorize quarantine!
        wt_unp, _, _ = _make_linked_worktree(self.lanes, "q-unpushed")
        with open(os.path.join(wt_unp, "x.py"), "w") as fh:
            fh.write("x=1\n")
        _git(wt_unp, "add", "x.py")
        _git(wt_unp, "commit", "-q", "-m", "unpushed")
        with self.assertRaises(SafetyRefusal):
            quarantine_worktree(wt_unp, self.policy, self.store, allow_unpushed_with_receipt="fake-receipt-123")

        # Instant undo restores exact same inode, and subsequent purge MUST fail (cannot race)!
        undo_quarantine(q["op_id"], self.store)
        self.assertTrue(os.path.isdir(wt))
        self.assertEqual(os.lstat(wt).st_ino, orig_ino)
        with self.assertRaises(SafetyRefusal):
            purge_quarantine(q["op_id"], self.store, policy=self.policy, now_override=int(time.time()) + 100000)

        # Crash after safe-rename BEFORE receipt commit reconciles cleanly!
        wt_crash, _, _ = _make_linked_worktree(self.lanes, "q-crash")
        with self.assertRaises(RuntimeError) as cm:
            quarantine_worktree(wt_crash, self.policy, self.store, simulate_crash_after_move=True)
        op_id = str(cm.exception).split(":", 1)[1]
        rec = self.store.reconcile_crashed_intents()
        self.assertEqual(rec[0]["op_id"], op_id)
        self.assertEqual(rec[0]["resolution"], "FINALIZED_QUARANTINE")
        undo_quarantine(op_id, self.store)
        self.assertTrue(os.path.isdir(wt_crash))

        # Purge after journaled hold expires unlinks cleanly!
        q2 = quarantine_worktree(wt_crash, self.policy, self.store, hold_seconds=60, _allow_short_hold_for_test=True)
        p = purge_quarantine(q2["op_id"], self.store, policy=self.policy, now_override=int(time.time()) + 120)
        self.assertTrue(p["purged"])
        self.assertFalse(os.path.exists(q2["quarantine_path"]))

    # 22-26. GitHub refs/archive/*: pinned pushurl, live-remote gitleaks, no-overwrite, committed LFS, verified receipt
    def test_22_to_26_github_archive_ref_and_guards(self) -> None:
        wt, _, _ = _make_linked_worktree(self.lanes, "arc-clean")
        with open(os.path.join(wt, "feature.py"), "w") as fh:
            fh.write("x = 42\n")
        _git(wt, "add", "feature.py")
        _git(wt, "commit", "-q", "-m", "feat: clean work")

        # Mismatched pushurl MUST be refused before push!
        evil_remote = os.path.join(self.tmp, "evil.git")
        os.makedirs(evil_remote)
        _git(evil_remote, "init", "--bare", "-q")
        _git(wt, "remote", "set-url", "--push", "origin", evil_remote)
        with self.assertRaises(ArchiveError) as ctx_pu:
            archive_git_ref(wt, self.store, tenant="siso", slug="evil-test")
        self.assertIn("pushurl", str(ctx_pu.exception).lower())
        _git(wt, "remote", "set-url", "--push", "--delete", "origin", evil_remote)

        res = archive_git_ref(wt, self.store, tenant="siso", slug="clean-feat")
        self.assertTrue(res["archive_ref"].startswith("refs/archive/"))
        # Verified archive receipt authorizes quarantining the unpushed lane!
        q = quarantine_worktree(wt, self.policy, self.store, tenant="siso", allow_unpushed_with_receipt=res["receipt_id"])
        undo_quarantine(q["op_id"], self.store)

        # Overwriting existing archive ref with new commit MUST fail!
        with open(os.path.join(wt, "feature2.py"), "w") as fh:
            fh.write("y = 99\n")
        _git(wt, "add", "feature2.py")
        _git(wt, "commit", "-q", "-m", "feat: second commit")
        with self.assertRaises(ArchiveError):
            archive_git_ref(wt, self.store, tenant="siso", slug="clean-feat")

        # Deleted-in-history secret (pushed to unrelated remote 'fork') MUST be caught by live-remote gitleaks!
        if shutil.which("gitleaks"):
            wt_sec, _, _ = _make_linked_worktree(self.lanes, "arc-secret")
            other_remote = os.path.join(self.tmp, "other-remote.git")
            os.makedirs(other_remote)
            _git(other_remote, "init", "--bare", "-q")
            _git(wt_sec, "remote", "add", "fork", other_remote)
            synth_token = "gh" + "p_" + "".join(
                chr(ord("a") + (i * 7) % 26) if i % 2 else str((i * 3) % 10) for i in range(36)
            )
            with open(os.path.join(wt_sec, "leak.txt"), "w") as fh:
                fh.write(f"token = {synth_token}\n")
            _git(wt_sec, "add", "leak.txt")
            _git(wt_sec, "commit", "-q", "-m", "add synthetic key")
            os.unlink(os.path.join(wt_sec, "leak.txt"))
            _git(wt_sec, "add", "-u")
            _git(wt_sec, "commit", "-q", "-m", "delete synthetic key")
            _git(wt_sec, "push", "-q", "fork", "HEAD")

            with self.assertRaises(ArchiveError) as ctx_sec:
                archive_git_ref(wt_sec, self.store, tenant="siso", remote="origin", slug="secret-test")
            self.assertIn("gitleaks", str(ctx_sec.exception).lower())

        # Committed subdirectory .gitattributes with filter=lfs MUST be caught!
        wt_lfs, _, _ = _make_linked_worktree(self.lanes, "arc-lfs")
        os.makedirs(os.path.join(wt_lfs, "assets"))
        with open(os.path.join(wt_lfs, "assets", ".gitattributes"), "w") as fh:
            fh.write("*.bin filter=lfs diff=lfs merge=lfs -text\n")
        _git(wt_lfs, "add", "assets/.gitattributes")
        _git(wt_lfs, "commit", "-q", "-m", "add subdir lfs")
        with self.assertRaises(ArchiveError) as ctx_lfs:
            archive_git_ref(wt_lfs, self.store, tenant="siso", slug="lfs-test")
        self.assertIn("lfs", str(ctx_lfs.exception).lower())

    # 27-29. Vault 2.0 Restic typed manifest (dirs + symlinks + files), tenant fence & source-prefix binding
    def test_27_to_29_restic_vault_typed_restore_and_tenant_binding(self) -> None:
        if not shutil.which("restic"):
            self.skipTest("restic not installed")
        restic_repo = os.path.join(self.tmp, "vault-siso")
        pw = "synthetic-test-pass-001"
        subprocess.run(
            ["restic", "-r", restic_repo, "init"],
            env={**os.environ, "RESTIC_PASSWORD": pw},
            check=True,
            capture_output=True,
        )
        siso_root = os.path.join(self.tmp, "siso-house")
        client_root = os.path.join(self.tmp, "client-house")
        payload = os.path.join(siso_root, "scratch-dump")
        os.makedirs(os.path.join(payload, "nested"))
        os.makedirs(os.path.join(payload, "empty-dir"))
        os.makedirs(client_root)
        with open(os.path.join(payload, "a.bin"), "wb") as fh:
            fh.write(os.urandom(16384))
        with open(os.path.join(payload, "nested", "b.txt"), "w") as fh:
            fh.write("important research artifact\n")
        os.symlink("nested/b.txt", os.path.join(payload, "link-to-b"))

        # Forbidden tenant label refused!
        with self.assertRaises(ArchiveError) as ctx_ten:
            vault_offload_restic(payload, restic_repo, pw, self.store, tenant="client", allowed_tenants=("siso", "demo"))
        self.assertEqual(ctx_ten.exception.exit_code, 2)

        # Allowed tenant label pointing at WRONG house path refused by source-prefix binding!
        with self.assertRaises(ArchiveError) as ctx_bind:
            vault_offload_restic(
                client_root,
                restic_repo,
                pw,
                self.store,
                tenant="siso",
                allowed_tenants=("siso",),
                allowed_source_prefixes=(siso_root,),
            )
        self.assertEqual(ctx_bind.exception.exit_code, 2)

        # Bound tenant succeeds with typed manifest verification (dirs + symlinks + files)!
        res = vault_offload_restic(
            payload,
            restic_repo,
            pw,
            self.store,
            tenant="siso",
            verify_restore=True,
            allowed_source_prefixes=(siso_root,),
        )
        self.assertGreaterEqual(res["verified_entries"], 5)
        self.assertTrue(os.path.isdir(os.path.join(self.tmp, "ledger", "siso")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "ledger", "client")))

    # 30. Real loopback Btrfs filesystem test (btime, same-subvol rename, EXDEV refusal, anchored rmdir-beneath)
    def test_30_real_loopback_btrfs_subvolumes(self) -> None:
        if not shutil.which("mkfs.btrfs"):
            self.skipTest("mkfs.btrfs missing")
        if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
            self.skipTest("sudo -n unavailable for loopback btrfs mount")

        img = os.path.join(self.tmp, "loop.btrfs")
        mnt = os.path.join(self.tmp, "mnt")
        os.makedirs(mnt)
        with open(img, "wb") as fh:
            fh.truncate(150 * 1024 * 1024)
        subprocess.run(["mkfs.btrfs", "-q", img], check=True)
        subprocess.run(["sudo", "-n", "mount", "-o", "loop", img, mnt], check=True)
        loop_dev = ""
        try:
            lp = subprocess.run(["losetup", "-j", img], capture_output=True, text=True, check=False)
            if lp.returncode == 0 and lp.stdout.strip():
                loop_dev = lp.stdout.strip().splitlines()[0].split(":", 1)[0].strip()
            uid, gid = os.getuid(), os.getgid()
            subprocess.run(["sudo", "-n", "btrfs", "subvolume", "create", os.path.join(mnt, "subA")], check=True, capture_output=True)
            subprocess.run(["sudo", "-n", "btrfs", "subvolume", "create", os.path.join(mnt, "subB")], check=True, capture_output=True)
            subprocess.run(["sudo", "-n", "chown", "-R", f"{uid}:{gid}", mnt], check=True)

            target = os.path.join(mnt, "subA", "lane1")
            qdir = os.path.join(mnt, "subA", "q")
            os.makedirs(target)
            os.makedirs(qdir)
            with open(os.path.join(target, "f.txt"), "w") as fh:
                fh.write("btrfs-real")

            stx = statx_info(target)
            self.assertTrue(stx.has_btime)
            self.assertIsNotNone(stx.btime_ns)

            # Cross-subvolume rename MUST fail with EXDEV (18)!
            with self.assertRaises(FsOpError) as ctx_xdev:
                safe_rename(os.path.join(mnt, "subA"), "lane1", os.path.join(mnt, "subB"), "lane1", stx.dev, stx.ino)
            self.assertEqual(ctx_xdev.exception.exit_code, 18)

            # Same-subvolume atomic rename succeeds and preserves inode!
            safe_rename(os.path.join(mnt, "subA"), "lane1", qdir, "payload", stx.dev, stx.ino)
            self.assertEqual(statx_info(os.path.join(qdir, "payload")).ino, stx.ino)

            # Anchored rmdir-beneath removes payload cleanly!
            safe_rmdir_beneath(qdir, "payload", stx.dev, stx.ino)
            self.assertFalse(os.path.exists(os.path.join(qdir, "payload")))
        finally:
            subprocess.run(["sudo", "-n", "umount", mnt], check=False)
            if not loop_dev:
                lp = subprocess.run(["losetup", "-j", img], capture_output=True, text=True, check=False)
                if lp.returncode == 0 and lp.stdout.strip():
                    loop_dev = lp.stdout.strip().splitlines()[0].split(":", 1)[0].strip()
            if loop_dev:
                try:
                    with open("/proc/mounts", encoding="utf-8", errors="replace") as mfh:
                        extra_mounts = [
                            line.split()[1].encode("utf-8").decode("unicode_escape")
                            for line in mfh
                            if line.split()[:1] == [loop_dev]
                        ]
                except OSError:
                    extra_mounts = []
                for mp in extra_mounts:
                    subprocess.run(["sudo", "-n", "umount", mp], check=False, capture_output=True)
                if shutil.which("udisksctl"):
                    subprocess.run(["udisksctl", "unmount", "-b", loop_dev], check=False, capture_output=True)
                subprocess.run(["sudo", "-n", "losetup", "-d", loop_dev], check=False, capture_output=True)


if __name__ == "__main__":
    unittest.main()
