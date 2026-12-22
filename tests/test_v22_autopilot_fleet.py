"""Real-FS adversarial tests for Disk OS v2.2 (fast/mtime scan, autopilot, service guard, lease hook, fleet)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from disk_os import mutator
from disk_os.autopilot import optimize_audit, prune_l1_caches, run_autopilot
from disk_os.fleet import install_agent
from disk_os.fs_ops import FsOpError, _posix_safe_rmdir_beneath
from disk_os.leases import LeaseError, LeaseStore
from disk_os.mutator import SafetyRefusal, hibernate_worktree, quarantine_worktree
from disk_os.policy import Policy
from disk_os.scanner import discover_service_referenced_paths, run_scan
from disk_os.tracker import (
    add_task,
    auto_resolve_cleared_fingerprints,
    complete_task,
    list_issues,
    list_tasks,
    open_or_bump_issue,
    solve_issue,
)
os.environ.setdefault("SISO_MOVE_GUARD_DECISIONS", os.devnull)  # empty pin register; the guard has its own suite
os.environ.setdefault("SISO_MOVE_GUARD_ROOTS", "")  # never the real worktrees, which lead to other disks


def _git(cwd: str, *args: str) -> str:
    env = dict(os.environ)
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return subprocess.check_output(["git", "-C", cwd, *args], text=True, env=env).strip()


def _make_repo_and_worktree(tmp: str, name: str) -> tuple[str, str]:
    remote = os.path.join(tmp, f"{name}-remote.git")
    os.makedirs(remote, exist_ok=True)
    _git(remote, "init", "--bare")
    repo = os.path.join(tmp, f"{name}-main")
    os.makedirs(repo, exist_ok=True)
    _git(repo, "init")
    _git(repo, "remote", "add", "origin", remote)
    with open(os.path.join(repo, ".gitignore"), "w", encoding="utf-8") as fh:
        fh.write("node_modules/\n.next/\n.turbo/\n__pycache__/\n.env\n")
    with open(os.path.join(repo, "README.md"), "w", encoding="utf-8") as fh:
        fh.write("hello\n")
    _git(repo, "add", ".gitignore", "README.md")
    _git(repo, "commit", "-m", "init")
    br = _git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    _git(repo, "push", "-u", "origin", br)

    wt_root = os.path.join(tmp, "worktrees")
    os.makedirs(wt_root, exist_ok=True)
    wt = os.path.join(wt_root, name)
    _git(repo, "worktree", "add", "-b", f"feat-{name}", wt)
    _git(wt, "push", "-u", "origin", f"feat-{name}")
    return (repo, wt)


def _backdate(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    if os.path.isdir(path):
        for cur, dirs, files in os.walk(path, topdown=False, followlinks=False):
            for fn in files:
                try:
                    os.utime(os.path.join(cur, fn), (ts, ts))
                except OSError:
                    pass
            try:
                os.utime(cur, (ts, ts))
            except OSError:
                pass
    else:
        os.utime(path, (ts, ts))
    dot_git = os.path.join(path, ".git")
    if os.path.isfile(dot_git):
        with open(dot_git, encoding="utf-8") as fh:
            line = fh.readline().strip()
        if line.startswith("gitdir:"):
            gd = line.split(":", 1)[1].strip()
            # INV-26: the lane's own reflogs are activity signals too, so an idle fixture ages them as well.
            for fn in ("index", "HEAD", os.path.join("logs", "HEAD")):
                p = os.path.join(gd, fn)
                if os.path.exists(p):
                    os.utime(p, (ts, ts))
            cd_f = os.path.join(gd, "commondir")
            if os.path.isfile(cd_f):
                with open(cd_f, encoding="utf-8") as cfh:
                    base_g = os.path.normpath(os.path.join(gd, cfh.readline().strip()))
                for root_r, _, files_r in [*os.walk(os.path.join(base_g, "refs")), *os.walk(os.path.join(base_g, "logs", "refs"))]:
                    for fr in files_r:
                        try:
                            os.utime(os.path.join(root_r, fr), (ts, ts))
                        except OSError:
                            pass


class V22AutopilotFleetTests(unittest.TestCase):
    def setUp(self) -> None:
        # macOS's own temporary folder is reached through a link. A policy file has its links resolved; one made here has not.
        real = mock.patch.object(tempfile, "tempdir", os.path.realpath(tempfile.gettempdir()))
        real.start()
        self.addCleanup(real.stop)

    def test_v22_fast_scan_and_mtime_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, wt = _make_repo_and_worktree(tmp, "cache-lane")
            # Mark dirty (L4) so worktree_cache caches it safely (P2-2: L2 rows are never cached).
            with open(os.path.join(wt, "README.md"), "a", encoding="utf-8") as fh:
                fh.write("local edit\n")
            pol = Policy(
                sacred_paths=(),
                cache_paths=(),
                worktree_roots=(os.path.join(tmp, "worktrees"),),
                scratch_roots=(),
                archive_roots=(),
                package_stores=(),
                scan_roots=(tmp,),
                sqlite_watches=(),
                policy_source="test-policy",
            )
            db = os.path.join(tmp, "index.sqlite")
            r1 = run_scan(pol, db_path=db, budget_per_region_s=0.5, fast=False)
            self.assertEqual(r1["worktrees_indexed"], 1)
            self.assertEqual(r1["worktree_cache_misses"], 1)
            self.assertEqual(r1["worktree_cache_hits"], 0)

            # Second full scan with unchanged mtimes MUST be a cache hit (0 misses!).
            r2 = run_scan(pol, db_path=db, budget_per_region_s=0.5, fast=False)
            self.assertEqual(r2["worktree_cache_hits"], 1)
            self.assertEqual(r2["worktree_cache_misses"], 0)

            # Fast scan carries forward worktrees without scanning them.
            r3 = run_scan(pol, db_path=db, budget_per_region_s=0.5, fast=True)
            self.assertEqual(r3["mode"], "fast")
            self.assertEqual(r3["worktrees_indexed"], 1)

            # Mutating root mtime invalidates cache immediately.
            with open(os.path.join(wt, "new.txt"), "w", encoding="utf-8") as fh:
                fh.write("dirty\n")
            os.utime(wt, None)
            r4 = run_scan(pol, db_path=db, budget_per_region_s=0.5, fast=False)
            self.assertEqual(r4["worktree_cache_misses"], 1)

    def test_v22_service_ref_blocks_hibernation_and_autopilot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, wt = _make_repo_and_worktree(tmp, "svc-lane")
            nm = os.path.join(wt, "node_modules")
            os.makedirs(nm)
            with open(os.path.join(nm, "blob.bin"), "wb") as fh:
                fh.write(b"x" * 2048)
            _backdate(wt, 72)

            # Simulate a LaunchAgent plist referencing this worktree.
            fake_home = os.path.join(tmp, "home")
            la_dir = os.path.join(fake_home, "Library", "LaunchAgents")
            os.makedirs(la_dir)
            with open(os.path.join(la_dir, "com.example.worker.plist"), "w", encoding="utf-8") as fh:
                fh.write(f"<plist><dict><key>Program</key><string>{wt}/run.sh</string></dict></plist>")

            refs = discover_service_referenced_paths(fake_home)
            self.assertTrue(any(r.startswith(os.path.realpath(wt)) for r in refs))

            pol = Policy(
                sacred_paths=(),
                cache_paths=(),
                worktree_roots=(os.path.join(tmp, "worktrees"),),
                scratch_roots=(),
                archive_roots=(),
                package_stores=(),
                scan_roots=(),
                sqlite_watches=(),
                policy_source="test-policy",
            )
            store = LeaseStore(os.path.join(tmp, "state.sqlite"), os.path.join(tmp, "ledgers"))

            with mock.patch("disk_os.mutator.discover_service_referenced_paths", return_value=refs):
                with self.assertRaises(LeaseError):
                    hibernate_worktree(wt, pol, store, tenant="test", dry_run=False)
            self.assertTrue(os.path.isdir(nm))

    def test_v22_l1_cache_prune_blocks_git_env_symlinks_and_recent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_root = os.path.join(tmp, "caches")
            os.makedirs(cache_root)

            # 1. Safe >24h cache dir -> MUST be pruned.
            safe_dir = os.path.join(cache_root, "old-safe")
            os.makedirs(safe_dir)
            with open(os.path.join(safe_dir, "a.tmp"), "wb") as fh:
                fh.write(b"a" * 4096)
            _backdate(safe_dir, 48)

            # 2. Recent (<24h) dir -> MUST survive.
            recent_dir = os.path.join(cache_root, "recent")
            os.makedirs(recent_dir)
            with open(os.path.join(recent_dir, "b.tmp"), "wb") as fh:
                fh.write(b"b" * 1024)

            # 3. Old dir hiding .git -> MUST be refused!
            git_dir = os.path.join(cache_root, "hidden-git")
            os.makedirs(os.path.join(git_dir, ".git"))
            _backdate(git_dir, 48)

            # 4. Old dir hiding .env -> MUST be refused!
            env_dir = os.path.join(cache_root, "hidden-env")
            os.makedirs(env_dir)
            with open(os.path.join(env_dir, ".env"), "w", encoding="utf-8") as fh:
                fh.write("KEY=1\n")
            _backdate(env_dir, 48)

            # 5. Symlink escaping outside cache -> MUST be refused!
            outside = os.path.join(tmp, "sacred-outside")
            os.makedirs(outside)
            sym = os.path.join(cache_root, "escape-link")
            os.symlink(outside, sym)

            pol = Policy(
                sacred_paths=(outside,),
                cache_paths=(cache_root,),
                worktree_roots=(),
                scratch_roots=(),
                archive_roots=(),
                package_stores=(),
                scan_roots=(),
                sqlite_watches=(),
            )
            store = LeaseStore(os.path.join(tmp, "state.sqlite"), os.path.join(tmp, "ledgers"))

            res = prune_l1_caches(pol, store, min_age_hours=24.0, dry_run=False)
            self.assertEqual(res["pruned_count"], 1)
            self.assertFalse(os.path.exists(safe_dir))
            self.assertTrue(os.path.isdir(recent_dir))
            self.assertTrue(os.path.isdir(git_dir))
            self.assertTrue(os.path.isdir(env_dir))
            self.assertTrue(os.path.isdir(outside))

    def test_hibernate_skips_linked_build_and_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, wt = _make_repo_and_worktree(os.path.realpath(tmp), "linked-build")
            with open(os.path.join(wt, ".gitignore"), "a") as fh:
                fh.write("node_modules\n")
            outside = os.path.join(tmp, "shared", "node_modules")
            os.makedirs(outside)
            marker = os.path.join(outside, "keep")
            with open(marker, "wb") as fh:
                fh.write(b"shared")
            parent = os.path.join(wt, ".bedrock")
            os.symlink(os.path.dirname(outside), parent)
            leaf = os.path.join(wt, "pkg", "node_modules")
            os.makedirs(os.path.dirname(leaf))
            os.symlink(outside, leaf)
            local = os.path.join(wt, "node_modules")
            os.makedirs(local)
            policy = Policy(worktree_roots=(os.path.dirname(wt),), policy_source="fixture")
            store = LeaseStore(os.path.join(tmp, "state.sqlite"), os.path.join(tmp, "ledger"))

            for dry_run in (True, False):
                result = hibernate_worktree(wt, policy, store, dry_run=dry_run)
                self.assertEqual(result["shed_dirs"], [local])
                self.assertEqual({s["path"] for s in result["skipped"] if s["reason"] == "symlink"}, {parent, leaf})
                self.assertEqual(os.path.isdir(local), dry_run)
            st = os.stat(outside)
            for rel in (".bedrock/node_modules", "pkg/node_modules"):
                with self.assertRaises(FsOpError):
                    _posix_safe_rmdir_beneath(wt, rel, st.st_dev, st.st_ino)
            self.assertTrue(os.path.islink(parent) and os.path.islink(leaf))
            self.assertTrue(os.path.isfile(marker))

    def test_maintenance_walk_count_threshold_and_signed_phase_costs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, wt = _make_repo_and_worktree(tmp, "cost-lane")
            folder = os.path.join(wt, "node_modules")
            os.makedirs(folder)
            with open(os.path.join(folder, "build.bin"), "wb") as fh:
                fh.write(b"x" * 4096)
            _backdate(wt, 72)
            policy = Policy(worktree_roots=(os.path.dirname(wt),), policy_source="fixture")
            store = LeaseStore(os.path.join(tmp, "state.sqlite"), os.path.join(tmp, "ledger"))
            def cycle(threshold, apply):
                with mock.patch.object(mutator, "_discover_safe_hibernation_candidates",
                                       wraps=mutator._discover_safe_hibernation_candidates) as inventory:
                    out = run_autopilot(policy, store, apply=apply, min_hib_bytes=threshold, file_issues=False,
                                        runs_path=os.path.join(tmp, "runs.jsonl"))
                return inventory.call_count, out
            passes, planned = cycle(4096, False)
            self.assertEqual((passes, planned["summary"]["l1_5_hibernated_count"]), (1, 1))
            self.assertTrue(all(r["net_free_bytes"] is None for r in planned["summary"]["phases"].values()))
            passes, small = cycle(4097, True)
            self.assertEqual((passes, small["summary"]["l1_5_hibernated_count"]), (1, 0))
            self.assertEqual(store.list_intents(), [])
            self.assertTrue(os.path.isdir(folder))
            passes, applied = cycle(4096, True)
            self.assertEqual(passes, 2)
            self.assertFalse(os.path.exists(folder))
            self.assertTrue(applied["l1_5_hibernated"][0]["receipt_id"])
            summary = applied["summary"]
            phases = summary["phases"]
            self.assertEqual(sum(r["elapsed_ms"] for r in phases.values()), summary["elapsed_ms"])
            self.assertEqual(sum(r["net_free_bytes"] for r in phases.values()), summary["net_free_bytes"])
            self.assertIn("worktrees", phases)
            self.assertNotIn(tmp, json.dumps(phases))

    def test_minimum_is_rechecked_inside_the_hibernation_fence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, wt = _make_repo_and_worktree(tmp, "shrinking-lane")
            build = os.path.join(wt, "node_modules", "build.bin")
            os.makedirs(os.path.dirname(build))
            with open(build, "wb") as fh:
                fh.write(b"x" * 4096)
            policy = Policy(worktree_roots=(os.path.dirname(wt),), policy_source="fixture")
            store = LeaseStore(os.path.join(tmp, "state.sqlite"), os.path.join(tmp, "ledger"))
            begin = store.begin_intent
            def shrink(**kwargs):
                result = begin(**kwargs)
                os.truncate(build, 512)
                return result
            with mock.patch.object(store, "begin_intent", side_effect=shrink), self.assertRaisesRegex(SafetyRefusal, "minimum"):
                hibernate_worktree(wt, policy, store, min_bytes=1024)
            self.assertEqual(os.stat(build).st_size, 512)
            self.assertEqual(len(store.list_intents(state="ROLLED_BACK")), 1)

    def test_missing_phase_reading_does_not_smear_two_windows_or_erase_the_run_total(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = LeaseStore(os.path.join(tmp, "state.sqlite"), os.path.join(tmp, "ledger"))
            values = [900, 800, OSError("missing"), 500, 650, 650, 650, 650]
            with mock.patch("disk_os.autopilot._phase_free", side_effect=values):
                out = run_autopilot(Policy(policy_source="fixture"), store, apply=True, file_issues=False,
                                    runs_path=os.path.join(tmp, "runs.jsonl"))
            phases = out["summary"]["phases"]
            self.assertEqual(phases["cache"]["net_free_bytes"], -100)
            self.assertIsNone(phases["sessions"]["net_free_bytes"])
            self.assertIsNone(phases["git"]["net_free_bytes"])
            self.assertEqual(phases["dedupe"]["net_free_bytes"], 150)
            self.assertIsInstance(out["summary"]["net_free_bytes"], int)

    def test_v22_autopilot_and_tracker_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, wt_idle = _make_repo_and_worktree(tmp, "idle-lane")
            _, wt_leased = _make_repo_and_worktree(tmp, "leased-lane")
            _, wt_q = _make_repo_and_worktree(tmp, "expired-q-lane")

            for wt in (wt_idle, wt_leased):
                nm = os.path.join(wt, "node_modules")
                os.makedirs(nm)
                with open(os.path.join(nm, "pkg.bin"), "wb") as fh:
                    fh.write(b"z" * 8192)
                with open(os.path.join(wt, ".env"), "w", encoding="utf-8") as fh:
                    fh.write("SECRET=keep-me\n")
                with open(os.path.join(wt, "README.md"), "a", encoding="utf-8") as fh:
                    fh.write("local dirty edit\n")
                _backdate(wt, 72)

            pol = Policy(
                sacred_paths=(),
                cache_paths=(),
                worktree_roots=(os.path.join(tmp, "worktrees"),),
                scratch_roots=(),
                archive_roots=(),
                package_stores=(),
                scan_roots=(),
                sqlite_watches=(),
                policy_source="test-policy",
            )
            store = LeaseStore(os.path.join(tmp, "state.sqlite"), os.path.join(tmp, "ledgers"))
            # Lease wt_leased so autopilot MUST skip it.
            store.acquire(wt_leased, "claude", "sess-live", ttl_s=3600, tenant="test")
            # Linux uses the pinned C11 atomic rename helper; macOS uses the Darwin APFS-safe atomic rename path.
            # On other hosts, prove fail-closed rollback and still exercise the rest of the lifecycle.
            supports_quarantine = sys.platform in ("linux", "darwin")
            if supports_quarantine:
                q_res = quarantine_worktree(
                    wt_q, pol, store, tenant="test", hold_seconds=1, _allow_short_hold_for_test=True
                )
                time.sleep(1.2)
            else:
                with self.assertRaisesRegex(SafetyRefusal, "Linux syscall helper unavailable"):
                    quarantine_worktree(wt_q, pol, store, tenant="test")
                self.assertEqual(len(store.list_intents(state="ROLLED_BACK")), 1)

            issues_p = os.path.join(tmp, "issues.jsonl")
            runs_p = os.path.join(tmp, "runs.jsonl")
            out = run_autopilot(
                pol,
                store,
                apply=True,
                min_idle_hours=48.0,
                min_hib_bytes=1024,
                file_issues=True,
                issues_path=issues_p,
                runs_path=runs_p,
            )
            self.assertEqual(out["summary"]["l1_5_hibernated_count"], 1)
            self.assertEqual(out["summary"]["l2_purged_count"], int(supports_quarantine))
            self.assertFalse(os.path.exists(os.path.join(wt_idle, "node_modules")))
            # Dirty edits & .env on hibernated lane MUST stay 100% intact!
            self.assertTrue(os.path.isfile(os.path.join(wt_idle, ".env")))
            with open(os.path.join(wt_idle, "README.md"), encoding="utf-8") as fh:
                self.assertIn("local dirty edit", fh.read())
            # Leased lane MUST stay untouched!
            self.assertTrue(os.path.isdir(os.path.join(wt_leased, "node_modules")))
            # Expired quarantine MUST be purged cleanly.
            if supports_quarantine:
                self.assertEqual(store.get_intent(q_res["op_id"])["state"], "PURGED")
            else:
                self.assertTrue(os.path.isfile(os.path.join(wt_q, "README.md")))
            self.assertTrue(os.path.isfile(runs_p))

            # Verify issue deduplication, solve, and task lifecycle.
            i1 = open_or_bump_issue("Test alert", fingerprint="test:fp1", local_path=issues_p)
            i2 = open_or_bump_issue("Test alert", fingerprint="test:fp1", local_path=issues_p)
            self.assertEqual(i1["id"], i2["id"])
            self.assertTrue(i2["deduplicated"])
            self.assertEqual(i2["seen_count"], 2)
            solved = solve_issue(i1["id"], "Fixed it", proof="ok", local_path=issues_p)
            self.assertEqual(solved["status"], "solved")
            self.assertTrue(any(r["id"] == "iss_0001" for r in list_issues(scope="repo")))

            tasks_p = os.path.join(tmp, "tasks.jsonl")
            t = add_task("Optimize pnpm store", priority="P1", local_path=tasks_p)
            self.assertEqual(len(list_tasks(status="open", local_path=tasks_p)), 1)
            done = complete_task(t["id"], proof="verified", local_path=tasks_p)
            self.assertEqual(done["status"], "done")

    def test_v22_lease_hook_fail_open_and_token_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, wt = _make_repo_and_worktree(tmp, "hook-lane")
            pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            hook = os.path.join(pkg_root, "hooks", "siso-disk-lease-hook")
            bin_dir = os.path.join(tmp, "bin")
            os.makedirs(bin_dir)
            os.symlink(os.path.join(pkg_root, "bin", "siso-disk"), os.path.join(bin_dir, "siso-disk"))

            env = dict(os.environ)
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["XDG_STATE_HOME"] = os.path.join(tmp, "state")

            # Acquire two distinct sibling sessions on the same worktree.
            for sid in ("sess-A", "sess-B"):
                proc = subprocess.run(
                    [sys.executable, hook, "acquire", "claude"],
                    input=json.dumps({"session_id": sid, "cwd": wt}),
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                )
                self.assertEqual(proc.returncode, 0)

            state_db = os.path.join(tmp, "state", "siso-disk", "state.sqlite")
            store = LeaseStore(state_db, os.path.join(tmp, "state", "siso-disk", "ledgers"))
            self.assertEqual(len(store.active_owners_for_path(wt)), 2)

            # Settling sess-A MUST leave sess-B active!
            subprocess.run(
                [sys.executable, hook, "settle", "claude"],
                input=json.dumps({"session_id": "sess-A", "cwd": wt}),
                text=True,
                capture_output=True,
                env=env,
                check=True,
            )
            owners = store.active_owners_for_path(wt)
            self.assertEqual(len(owners), 1)
            self.assertEqual(owners[0]["owner_id"], "sess-B")

            # Bad JSON MUST fail open with exit 0.
            bad = subprocess.run(
                [sys.executable, hook, "acquire", "claude"],
                input="{not-json",
                text=True,
                capture_output=True,
                env=env,
            )
            self.assertEqual(bad.returncode, 0)

    def test_v22_fleet_install_agent_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = "mac-client" if sys.platform == "darwin" else "linux-workstation"
            res = install_agent(
                profile,
                home_dir=tmp,
                enable_schedulers=False,
                overwrite_policy=True,
                dry_run=False,
            )
            self.assertEqual(res["profile"], profile)
            self.assertTrue(os.path.isfile(os.path.join(tmp, ".config", "siso-disk", "policy.json")))
            self.assertTrue(os.path.isfile(os.path.join(tmp, ".local", "state", "siso-disk", "machine.json")))
            self.assertGreaterEqual(len(res["units"]), 2)
            # Verify bounded memory caps are present on Linux systemd units.
            if res["os"] == "Linux":
                with open(os.path.join(tmp, ".config", "systemd", "user", "siso-disk-scan.service"), encoding="utf-8") as fh:
                    scan_unit = fh.read()
                self.assertIn("MemoryMax=384M", scan_unit)
                self.assertIn("--fast", scan_unit)
            # P1-7: Installed symlink MUST point into stable_root inside home, never back to a dev worktree!
            self.assertTrue(
                os.path.realpath(res["bin_path"]).startswith(os.path.realpath(os.path.join(tmp, ".local", "share", "siso-disk")))
            )

    def test_v22_redteam_p0_p1_regressions(self) -> None:
        """Regression tests for every P0/P1/P2 finding from Claude Opus 5.5 red-team audit."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. P1-2: Untracked, non-ignored `dist/` MUST NOT be deleted by hibernate!
            _, wt = _make_repo_and_worktree(tmp, "nonign-dist")
            dist_dir = os.path.join(wt, "dist")
            os.makedirs(dist_dir)
            with open(os.path.join(dist_dir, "uncommitted.ts"), "w", encoding="utf-8") as fh:
                fh.write("export const important = 42;\n")
            pol = Policy(
                worktree_roots=(os.path.join(tmp, "worktrees"),),
                policy_source="test-policy",
            )
            store = LeaseStore(os.path.join(tmp, "state.sqlite"), os.path.join(tmp, "ledgers"))
            res = hibernate_worktree(wt, pol, store, tenant="test", dry_run=False)
            self.assertEqual(res["shed_dirs"], [])
            self.assertTrue(os.path.isfile(os.path.join(dist_dir, "uncommitted.ts")))

            # 2. P1-3: Recent subfolder file edit blocks autopilot idle check even if root & .git/index are backdated!
            _, wt_sub = _make_repo_and_worktree(tmp, "subedit-lane")
            nm = os.path.join(wt_sub, "node_modules")
            os.makedirs(nm)
            with open(os.path.join(nm, "a.bin"), "wb") as fh:
                fh.write(b"x" * 4096)
            sub_dir = os.path.join(wt_sub, "src")
            os.makedirs(sub_dir)
            sub_file = os.path.join(sub_dir, "app.ts")
            with open(sub_file, "w", encoding="utf-8") as fh:
                fh.write("v1\n")
            _backdate(wt_sub, 72)
            # Touch ONLY inner source file (root dir & .git/index stay 72h old!)
            os.utime(sub_file, None)
            out = run_autopilot(
                pol,
                store,
                apply=True,
                min_idle_hours=48.0,
                min_hib_bytes=512,
                file_issues=False,
                runs_path=os.path.join(tmp, "runs.jsonl"),
            )
            self.assertEqual(out["summary"]["l1_5_hibernated_count"], 0)
            self.assertTrue(os.path.isdir(nm))

            # 3. P1-4: builtin-default policy MUST refuse autopilot --apply, AND recent inner file blocks cache prune!
            default_pol = Policy(policy_source="builtin-default")
            with self.assertRaises(SafetyRefusal):
                run_autopilot(default_pol, store, apply=True)

            croot = os.path.join(tmp, "croot")
            busy_cache = os.path.join(croot, "busy")
            os.makedirs(busy_cache)
            inner = os.path.join(busy_cache, "active.bin")
            with open(inner, "wb") as fh:
                fh.write(b"live")
            _backdate(busy_cache, 72)
            os.utime(inner, None)  # inner file is fresh even though parent folder mtime is 72h old!
            cpol = Policy(cache_paths=(croot,), policy_source="test-policy")
            cres = prune_l1_caches(cpol, store, min_age_hours=24.0, dry_run=False)
            self.assertEqual(cres["pruned_count"], 0)
            self.assertTrue(os.path.isfile(inner))

            # 4. P1-1: POSIX dir_fd O_NOFOLLOW recursive delete works & refuses symlink escapes!
            pdir = os.path.join(tmp, "posix-test")
            tdir = os.path.join(pdir, "victim")
            os.makedirs(os.path.join(tdir, "nested"))
            with open(os.path.join(tdir, "nested", "f.txt"), "w", encoding="utf-8") as fh:
                fh.write("ok")
            tst = os.lstat(tdir)
            pres = _posix_safe_rmdir_beneath(pdir, "victim", tst.st_dev, tst.st_ino)
            self.assertTrue(pres["ok"])
            self.assertFalse(os.path.exists(tdir))
            outside = os.path.join(tmp, "outside-sacred")
            os.makedirs(outside)
            os.symlink(outside, os.path.join(pdir, "sym"))
            with self.assertRaises(FsOpError):
                _posix_safe_rmdir_beneath(pdir, "sym", os.lstat(pdir).st_dev, os.lstat(outside).st_ino)
            self.assertTrue(os.path.isdir(outside))

            # 5. P1-6: Lease hook invoked through `sh -c "... || true"` walks past `sh` to live parent PID!
            pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            hook = os.path.join(pkg_root, "hooks", "siso-disk-lease-hook")
            bdir = os.path.join(tmp, "hbin")
            os.makedirs(bdir)
            os.symlink(os.path.join(pkg_root, "bin", "siso-disk"), os.path.join(bdir, "siso-disk"))
            henv = dict(os.environ)
            henv["PATH"] = f"{bdir}:{henv.get('PATH', '')}"
            henv["XDG_STATE_HOME"] = os.path.join(tmp, "hstate")
            subprocess.run(
                ["sh", "-c", f"{sys.executable} {hook} acquire claude || true"],
                input=json.dumps({"session_id": "sh-wrap-test", "cwd": wt_sub}),
                text=True,
                capture_output=True,
                env=henv,
                check=True,
            )
            hstore = LeaseStore(os.path.join(tmp, "hstate", "siso-disk", "state.sqlite"))
            owners = hstore.active_owners_for_path(wt_sub)
            self.assertEqual(len(owners), 1)
            self.assertEqual(owners[0]["pid"], os.getpid())

            # 6. P2-6 & P2-8: Human-opened issue NEVER auto-resolved; crashed HIBERNATE_L1_5 reconciles to ACTIVE!
            iss_p = os.path.join(tmp, "iss_human.jsonl")
            h_iss = open_or_bump_issue("Human alert", fingerprint="kernel:custom", opened_by="human", local_path=iss_p)
            a_iss = open_or_bump_issue("Auto alert", fingerprint="kernel:auto", opened_by="autopilot", local_path=iss_p)
            resolved = auto_resolve_cleared_fingerprints(set(), local_path=iss_p)
            self.assertIn(a_iss["id"], resolved)
            self.assertNotIn(h_iss["id"], resolved)

            op_id, _ = store.begin_intent(
                action="HIBERNATE_L1_5",
                tenant="test",
                src_path=wt_sub,
                dst_path=None,
                dev=os.lstat(wt_sub).st_dev,
                ino=os.lstat(wt_sub).st_ino,
                payload={"candidates": ["node_modules"]},
                workspace_state="HIBERNATING",
            )
            rec = store.reconcile_crashed_intents(min_age_s=0)
            self.assertTrue(any(r["op_id"] == op_id and r["resolution"] == "RELEASED_CRASHED_HIBERNATION" for r in rec))
            # Workspace MUST accept new leases again!
            store.acquire(wt_sub, "claude", "post-reconcile", ttl_s=600)


if __name__ == "__main__":
    unittest.main()
