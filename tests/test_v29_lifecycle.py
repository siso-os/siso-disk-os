"""v2.9 lifecycle on real git repos and real files: INV-24 scratch, INV-25 tmp, INV-26 per-worktree activity,
l2_quarantine, the 15-minute guard, doctor checks, unit refresh, primary clones and plan counts."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import mmap
import os
import platform
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock

from disk_os import fleet, fs_ops
from disk_os import scratch as scratch_mod
from disk_os.autopilot import _worktree_newest_activity, run_autopilot, run_guard
from disk_os.cli import _cmd_doctor, _cmd_plan, main
from disk_os.ephemeral import prune_ephemeral_sessions
from disk_os.fs_ops import ensure_fs_helper
from disk_os.leases import LeaseStore
from disk_os.mutator import SafetyRefusal, hibernate_worktree, purge_quarantine, quarantine_worktree, undo_quarantine
from disk_os.policy import Policy
from disk_os.scanner import init_db
from disk_os.scratch import discover_scratch_entries, sweep_scratch
from disk_os.tmpwatch import sweep_tmp
os.environ.setdefault("SISO_MOVE_GUARD_DECISIONS", os.devnull)  # empty pin register; the guard has its own suite
os.environ.setdefault("SISO_MOVE_GUARD_ROOTS", "")  # never the real worktrees, which lead to other disks

GITIGNORE = "node_modules/\n.next/\n.turbo/\n__pycache__/\n*.log\n"
NO_LIVE = mock.patch("disk_os.scanner.discover_live_proc_paths", return_value=set())


def git(cwd: str, *args: str) -> str:
    env = dict(os.environ, GIT_AUTHOR_NAME="T", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="T",
               GIT_COMMITTER_EMAIL="t@example.com", GIT_TERMINAL_PROMPT="0")
    cmd = ["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main",
           "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-C", cwd, *args]
    return subprocess.run(cmd, check=True, capture_output=True, text=True, env=env).stdout.strip()


def write(path: str, data: str | bytes = "x") -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as fh:
        fh.write(data)
    return path


@contextlib.contextmanager
def inside(folder: str):
    """contextlib.chdir, which Python 3.9 does not have."""
    back = os.getcwd()
    os.chdir(folder)
    try:
        yield
    finally:
        os.chdir(back)


def age(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    for cur, dirs, files in os.walk(path, topdown=False):
        for name in files + dirs:
            os.utime(os.path.join(cur, name), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts), follow_symlinks=False)


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def load(path: str):
    return json.loads(read(path))


def touch(path: str) -> None:
    now = time.time()
    os.utime(path, (now, now), follow_symlinks=False)


class V29Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if platform.system() == "Linux":
            ensure_fs_helper()  # compile once into the real cache before HOME moves

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        env = mock.patch.dict(os.environ, {"HOME": self.home, "XDG_STATE_HOME": os.path.join(self.home, "state"),
                                           "XDG_CONFIG_HOME": os.path.join(self.home, "config")})
        env.start()
        self.addCleanup(env.stop)
        for target in ("disk_os.scratch", "disk_os.mutator", "disk_os.tmpwatch", "disk_os.autopilot",
                       "disk_os.ephemeral"):
            p = mock.patch(f"{target}.discover_live_proc_paths", return_value=set())
            p.start()
            self.addCleanup(p.stop)
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        self.house = os.path.join(self.tmp, "SISO_Workspace")
        self.remote = os.path.join(self.tmp, "remote.git")
        os.makedirs(self.remote)
        git(self.remote, "init", "-q", "--bare")
        self.seed = os.path.join(self.tmp, "seed")
        os.makedirs(self.seed)
        git(self.seed, "init", "-q")
        write(os.path.join(self.seed, ".gitignore"), GITIGNORE)
        write(os.path.join(self.seed, "README.md"), "hello\n")
        git(self.seed, "add", ".")
        git(self.seed, "commit", "-qm", "init")
        git(self.seed, "remote", "add", "origin", self.remote)
        git(self.seed, "push", "-q", "origin", "main")

    # -- fixtures ----------------------------------------------------------------------------------------
    def clone(self, dest: str) -> str:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        git(self.tmp, "clone", "-q", self.remote, dest)
        return dest

    def lanes(self, names: list[str], root: str | None = None) -> tuple[str, dict[str, str]]:
        wt_root = root or os.path.join(self.house, "_data", "worktrees", "siso")
        main = self.clone(os.path.join(wt_root, "main"))
        out = {}
        for name in names:
            lane = os.path.join(wt_root, name)
            git(main, "worktree", "add", "-q", "-b", f"feat-{name}", lane)
            write(os.path.join(lane, f"{name}.txt"), name)
            git(lane, "add", ".")
            git(lane, "commit", "-qm", name)
            git(lane, "push", "-q", "-u", "origin", f"feat-{name}")
            write(os.path.join(lane, "node_modules", "pkg", "index.js"), "y" * 8192)
            out[name] = lane
        return main, out

    def rewrite_remote_branch(self, branch: str) -> None:
        """Move the remote branch back to main from a *separate* clone, leaving local tracking refs stale."""
        other = self.clone(os.path.join(self.tmp, f"rewriter-{branch}"))
        git(other, "push", "-q", "-f", "origin", f"main:refs/heads/{branch}")

    def expire(self, op_id: str) -> None:
        conn = sqlite3.connect(self.store.db_path)
        row = conn.execute("SELECT payload_json FROM intents WHERE op_id=?", (op_id,)).fetchone()
        payload = json.loads(row[0])
        payload["purge_after"] = int(time.time()) - 1
        conn.execute("UPDATE intents SET payload_json=? WHERE op_id=?", (json.dumps(payload), op_id))
        conn.commit()
        conn.close()


# ------------------------------------------------------------------------------------------ INV-26 activity

class WorktreeActivityTests(V29Base):
    def policy(self, **kw) -> Policy:
        return Policy(worktree_roots=(os.path.join(self.house, "_data", "worktrees"),), policy_source="test", **kw)

    def test_packed_refs_fetch_head_orig_head_churn_never_marks_sibling_lanes_active(self) -> None:
        main, lanes = self.lanes(["idle-a"])
        age(self.tmp, 72)
        common = os.path.join(main, ".git")
        git(main, "pack-refs", "--all")  # another lane's maintenance rewrites the shared packed-refs
        for name in ("FETCH_HEAD", "ORIG_HEAD"):
            write(os.path.join(common, name), "0" * 40 + "\n")
        cutoff_ns = int((time.time() - 48 * 3600) * 1e9)
        self.assertGreater(os.lstat(os.path.join(common, "packed-refs")).st_mtime_ns, cutoff_ns)
        newest, source = _worktree_newest_activity(lanes["idle-a"], self.policy(), cutoff_ns)
        self.assertLessEqual(newest, cutoff_ns, source)
        res = run_autopilot(self.policy(), self.store, apply=False, min_hib_bytes=0, file_issues=False)
        self.assertEqual([h["path"] for h in res["l1_5_hibernated"]], [lanes["idle-a"]])

    def test_only_the_lane_with_its_own_fresh_reflog_is_active(self) -> None:
        _main, lanes = self.lanes(["busy", "quiet"])
        age(self.tmp, 72)
        admin = git(lanes["busy"], "rev-parse", "--absolute-git-dir")
        touch(os.path.join(admin, "logs", "HEAD"))  # e.g. a checkout/reset inside this lane only
        res = run_autopilot(self.policy(), self.store, apply=False, min_hib_bytes=0, file_issues=False)
        self.assertEqual([h["path"] for h in res["l1_5_hibernated"]], [lanes["quiet"]])
        skipped = {s["path"]: s for s in res["l1_5_skipped"]}
        self.assertEqual(skipped[lanes["busy"]]["activity_source"], "reflog-head")
        self.assertEqual(res["summary"]["hib_skip_reasons"]["active:reflog-head"], 1)

    def test_hib_skip_reasons_are_persisted_in_the_run_log(self) -> None:
        main, lanes = self.lanes(["one", "two"])
        write(os.path.join(lanes["two"], "docs", "plan.md"), "old")
        age(self.tmp, 72)
        write(os.path.join(lanes["two"], "docs", "plan.md"), "fresh")  # nested edit without git add
        runs = os.path.join(self.tmp, "runs.jsonl")
        run_autopilot(self.policy(), self.store, apply=True, min_hib_bytes=0, file_issues=False, runs_path=runs)
        row = json.loads(read(runs).splitlines()[-1])
        self.assertEqual(row["hib_skip_reasons"].get("active:file-walk"), 1)
        self.assertEqual(row["hib_skip_reasons"].get("L0", 0) + row["hib_skip_reasons"].get("no-build-dir", 0), 1)
        self.assertEqual(row["l1_5_hibernated_count"], 1)
        self.assertFalse(os.path.exists(os.path.join(lanes["one"], "node_modules")))
        self.assertTrue(os.path.exists(os.path.join(lanes["two"], "node_modules")))
        self.assertIn("main", os.listdir(os.path.dirname(main)))


# ------------------------------------------------------------------------------------------ l2_quarantine

class L2QuarantineTests(V29Base):
    def policy(self, roots: tuple[str, ...] | None = None) -> Policy:
        wt_root = os.path.join(self.house, "_data", "worktrees")
        main = os.path.join(wt_root, "siso", "main")
        return Policy(worktree_roots=roots or (wt_root,), sacred_paths=(main,), l2_quarantine_idle_days=7,
                      policy_source="test")

    def run_ap(self, policy: Policy) -> dict:
        return run_autopilot(policy, self.store, apply=True, min_hib_bytes=1 << 40, file_issues=False,
                             runs_path=os.path.join(self.tmp, "runs.jsonl"))

    def test_only_head_on_a_live_remote_oid_is_quarantined(self) -> None:
        _main, lanes = self.lanes(["pushed", "rewritten"])
        self.rewrite_remote_branch("feat-rewritten")  # local origin/feat-rewritten still claims it is pushed
        age(self.tmp, 10 * 24)
        res = self.run_ap(self.policy())
        self.assertEqual([q["path"] for q in res["l2_quarantine"]["quarantined"]], [lanes["pushed"]])
        reasons = {s["path"]: s["reason"] for s in res["l2_quarantine"]["skipped"]}
        self.assertEqual(reasons[lanes["rewritten"]], "head-not-on-live-remote")
        self.assertTrue(os.path.isdir(lanes["rewritten"]))
        self.assertFalse(os.path.exists(lanes["pushed"]))
        self.assertEqual(res["summary"]["l2_quarantined_count"], 1)
        self.assertIn("l2_quarantine", res["summary"]["phases"])

    def test_t3_worktrees_are_never_quarantined(self) -> None:
        t3_root = os.path.join(self.home, ".t3", "worktrees")
        _main, lanes = self.lanes(["t3-lane"], root=os.path.join(t3_root, "siso"))
        age(self.tmp, 10 * 24)
        res = self.run_ap(Policy(worktree_roots=(t3_root,), l2_quarantine_idle_days=7, policy_source="test",
                                 sacred_paths=(os.path.join(t3_root, "siso", "main"),)))
        self.assertEqual(res["l2_quarantine"]["quarantined"], [])
        self.assertIn("t3-worktree", res["summary"]["l2_quarantine_skip_reasons"])
        self.assertTrue(os.path.isdir(lanes["t3-lane"]))

    def test_lane_dirty_save_files_hold_the_lane(self) -> None:
        _main, lanes = self.lanes(["saved", "plain"])
        write(os.path.join(self.house, "_data", "dirty-save", "siso_saved__0badc0de.diff"), "diff --git a b\n")
        age(self.tmp, 10 * 24)
        res = self.run_ap(self.policy())
        reasons = {s["path"]: s["reason"] for s in res["l2_quarantine"]["skipped"]}
        self.assertTrue(reasons[lanes["saved"]].startswith("lane-dirty-save:"))
        self.assertTrue(os.path.isdir(lanes["saved"]))
        self.assertEqual([q["path"] for q in res["l2_quarantine"]["quarantined"]], [lanes["plain"]])

    def test_purge_prunes_only_its_common_dir_and_locked_siblings_still_undo(self) -> None:
        main, lanes = self.lanes(["first", "second"])
        age(self.tmp, 10 * 24)
        res = self.run_ap(self.policy())
        ops = {q["path"]: q["op_id"] for q in res["l2_quarantine"]["quarantined"]}
        self.assertEqual(set(ops), {lanes["first"], lanes["second"]})
        listed = git(main, "worktree", "list", "--porcelain")
        self.assertIn(lanes["second"], listed)  # admin dirs stay while held
        self.expire(ops[lanes["first"]])
        res2 = self.run_ap(self.policy())
        self.assertEqual(res2["summary"]["l2_purged_count"], 1)
        self.assertEqual(res2["worktree_prunes"][0]["rc"], 0)
        listed = git(main, "worktree", "list", "--porcelain")
        self.assertNotIn(lanes["first"], listed)
        self.assertIn(lanes["second"], listed)  # locked by the quarantine: prune left it alone
        undo_quarantine(ops[lanes["second"]], self.store)
        self.assertEqual(git(lanes["second"], "rev-parse", "--abbrev-ref", "HEAD"), "feat-second")
        admin = git(lanes["second"], "rev-parse", "--absolute-git-dir")
        self.assertFalse(os.path.exists(os.path.join(admin, "locked")))


# ------------------------------------------------------------------------------------------ INV-24 scratch

class ScratchTests(V29Base):
    def setUp(self) -> None:
        super().setUp()
        self.root = os.path.join(self.house, "_data", "scratch")
        os.makedirs(self.root)
        self.issues = os.path.join(self.tmp, "issues.jsonl")

    def policy(self, **kw) -> Policy:
        roots = kw.pop("scratch_roots", (self.root,))
        return Policy(scratch_roots=roots, policy_source="test", **kw)

    def sweep(self, policy: Policy | None = None, apply: bool = True) -> dict:
        return sweep_scratch(policy or self.policy(), self.store, apply=apply, issues_path=self.issues)

    def rescue_dir(self, house: str | None = None) -> str:
        return os.path.join(house or self.house, "_data", "rescue", "scratch", time.strftime("%Y-%m-%d"))

    def test_held_entries_never_hide_the_rest_of_scratch(self) -> None:
        """22 Dec: the sweep took the first 50 names each run. Those 50 were all held, so 625 entries were never read."""
        for i in range(5):
            write(os.path.join(self.root, f"held-{i}", "notes.txt"))
            age(os.path.join(self.root, f"held-{i}"), 10 * 24)
        late = self.clone(os.path.join(self.root, "zz-pushed-clone"))
        age(late, 10 * 24)
        run = lambda apply: sweep_scratch(self.policy(), self.store, apply=apply, max_entries=2, issues_path=self.issues)
        names = lambda res: [os.path.basename(h["path"]) for h in res["held"]]
        self.assertEqual(names(run(False)), ["held-0", "held-1"])
        self.assertEqual(names(run(False)), ["held-0", "held-1"], "a dry run moves nothing, not even the cursor")
        self.assertEqual(names(run(True)), ["held-0", "held-1"])
        self.assertEqual(names(run(True)), ["held-2", "held-3"])
        third = run(True)
        self.assertEqual((names(third), third["reaped_count"]), (["held-4"], 1))
        self.assertFalse(os.path.exists(late))
        self.assertEqual(names(run(True)), ["held-0", "held-1"], "after the last entry it starts again")

    def test_a_lost_cursor_starts_at_the_top_and_a_deleted_entry_does_not(self) -> None:
        for i in range(3):
            write(os.path.join(self.root, f"held-{i}", "notes.txt"))
            age(os.path.join(self.root, f"held-{i}"), 10 * 24)
        cursor = os.path.join(os.path.dirname(self.store.db_path), "scratch-cursor")
        for text, first in (("", "held-0"), ("/nowhere/else", "held-0"), ("zzz-gone", "held-0"), ("held-0-gone", "held-1")):
            write(cursor, os.path.join(self.root, text) if text[:1] not in ("", "/") else text)
            res = sweep_scratch(self.policy(), self.store, apply=True, max_entries=1, issues_path=self.issues)
            self.assertEqual([os.path.basename(h["path"]) for h in res["held"]], [first], repr(text))

    def test_a_name_that_only_looks_secret_holds_nothing(self) -> None:
        # Put together here, so that no scanner takes this file for one with a key in it.
        cert, key = ("-----BEGIN %s-----\nMII\n" % kind for kind in ("CERTIFICATE", "PRIVATE KEY"))
        for name, file, text in (("public", "certifi/cacert.pem", cert), ("lists", "profile/first_party_sets.db", "xyz"),
                                 ("empty", ".env", "\n\n"), ("key", "key.pem", key), ("short", ".env", "A=1")):
            entry = os.path.join(self.root, name)
            write(os.path.join(entry, file), text)  # met by the walk of the whole entry
            write(os.path.join(entry, "package-lock.json"), "{}")
            write(os.path.join(entry, "node_modules", "dep", os.path.basename(file)), text)  # met when the build dir is shed
            age(entry, 10 * 24)
        res = self.sweep(apply=False)
        held = {os.path.basename(h["path"]): h for h in res["held"]}
        self.assertEqual({n: h["reason"] for n, h in held.items()},
                         {"public": "L4 HOLD: unbacked", "lists": "L4 HOLD: unbacked", "empty": "L4 HOLD: unbacked",
                          "key": "sensitive-file:key.pem", "short": "sensitive-file:.env"})
        for name in ("public", "lists", "empty"):
            self.assertEqual([d["rel"] for d in held[name]["shed"]], ["node_modules"], name)

    def test_clean_live_pushed_clone_is_quarantined_72h_then_purged(self) -> None:
        entry = self.clone(os.path.join(self.root, "clone-a"))
        write(os.path.join(entry, "node_modules", "dep", "i.js"), "z" * 4096)
        age(entry, 8 * 24)
        res = self.sweep()
        self.assertEqual(res["reaped"][0]["outcome"], "clean-live-pushed")
        self.assertFalse(os.path.exists(entry))
        intent = self.store.get_intent(res["reaped"][0]["op_id"])
        self.assertGreaterEqual(intent["payload"]["purge_after"] - int(time.time()), 71 * 3600)
        self.assertTrue(intent["payload"]["scratch_proof"])
        with self.assertRaises(SafetyRefusal):
            purge_quarantine(intent["op_id"], self.store, policy=self.policy())
        purge_quarantine(intent["op_id"], self.store, policy=self.policy(), now_override=intent["payload"]["purge_after"])
        self.assertFalse(os.path.exists(intent["dst_path"]))
        # Without a bound SCRATCH_PROOF receipt the scratch path of the mutator refuses outright.
        other = self.clone(os.path.join(self.root, "clone-b"))
        with self.assertRaisesRegex(SafetyRefusal, "SCRATCH_PROOF"):
            quarantine_worktree(other, self.policy(), self.store, hold_seconds=72 * 3600, require_l2=False,
                                scratch_proof="rcpt_forged")

    def test_stash_and_local_tag_are_rescued_into_the_bundle(self) -> None:
        entry = self.clone(os.path.join(self.root, "stash-tag"))
        write(os.path.join(entry, "local.txt"), "only here")
        git(entry, "add", "local.txt")
        git(entry, "commit", "-qm", "tagged only")
        git(entry, "tag", "v-local")
        git(entry, "reset", "-q", "--hard", "origin/main")
        write(os.path.join(entry, "README.md"), "stashed edit\n")
        git(entry, "stash", "-q")
        age(entry, 8 * 24)
        res = self.sweep()
        self.assertEqual(res["rescued_count"], 1, res["held"])
        pack = res["rescued"][0]["pack"]
        heads = git(self.tmp, "bundle", "list-heads", os.path.join(pack, "repo.bundle"))
        self.assertIn("refs/stash", heads)
        self.assertIn("refs/tags/v-local", heads)
        self.assertFalse(os.path.exists(entry))

    def test_rescue_pack_restores_commits_diff_and_untracked_from_a_fresh_clone(self) -> None:
        entry = self.clone(os.path.join(self.root, "work"))
        write(os.path.join(entry, "feature.py"), "print('unpushed')\n")
        git(entry, "add", "feature.py")
        git(entry, "commit", "-qm", "unpushed work")
        write(os.path.join(entry, "README.md"), "dirty tracked edit\n")
        write(os.path.join(entry, "notes", "todo.md"), "untracked notes\n")
        write(os.path.join(entry, "run.log"), "ignored but not regenerable\n")
        head = git(entry, "rev-parse", "HEAD")
        age(entry, 8 * 24)
        res = self.sweep()
        self.assertEqual(res["rescued_count"], 1, res["held"])
        pack = res["rescued"][0]["pack"]
        self.assertTrue(pack.startswith(self.rescue_dir()))
        manifest = load(os.path.join(pack, "MANIFEST.json"))
        self.assertEqual(set(manifest["files"]), {"repo.bundle", "worktree.diff", "untracked.tgz"})
        for rel, meta in manifest["files"].items():
            h = hashlib.sha256()
            with open(os.path.join(pack, rel), "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            self.assertEqual(h.hexdigest(), meta["sha256"])
        self.assertFalse(os.path.exists(entry))
        # Restore by hand from the live remote + pack only.
        restored = self.clone(os.path.join(self.tmp, "restored"))
        git(restored, "fetch", "-q", os.path.join(pack, "repo.bundle"), "refs/heads/*:refs/remotes/rescued/*")
        git(restored, "checkout", "-q", "rescued/main")
        self.assertEqual(git(restored, "rev-parse", "HEAD"), head)
        git(restored, "apply", os.path.join(pack, "worktree.diff"))
        with tarfile.open(os.path.join(pack, "untracked.tgz")) as tar:
            kw = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
            tar.extractall(restored, **kw)
        self.assertEqual(read(os.path.join(restored, "README.md")), "dirty tracked edit\n")
        self.assertEqual(read(os.path.join(restored, "notes", "todo.md")), "untracked notes\n")
        self.assertEqual(read(os.path.join(restored, "run.log")), "ignored but not regenerable\n")

    def test_pack_over_the_cap_holds_and_leaves_no_partial_pack(self) -> None:
        entry = self.clone(os.path.join(self.root, "too-big"))
        write(os.path.join(entry, "big.bin"), os.urandom(64 * 1024))
        git(entry, "add", "big.bin")
        git(entry, "commit", "-qm", "unpushed")
        age(entry, 8 * 24)
        res = self.sweep(self.policy(rescue_max_mib=0))
        self.assertEqual(res["held"][0]["reason"], "rescue-over-cap")
        self.assertTrue(os.path.isdir(entry))
        self.assertFalse(os.path.exists(os.path.join(self.rescue_dir(), "too-big")))
        self.assertEqual(self.store.list_intents(state="QUARANTINED"), [])

    def test_tampered_pack_fails_the_drill_holds_the_entry_and_is_deleted(self) -> None:
        entry = self.clone(os.path.join(self.root, "tampered"))
        write(os.path.join(entry, "README.md"), "dirty tracked edit\n")
        age(entry, 8 * 24)
        real_drill = scratch_mod.restore_drill

        def tamper_then_drill(pack, proofs, drill_parent=None):
            with open(os.path.join(pack, "worktree.diff"), "ab") as fh:
                fh.write(b"\n# bit rot\n")
            return real_drill(pack, proofs, drill_parent=drill_parent)

        with mock.patch("disk_os.scratch.restore_drill", side_effect=tamper_then_drill):
            res = self.sweep()
        self.assertEqual(res["held"][0]["reason"], "drill-failed:sha256-mismatch:worktree.diff")
        self.assertEqual(read(os.path.join(entry, "README.md")), "dirty tracked edit\n")
        self.assertFalse(os.path.exists(os.path.join(self.rescue_dir(), "tampered")))
        self.assertEqual(self.store.list_intents(state="QUARANTINED"), [])

    def test_no_git_entry_sheds_only_lockfile_backed_and_tool_caches_then_holds_unbacked(self) -> None:
        e = os.path.join(self.root, "nogit")
        shed = [write(os.path.join(e, "app", "node_modules", "p", "i.js"), "1"),
                write(os.path.join(e, "rust", "target", "debug", "bin"), "2"),
                write(os.path.join(e, "py", "__pycache__", "a.pyc"), "3"),
                write(os.path.join(e, "site", ".next", "cache", "c"), "4"),
                write(os.path.join(e, "mono", ".turbo", "t"), "5")]
        write(os.path.join(e, "app", "package-lock.json"), "{}")
        write(os.path.join(e, "rust", "Cargo.lock"), "")
        kept = [write(os.path.join(e, "lib", "node_modules", "x.js"), "no lockfile"),
                write(os.path.join(e, "site", ".next", "server", "page.js"), "build output"),
                write(os.path.join(e, "dist", "bundle.js"), "artifact"),
                write(os.path.join(e, "docs", "readme.md"), "doc"),
                write(os.path.join(e, "img", "a.png"), b"\x89PNG")]
        age(e, 8 * 24)
        res = self.sweep()
        for f in shed:
            self.assertFalse(os.path.exists(f), f)
        for f in kept:
            self.assertTrue(os.path.exists(f), f)
        self.assertEqual(res["held"][0]["reason"], "L4 HOLD: unbacked")
        self.assertEqual(res["unbacked"], {"siso": 1})
        issue = json.loads(read(self.issues).splitlines()[-1])
        self.assertEqual(issue["fingerprint"], "scratch:unbacked:siso")

    def test_keep_globs_tool_dirs_leases_and_live_paths_are_never_entries(self) -> None:
        for name in ("estate-index", "siso-verify.42", "siso-backup-lanes.x", "old-rescue-pack", ".siso-quarantine",
                     "normal", "leased", "live"):
            os.makedirs(os.path.join(self.root, name))
        self.store.acquire(os.path.join(self.root, "leased"), "agent", "a1", 3600, "siso")
        found = discover_scratch_entries(self.policy(), store=self.store, live={os.path.join(self.root, "live", "x")})
        self.assertEqual([os.path.basename(f["path"]) for f in found], ["normal"])

    def test_rescues_stay_in_their_own_house(self) -> None:
        demo = os.path.join(self.tmp, "Demo_Workspace")
        demo_root = os.path.join(demo, "_data", "scratch")
        entries = {}
        for house, root in ((self.house, self.root), (demo, demo_root)):
            e = self.clone(os.path.join(root, "work"))
            write(os.path.join(e, "x.txt"), house)
            git(e, "add", "x.txt")
            git(e, "commit", "-qm", "unpushed")
            age(e, 8 * 24)
            entries[house] = e
        res = self.sweep(self.policy(scratch_roots=(self.root, demo_root)))
        self.assertEqual(res["rescued_count"], 2, res["held"])
        for house in (self.house, demo):
            packs = os.listdir(self.rescue_dir(house))
            self.assertEqual(packs, ["work"])
            man = load(os.path.join(self.rescue_dir(house), "work", "MANIFEST.json"))
            self.assertEqual(man["source"], entries[house])
        for label, house in (("siso", self.house), ("demo", demo)):
            ledger = "".join(read(os.path.join(self.store.ledger_dir, label, f))
                             for f in os.listdir(os.path.join(self.store.ledger_dir, label)))
            other = demo if label == "siso" else self.house
            self.assertIn(house, ledger)
            self.assertNotIn(other, ledger)


# ------------------------------------------------------------------------------------------ INV-15 hardening

class EphemeralHardeningTests(V29Base):
    def session_repo(self, name: str) -> tuple[str, str]:
        sess = os.path.join(self.tmp, "seat", "claude-1", "proj", name)
        repo = self.clone(os.path.join(sess, "scratchpad", "repo"))
        return sess, repo

    def test_detached_head_stash_and_untracked_hold_the_session(self) -> None:
        detached, repo = self.session_repo("detached")
        git(repo, "checkout", "-q", "--detach")
        write(os.path.join(repo, "d.txt"), "detached work")
        git(repo, "add", "d.txt")
        git(repo, "commit", "-qm", "detached only")
        stash, repo = self.session_repo("stash")
        write(os.path.join(repo, "README.md"), "edit")
        git(repo, "stash", "-q")
        untracked, repo = self.session_repo("untracked")
        write(os.path.join(repo, "new-idea.md"), "not added yet")
        clean, _repo = self.session_repo("clean")
        for s in (detached, stash, untracked, clean):
            age(s, 72)
        pol = Policy(ephemeral_roots=(os.path.join(self.tmp, "seat", "claude-*", "*"),), policy_source="test")
        res = prune_ephemeral_sessions(pol, self.store, dry_run=False)
        reasons = {os.path.basename(h["path"]): h["reason"] for h in res["held"]}
        self.assertTrue(reasons["detached"].startswith("unpushed-commits"), reasons)
        self.assertTrue(reasons["stash"].startswith("stash-entries"), reasons)
        self.assertTrue(reasons["untracked"].startswith("untracked-files"), reasons)
        for s in (detached, stash, untracked):
            self.assertTrue(os.path.isdir(s))
        self.assertFalse(os.path.exists(clean))

    def test_scratch_roots_takes_precedence_over_ephemeral_roots(self) -> None:
        scratch = os.path.join(self.house, "_data", "scratch")
        art = os.path.join(scratch, "bg-art")
        blob = write(os.path.join(art, "render.bin"), b"0" * (2 * 1024 * 1024))
        age(scratch, 10 * 24)
        pol = Policy(ephemeral_roots=(scratch,), scratch_roots=(scratch,), policy_source="test")
        eph = prune_ephemeral_sessions(pol, self.store, dry_run=False)
        self.assertEqual(eph["pruned_count"], 0)
        self.assertTrue(os.path.isfile(blob))
        scr = sweep_scratch(pol, self.store, apply=True, file_issues=False)
        self.assertEqual(scr["reaped_count"], 0)
        self.assertTrue(any(h["reason"] == "L4 HOLD: unbacked" for h in scr["held"]))
        self.assertTrue(os.path.isfile(blob))


# ------------------------------------------------------------------------------------------ INV-25 tmp

class TmpTests(V29Base):
    def setUp(self) -> None:
        super().setUp()
        self.troot = os.path.join(self.tmp, "tmproot")
        self.vroot = os.path.join(self.tmp, "vartmp")
        os.makedirs(self.troot)
        os.makedirs(self.vroot)
        kind = mock.patch("disk_os.tmpwatch.root_kind",
                          side_effect=lambda r: "persistent" if os.path.realpath(r) == self.vroot else "tmpfs")
        kind.start()
        self.addCleanup(kind.stop)

    def policy(self, **kw) -> Policy:
        return Policy(tmp_roots=kw.pop("tmp_roots", (self.troot,)), policy_source="test",
                      tmp_classes=(("spool", ("*.log",)), ("fixture", ("fx-",))), **kw)

    def test_owner_socket_fifo_and_memory_map_guards(self) -> None:
        sock_dir = os.path.join(self.troot, "fx-Sock11")
        os.makedirs(sock_dir)
        srv = socket.socket(socket.AF_UNIX)
        self.addCleanup(srv.close)
        # AF_UNIX limits the address even when the temp root is deep in a checkout.
        with inside(sock_dir):
            srv.bind("agent.sock")
        os.makedirs(os.path.join(self.troot, "fx-Fifo22"))
        os.mkfifo(os.path.join(self.troot, "fx-Fifo22", "pipe"))
        mapped = write(os.path.join(self.troot, "fx-Maps33", "lib.bin"), b"m" * 4096)
        top_sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(top_sock.close)
        with inside(self.troot):
            top_sock.bind("fx-Top44")
        write(os.path.join(self.troot, "fx-Gone55", "node_modules", "a.js"), "regenerable")
        write(os.path.join(self.troot, "fx-Gone55", "empty.txt"), "")
        age(self.troot, 10)
        with open(mapped, "r+b") as fh:
            mm = mmap.mmap(fh.fileno(), 0)  # the fd closes below; only /proc/self/maps still names the file
        self.addCleanup(mm.close)
        with mock.patch("disk_os.tmpwatch._current_uid", return_value=os.getuid() + 1):
            res = sweep_tmp(self.policy(), self.store, apply=True)
        self.assertEqual(res["reaped_count"], 0)
        self.assertEqual(res["skipped"]["not-owned"], 5)
        res = sweep_tmp(self.policy(), self.store, apply=True)
        held = {os.path.basename(h["path"]): h["reason"] for h in res["held"]}
        self.assertEqual(held["fx-Sock11"], "contains-socket-or-fifo")
        self.assertEqual(held["fx-Fifo22"], "contains-socket-or-fifo")
        self.assertEqual(held["fx-Maps33"], "live-process")
        self.assertEqual(res["skipped"]["socket-or-fifo"], 1)
        self.assertEqual([os.path.basename(r["path"]) for r in res["reaped"]], ["fx-Gone55"])
        self.assertFalse(os.path.exists(os.path.join(self.troot, "fx-Gone55")))
        for name in ("fx-Sock11", "fx-Fifo22", "fx-Maps33", "fx-Top44"):
            self.assertTrue(os.path.lexists(os.path.join(self.troot, name)), name)

    def test_unknown_blobs_are_rescued_and_known_blobs_are_not(self) -> None:
        store_repo = os.path.join(self.house, "_data", "worktrees", "siso", "main")
        os.makedirs(store_repo)
        git(store_repo, "init", "-q")
        write(os.path.join(store_repo, "known.txt"), "known content\n")
        git(store_repo, "add", "known.txt")
        git(store_repo, "commit", "-qm", "known")
        e = os.path.join(self.troot, "fx-Blob66")
        write(os.path.join(e, "copy-of-known.txt"), "known content\n")
        write(os.path.join(e, "unique.txt"), "nowhere else\n")
        write(os.path.join(e, "node_modules", "dep.js"), "regenerable\n")
        write(os.path.join(self.troot, "run.log"), "spool output\n")
        age(self.troot, 10)
        res = sweep_tmp(self.policy(rescue_object_stores=(store_repo,)), self.store, apply=True)
        self.assertEqual(res["reaped_count"], 2, res["held"])
        self.assertFalse(os.path.exists(e))
        rdir = os.path.join(self.house, "_data", "rescue", "tmp", time.strftime("%Y-%m-%d"))
        with tarfile.open(os.path.join(rdir, "fx-Blob66.tar")) as tar:
            self.assertEqual(tar.getnames(), ["fx-Blob66/unique.txt"])
            self.assertEqual(tar.extractfile("fx-Blob66/unique.txt").read(), b"nowhere else\n")
        man = load(os.path.join(rdir, "fx-Blob66.MANIFEST.json"))
        self.assertEqual(list(man["members"]), ["fx-Blob66/unique.txt"])
        self.assertTrue(os.path.isfile(os.path.join(rdir, "run.log.tar")))
        self.assertEqual(res["rescued_count"], 2)

    def test_git_repo_not_on_a_live_remote_holds_without_a_house_and_is_packed_with_one(self) -> None:
        clean = self.clone(os.path.join(self.troot, "fx-Clean77"))
        e = self.clone(os.path.join(self.troot, "fx-Stale88"))
        git(e, "checkout", "-q", "-b", "topic")
        write(os.path.join(e, "t.txt"), "topic")
        git(e, "add", "t.txt")
        git(e, "commit", "-qm", "topic")
        git(e, "push", "-q", "-u", "origin", "topic")
        self.rewrite_remote_branch("topic")  # e's origin/topic is stale: only ls-remote knows
        age(self.troot, 10)
        res = sweep_tmp(self.policy(), self.store, apply=True)
        held = {os.path.basename(h["path"]): h["reason"] for h in res["held"]}
        self.assertEqual(held["fx-Stale88"], "no-rescue-house")
        self.assertTrue(os.path.isdir(e))
        self.assertFalse(os.path.exists(clean))  # clean live-pushed clone needs no rescue
        res = sweep_tmp(self.policy(tmp_rescue_house=self.house), self.store, apply=True)
        self.assertEqual(res["reaped_count"], 1, res["held"])
        pack = res["rescued"][0]["pack"]
        self.assertIn("refs/heads/topic", git(self.tmp, "bundle", "list-heads", os.path.join(pack, "repo.bundle")))
        self.assertFalse(os.path.exists(e))

    def test_var_tmp_uses_72h_gate_and_is_never_pressure_swept(self) -> None:
        young = write(os.path.join(self.vroot, "fx-Young9", "f"), "")
        old = write(os.path.join(self.vroot, "fx-OldOne9", "f"), "")
        age(young, 10)
        age(os.path.dirname(young), 10)
        age(os.path.dirname(old), 80)
        pol = self.policy(tmp_roots=(self.troot, self.vroot))
        res = sweep_tmp(pol, self.store, apply=True, pressure=True)
        self.assertTrue(os.path.exists(old))
        self.assertEqual({r["root"]: r["swept"] for r in res["roots"]}[self.vroot], False)
        res = sweep_tmp(pol, self.store, apply=True)
        held = {os.path.basename(h["path"]): h["reason"] for h in res["held"]}
        self.assertEqual(held["fx-Young9"], "age-gate:fixture<72h")
        self.assertFalse(os.path.exists(os.path.dirname(old)))


# ------------------------------------------------------------------------------------------ guard / doctor / fleet

class OpsTests(V29Base):
    def test_doctor_flags_tmpfs_fill_and_stale_units(self) -> None:
        troot = os.path.join(self.tmp, "t")
        os.makedirs(troot)
        pol = Policy(tmp_roots=(troot,), policy_source="test")
        db = os.path.join(self.tmp, "index.sqlite")
        with mock.patch("disk_os.cli.root_kind", return_value="tmpfs"):
            for pct, code, pen in ((96.0, "tmpfs-full", -20), (85.0, "tmpfs-high", -8)):
                with mock.patch("disk_os.cli.tmpfs_health", return_value={"used_pct": pct, "path": troot}):
                    data, _ = _cmd_doctor(pol, db)
                hit = [f for f in data["findings"] if f["code"].startswith("tmpfs")]
                self.assertEqual([(f["code"], f["penalty"]) for f in hit], [(code, pen)])
        if platform.system() != "Linux":
            return
        fleet.install_agent("linux-workstation", home_dir=self.home, enable_schedulers=False)
        data, _ = _cmd_doctor(pol, db)
        self.assertNotIn("units-stale", [f["code"] for f in data["findings"]])
        timer = os.path.join(self.home, ".config", "systemd", "user", "siso-disk-guard.timer")
        write(timer, read(timer).replace("*:0/15", "hourly"))
        data, _ = _cmd_doctor(pol, db)
        stale = [f for f in data["findings"] if f["code"] == "units-stale"]
        self.assertEqual(len(stale), 1)
        self.assertIn("siso-disk-guard.timer", stale[0]["detail"])

    def test_guard_tmpfs_sweep_has_its_own_15_minute_cooldown(self) -> None:
        troot = os.path.join(self.tmp, "t")
        e1 = write(os.path.join(troot, "fx-Hot111", "f"), "")
        e2 = write(os.path.join(troot, "fx-Hot222", "f"), "")
        age(troot, 3)  # past the 2h pressure gate, short of the normal 6h gate
        pol = Policy(tmp_roots=(troot,), tmp_classes=(("fixture", ("fx-",)),), policy_source="test")
        hot = [{"path": troot, "used_pct": 90.0}]
        with mock.patch("disk_os.autopilot.tmpfs_roots_health", return_value=hot), \
             mock.patch("disk_os.tmpwatch.root_kind", return_value="tmpfs"), \
             mock.patch("disk_os.autopilot.run_autopilot", side_effect=AssertionError("floor path")):
            first = run_guard(pol, self.store, apply=True, free_bytes=1 << 50)
            self.assertEqual(first["tmp"]["action"], "tmp-pressure-sweep")
            self.assertEqual(first["action"], "none")
            self.assertFalse(os.path.exists(os.path.dirname(e1)))
            age(troot, 3)
            write(os.path.join(troot, "fx-Hot222", "f"), "")
            age(os.path.join(troot, "fx-Hot222"), 3)
            second = run_guard(pol, self.store, apply=True, free_bytes=1 << 50)
            self.assertEqual(second["tmp"]["action"], "tmp-cooldown")
            self.assertTrue(os.path.exists(e2))
        # The disk-floor cooldown does not gate the tmpfs sweep (and vice versa).
        os.unlink(os.path.join(os.path.dirname(self.store.db_path), "guard-last-tmp-sweep"))
        write(os.path.join(os.path.dirname(self.store.db_path), "guard-last-escalation"), "now")
        with mock.patch("disk_os.autopilot.tmpfs_roots_health", return_value=hot), \
             mock.patch("disk_os.tmpwatch.root_kind", return_value="tmpfs"), \
             mock.patch("disk_os.autopilot.run_autopilot", side_effect=AssertionError("floor cooldown ignored")):
            third = run_guard(pol, self.store, apply=True, free_bytes=1)
        self.assertEqual(third["action"], "cooldown")
        self.assertEqual(third["tmp"]["action"], "tmp-pressure-sweep")
        self.assertFalse(os.path.exists(e2))

    def test_a_folder_with_read_only_folders_goes_and_what_a_link_in_it_points_at_stays_as_it_was(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            made, outside = os.path.join(tmp, "made"), os.path.join(tmp, "outside")
            os.makedirs(os.path.join(made, "release", "bin"))
            os.makedirs(outside)
            for folder in (os.path.join(made, "release", "bin"), os.path.join(made, "release"), outside):
                with open(os.path.join(folder, "file"), "w", encoding="utf-8") as fh:
                    fh.write("x")
            os.symlink(outside, os.path.join(made, "release", "link"))
            for folder in (os.path.join(made, "release", "bin"), os.path.join(made, "release"), made, outside):
                os.chmod(folder, 0o555)
            st = os.lstat(made)
            try:
                fs_ops.safe_rmdir_beneath(tmp, "made", st.st_dev, st.st_ino)
                self.assertFalse(os.path.lexists(made))
                self.assertEqual((os.listdir(outside), os.stat(outside).st_mode & 0o777), (["file"], 0o555))
            finally:
                for here, _, _ in os.walk(tmp):
                    os.chmod(here, 0o700)

    def test_on_a_short_disk_temporary_folders_go_every_hour_and_not_only_with_the_big_clean_up(self) -> None:
        troot, state = os.path.join(self.tmp, "t"), os.path.dirname(self.store.db_path)
        pol = Policy(tmp_roots=(troot,), tmp_classes=(("ephemeral_harness", ("fx-",)),), policy_source="test")

        def left(name: str, hours: float) -> str:
            folder = os.path.dirname(write(os.path.join(troot, name, "f"), "x" * 5000))
            age(folder, hours)
            return folder

        def guard(free: int = 1, **more: str) -> dict:
            with mock.patch("disk_os.tmpwatch.root_kind", return_value="persistent"), \
                 mock.patch("disk_os.autopilot.run_autopilot", side_effect=AssertionError("the big clean-up has its pause")):
                return run_guard(pol, self.store, apply=True, free_bytes=free, **more)

        write(os.path.join(state, "guard-last-escalation"), "now")
        killed, running = left("fx-Killed1", 1), left("fx-Runs123", 0)
        self.assertFalse(guard(1 << 50).get("cleared_tmp"), "enough room: nothing changes")
        self.assertTrue(os.path.exists(killed))
        out = guard()
        self.assertEqual((out["action"], out["cleared_tmp"]["reaped_count"], out["cleared_tmp"]["held_count"]), ("cooldown", 1, 1))
        self.assertGreaterEqual(out["cleared_tmp"]["reaped_bytes"], 5000)
        self.assertEqual((os.path.exists(killed), os.path.exists(running)), (False, True))
        again = left("fx-Again12", 1)
        self.assertFalse(guard().get("cleared_tmp"), "once an hour")
        age(os.path.join(state, "guard-last-tmp-clearing"), 1.1)
        guard()
        self.assertFalse(os.path.exists(again))
        age(os.path.join(state, "guard-last-tmp-clearing"), 1.1)
        with mock.patch("disk_os.autopilot.sweep_tmp", side_effect=OSError("no such disk")):
            self.assertEqual(guard()["cleared_tmp"], {"error": "no such disk"}, "the guard goes on to its alarm")
        os.unlink(os.path.join(state, "guard-last-escalation"))
        age(os.path.join(state, "guard-last-tmp-clearing"), 1.1)
        last = left("fx-Last123", 1)
        with mock.patch("disk_os.autopilot.nothing_to_free", return_value="Nothing is old enough."), \
             mock.patch("disk_os.autopilot.open_or_bump_issue", return_value={}):
            out = guard(index_db_path=os.path.join(self.tmp, "none.sqlite"))
        self.assertEqual((out["action"], os.path.exists(last)), ("nothing-to-free", False), "the pause is over, and no cycle runs")

    @unittest.skipUnless(platform.system() == "Linux", "systemd units")
    def test_install_agent_refresh_units_rewrites_only_units(self) -> None:
        res = fleet.install_agent("linux-workstation", home_dir=self.home, enable_schedulers=False)
        unit_dir = os.path.join(self.home, ".config", "systemd", "user")
        timer = os.path.join(unit_dir, "siso-disk-guard.timer")
        self.assertIn("OnCalendar=*:0/15", read(timer))
        self.assertIn("siso-disk-guard.timer", res["units_changed"])
        pol_path = os.path.join(self.home, ".config", "siso-disk", "policy.json")
        pol = load(pol_path)
        self.assertEqual(pol["primary_repo_roots"], [os.path.join(self.home, "Projects")])
        self.assertNotIn(os.path.join(self.home, "Projects"), pol["worktree_roots"])
        for key in ("tmp_roots", "tmp_classes", "git_garbage_roots", "rescue_object_stores"):
            self.assertIn(key, pol)
        self.assertEqual(fleet.GUARD_FLOOR_GIB["linux-workstation"], 40.0)
        self.assertEqual(pol["l2_quarantine_idle_days"], 5.0)
        self.assertEqual(pol["scratch_idle_days"], 3.0)
        self.assertEqual(pol["tmp_pressure_pct"], 70.0)
        self.assertIn("OnCalendar=*-*-* 04:20:00", read(os.path.join(unit_dir, "siso-disk-autopilot.timer")))
        self.assertIn("--min-idle-hours 24 --min-hib-mib 50", read(os.path.join(unit_dir, "siso-disk-autopilot.service")))
        self.assertIn("--floor 40", read(os.path.join(unit_dir, "siso-disk-guard.service")))
        merged, added = fleet.merge_policy({"tmp_classes": {"fixture": ["custom-"]}}, {"tmp_classes": {"fixture": ["custom-", "bedrock-"], "spool": ["*.log"]}})
        self.assertEqual(merged["tmp_classes"]["fixture"], ["custom-", "bedrock-"])
        self.assertEqual(merged["tmp_classes"]["spool"], ["*.log"])
        self.assertTrue(any("tmp_classes.fixture+=bedrock-" == a for a in added))
        write(pol_path, json.dumps({"sentinel": True}))
        write(timer, "[Timer]\nOnCalendar=hourly\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = main(["install-agent", "--profile", "linux-workstation", "--home", self.home, "--refresh-units",
                       "--no-enable", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out.getvalue())["data"]
        self.assertEqual(data["units_changed"], ["siso-disk-guard.timer"])
        self.assertIn("OnCalendar=*:0/15", read(timer))
        self.assertEqual(load(pol_path), {"sentinel": True})
        self.assertEqual(fleet.install_agent("linux-workstation", home_dir=self.home, refresh_units=True,
                                             dry_run=True)["units_stale"], [])

    def test_primary_repo_roots_children_with_real_git_dir_are_l0(self) -> None:
        projects = os.path.join(self.tmp, "Projects")
        real = self.clone(os.path.join(projects, "real"))
        lane_main, lanes = self.lanes(["lane"], root=os.path.join(self.tmp, "wt"))
        os.symlink(lanes["lane"], os.path.join(projects, "linked"))
        write(os.path.join(projects, "fake", ".git"), "gitdir: /nowhere\n")
        pol_path = write(os.path.join(self.tmp, "policy.json"), json.dumps({"primary_repo_roots": [projects],
                                                                             "worktree_roots": [projects]}))
        pol = Policy.load(pol_path)
        self.assertEqual(pol.classify(os.path.join(real, "src", "x.py")), ("L0", "primary-clone"))
        self.assertEqual(pol.classify(real), ("L0", "primary-clone"))
        self.assertEqual(pol.classify(os.path.join(projects, "fake"))[0], "L2")
        self.assertNotEqual(pol.classify(os.path.join(projects, "linked"))[0], "L0")
        with self.assertRaisesRegex(SafetyRefusal, "L0"):
            hibernate_worktree(real, pol, self.store)
        self.assertTrue(lane_main)

    def test_plan_counts_idle_lanes_by_worktree_activity_excluding_l0_and_l4(self) -> None:
        main, lanes = self.lanes(["idle", "busy", "packed", "held"])
        age(self.tmp, 72)
        touch(os.path.join(git(lanes["busy"], "rev-parse", "--absolute-git-dir"), "logs", "HEAD"))
        git(main, "pack-refs", "--all")  # shared file churn must not count as activity
        db = os.path.join(self.tmp, "index.sqlite")
        conn = init_db(db)
        conn.execute("INSERT INTO snapshots(ts, engine, device_bytes, allocated_bytes, unallocated_bytes, df_free_bytes, "
                     "data_used_bytes, meta_phys_alloc_bytes, meta_phys_used_bytes, dynamic_reclaim) "
                     "VALUES(1,'btrfs',1,1,1,1,1,0,0,0)")
        rows = [(main, "L0"), (lanes["idle"], "L2"), (lanes["busy"], "L2"), (lanes["packed"], "L2"), (lanes["held"], "L4")]
        for path, level in rows:
            conn.execute("INSERT INTO worktrees VALUES(1, ?, 'b', 'h', 0, 0, 0, 0, 1000, ?, 'x')", (path, level))
        conn.commit()
        conn.close()
        data, _ = _cmd_plan(db, policy=Policy(policy_source="test"))
        self.assertEqual(data["tiers"]["L1.5"]["idle_worktrees"], 2)
        self.assertEqual(data["tiers"]["L1.5"]["hibernatable_bytes"], 2000)
        self.assertEqual(data["tiers"]["scratch"]["reclaimable"], "proof-gated")
        self.assertEqual(data["tiers"]["tmp"]["reclaimable"], "proof-gated")


if __name__ == "__main__":
    unittest.main()
