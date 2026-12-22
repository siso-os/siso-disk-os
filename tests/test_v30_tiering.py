"""Off-host policy, restore and preservation controls. Network access is never required."""
import contextlib
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import sys
from unittest.mock import patch

from disk_os import archive, fleet, tiering
from disk_os.leases import LeaseStore
from disk_os.mutator import SafetyRefusal, purge_quarantine, undo_quarantine
from disk_os.policy import Policy
from tests.test_v30_engine import Local
from tests.test_phase2_adversarial import _make_linked_worktree, _git
os.environ.setdefault("SISO_MOVE_GUARD_DECISIONS", os.devnull)  # empty pin register; the guard has its own suite
os.environ.setdefault("SISO_MOVE_GUARD_ROOTS", "")  # never the real worktrees, which lead to other disks


class PreserveTests(Local):
    def setUp(self):
        super().setUp()
        self.store = LeaseStore(str(self.root / "state/state.sqlite"))
        self.lane, _, self.remote = _make_linked_worktree(str(self.root), "proof")
        self.repo = Path(self.lane)
        self.policy = Policy(worktree_roots=(str(self.root),), tenant="siso")

    def test_dirty_snapshot_approved_only_and_no_live_mutation(self):
        (self.repo / "app.py").write_text("changed")
        (self.repo / "more").write_text("approved")
        (self.repo / "others").write_text("excluded")
        (self.repo / "added").write_text("staged")
        _git(self.lane, "add", "added")
        index = Path(_git(self.lane, "rev-parse", "--git-path", "index"))
        head = _git(self.lane, "rev-parse", "HEAD")
        before = index.read_bytes()
        refs = _git(self.lane, "show-ref")
        res = archive.preserve(self.lane, self.policy, self.store, "siso", ["more"])
        ref = res["archive_ref"]
        self.assertRegex(ref, r"^refs/archive/[a-f0-9]+/proof/[0-9]+$")
        self.assertEqual(_git(self.remote, "rev-parse", ref), res["head_oid"])
        self.assertEqual(_git(self.remote, "show", f"{ref}:app.py"), "changed")
        self.assertEqual(_git(self.remote, "show", f"{ref}:more"), "approved")
        self.assertEqual(_git(self.remote, "show", f"{ref}:added"), "staged")
        self.assertNotIn("others", _git(self.remote, "ls-tree", "--name-only", ref))
        self.assertEqual(index.read_bytes(), before)
        self.assertEqual(_git(self.lane, "rev-parse", "HEAD"), head)
        self.assertEqual(_git(self.lane, "show-ref"), refs)
        self.assertEqual((self.repo / "others").read_text(), "excluded")

    def test_planted_secret_rejected_before_push(self):
        marker = "gh" + "p_" + "".join(chr(97 + i * 7 % 26) if i % 2 else str(i * 3 % 10) for i in range(36))
        (self.repo / "app.py").write_text("token=" + marker + "\n")
        with self.assertRaisesRegex(archive.ArchiveError, "gitleaks detected"):
            archive.preserve(self.lane, self.policy, self.store, "siso", [])
        _git(self.lane, "commit", "-qam", "synthetic")
        with self.assertRaisesRegex(archive.ArchiveError, "gitleaks detected"):
            archive.archive_git_ref(self.lane, self.store, "siso")
        self.assertFalse(_git(self.remote, "for-each-ref", "refs/archive/"))

    def test_no_implicit_ignored_or_glob_approval(self):
        (self.repo / ".env").write_text("fixture")
        for name in (".env", ".", "*", "../file"):
            with self.assertRaises(archive.ArchiveError):
                archive.preserve(self.lane, self.policy, self.store, "siso", [name])

    def test_machine_wall_includes_legacy_destinations(self):
        with patch.object(archive, "installed_profile", return_value=fleet.LOCAL_ONLY), \
                patch.object(archive, "_run", side_effect=AssertionError("transport reached")):
            with self.assertRaises(archive.ArchiveError):
                archive.archive_git_ref(self.lane, self.store, "siso")
            with self.assertRaises(archive.ArchiveError):
                archive.preserve(self.lane, self.policy, self.store, "siso", [])
            with self.assertRaises(archive.ArchiveError):
                archive.vault_offload_restic(self.lane, "unused", "", self.store, "siso")


class TierTests(Local):
    def setUp(self):
        super().setUp()
        self.store = LeaseStore(str(self.root / "state/state.sqlite"))
        self.source = self.root / "archive/entry"
        self.source.mkdir(parents=True)
        (self.source / "file").write_text("content")
        (self.source / "empty").mkdir()
        self.c = {"path": str(self.source), "owner": "build", "tenant": "siso", "class": "L3",
                  "ttl": 5000, "quota": 1, "cold_tier": "hf", "public": True}
        self.policy = Policy(tenant="siso", archive_roots=(str(self.source.parent),), directory_contracts=(self.c,),
                             cold_tiers={"hf": {"bucket": "fixture/bucket", "free_only": True, "tenant": "siso"}})
        self.dest = self.root / "bucket"
        disk = patch.object(tiering.shutil, "disk_usage", return_value=shutil._ntuple_diskusage(2**40, 0, 2**40))
        disk.start()
        self.addCleanup(disk.stop)
        self.calls = []
        for name in ("discover_live_proc_paths", "discover_service_referenced_paths"):
            probe = patch.object(tiering, name, return_value=set())
            probe.start()
            self.addCleanup(probe.stop)

    def adapter(self, *args, **kw):
        self.calls.append(args[:2])
        if args[:3] == ("hf", "buckets", "list"):
            return json.dumps([{"id": "fixture/bucket", "size": 10}])
        if args[:2] == ("hf", "sync"):
            if args[2].startswith("hf://"):
                shutil.copytree(self.dest, args[3], dirs_exist_ok=True)
            else:
                shutil.copytree(args[2], self.dest)
            return ""
        if args[0] == "gitleaks":
            return ""
        raise AssertionError(args[:2])

    def apply(self):
        with patch.object(tiering, "_run", side_effect=self.adapter):
            return tiering.offload(str(self.source), self.policy, self.store, True)

    def events(self):
        with contextlib.closing(self.store._connect()) as db:
            return tuple(r[0] for r in db.execute("SELECT state FROM offload_events ORDER BY rowid"))

    def test_automatic_requires_opt_in_and_space_and_declared_class(self):
        self.assertEqual(tiering.automatic(self.policy, self.store, True), [])
        self.c.update(auto=True)
        with patch.object(tiering.tarfile, "open", side_effect=AssertionError):
            self.assertTrue(tiering.automatic(self.policy, self.store, False)[0]["eligible"])
            with patch.object(tiering.shutil, "disk_usage") as disk:
                disk.return_value.free = 100
                self.assertEqual(tiering.automatic(self.policy, self.store, True)[0]["state"], "HOLD")
        self.c["class"] = "L4"
        self.assertEqual(tiering.automatic(self.policy, self.store, True)[0]["state"], "HOLD")
        self.assertTrue(self.source.exists())

    def test_journal_readback_hold_and_verified_purge(self):
        res = self.apply()
        self.assertEqual(self.events(), tiering.STATES[:-1])
        self.assertFalse(self.source.exists())
        with self.assertRaisesRegex(SafetyRefusal, "hold active"):
            purge_quarantine(res["op_id"], self.store, self.policy)
        with patch.object(tiering, "_run", side_effect=self.adapter):
            purge_quarantine(res["op_id"], self.store, self.policy, now_override=res["purge_after"] + 1)
        self.assertEqual(self.events(), tiering.STATES)
        self.assertEqual(self.calls.count(("hf", "sync")), 3)

    def test_restore_corruption_never_quarantines(self):
        def mismatch(*args, **kw):
            out = self.adapter(*args, **kw)
            if self.dest.exists():
                (self.dest / "payload.tar").write_bytes(b"corrupted")
            return out
        with patch.object(tiering, "_run", side_effect=mismatch), self.assertRaisesRegex(SafetyRefusal, "digest"):
            tiering.offload(str(self.source), self.policy, self.store, True)
        self.assertEqual(self.events(), tiering.STATES[:3])
        self.assertEqual((self.source / "file").read_text(), "content")

    def test_changed_backup_or_local_payload_blocks_purge_and_undo_survives(self):
        res = self.apply()
        op = res["op_id"]
        backup = (self.dest / "payload.tar").read_bytes()
        (self.dest / "payload.tar").write_bytes(b"corrupt")
        with patch.object(tiering, "_run", side_effect=self.adapter), self.assertRaisesRegex(SafetyRefusal, "digest"):
            purge_quarantine(op, self.store, self.policy, now_override=res["purge_after"] + 1)
        (Path(self.store.get_intent(op)["dst_path"]) / "file").write_text("new")
        (self.dest / "payload.tar").write_bytes(backup)
        with patch.object(tiering, "_run", side_effect=self.adapter), self.assertRaisesRegex(SafetyRefusal, "changed"):
            purge_quarantine(op, self.store, self.policy, now_override=res["purge_after"] + 1)
        undo_quarantine(op, self.store)
        self.assertEqual((self.source / "file").read_text(), "new")

    def test_restricted_tenant_and_installed_role_rejected_before_transport(self):
        for tier in ("hf", "vault", "drive", "r2", "unknown"):
            for tenant, profile in (("a-client", ""), ("unknown", ""), ("siso", fleet.LOCAL_ONLY)):
                c = dict(self.c, cold_tier=tier, tenant=tenant)
                p = replace(self.policy, profile=profile, tenant=tenant, directory_contracts=(c,))
                with patch.object(tiering, "_run", side_effect=AssertionError), \
                        self.assertRaises((archive.ArchiveError, SafetyRefusal)):
                    tiering.offload(str(self.source), p, self.store, True)
        with self.assertRaises(archive.ArchiveError):
            archive.require_export("siso", str(self.root / "private_Workspace/entry"))

    def test_requires_eligible_l3_contract_no_sacred_or_linked_payload(self):
        for policy in (replace(self.policy, archive_roots=()), replace(self.policy, sacred_paths=(str(self.source),)),
                       replace(self.policy, directory_contracts=(dict(self.c, quota=200),))):
            with self.assertRaises(SafetyRefusal):
                tiering.offload(str(self.source), policy, self.store, True)
        (self.source / "link").symlink_to(self.root)
        with self.assertRaises(SafetyRefusal):
            self.apply()
        self.assertFalse(self.calls)

    def test_lease_live_process_and_service_hold_before_transport(self):
        for name in ("discover_live_proc_paths", "discover_service_referenced_paths"):
            with patch.object(tiering, name, return_value={str(self.source / "file")}), self.assertRaises(SafetyRefusal):
                self.apply()
        self.store.acquire(str(self.source), "agent", "a", 120, "siso")
        with self.assertRaises(SafetyRefusal):
            self.apply()
        self.assertFalse(self.calls)

    def test_sparse_5gib_refused_before_copy(self):
        with (self.source / "sparse").open("wb") as f:
            f.truncate(5 << 30)
        with self.assertRaisesRegex(SafetyRefusal, "sparse"):
            self.apply()
        self.assertFalse(self.calls)
        self.assertTrue(self.source.exists())

    def test_wrong_volume_and_free_quota_fail_closed(self):
        with patch.object(Path, "is_mount", return_value=True), patch.object(tiering, "_run", return_value="12345678"), \
                patch.object(sys, "platform", "linux"), self.assertRaisesRegex(SafetyRefusal, "UUID mismatch"):
            tiering.verify_volume(self.root, "87654321")
        with patch.object(tiering, "FREE_BUCKET_BYTES", 100), self.assertRaisesRegex(SafetyRefusal, "quota"):
            self.apply()
        self.assertTrue(self.source.exists())
        self.assertNotIn(("hf", "sync"), self.calls)

    def test_drive_only_as_encrypted_secondary(self):
        self.policy.cold_tiers["drive"] = {"remote": "fixture", "tenant": "siso", "free_only": True}
        with patch.object(tiering, "_run", return_value="type = drive"), self.assertRaisesRegex(SafetyRefusal, "encrypted"):
            tiering.Destination(self.policy, self.c, "op", secondary=True)
        p = replace(self.policy, directory_contracts=(dict(self.c, cold_tier="drive"),))
        with self.assertRaises(SafetyRefusal):
            tiering.offload(str(self.source), p, self.store, True)
