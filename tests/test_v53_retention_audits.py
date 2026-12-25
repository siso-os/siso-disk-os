"""Tests for v5.3 retention policy, emergency native prunes, opt-in /var/tmp orphan eviction, and abandoned backup audits."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from disk_os import autopilot, optimize_audit, tmpwatch
from disk_os.leases import LeaseStore
from disk_os.policy import Policy

GIB = 1024**3


def _fake_health(free_bytes: int, engine: str = "apfs") -> SimpleNamespace:
    return SimpleNamespace(engine=engine, df_free_bytes=free_bytes, mount="/")


def _fake_engine(free_bytes: int, engine: str = "apfs") -> SimpleNamespace:
    return SimpleNamespace(fs_health=lambda _path="/": _fake_health(free_bytes, engine))


def _write_policy(tmp_dir: str, payload: dict) -> str:
    path = os.path.join(tmp_dir, "policy.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    return path


def _make_dir(root: str, name: str, *, age_days: float = 30.0, files: dict[str, bytes] | None = None) -> str:
    path = os.path.join(root, name)
    os.makedirs(path, exist_ok=True)
    ts = time.time() - age_days * 86400.0
    for rel, data in (files or {"blob.bin": b"x" * 128}).items():
        fp = os.path.join(path, rel)
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "wb") as fh:
            fh.write(data)
        os.utime(fp, (ts, ts))
    for cur, dirs, _fnames in os.walk(path, topdown=False):
        for d in dirs:
            os.utime(os.path.join(cur, d), (ts, ts))
        os.utime(cur, (ts, ts))
    return path


class TestPolicyNewKeys(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)

    def test_backward_compatible_defaults(self) -> None:
        p = Policy.load(_write_policy(self.tmp, {}))
        self.assertEqual(p.cache_keep_latest, ())
        self.assertEqual(p.emergency_native_prunes, ())
        self.assertEqual(p.ci_hold_file, "")
        self.assertEqual(p.var_tmp_orphan_days, 0.0)

    def test_valid_new_keys_load_and_expand(self) -> None:
        raw = {
            "cache_keep_latest": [
                {"root": "~/caches/browsers", "keep": 2},
                {"root": os.path.join(self.tmp, "sdk"), "keep": 3, "skip_open": False},
            ],
            "emergency_native_prunes": [["tool", "prune", "--all"]],
            "ci_hold_file": "~/state/ci.hold",
            "var_tmp_orphan_days": 14,
        }
        p = Policy.load(_write_policy(self.tmp, raw))
        home = os.path.expanduser("~")
        self.assertEqual(
            p.cache_keep_latest,
            (
                {"root": os.path.normpath(os.path.join(home, "caches/browsers")), "keep": 2, "skip_open": True},
                {"root": os.path.join(self.tmp, "sdk"), "keep": 3, "skip_open": False},
            ),
        )
        self.assertEqual(p.emergency_native_prunes, (("tool", "prune", "--all"),))
        self.assertEqual(p.ci_hold_file, os.path.normpath(os.path.join(home, "state/ci.hold")))
        self.assertEqual(p.var_tmp_orphan_days, 14.0)

    def test_invalid_cache_keep_latest_rejected(self) -> None:
        bad_cases = [
            "not-a-list",
            ["not-a-dict"],
            [{"root": "", "keep": 1}],
            [{"root": "/tmp/x", "keep": 0}],
            [{"root": "/tmp/x", "keep": -2}],
            [{"root": "/tmp/x", "keep": True}],
            [{"root": "/tmp/x", "keep": 1.5}],
            [{"root": "/tmp/x", "keep": 2, "skip_open": "yes"}],
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Policy.load(_write_policy(self.tmp, {"cache_keep_latest": bad}))

    def test_invalid_emergency_native_prunes_rejected(self) -> None:
        bad_cases = [
            "tool prune",
            ["tool prune"],
            [[]],
            [[""]],
            [["tool", 123]],
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Policy.load(_write_policy(self.tmp, {"emergency_native_prunes": bad}))

    def test_invalid_ci_hold_file_rejected(self) -> None:
        for bad in (123, ["a"], {"p": "b"}, True):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Policy.load(_write_policy(self.tmp, {"ci_hold_file": bad}))

    def test_invalid_var_tmp_orphan_days_rejected(self) -> None:
        bad_cases = [True, "14", -1, 0.5, 6.99, 3650.1]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    Policy.load(_write_policy(self.tmp, {"var_tmp_orphan_days": bad}))
        # Non-finite values in JSON string form aren't standard, test NaN/Inf via python float written by json.dumps.
        for bad_float in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad=bad_float):
                with self.assertRaises(ValueError):
                    Policy.load(_write_policy(self.tmp, {"var_tmp_orphan_days": bad_float}))

    def test_var_tmp_orphan_days_boundaries_accepted(self) -> None:
        for ok in (0, 0.0, 7, 7.0, 3650, 3650.0):
            with self.subTest(ok=ok):
                p = Policy.load(_write_policy(self.tmp, {"var_tmp_orphan_days": ok}))
                self.assertEqual(p.var_tmp_orphan_days, float(ok))


class TestVersionedCacheRetention(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.root = os.path.join(self.tmp, "browsers")
        os.makedirs(self.root)
        self.store = LeaseStore(os.path.join(self.tmp, "state", "state.sqlite"), os.path.join(self.tmp, "ledgers"))

    def _policy(self, keep: int = 2, skip_open: bool = True, sacred: tuple[str, ...] = ()) -> Policy:
        return Policy(
            policy_source="test",
            sacred_paths=sacred,
            cache_keep_latest=({"root": self.root, "keep": keep, "skip_open": skip_open},),
        )

    def test_dry_run_and_apply_keep_newest(self) -> None:
        v1 = _make_dir(self.root, "v1", age_days=40, files={"a.bin": b"1" * 100})
        v2 = _make_dir(self.root, "v2", age_days=30, files={"a.bin": b"2" * 200})
        v3 = _make_dir(self.root, "v3", age_days=20, files={"a.bin": b"3" * 300})
        v4 = _make_dir(self.root, "v4", age_days=10, files={"a.bin": b"4" * 400})

        with mock.patch.object(autopilot, "collect_live_and_mapped_paths", return_value=(set(), True)), \
             mock.patch.object(autopilot, "discover_service_referenced_paths", return_value=set()):
            dry = autopilot.prune_versioned_caches(self._policy(keep=2), self.store, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertEqual(dry["removed_count"], 2)
            self.assertEqual(dry["kept_count"], 2)
            self.assertEqual(dry["reclaimed_bytes"], 300)
            for p in (v1, v2, v3, v4):
                self.assertTrue(os.path.isdir(p))

            app = autopilot.prune_versioned_caches(self._policy(keep=2), self.store, dry_run=False)
            self.assertFalse(app["dry_run"])
            self.assertEqual(app["removed_count"], 2)
            self.assertEqual(app["kept_count"], 2)
            self.assertEqual(app["reclaimed_bytes"], 300)
            self.assertFalse(os.path.exists(v1))
            self.assertFalse(os.path.exists(v2))
            self.assertTrue(os.path.isdir(v3))
            self.assertTrue(os.path.isdir(v4))

    def test_protects_open_git_sensitive_symlink_l0_lease_and_never_deletes_below_keep(self) -> None:
        v_open = _make_dir(self.root, "v-open", age_days=60)
        v_svc = _make_dir(self.root, "v-svc", age_days=55)
        v_git = _make_dir(self.root, "v-git", age_days=50, files={".git/HEAD": b"ref: refs/heads/main\n"})
        v_env = _make_dir(self.root, "v-env", age_days=45, files={".env.local": b"K=V\n"})
        v_db = _make_dir(self.root, "v-db", age_days=44, files={"state.sqlite-wal": b"x"})
        v_pem = _make_dir(self.root, "v-pem", age_days=43, files={"cert.pem": b"pem"})
        v_key = _make_dir(self.root, "v-key", age_days=42, files={"priv.key": b"key"})
        v_l0 = _make_dir(self.root, "v-l0", age_days=41)
        v_lease = _make_dir(self.root, "v-lease", age_days=40)
        v_ok1 = _make_dir(self.root, "v-ok1", age_days=30, files={".env.example": b"EXAMPLE=1\n"})
        v_ok2 = _make_dir(self.root, "v-ok2", age_days=20)
        v_ok3 = _make_dir(self.root, "v-ok3", age_days=10)
        outside = _make_dir(self.tmp, "outside", age_days=90)
        link = os.path.join(self.root, "v-link")
        os.symlink(outside, link)
        with open(os.path.join(self.root, "stray.txt"), "w", encoding="utf-8") as fh:
            fh.write("keep")

        self.store.acquire(v_lease, owner_kind="agent", owner_id="owner-a", kind="cache")

        with mock.patch.object(autopilot, "collect_live_and_mapped_paths", return_value=({os.path.join(v_open, "blob.bin")}, True)), \
             mock.patch.object(autopilot, "discover_service_referenced_paths", return_value={os.path.join(v_svc, "bin")}):
            res = autopilot.prune_versioned_caches(
                self._policy(keep=2, skip_open=True, sacred=(v_l0,)),
                self.store,
                dry_run=False,
            )

        self.assertEqual(res["removed_count"], 1)
        self.assertEqual(res["kept_count"], 2)
        self.assertFalse(os.path.exists(v_ok1))
        for kept in (v_open, v_svc, v_git, v_env, v_db, v_pem, v_key, v_l0, v_lease, v_ok2, v_ok3, outside):
            self.assertTrue(os.path.isdir(kept), kept)
        self.assertTrue(os.path.islink(link))
        reasons = res["skipped_reasons"]
        self.assertEqual(reasons.get("live-process"), 1)
        self.assertEqual(reasons.get("service-referenced"), 1)
        self.assertEqual(reasons.get("contains-git-checkout"), 1)
        self.assertEqual(reasons.get("sensitive-file"), 4)
        self.assertEqual(reasons.get("sacred-L0"), 1)
        self.assertEqual(reasons.get("active-lease"), 1)
        self.assertEqual(reasons.get("symlink-refused"), 1)
        self.assertEqual(reasons.get("not-a-directory"), 1)

    def test_skip_open_false_and_fail_closed_probe(self) -> None:
        v1 = _make_dir(self.root, "v1", age_days=40)
        v2 = _make_dir(self.root, "v2", age_days=10)
        # Probe failure with skip_open=True fails closed (nothing removed).
        with mock.patch.object(autopilot, "collect_live_and_mapped_paths", return_value=(set(), False)), \
             mock.patch.object(autopilot, "discover_service_referenced_paths", return_value=set()):
            res_closed = autopilot.prune_versioned_caches(self._policy(keep=1, skip_open=True), self.store, dry_run=False)
        self.assertEqual(res_closed["removed_count"], 0)
        self.assertEqual(res_closed["skipped_reasons"].get("live-probe-unavailable"), 2)
        self.assertTrue(os.path.isdir(v1))

        # skip_open=False allows pruning open dirs (still keeps newest `keep`).
        with mock.patch.object(autopilot, "collect_live_and_mapped_paths", return_value=({os.path.join(v1, "blob.bin")}, True)), \
             mock.patch.object(autopilot, "discover_service_referenced_paths", return_value={v1}):
            res_open = autopilot.prune_versioned_caches(self._policy(keep=1, skip_open=False), self.store, dry_run=False)
        self.assertEqual(res_open["removed_count"], 1)
        self.assertFalse(os.path.exists(v1))
        self.assertTrue(os.path.isdir(v2))

    def test_wired_into_run_autopilot_dry_run_and_apply(self) -> None:
        v1 = _make_dir(self.root, "v1", age_days=40, files={"x": b"a" * 50})
        v2 = _make_dir(self.root, "v2", age_days=10, files={"x": b"b" * 50})
        policy = self._policy(keep=1)
        with mock.patch.object(autopilot, "detect_engine", return_value=_fake_engine(50 * GIB)), \
             mock.patch.object(autopilot, "collect_live_and_mapped_paths", return_value=(set(), True)), \
             mock.patch.object(autopilot, "discover_service_referenced_paths", return_value=set()), \
             mock.patch.object(autopilot, "discover_worktrees", return_value=[]):
            dry = autopilot.run_autopilot(
                policy, self.store, apply=False, file_issues=False,
                runs_path=os.path.join(self.tmp, "runs.jsonl"),
            )
            self.assertEqual(dry["summary"]["versioned_cache_removed_count"], 1)
            self.assertEqual(dry["summary"]["versioned_cache_kept_count"], 1)
            self.assertEqual(dry["summary"]["versioned_cache_reclaimed_bytes"], 50)
            self.assertTrue(os.path.isdir(v1))

            app = autopilot.run_autopilot(
                policy, self.store, apply=True, file_issues=False,
                runs_path=os.path.join(self.tmp, "runs.jsonl"),
            )
            self.assertEqual(app["summary"]["versioned_cache_removed_count"], 1)
            self.assertEqual(app["summary"]["versioned_cache_kept_count"], 1)
            self.assertFalse(os.path.exists(v1))
            self.assertTrue(os.path.isdir(v2))


class TestEmergencyNativePrunes(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.store = LeaseStore(os.path.join(self.tmp, "state", "state.sqlite"), os.path.join(self.tmp, "ledgers"))

    def _policy(self, cmds: tuple[tuple[str, ...], ...], below_gib: float = 25.0) -> Policy:
        return Policy(
            policy_source="test",
            emergency_native_prunes=cmds,
            alarm={"below_gib": below_gib, "command": ["/bin/true"]},
        )

    def test_skipped_when_healthy_non_urgent_or_floor_unknown(self) -> None:
        pol = self._policy((("echo", "boom"),), below_gib=25.0)
        pol_high_alarm = self._policy((("echo", "boom"),), below_gib=40.0)
        with mock.patch.object(autopilot, "discover_worktrees", return_value=[]), \
             mock.patch.object(autopilot, "run_emergency_native_prunes") as runner:
            # Healthy (free >= floor) even with alarm above floor.
            with mock.patch.object(autopilot, "detect_engine", return_value=_fake_engine(35 * GIB)):
                autopilot.run_autopilot(pol_high_alarm, self.store, apply=True, file_issues=False,
                                        floor_bytes=30 * GIB, free_bytes=35 * GIB,
                                        runs_path=os.path.join(self.tmp, "r.jsonl"))
            # Below floor (28 < 30) but NOT urgent (28 >= 25).
            with mock.patch.object(autopilot, "detect_engine", return_value=_fake_engine(28 * GIB)):
                autopilot.run_autopilot(pol, self.store, apply=True, file_issues=False,
                                        floor_bytes=30 * GIB, free_bytes=28 * GIB,
                                        runs_path=os.path.join(self.tmp, "r.jsonl"))
            # Floor unknown (None) -> fail closed.
            with mock.patch.object(autopilot, "detect_engine", return_value=_fake_engine(10 * GIB)):
                autopilot.run_autopilot(pol, self.store, apply=True, file_issues=False,
                                        runs_path=os.path.join(self.tmp, "r.jsonl"))
            runner.assert_not_called()

    def test_dry_run_logs_planned_and_apply_isolates_errors(self) -> None:
        pol = self._policy((("bad-cmd",), ("slow-cmd",), ("good-cmd",)), below_gib=25.0)
        with mock.patch.object(autopilot, "detect_engine", return_value=_fake_engine(20 * GIB)), \
             mock.patch.object(autopilot, "discover_worktrees", return_value=[]), \
             mock.patch.object(autopilot, "reap_orphaned_headless_browsers", return_value={"detected_count": 0}), \
             mock.patch.object(autopilot, "optimize_audit", return_value={"findings": [], "finding_count": 0, "estimated_reclaim_bytes": 0}):
            with mock.patch.object(autopilot.subprocess, "run") as sp_run:
                dry = autopilot.run_autopilot(
                    pol, self.store, apply=False, file_issues=False,
                    floor_bytes=30 * GIB, free_bytes=20 * GIB,
                    runs_path=os.path.join(self.tmp, "r.jsonl"),
                )
                sp_run.assert_not_called()
            self.assertEqual([e["status"] for e in dry["emergency_native_prunes"]], ["planned", "planned", "planned"])

            calls = []

            def fake_run(cmd, **_kw):
                calls.append((cmd, _kw.get("timeout")))
                if cmd[0] == "bad-cmd":
                    return subprocess.CompletedProcess(cmd, 1, "", "boom")
                if cmd[0] == "slow-cmd":
                    raise subprocess.TimeoutExpired(cmd, 120)
                return subprocess.CompletedProcess(cmd, 0, "freed\n", "")

            with mock.patch.object(autopilot.subprocess, "run", side_effect=fake_run):
                app = autopilot.run_autopilot(
                    pol, self.store, apply=True, file_issues=False,
                    floor_bytes=30 * GIB, free_bytes=20 * GIB,
                    runs_path=os.path.join(self.tmp, "r.jsonl"),
                )
            self.assertEqual([c[0][0] for c in calls], ["bad-cmd", "slow-cmd", "good-cmd"])
            self.assertTrue(all(t == 120.0 for _, t in calls))
            statuses = [e["status"] for e in app["emergency_native_prunes"]]
            self.assertEqual(statuses, ["failed", "error", "ok"])
            self.assertEqual([e["status"] for e in app["summary"]["emergency_native_prunes"]], ["failed", "error", "ok"])
            self.assertEqual(len(app["summary"]["step_errors"]), 2)

    def test_run_guard_forwards_floor_and_free_bytes(self) -> None:
        pol = self._policy((("echo", "emergency"),), below_gib=25.0)
        with mock.patch.object(autopilot, "detect_engine", return_value=_fake_engine(20 * GIB)), \
             mock.patch.object(autopilot, "reap_orphaned_headless_browsers", return_value={"detected_count": 0}), \
             mock.patch.object(autopilot, "run_autopilot", return_value={"summary": {"df_free_after_bytes": 20 * GIB}}) as m_ap:
            autopilot.run_guard(
                pol, self.store, floor_gib=30.0, apply=False, free_bytes=20 * GIB,
                issues_path=os.path.join(self.tmp, "i.jsonl"),
                runs_path=os.path.join(self.tmp, "r.jsonl"),
            )
        self.assertEqual(m_ap.call_args.kwargs["floor_bytes"], 30 * GIB)
        self.assertEqual(m_ap.call_args.kwargs["free_bytes"], 20 * GIB)


class TestVarTmpOrphanEviction(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.root = os.path.join(self.tmp, "var-tmp")
        os.makedirs(self.root)
        self.store = LeaseStore(os.path.join(self.tmp, "state", "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        for name, val in (
            ("root_kind", lambda _r: "persistent"),
            ("collect_live_and_mapped_paths", lambda _p: (set(), True)),
            ("discover_service_referenced_paths", lambda: set()),
        ):
            patch = mock.patch.object(tmpwatch, name, val)
            patch.start()
            self.addCleanup(patch.stop)

    def _why(self, res: dict, path: str) -> str:
        return next((row["reason"] for row in res["held"] if row["path"] == path), "")

    def test_disabled_by_default_and_never_pressure_swept(self) -> None:
        d = _make_dir(self.root, "unknown-dir", age_days=60)
        pol_off = Policy(tmp_roots=(self.root,), var_tmp_orphan_days=0.0)
        res_off = tmpwatch.sweep_tmp(pol_off, self.store, apply=True)
        self.assertEqual(res_off["reaped_count"], 0)
        self.assertEqual(self._why(res_off, d), "unknown-class")
        self.assertTrue(os.path.isdir(d))

        pol_on = Policy(tmp_roots=(self.root,), var_tmp_orphan_days=14.0)
        res_press = tmpwatch.sweep_tmp(pol_on, self.store, apply=True, pressure=True)
        self.assertEqual(res_press["reaped_count"], 0)
        self.assertFalse(res_press["roots"][0]["swept"])
        self.assertTrue(os.path.isdir(d))

    def test_orphan_eviction_guards_and_dry_run_apply(self) -> None:
        d_ok = _make_dir(self.root, "orphan-old", age_days=20)
        d_young = _make_dir(self.root, "orphan-young", age_days=10)
        d_inner_new = _make_dir(self.root, "orphan-inner-new", age_days=20)
        with open(os.path.join(d_inner_new, "fresh.txt"), "w", encoding="utf-8") as fh:
            fh.write("now")
        os.utime(d_inner_new, (time.time() - 20 * 86400, time.time() - 20 * 86400))

        d_git = _make_dir(self.root, "orphan-git", age_days=30, files={"node_modules/x/.git/HEAD": b"ref\n"})
        d_env = _make_dir(self.root, "orphan-env", age_days=30, files={"node_modules/.env.local": b"A=1\n"})
        d_db = _make_dir(self.root, "orphan-db", age_days=30, files={"sub/data.sqlite-wal": b"wal"})
        d_key = _make_dir(self.root, "orphan-key", age_days=30, files={"id.key": b"k"})
        d_fifo = _make_dir(self.root, "orphan-fifo", age_days=30)
        os.mkfifo(os.path.join(d_fifo, "pipe"))
        os.utime(d_fifo, (time.time() - 30 * 86400, time.time() - 30 * 86400))

        d_live = _make_dir(self.root, "orphan-live", age_days=30)
        d_svc = _make_dir(self.root, "orphan-svc", age_days=30)
        d_lease = _make_dir(self.root, "orphan-lease", age_days=30)
        d_session = _make_dir(self.root, "claude-1234", age_days=30)
        outside = _make_dir(self.tmp, "outside", age_days=60)
        link = os.path.join(self.root, "orphan-link")
        os.symlink(outside, link)
        loose_file = os.path.join(self.root, "plain-file")
        with open(loose_file, "w", encoding="utf-8") as fh:
            fh.write("hi")
        os.utime(loose_file, (time.time() - 60 * 86400, time.time() - 60 * 86400))

        self.store.acquire(d_lease, owner_kind="agent", owner_id="owner-a", kind="tmp")
        pol = Policy(tmp_roots=(self.root,), var_tmp_orphan_days=14.0)

        with mock.patch.object(tmpwatch, "collect_live_and_mapped_paths", return_value=({os.path.join(d_live, "blob.bin")}, True)), \
             mock.patch.object(tmpwatch, "discover_service_referenced_paths", return_value={os.path.join(d_svc, "run")}):
            dry = tmpwatch.sweep_tmp(pol, self.store, apply=False)
            self.assertEqual([r["path"] for r in dry["reaped"]], [d_ok])
            self.assertEqual(dry["reaped"][0]["class"], "orphan")
            self.assertTrue(os.path.isdir(d_ok))

            app = tmpwatch.sweep_tmp(pol, self.store, apply=True)
            self.assertEqual([r["path"] for r in app["reaped"]], [d_ok])
            self.assertFalse(os.path.exists(d_ok))

        for survivor in (d_young, d_inner_new, d_git, d_env, d_db, d_key, d_fifo, d_live, d_svc, d_lease, d_session, outside):
            self.assertTrue(os.path.isdir(survivor), survivor)
        self.assertTrue(os.path.islink(link))
        self.assertTrue(os.path.isfile(loose_file))
        self.assertTrue(self._why(app, d_young).startswith("age-gate:orphan"))
        self.assertTrue(self._why(app, d_inner_new).startswith("age-gate:orphan"))
        self.assertEqual(self._why(app, d_git), "orphan-contains-git-checkout")
        self.assertTrue(self._why(app, d_env).startswith("sensitive-file:"))
        self.assertTrue(self._why(app, d_db).startswith("sensitive-file:"))
        self.assertTrue(self._why(app, d_key).startswith("sensitive-file:"))
        self.assertEqual(self._why(app, d_fifo), "contains-socket-or-fifo")
        self.assertEqual(self._why(app, d_live), "live-process")
        self.assertEqual(self._why(app, d_svc), "a-service-names-it")
        self.assertEqual(self._why(app, d_lease), "active-lease")
        self.assertEqual(self._why(app, d_session), "unknown-class")
        self.assertEqual(self._why(app, link), "unknown-class")
        self.assertEqual(self._why(app, loose_file), "unknown-class")

    def test_orphan_cap_50_per_run(self) -> None:
        for i in range(55):
            _make_dir(self.root, f"orphan-{i:02d}", age_days=30)
        pol = Policy(tmp_roots=(self.root,), var_tmp_orphan_days=14.0)
        res = tmpwatch.sweep_tmp(pol, self.store, apply=True)
        self.assertEqual(res["reaped_count"], 50)
        self.assertEqual(res["held_reasons"].get("next-run"), 5)

    def test_live_probe_failure_fails_closed(self) -> None:
        d = _make_dir(self.root, "orphan-old", age_days=30)
        pol = Policy(tmp_roots=(self.root,), var_tmp_orphan_days=14.0)
        with mock.patch.object(tmpwatch, "collect_live_and_mapped_paths", return_value=(set(), False)):
            res = tmpwatch.sweep_tmp(pol, self.store, apply=True)
        self.assertEqual(res["reaped_count"], 0)
        self.assertEqual(self._why(res, d), "live-probe-unavailable")
        self.assertTrue(os.path.isdir(d))

    def test_macos_proc_maps_paths_timeout_returns_none(self) -> None:
        with mock.patch.object(tmpwatch.os.path, "isdir", return_value=False), \
             mock.patch.object(tmpwatch.platform, "system", return_value="Darwin"), \
             mock.patch.object(tmpwatch.subprocess, "run", side_effect=subprocess.TimeoutExpired(["lsof"], 5)):
            self.assertIsNone(tmpwatch._proc_maps_paths(("/private/tmp/",)))

    def test_is_sensitive_filename(self) -> None:
        for name in (".env", ".env.local", ".env-prod", "a.sqlite", "a.sqlite-wal", "a.sqlite3-shm", "a.db", "a.db-wal", "c.pem", "c.key"):
            self.assertTrue(tmpwatch.is_sensitive_filename(name), name)
        for name in (".env.example", ".env.template", "libsqlite3.so", "readme.txt"):
            self.assertFalse(tmpwatch.is_sensitive_filename(name), name)


class TestAbandonedBackupVolumeAudit(unittest.TestCase):
    def test_pure_parser_flags_backup_role_and_tm_snapshots_only_without_destinations(self) -> None:
        no_dest = "tmutil: No destinations configured."
        has_dest = "====================================================\nName : BackupDisk\nKind : Local\n"
        vols = [
            {"path": "/Volumes/OldTM", "role": "Backup", "snapshots": []},
            {"path": "/Volumes/Archive", "role": "Data", "snapshots": ["com.apple.TimeMachine.2026-12-01-120000.backup"]},
            {"path": "/Volumes/OSVol", "role": "System", "snapshots": ["com.apple.os.update-MSU123"]},
            {"path": "/Volumes/CleanData", "role": "Data", "snapshots": []},
        ]
        # Active TM configured -> no warnings.
        self.assertEqual(optimize_audit.abandoned_backup_volume_findings(has_dest, vols), [])
        # Empty output -> fail closed, no warnings.
        self.assertEqual(optimize_audit.abandoned_backup_volume_findings("", vols), [])

        found = optimize_audit.abandoned_backup_volume_findings(no_dest, vols)
        self.assertEqual(len(found), 2)
        self.assertEqual([f["severity"] for f in found], ["WARN", "WARN"])
        self.assertEqual(
            [f["fingerprint"] for f in found],
            ["kernel:abandoned-backup-volume:OldTM", "kernel:abandoned-backup-volume:Archive"],
        )
        for f in found:
            self.assertIn("diskutil apfs listSnapshots", f["recommended_fix"])
            self.assertIn("tmutil deletelocalsnapshots", f["recommended_fix"])
            self.assertIn("diskutil apfs deleteSnapshot", f["recommended_fix"])

    def test_macos_collector_non_darwin_error_and_bounded_timeouts(self) -> None:
        with mock.patch.object(autopilot.platform, "system", return_value="Linux"):
            self.assertEqual(autopilot._macos_abandoned_backup_volumes(), [])

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        vol = os.path.join(tmp.name, "OldBackup")
        os.makedirs(vol)

        timeouts: list[float | None] = []

        def fake_run(cmd, **_kw):
            timeouts.append(_kw.get("timeout"))
            if cmd[:2] == ["tmutil", "destinationinfo"]:
                return subprocess.CompletedProcess(cmd, 0, "tmutil: No destinations configured.\n", "")
            if cmd[:2] == ["diskutil", "info"]:
                return subprocess.CompletedProcess(cmd, 0, "   Volume Name: OldBackup\n   APFS Volume Role: Backup\n", "")
            if cmd[:3] == ["diskutil", "apfs", "listSnapshots"]:
                return subprocess.CompletedProcess(
                    cmd, 0, "Name: com.apple.TimeMachine.2026-12-01-010101.backup (xid 99)\n", ""
                )
            return subprocess.CompletedProcess(cmd, 1, "", "")

        with mock.patch.object(autopilot.platform, "system", return_value="Darwin"), \
             mock.patch.object(autopilot.subprocess, "run", side_effect=fake_run):
            found = autopilot._macos_abandoned_backup_volumes(tmp.name)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "WARN")
        self.assertTrue(all(t is not None and t <= 5 for t in timeouts))

        with mock.patch.object(autopilot.platform, "system", return_value="Darwin"), \
             mock.patch.object(autopilot.subprocess, "run", side_effect=subprocess.TimeoutExpired(["tmutil"], 5)):
            self.assertEqual(autopilot._macos_abandoned_backup_volumes(tmp.name), [])

    def test_optimize_audit_includes_abandoned_backup_findings(self) -> None:
        fake_finding = {
            "fingerprint": "kernel:abandoned-backup-volume:OldTM",
            "severity": "WARN",
            "category": "kernel",
            "title": "External volume OldTM looks like an abandoned Time Machine backup",
            "detail": "test",
            "recommended_fix": "diskutil apfs listSnapshots /Volumes/OldTM",
            "estimated_reclaim_bytes": 0,
        }
        def fake_pack_churn(_policy, looked=None):
            if looked is not None:
                looked["all"] = True
            return []

        with mock.patch.object(autopilot, "detect_engine", return_value=_fake_engine(100 * GIB, "apfs")), \
             mock.patch.object(autopilot, "_macos_vm_swap_bytes", return_value=0), \
             mock.patch.object(autopilot, "_macos_external_spotlight_volumes", return_value=[]), \
             mock.patch.object(autopilot, "_macos_abandoned_backup_volumes", return_value=[fake_finding]), \
             mock.patch.object(autopilot, "git_pack_churn_findings", side_effect=fake_pack_churn), \
             mock.patch.object(autopilot, "audit_duplicate_repos", return_value={"duplicate_clones": [], "rogue_primary_worktrees": []}):
            audit = autopilot.optimize_audit(Policy(policy_source="test"))
        self.assertIn(fake_finding, audit["findings"])


if __name__ == "__main__":
    unittest.main()
