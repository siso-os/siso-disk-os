"""Disk OS v4 test suite: C11 native engine, shipped catalog & INV-44, regeneratable Atlas & brief,
Core Manifest & fail-closed reset-to-core, 6 live fleet fixes, fleet --patterns rollup, and CLI.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from disk_os import atlas as atlas_mod
from disk_os import catalog, cli, core_reset, fleet, native_fast, optimize_audit, policy as policy_mod, pressure, propose, sight
from disk_os.autopilot import prune_versioned_caches
from disk_os.leases import LeaseStore


def _make_git_repo(path: str, remote_url: str = "https://github.com/example/demo-repo.git", dirty: bool = False) -> None:
    os.makedirs(path, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test User",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test User",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    subprocess.run(["git", "init", "-q", "-b", "main", path], check=True, env=env)
    subprocess.run(["git", "-C", path, "remote", "add", "origin", remote_url], check=True, env=env)
    with open(os.path.join(path, "README.md"), "w", encoding="utf-8") as fh:
        fh.write("hello\n")
    subprocess.run(["git", "-C", path, "add", "README.md"], check=True, env=env)
    subprocess.run(["git", "-C", path, "commit", "-q", "-m", "init"], check=True, env=env)
    if dirty:
        with open(os.path.join(path, "dirty.txt"), "w", encoding="utf-8") as fh:
            fh.write("unsaved\n")


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main(argv)
    return rc, buf.getvalue()


class TestV59NativeEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v59_native_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_native_compile_walk_git_sqlite_audit(self) -> None:
        if not (shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")):
            self.skipTest("no C compiler available")

        bin_path = native_fast.ensure_native_bin()
        self.assertIsNotNone(bin_path)
        assert bin_path is not None
        self.assertTrue(os.access(bin_path, os.X_OK))

        # Walk with hardlink dedupe
        walk_dir = os.path.join(self.tmp, "walkroot")
        sub = os.path.join(walk_dir, "alpha")
        os.makedirs(sub)
        f1 = os.path.join(sub, "blob.bin")
        with open(f1, "wb") as fh:
            fh.write(b"x" * (128 * 1024))
        os.link(f1, os.path.join(sub, "blob_hardlink.bin"))

        w = native_fast.native_walk(walk_dir, depth=4, least=1024, threads=2, timeout_s=15.0)
        self.assertIsNotNone(w)
        assert w is not None
        self.assertGreaterEqual(int(w.get("total_files", 0)), 1)
        # Hardlink should NOT double-count physical bytes
        self.assertLess(int(w.get("total_physical_bytes", 0)), 220 * 1024)

        # Git probe (regular repo + linked worktree)
        repos_root = os.path.join(self.tmp, "repos")
        main_repo = os.path.join(repos_root, "demo")
        wt_repo = os.path.join(repos_root, "demo-wt")
        _make_git_repo(main_repo, "https://github.com/example/demo.git")
        subprocess.run(["git", "-C", main_repo, "worktree", "add", "-q", "-b", "feat/x", wt_repo], check=True)
        gp = native_fast.native_git_probe([repos_root], max_depth=3, timeout_s=10.0)
        self.assertIsNotNone(gp)
        assert gp is not None
        paths_found = {os.path.realpath(r["path"]) for r in gp}
        self.assertIn(os.path.realpath(main_repo), paths_found)
        self.assertIn(os.path.realpath(wt_repo), paths_found)

        # SQLite lock-free freelist probe
        db_file = os.path.join(self.tmp, "sample.sqlite")
        conn = sqlite3.connect(db_file)
        try:
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
            conn.executemany("INSERT INTO t(body) VALUES (?)", [("a" * 2048,) for _ in range(120)])
            conn.commit()
            conn.execute("DELETE FROM t WHERE id > 10")
            conn.commit()
        finally:
            conn.close()
        sp = native_fast.native_sqlite_probe([db_file], timeout_s=10.0)
        self.assertIsNotNone(sp)
        assert sp is not None
        self.assertEqual(len(sp), 1)
        self.assertGreater(int(sp[0].get("page_size", 0)), 0)
        self.assertGreater(int(sp[0].get("freelist_pages", 0)), 0)
        self.assertGreater(int(sp[0].get("freelist_bytes", 0)), 0)

        # Fast audit
        fa = native_fast.native_fast_audit(extra_roots=[self.tmp], timeout_s=10.0)
        self.assertIsNotNone(fa)
        assert fa is not None
        self.assertIn("df", fa)
        self.assertIn("pnpm_stores", fa)
        self.assertIn("tmp_summary", fa)
        self.assertIn("vm_disks", fa)


class TestV59CatalogAndPrivacy(unittest.TestCase):
    def test_02_roles_and_local_only_cannot_be_weakened(self) -> None:
        self.assertEqual(
            set(catalog.ROLE_CORE_SPECS.keys()),
            {"mac-server", "linux-workstation", "mac-worker", "mac-client", "mac-client-local-only", "linux-vps"},
        )
        spec = catalog.get_role_core_spec(
            "mac-client-local-only",
            overrides={"target_free_gib": 75, "local_only": False, "allow_offload": True, "telemetry_default": "enum-only"},
        )
        self.assertEqual(spec["target_free_gib"], 75.0)
        self.assertTrue(spec["local_only"])
        self.assertFalse(spec["allow_offload"])
        self.assertEqual(spec["telemetry_default"], "off")

    def test_03_inv44_adversarial_pii_fuzzing(self) -> None:
        valid = catalog.make_edge_case_event(
            pattern_id="dup-pnpm-store-versions",
            os="darwin",
            fs="apfs",
            zone="Z3_CACHES",
            shape="sibling-store-versions",
            tool_family="pnpm",
            bytes_val=3 * 1024**3,
            inodes_val=50_000,
            reclaim_class="dedupable",
            suggested_rule="pnpm-single-store",
        )
        ok, errs = catalog.validate_edge_case_event(valid)
        self.assertTrue(ok, errs)

        bad_payloads = [
            {**valid, "extra_path": "/Users/user/secret"},
            {**valid, "pattern_id": "/etc/passwd"},
            {**valid, "tool_family": "user@example.com"},
            {**valid, "zone": "host.local"},
            {**valid, "bytes_bucket": 123456789},
            {**valid, "suggested_rule": "a" * 60},
            {**valid, "v": 99},
            {"pattern_id": "dup-pnpm-store-versions"},  # missing required fields
            "not-a-dict",
        ]
        for bad in bad_payloads:
            bad_ok, _ = catalog.validate_edge_case_event(bad)
            self.assertFalse(bad_ok, f"must reject {bad!r}")

    def test_04_policy_v4_fields_and_cache_pin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="diskos_v59_pol_") as tmp:
            pinned = os.path.join(tmp, "pinned-model")
            os.makedirs(pinned)
            pol_path = os.path.join(tmp, "policy.json")
            with open(pol_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "role": "linux-workstation",
                        "cache_paths": [tmp],
                        "cache_pin": [pinned],
                        "catalog_paths": {"repo_homes_tsv": os.path.join(tmp, "repos.tsv")},
                        "core_manifest": {"target_free_gib": 55},
                        "cache_keep_latest": [
                            {"root": os.path.join(tmp, "vers"), "keep": 1, "allow_git_cache": True}
                        ],
                    },
                    fh,
                )
            pol = policy_mod.Policy.load(pol_path)
            self.assertEqual(pol.role, "linux-workstation")
            self.assertEqual(pol.core_manifest.get("target_free_gib"), 55)
            self.assertTrue(pol.cache_keep_latest[0]["allow_git_cache"])
            lvl, reason = pol.classify(pinned)
            self.assertEqual(lvl, "L4")
            self.assertIn("pin", reason.lower())


class TestV59AtlasCoreResetAndFixes(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v59_atlas_")
        self.home = os.path.join(self.tmp, "home")
        self.out_dir = os.path.join(self.tmp, "atlas_out")
        self.state_db = os.path.join(self.tmp, "state.sqlite")
        os.makedirs(self.home)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_05_atlas_provenance_brief_and_local_only_wall(self) -> None:
        proj = os.path.join(self.home, "Projects")
        repo_a = os.path.join(proj, "repo-backed")
        repo_b = os.path.join(proj, "repo-archived")
        _make_git_repo(repo_a, "https://github.com/org/repo-backed.git")
        _make_git_repo(repo_b, "https://github.com/org/repo-archived.git")

        tsv = os.path.join(self.tmp, "repo-homes.tsv")
        with open(tsv, "w", encoding="utf-8") as fh:
            fh.write("repo\tstate\thome\turl\n")
            fh.write("org/repo-backed\tactive\tworkstation\thttps://github.com/org/repo-backed\n")
            fh.write("org/repo-archived\tarchived\tarchive\thttps://github.com/org/repo-archived\n")

        data_dir = os.path.join(self.home, "datasets", "bigset")
        os.makedirs(data_dir)
        with open(os.path.join(data_dir, "data.bin"), "wb") as fh:
            fh.write(b"z" * 16384)
        dmap = os.path.join(self.tmp, "data-map.json")
        with open(dmap, "w", encoding="utf-8") as fh:
            json.dump({"entries": [{"path": data_dir, "remote": "data-archive/bigset", "bytes": 16384}]}, fh)

        pol_path = os.path.join(self.tmp, "policy.json")
        with open(pol_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "role": "linux-workstation",
                    "scan_roots": [proj],
                    "worktree_roots": [proj],
                    "catalog_paths": {"repo_homes_tsv": tsv, "data_map_json": dmap},
                },
                fh,
            )
        pol = policy_mod.Policy.load(pol_path)
        store = LeaseStore(self.state_db)

        atl = atlas_mod.generate_atlas(
            pol,
            store=store,
            use_native=False,
            write_files=True,
            out_dir=self.out_dir,
            include_walk=True,
            walk_root=self.home,
        )
        self.assertEqual(atl["schema"], "disk-os.atlas.v4")
        self.assertTrue(os.path.isfile(atl["files"]["atlas_json"]))
        self.assertTrue(os.path.isfile(atl["files"]["atlas_md"]))
        self.assertTrue(os.path.isfile(atl["files"]["edge_cases_jsonl"]))
        self.assertIn("inv43_ok", atl["accounting"])

        by_path = {os.path.realpath(r["path"]): r for r in atl["git_repos"]}
        self.assertEqual(by_path[os.path.realpath(repo_a)]["provenance"], "GITHUB-CANONICAL")
        self.assertEqual(by_path[os.path.realpath(repo_b)]["provenance"], "GITHUB-ARCHIVED-LOCAL")

        cd = core_reset.compute_core_diff(pol, atlas=atl, store=store)
        brief = atlas_mod.format_brief(atl, cd)
        self.assertLess(len(brief.split()), 450)
        self.assertIn("ATLAS", brief.upper())

        # Local-only policy must set export_allowed=False and block fleet rollup ingestion
        lo_pol_path = os.path.join(self.tmp, "lo_policy.json")
        with open(lo_pol_path, "w", encoding="utf-8") as fh:
            json.dump({"role": "mac-client-local-only", "scan_roots": [proj]}, fh)
        lo_pol = policy_mod.Policy.load(lo_pol_path)
        lo_out = os.path.join(self.tmp, "lo_out")
        lo_atl = atlas_mod.generate_atlas(lo_pol, store=store, use_native=False, write_files=True, out_dir=lo_out, include_walk=False)
        self.assertTrue(lo_atl["local_only"])
        self.assertFalse(lo_atl["edge_cases_export_allowed"])
        rollup = fleet.rollup_fleet_patterns([("client-node", lo_atl["files"]["edge_cases_jsonl"])])
        self.assertEqual(rollup["total_events"], 0)
        self.assertGreaterEqual(rollup["skipped_local_only_files"], 1)

    def test_06_core_reset_fail_closed_invariants(self) -> None:
        sacred = os.path.join(self.home, "sacred")
        t3_user = os.path.join(self.home, ".t3", "userdata")
        pinned = os.path.join(self.home, ".cache", "pinned")
        ver_parent = os.path.join(self.home, ".cache", "versions")
        old_ver = os.path.join(ver_parent, "v1-old")
        new_ver = os.path.join(ver_parent, "v2-new")
        leased_ver = os.path.join(ver_parent, "v0-leased")
        for d in (sacred, t3_user, pinned, old_ver, new_ver, leased_ver):
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "f.bin"), "wb") as fh:
                fh.write(b"0" * 4096)

        now = time.time()
        os.utime(leased_ver, (now - 86400 * 5, now - 86400 * 5))
        os.utime(old_ver, (now - 86400 * 3, now - 86400 * 3))
        os.utime(new_ver, (now - 60, now - 60))

        pol_path = os.path.join(self.tmp, "reset_pol.json")
        with open(pol_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "role": "linux-workstation",
                    "sacred_paths": [sacred],
                    "cache_pin": [pinned],
                    "cache_keep_latest": [{"root": ver_parent, "keep": 1}],
                },
                fh,
            )
        pol = policy_mod.Policy.load(pol_path)
        store = LeaseStore(self.state_db)
        store.acquire(leased_ver, "test-agent", "worker-1", 3600, "default")
        atl = atlas_mod.generate_atlas(pol, store=store, use_native=False, write_files=False, include_walk=False)

        # Dry-run must not mutate anything
        dry = core_reset.reset_to_core(pol, store=store, apply=False, tier="safe", atlas=atl)
        self.assertTrue(dry["dry_run"])
        self.assertTrue(os.path.isdir(old_ver))
        self.assertTrue(os.path.isdir(sacred))
        self.assertTrue(os.path.isdir(t3_user))
        self.assertTrue(os.path.isdir(pinned))
        self.assertTrue(os.path.isdir(leased_ver))

        # Apply safe tier must keep sacred, .t3/userdata, pinned, new_ver, and leased_ver intact!
        applied = core_reset.reset_to_core(pol, store=store, apply=True, tier="safe", atlas=atl)
        self.assertTrue(applied["apply"])
        self.assertTrue(os.path.isdir(sacred))
        self.assertTrue(os.path.isdir(t3_user))
        self.assertTrue(os.path.isdir(pinned))
        self.assertTrue(os.path.isdir(new_ver))
        self.assertTrue(os.path.isdir(leased_ver))

    def test_07_six_live_fixes_and_fleet_patterns_rollup(self) -> None:
        # Fix 1: sight event-driven survey trigger (default cooldown_s=1200)
        self.assertTrue(sight.needs_event_survey(30 * 1024**3, 18 * 1024**3, 1000, 2500))
        self.assertFalse(sight.needs_event_survey(30 * 1024**3, 29 * 1024**3, 1000, 2500))
        self.assertFalse(sight.needs_event_survey(30 * 1024**3, 15 * 1024**3, 1000, 1500))

        # Fix 2: pressure emergency & cpu saturation actions
        fake_health = mock.Mock(
            engine="apfs",
            df_free_bytes=3 * 1024**3,
            df_total_bytes=200 * 1024**3,
            unallocated_bytes=3 * 1024**3,
            meta_phys_alloc_bytes=0,
            meta_slack_bytes=0,
            meta_pct_of_disk=0.0,
        )
        fake_engine = mock.Mock()
        fake_engine.fs_health.return_value = fake_health
        with (
            mock.patch.object(pressure, "detect_engine", return_value=fake_engine),
            mock.patch.object(pressure, "collect_cpu", return_value={"status": "ok", "decides": "cores_idle", "cores_total": 8.0, "cores_idle": 0.05, "load_1m": 12.0, "fast_cores": None, "fast_idle": None, "slow_cores": None, "slow_idle": None, "error": None}),
            mock.patch.object(pressure, "collect_memory", return_value={"effective_available_bytes": 4 * 1024**3, "total_bytes": 16 * 1024**3, "swap_on_disk_bytes": 0, "probe_errors": {}}),
        ):
            pr = pressure.collect_pressure(deep=False)
            kinds = {a.get("kind") for a in pr.get("actions", [])}
            self.assertIn("disk-emergency", kinds)
            self.assertIn("cpu-saturated", kinds)

        # Fix 3: propose excludes tmp_roots & cache_pin
        troot = os.path.join(self.tmp, "tmproot")
        cpin = os.path.join(self.tmp, "pinned_cache")
        os.makedirs(troot)
        os.makedirs(cpin)
        pfile = os.path.join(self.tmp, "prop_pol.json")
        with open(pfile, "w", encoding="utf-8") as fh:
            json.dump({"tmp_roots": [troot], "cache_pin": [cpin]}, fh)
        ppol = policy_mod.Policy.load(pfile)
        prop = propose.propose_policy(ppol, issues=[], tmp_report={"held": [{"path": os.path.join(troot, "a")}]})
        proposed_paths = json.dumps(prop)
        self.assertNotIn(cpin, proposed_paths)

        # Fix 4: optimize_audit new detectors
        vol = os.path.join(self.tmp, "extvol")
        os.makedirs(vol)
        with open(os.path.join(vol, ".metadata_never_index"), "w", encoding="utf-8") as fh:
            fh.write("")
        self.assertTrue(optimize_audit.volume_spotlight_suppressed(vol))

        fake_home = os.path.join(self.tmp, "pnpm_home")
        for ver in ("v3", "v10"):
            os.makedirs(os.path.join(fake_home, "Library", "pnpm", "store", ver))
        pf = optimize_audit.duplicate_pnpm_store_findings(fake_home)
        self.assertEqual(len(pf), 1)
        self.assertIn("v3", pf[0]["detail"])
        self.assertIn("v10", pf[0]["detail"])

        # Fix 5: allow_git_cache opt-in clean vs dirty/unpushed refusal
        vc_root = os.path.join(self.tmp, "git_caches")
        clean_old = os.path.join(vc_root, "sha-001")
        dirty_old = os.path.join(vc_root, "sha-002")
        unpushed_old = os.path.join(vc_root, "sha-003")
        newest = os.path.join(vc_root, "sha-004")
        _make_git_repo(clean_old, dirty=False)
        subprocess.run(["git", "-C", clean_old, "checkout", "--detach", "-q", "HEAD"], check=True)
        _make_git_repo(dirty_old, dirty=True)
        subprocess.run(["git", "-C", dirty_old, "checkout", "--detach", "-q", "HEAD"], check=True)
        _make_git_repo(unpushed_old, dirty=False)  # unpushed commit on main -> MUST stay protected!
        _make_git_repo(newest, dirty=False)
        subprocess.run(["git", "-C", newest, "checkout", "--detach", "-q", "HEAD"], check=True)
        now = time.time()
        os.utime(clean_old, (now - 86400 * 5, now - 86400 * 5))
        os.utime(dirty_old, (now - 86400 * 4, now - 86400 * 4))
        os.utime(unpushed_old, (now - 86400 * 3, now - 86400 * 3))
        os.utime(newest, (now - 10, now - 10))
        gp_file = os.path.join(self.tmp, "git_cache_pol.json")
        with open(gp_file, "w", encoding="utf-8") as fh:
            json.dump({"cache_keep_latest": [{"root": vc_root, "keep": 1, "allow_git_cache": True}]}, fh)
        gpol = policy_mod.Policy.load(gp_file)
        res = prune_versioned_caches(gpol, LeaseStore(self.state_db), dry_run=False)
        self.assertFalse(os.path.exists(clean_old))
        self.assertTrue(os.path.exists(dirty_old))     # dirty git repo MUST be protected!
        self.assertTrue(os.path.exists(unpushed_old))  # unpushed branch MUST be protected!
        self.assertTrue(os.path.exists(newest))
        self.assertGreaterEqual(res["removed_count"], 1)

        # Fix 6: fleet rollup_fleet_patterns ranking + PII rejection
        ev1 = catalog.make_edge_case_event(
            "dup-pnpm-store-versions", "darwin", "apfs", "Z3_CACHES",
            "sibling-store-versions", "pnpm", 6 * 1024**3, 120_000, "dedupable", "pnpm-single-store",
        )
        ev2 = catalog.make_edge_case_event(
            "dup-pnpm-store-versions", "linux", "btrfs", "Z3_CACHES",
            "sibling-store-versions", "pnpm", 2 * 1024**3, 30_000, "dedupable", "pnpm-single-store",
        )
        f_a = os.path.join(self.tmp, "nodeA.jsonl")
        f_b = os.path.join(self.tmp, "nodeB.jsonl")
        with open(f_a, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(ev1) + "\n")
            fh.write(json.dumps({"pattern_id": "/Users/user/bad", "v": 1}) + "\n")
        with open(f_b, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(ev2) + "\n")
        rolled = fleet.rollup_fleet_patterns([("n1", f_a), ("n2", f_b)])
        self.assertEqual(rolled["total_events"], 2)
        self.assertEqual(rolled["rejected_events"], 1)
        self.assertEqual(rolled["nodes_count"], 2)
        self.assertEqual(rolled["patterns"][0]["pattern_id"], "dup-pnpm-store-versions")
        self.assertEqual(rolled["patterns"][0]["devices_affected"], 2)

    def test_08_cli_subcommands_roundtrip(self) -> None:
        pol_path = os.path.join(self.tmp, "cli_pol.json")
        with open(pol_path, "w", encoding="utf-8") as fh:
            json.dump({"role": "linux-workstation", "scan_roots": [self.home]}, fh)

        # atlas --no-walk --no-write --json
        rc, out = _run_cli(["atlas", "--policy", pol_path, "--state-db", self.state_db, "--no-walk", "--no-write", "--no-native", "--json"])
        self.assertEqual(rc, 0, out)
        env = json.loads(out)
        self.assertTrue(env["ok"])
        self.assertEqual(env["data"]["schema"], "disk-os.atlas.v4")

        # brief --no-walk --no-write --json
        rc, out = _run_cli(["brief", "--policy", pol_path, "--state-db", self.state_db, "--no-walk", "--no-write", "--no-native", "--json"])
        self.assertEqual(rc, 0, out)
        env = json.loads(out)
        self.assertTrue(env["ok"])
        self.assertEqual(env["data"]["schema"], "disk-os.brief.v4")
        self.assertLess(env["data"]["word_count"], 450)

        # core-diff --no-walk --json + human byte totals + never calls unbounded prune_l1_caches
        with mock.patch.object(core_reset.autopilot, "prune_l1_caches", side_effect=AssertionError("must not walk caches in core-diff")):
            rc, out = _run_cli(["core-diff", "--policy", pol_path, "--state-db", self.state_db, "--no-walk", "--no-native", "--json"])
            self.assertEqual(rc, 0, out)
            env = json.loads(out)
            self.assertTrue(env["ok"])
            self.assertEqual(env["data"]["schema"], "disk-os.core-diff.v4")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli._print_human(
                "core-diff",
                {
                    "summary": {
                        "role": "mac-server",
                        "current_free_gib": 20.0,
                        "target_free_gib": 50.0,
                        "auto_safe_reclaim_bytes": 512 * 1024 * 1024,
                        "save_then_prune_bytes": 1024**3,
                        "relocate_offload_bytes": 4 * 1024**3,
                        "counts": {"tier_auto_safe": 2, "tier_save_then_prune": 1, "tier_relocate_or_offload": 3, "tier_protected_report": 5},
                    },
                    "tier_auto_safe": [],
                    "tier_save_then_prune": [],
                    "tier_relocate_or_offload": [],
                    "tier_protected_report": [],
                },
                [],
                10,
            )
        rendered_cd = buf.getvalue()
        self.assertIn("safe=512.00 MiB", rendered_cd)
        self.assertIn("reloc=4.00 GiB", rendered_cd)

        # reset-to-core dry-run --json
        rc, out = _run_cli(["reset-to-core", "--policy", pol_path, "--state-db", self.state_db, "--no-walk", "--no-native", "--json"])
        self.assertEqual(rc, 0, out)
        env = json.loads(out)
        self.assertTrue(env["ok"])
        self.assertTrue(env["data"]["dry_run"])

        # reset-to-core --apply MUST refuse builtin-default policy (exit 2)
        missing_pol = os.path.join(self.tmp, "nonexistent-policy.json")
        empty_xdg = os.path.join(self.tmp, "empty_xdg")
        os.makedirs(empty_xdg, exist_ok=True)
        with mock.patch.dict(os.environ, {"SISO_DISK_POLICY": missing_pol, "XDG_CONFIG_HOME": empty_xdg}):
            rc, out = _run_cli(["reset-to-core", "--apply", "--state-db", self.state_db, "--no-walk", "--no-native", "--json"])
            self.assertEqual(rc, 2)

        # fleet --patterns --pattern-files --json
        ev = catalog.make_edge_case_event(
            "tmpfs-ram-pressure", "linux", "tmpfs", "Z4_SCRATCH_TMP",
            "tmpfs-ram-usage", "tmpfs", 2 * 1024**3, 1_000, "ephemeral", "tmpfs-cap",
        )
        pf = os.path.join(self.tmp, "p.jsonl")
        with open(pf, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(ev) + "\n")
        rc, out = _run_cli(["fleet", "--patterns", "--pattern-files", f"n1={pf}", "--json"])
        self.assertEqual(rc, 0, out)
        env = json.loads(out)
        self.assertTrue(env["ok"])
        self.assertEqual(env["data"]["total_events"], 1)

        # fast-audit --json (when compiler available)
        if shutil.which("cc") or shutil.which("clang") or shutil.which("gcc"):
            rc, out = _run_cli(["fast-audit", "--roots", self.tmp, "--json"])
            self.assertEqual(rc, 0, out)
            env = json.loads(out)
            self.assertTrue(env["ok"])
            self.assertIn("df", env["data"])


if __name__ == "__main__":
    unittest.main()
