"""Real-filesystem tests for SISO Disk OS v2.3: Zero-Copy Kernels, Pressure OS, Fleet Plane & Profiles."""
from __future__ import annotations

import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from disk_os.cli import main as cli_main
from disk_os.fleet import build_profile_policy, install_agent
from disk_os.fleet_plane import (
    build_heartbeat,
    compute_burn_metrics,
    render_fleet_html,
    validate_heartbeat,
)
from disk_os.kernels import _detect_local_fs_type, clone_deps, compact_sqlite
from disk_os.leases import LeaseStore
from disk_os.mutator import SafetyRefusal
from disk_os.policy import Policy
from disk_os.pressure import collect_pressure


def _real_local_fs_tmpdir() -> str:
    """Create a temp directory on the host's real local filesystem (Btrfs/APFS/ext4/xfs), NOT /tmp tmpfs."""
    base = os.path.join(
        os.environ.get("XDG_CACHE_HOME", os.path.join(os.path.expanduser("~"), ".cache")),
        "siso-disk",
        "test-scratch",
    )
    os.makedirs(base, mode=0o700, exist_ok=True)
    return tempfile.mkdtemp(prefix="v23-local-", dir=base)


class V23KernelsFleetTests(unittest.TestCase):
    def test_v23_clone_deps_gates_and_real_btrfs_apfs_or_xfs_reflink(self) -> None:
        # /tmp itself: an agent's TMPDIR is a NOCOW (+C) folder, which clone_deps refuses before any gate below.
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            src = os.path.join(tmp, "src-wt")
            dst = os.path.join(tmp, "dst-wt")
            os.makedirs(os.path.join(src, "node_modules", ".pnpm"))
            os.makedirs(dst)

            # 1. .venv MUST be refused with UV_LINK_MODE=clone hint.
            with self.assertRaises(SafetyRefusal) as ctx:
                clone_deps(src, dst, target=".venv")
            self.assertIn("UV_LINK_MODE=clone", str(ctx.exception))

            # 2. Installed vs declared lockfile mismatch MUST be refused.
            with open(os.path.join(src, "node_modules", ".pnpm", "lock.yaml"), "w", encoding="utf-8") as fh:
                fh.write("lockfileVersion: '9.0'\npackages: {a: 1}\n")
            with open(os.path.join(dst, "pnpm-lock.yaml"), "w", encoding="utf-8") as fh:
                fh.write("lockfileVersion: '9.0'\npackages: {a: 2}\n")
            with self.assertRaises(SafetyRefusal) as ctx2:
                clone_deps(src, dst, target="node_modules")
            self.assertIn("lockfile-sha256-mismatch", str(ctx2.exception))

            # 3. Matching installed lockfile passes dry-run cleanly.
            with open(os.path.join(dst, "pnpm-lock.yaml"), "w", encoding="utf-8") as fh:
                fh.write("lockfileVersion: '9.0'\npackages: {a: 1}\n")
            with open(os.path.join(src, "node_modules", "pkg.js"), "w", encoding="utf-8") as fh:
                fh.write("module.exports = 42;\n")
            dry = clone_deps(src, dst, target="node_modules", dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertEqual(dry["lock_check"], "ok:pnpm")

            # 4. On /tmp tmpfs (Linux), --reflink=always MUST fail closed (no silent copy fallback!).
            if platform.system() == "Linux" and _detect_local_fs_type(tmp) == "tmpfs":
                with self.assertRaises(SafetyRefusal) as ctx3:
                    clone_deps(src, dst, target="node_modules", dry_run=False)
                self.assertIn("reflink clone refused", str(ctx3.exception))
                self.assertFalse(os.path.exists(os.path.join(dst, "node_modules")))

        # 5. Real zero-copy CoW clone test on actual host Btrfs / APFS / XFS filesystem!
        local_tmp = _real_local_fs_tmpdir()
        try:
            fs_type = _detect_local_fs_type(local_tmp)
            if fs_type in ("btrfs", "apfs", "xfs"):
                src = os.path.join(local_tmp, "src-wt")
                dst = os.path.join(local_tmp, "dst-wt")
                os.makedirs(os.path.join(src, "node_modules", ".pnpm"))
                os.makedirs(dst)
                with open(os.path.join(src, "node_modules", ".pnpm", "lock.yaml"), "w", encoding="utf-8") as fh:
                    fh.write("lockfileVersion: '9.0'\n")
                with open(os.path.join(dst, "pnpm-lock.yaml"), "w", encoding="utf-8") as fh:
                    fh.write("lockfileVersion: '9.0'\n")
                with open(os.path.join(src, "node_modules", "payload.bin"), "wb") as fh:
                    fh.write(b"A" * (512 * 1024))
                res = clone_deps(src, dst, target="node_modules", dry_run=False)
                self.assertFalse(res["dry_run"])
                self.assertTrue(os.path.isfile(os.path.join(dst, "node_modules", "payload.bin")))
                # Verify staging dirs were cleanly moved and no temp dir remains.
                self.assertFalse(any(n.startswith(".siso-clone-") for n in os.listdir(dst)))
        finally:
            shutil.rmtree(local_tmp, ignore_errors=True)

    def test_v23_compact_sqlite_policy_fs_holders_exclusive_swap_and_reconcile(self) -> None:
        # 1. Refuses tmpfs (/tmp) unconditionally (zero env-var backdoor!).
        with tempfile.TemporaryDirectory() as tmpfs_dir:
            if _detect_local_fs_type(tmpfs_dir) not in ("btrfs", "apfs", "ext4", "xfs"):
                tmp_db = os.path.join(tmpfs_dir, "tmp.sqlite")
                sqlite3.connect(tmp_db).close()
                pol_tmp = Policy(sqlite_watches=(tmp_db,), policy_source="test-policy")
                with self.assertRaises(SafetyRefusal) as ctx_fs:
                    compact_sqlite(tmp_db, policy=pol_tmp, apply=False)
                self.assertIn("non-allowlisted filesystem", str(ctx_fs.exception))

        # 2. Full real local-FS compaction test on host Btrfs/APFS/ext4/xfs!
        local_tmp = _real_local_fs_tmpdir()
        try:
            fs_type = _detect_local_fs_type(local_tmp)
            if fs_type not in ("btrfs", "apfs", "ext4", "xfs"):
                self.skipTest(f"local scratch fs {fs_type} not in allowlist")

            db = os.path.join(local_tmp, "app.sqlite")
            conn = sqlite3.connect(db)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA user_version=7")
            conn.execute("PRAGMA application_id=12345")
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT)")
            for _ in range(400):
                conn.execute("INSERT INTO items (body) VALUES (?)", ("x" * 2048,))
            conn.commit()
            conn.execute("DELETE FROM items WHERE id > 40")
            conn.commit()
            conn.close()
            os.chmod(db, 0o600)

            # A. Undeclared path MUST be refused by policy.sqlite_watches gate!
            pol_empty = Policy(sqlite_watches=(), policy_source="test-policy")
            with self.assertRaises(SafetyRefusal) as ctx_pol:
                compact_sqlite(db, policy=pol_empty, apply=False)
            self.assertIn("sqlite_watches", str(ctx_pol.exception))

            pol = Policy(sqlite_watches=(db,), policy_source="test-policy")

            # B. Live open FD in a child process MUST be refused!
            holder = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    f"import sqlite3, time; c=sqlite3.connect({db!r}); c.execute('SELECT COUNT(*) FROM items').fetchone(); time.sleep(10)",
                ]
            )
            try:
                time.sleep(0.25)
                with self.assertRaises(SafetyRefusal) as ctx_open:
                    compact_sqlite(db, policy=pol, apply=False)
                self.assertIn("open or unverifiable", str(ctx_open.exception))
            finally:
                holder.terminate()
                holder.wait(timeout=3)

            # C. Check passes when zero holders remain.
            chk = compact_sqlite(db, policy=pol, apply=False)
            self.assertTrue(chk["safe_to_apply"])
            self.assertEqual(chk["journal_mode"], "wal")

            # D. Apply compacts under EXCLUSIVE lock through swap, fsyncs, moves old -wal/-shm, preserves pragmas & 40 rows!
            store = LeaseStore(os.path.join(local_tmp, "state.sqlite"), os.path.join(local_tmp, "ledgers"))
            res = compact_sqlite(db, policy=pol, store=store, apply=True, tenant="test")
            self.assertGreater(res["logical_reclaimed_bytes"], 200_000)
            self.assertIn("actual_df_delta_bytes", res)
            self.assertTrue(os.path.isfile(res["backup_path"]))
            self.assertEqual(res["tables_verified"], 1)

            vconn = sqlite3.connect(db)
            try:
                self.assertEqual(vconn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(vconn.execute("PRAGMA user_version").fetchone()[0], 7)
                self.assertEqual(vconn.execute("PRAGMA application_id").fetchone()[0], 12345)
                self.assertEqual(vconn.execute("SELECT COUNT(*) FROM items").fetchone()[0], 40)
            finally:
                vconn.close()

            # E. Crash-reconcile test for COMPACT_SQLITE intent when sidecars were moved before crash!
            db2 = os.path.join(local_tmp, "crash.sqlite")
            sqlite3.connect(db2).close()
            st2 = os.lstat(db2)
            bak2 = db2 + ".pre-compact-1.bak"
            with open(bak2 + "-wal", "wb") as fh:
                fh.write(b"saved-wal-frames")
            op_id, _ = store.begin_intent(
                action="COMPACT_SQLITE",
                tenant="test",
                src_path=db2,
                dst_path=os.path.join(local_tmp, ".siso-compact", "crash.new"),
                dev=st2.st_dev,
                ino=st2.st_ino,
                payload={"backup": bak2},
                workspace_state="COMPACTING",
            )
            recs = store.reconcile_crashed_intents(min_age_s=0)
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["resolution"], "ROLLED_BACK_COMPACT_SQLITE")
            self.assertTrue(os.path.isfile(db2 + "-wal"))
        finally:
            shutil.rmtree(local_tmp, ignore_errors=True)

    def test_v23_pressure_heartbeat_nested_schema_and_burn_math(self) -> None:
        pr = collect_pressure(deep=False, deadline_s=1.8)
        self.assertLessEqual(pr["elapsed_ms"], 3000)
        self.assertGreaterEqual(pr["disk"]["free_structural_bytes"], pr["disk"]["free_bytes"])
        self.assertIn("memory", pr)

        with tempfile.TemporaryDirectory() as tmp:
            hp = os.path.join(tmp, "history.jsonl")
            now = int(time.time())
            with open(hp, "w", encoding="utf-8") as fh:
                # Include a corrupt row missing `ts` to prove _load_history skips it safely!
                fh.write('{"bad":"row"}\n')
                for i in range(6):
                    ts = now - (17 - i) * 3600
                    fh.write(json.dumps({"ts": ts, "free_gb": 50.0 - i * 0.25, "free_struct_gb": 50.0 - i * 0.25, "swap_gb": 0.0, "event": False}) + "\n")
                for i in range(4):
                    ts = now - (3 - i) * 3600
                    fh.write(json.dumps({"ts": ts, "free_gb": 48.0 - i * 0.25, "free_struct_gb": 48.0 - i * 0.25, "swap_gb": 0.0, "event": False}) + "\n")

            burn = compute_burn_metrics(free_gb=47.0, floor_gb=23.0, history_path=hp)
            self.assertAlmostEqual(burn["gbpd_7d"], 6.0, delta=0.3)
            self.assertAlmostEqual(burn["days_to_floor"], 4.0, delta=0.3)

            pol = Policy(policy_source="test-policy")
            hb_file = os.path.join(tmp, "hb.json")
            hb = build_heartbeat(
                pol,
                node_id="n1",
                role="linux-workstation",
                floor_gb=23.0,
                record_history=False,
                history_path=hp,
                heartbeat_path=hb_file,
            )
            ok, why = validate_heartbeat(hb)
            self.assertTrue(ok, why)
            self.assertTrue(os.path.isfile(hb_file))
            self.assertLessEqual(len(json.dumps(hb, separators=(",", ":")).encode("utf-8")), 1024)

            # Nested schema & privacy gates MUST reject dots, trailing newlines, NaN, and wrong nested types!
            for mut_fn in (
                lambda d: d.__setitem__("node", "client.prod"),
                lambda d: d.__setitem__("node", "n1\n"),
                lambda d: d["disk"].__setitem__("free_gb", float("nan")),
                lambda d: d["disk"].__setitem__("free_gb", "99"),
                lambda d: d["burn"].pop("days_to_floor"),
            ):
                bad = json.loads(json.dumps(hb))
                mut_fn(bad)
                self.assertFalse(validate_heartbeat(bad)[0])

            # XSS escaping + invalid-node isolation in fleet --html renderer!
            fl = {
                "ts": now,
                "node_count": 3,
                "online_count": 1,
                "nodes": [
                    {"node": "<script>alert(1)</script>", "status": "ssh-rc:255<img onerror=x>", "heartbeat": None},
                    {"node": "badnode", "status": "ok", "heartbeat": {"v": 1, "broken": True}},
                    {"node": "n1", "status": "ok", "heartbeat": hb},
                ],
            }
            html_out = render_fleet_html(fl)
            self.assertNotIn("<script>alert(1)</script>", html_out)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
            self.assertIn("invalid-heartbeat", html_out)
            self.assertIn("var(--card)", html_out)

    def test_v23_fleet_profiles_vps_and_stage_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vps_pol = build_profile_policy("linux-vps", tmp)
            self.assertIn("/var/lib/postgresql", vps_pol["sacred_paths"])
            self.assertIn("/var/lib/docker/volumes", vps_pol["sacred_paths"])
            self.assertEqual(vps_pol["cache_paths"], [])
            self.assertEqual(vps_pol["worktree_roots"], [])

            mac_c = build_profile_policy("mac-client", tmp)
            self.assertIn(f"{tmp}/Library/Mobile Documents", mac_c["sacred_paths"])
            self.assertNotIn(f"{tmp}/.t3/worktrees", mac_c["worktree_roots"])

            # --stage-only writes ONLY into staged-units and does NOT touch ~/.local/bin/siso-disk!
            res = install_agent("linux-vps", home_dir=tmp, stage_only=True)
            self.assertEqual(res["activated"], [])
            self.assertEqual(res["helper_status"], "skipped-stage-only")
            self.assertFalse(os.path.exists(os.path.join(tmp, ".local", "bin", "siso-disk")))
            self.assertTrue(all("staged-units" in u for u in res["units"]))
            self.assertTrue(any(u.endswith("siso-disk-heartbeat.timer") for u in res["units"]))
            self.assertFalse(any("autopilot" in u for u in res["units"]))

            # CLI smoke check for pressure + heartbeat --json.
            self.assertEqual(cli_main(["pressure", "--json"]), 0)
            self.assertEqual(cli_main(["heartbeat", "--node", "n9", "--no-record", "--json"]), 0)


if __name__ == "__main__":
    unittest.main()
