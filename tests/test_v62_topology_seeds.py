"""Real clone probes, mount selection, seed lifecycle and staged host settings."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from disk_os import btrfs, kernels, native_fast, pressure, seeds, topology, tune
from disk_os.mutator import SafetyRefusal
from disk_os.policy import Policy

CLI = Path(__file__).resolve().parents[1] / "bin/siso-disk"
MOUNTS = r"""10 1 0:23 / / rw,relatime - btrfs /dev/rootfs rw
11 10 8:1 / /home rw,noatime shared:1 - xfs /dev/data rw
12 10 8:3 / /work rw,noatime - xfs /dev/work rw
13 12 8:2 / /work/build\040tree rw - ext4 /dev/extra rw
"""


class Workspace(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()


class TopologyTests(Workspace):
    def test_hybrid_mount_and_sysfs_selection(self):
        lookup = topology.mount_for
        self.assertEqual(lookup("/work/build tree/a", MOUNTS)["fstype"], "ext4")
        self.assertEqual(lookup("/homework", MOUNTS)["fstype"], "btrfs")
        self.assertEqual(lookup("/home", MOUNTS)["fstype"], "xfs")
        self.assertEqual(lookup("/work/code", MOUNTS)["fstype"], "xfs")
        for device in ("rootfs", "other"):
            (self.base / device / "devices" / device).mkdir(parents=True)
            (self.base / device / "allocation").mkdir()
        with patch.object(topology, "mount_for", side_effect=lambda p: lookup(p, MOUNTS)):
            self.assertIsNone(btrfs._find_btrfs_sysfs_dir("/work/code", str(self.base)))
            self.assertEqual(btrfs._find_btrfs_sysfs_dir("/opt/code", str(self.base)), str(self.base / "rootfs"))
            (self.base / "other" / "allocation").rmdir()
            self.assertIsNone(btrfs._find_btrfs_sysfs_dir("/home", str(self.base)))
            (self.base / "rootfs" / "devices/rootfs").rmdir()
            self.assertIsNone(btrfs._find_btrfs_sysfs_dir("/", str(self.base)))

    def test_mount_output_and_realpath(self):
        dest = self.base / "mount point"
        dest.mkdir()
        alias = self.base / "alias"
        alias.symlink_to(dest)
        output = f"/dev/root on / (apfs, local)\n/dev/second on {dest} (exfat, local, noatime)"
        info = topology.mount_for(alias / "future", mount_output=output)
        self.assertEqual(info["fstype"], "exfat")
        self.assertEqual(info["mountpoint"], str(dest))
        self.assertIn("noatime", info["options"])

    def test_live_clone_and_layout(self):
        future = self.base / "store" / "missing"
        self.assertTrue(topology.same_filesystem(future, self.base))
        result = topology.probe_clone(self.base)
        self.assertEqual(set(result), {"supported", "method", "fstype", "mountpoint", "reason"})
        if result["fstype"] == "apfs":
            self.assertTrue(result["supported"], result)
        if not result["supported"]:
            self.assertTrue(result["reason"])
        with patch.object(topology, "same_filesystem", return_value=False):
            layout = topology.audit_layout([self.base], [future])
        self.assertEqual(layout["cross_mounts"][0]["reason"], "EXDEV")
        self.assertEqual(list(self.base.iterdir()), [])

    def test_probe_protected_home_and_failure_cleanup(self):
        with patch.dict(os.environ, HOME=str(self.base)):
            for directory in (self.base, self.base / ".cache"):
                self.assertFalse(topology.probe_clone(directory)["supported"])
            self.assertFalse(list(self.base.iterdir()))
        with patch.object(kernels, "_linux_reflink_clone", side_effect=SafetyRefusal("unsupported")), \
             patch.object(kernels, "_macos_clonefile", side_effect=SafetyRefusal("unsupported")):
            self.assertFalse(topology.probe_clone(self.base)["supported"])
        self.assertFalse(list(self.base.iterdir()))

    def test_pressure_uses_target(self):
        with patch.object(pressure, "detect_engine", return_value=btrfs.PosixEngine()) as engine, \
             patch.object(pressure, "collect_cpu", return_value={}), \
             patch.object(pressure, "_probe_docker", return_value={}):
            result = pressure.collect_pressure(path=str(self.base))
        engine.assert_called_once_with(str(self.base))
        self.assertEqual(result["disk"]["path"], str(self.base))


class SeedTests(Workspace):
    def setUp(self):
        super().setUp()
        self.project = self.base / "project"
        self.src = self.project / "node_modules"
        self.src.mkdir(parents=True)
        self.lock = self.project / "package-lock.json"
        self.lock.write_text("{}")
        (self.src / "lib").write_text("original")
        self.store = self.base / "store"
        self.dst = self.base / "fresh"
        self.copy = not topology.probe_clone(self.base)["supported"]

    def create(self):
        return seeds.ensure_seed(self.project, self.src, self.store, allow_copy=self.copy)

    def test_reject_stale_install_and_hold_protected_seed(self):
        (self.src / ".package-lock.json").write_text("stale")
        with self.assertRaisesRegex(SafetyRefusal, "lockfile-sha256-mismatch"):
            self.create()
        (self.src / ".package-lock.json").write_text("{}")
        entry = Path(self.create()["path"])
        policy = Policy(sacred_paths=(str(entry / "lib"),))
        self.assertEqual(seeds.prune_seeds(0, True, seeds_root=self.store, policy=policy)["count"], 0)
        self.assertTrue(entry.is_dir())

    def test_identity(self):
        def key(**kwargs):
            return seeds.seed_key(self.project, **kwargs)
        first = key()
        self.assertEqual(len(first), 64)
        self.assertEqual(first, key())
        self.assertNotEqual(first, key(runtime_abi="other"))
        self.assertNotEqual(first, key(pkg_manager_config={"linker": "isolated"}))
        self.lock.write_text('{"version": 2}')
        self.assertNotEqual(first, key())
        changed = key()
        (self.project / ".npmrc").write_text("install-links=true")
        self.assertNotEqual(changed, key())

    def test_clone_isolation_and_pruning(self):
        result = self.create()
        seed = self.store / result["key"] / "deps"
        if not self.copy:
            self.assertIn(result["method"], ("clonefile", "reflink"))
        self.assertFalse((seed / "lib").stat().st_mode & 0o222)
        (self.src / "lib").write_text("modified")
        self.assertEqual(self.create()["action"], "reused")
        seeds.clone_from_seed(self.project, self.dst, self.store, allow_copy=self.copy)
        self.assertEqual((self.dst / "lib").read_text(), "original")
        (self.dst / "lib").write_text("private")
        self.assertEqual((seed / "lib").read_text(), "original")
        with self.assertRaises(SafetyRefusal):
            seeds.clone_from_seed(self.project, self.dst, self.store, allow_copy=True)
        self.assertEqual(seeds.seed_status(self.store)["count"], 1)
        self.assertEqual(seeds.prune_seeds(5, seeds_root=self.store)["count"], 0)
        old = time.time() - 10 * 86400
        os.utime(seed.parent, (old, old))
        self.assertEqual(seeds.prune_seeds(5, seeds_root=self.store)["count"], 1)
        self.assertTrue(seed.exists())
        self.assertEqual(seeds.prune_seeds(5, True, seeds_root=self.store)["count"], 1)
        self.assertFalse(seed.exists())
        self.assertEqual((self.dst / "lib").read_text(), "private")

    def test_copy_requires_opt_in_and_unknown_entries_stay(self):
        with patch.object(kernels, "_macos_clonefile", side_effect=SafetyRefusal("no clone")), \
             patch.object(kernels, "_linux_reflink_clone", side_effect=SafetyRefusal("no clone")):
            with self.assertRaises(SafetyRefusal):
                seeds.ensure_seed(self.project, self.src, self.store)
            result = seeds.ensure_seed(self.project, self.src, self.store, allow_copy=True)
            self.assertEqual(result["method"], "copy")
            with self.assertRaises(SafetyRefusal):
                seeds.clone_from_seed(self.project, self.dst, self.store)
            self.assertFalse(self.dst.exists())
        self.lock.write_text("changed")
        with self.assertRaises(SafetyRefusal):
            seeds.clone_from_seed(self.project, self.dst, self.store, allow_copy=True)
        fake = self.store / ("a" * 64)
        (fake / "deps").mkdir(parents=True)
        link = self.store / ("b" * 64)
        link.symlink_to(self.project)
        seeds.prune_seeds(0, True, seeds_root=self.store)
        self.assertTrue(fake.is_dir())
        self.assertTrue(link.is_symlink())
        self.assertTrue(self.src.is_dir())


class TuneTests(Workspace):
    def test_audit_and_dropins(self):
        with patch.object(platform, "system", return_value="Linux"), \
             patch.object(tune, "_sysctl", return_value=1), \
             patch.object(pressure, "collect_memory", return_value=dict(
                 avail_pct=5, psi_mem_avg10=50, swap_total_bytes=10, swap_used_bytes=10)):
            data = tune.audit_tune([str(self.base)])
        checks = {c["name"]: c for c in data["checks"]}
        self.assertIn("RLIMIT_NOFILE", checks)
        for key in (*tune.SYSCTLS, "memory PSI avg10 (%)", "swap free (bytes)", "available RAM (%)"):
            self.assertEqual(checks[key]["status"], "warn")
        result = tune.emit_dropins(self.base)
        self.assertFalse(result["applied"])
        self.assertEqual(len(result["files"]), 4)
        def read(folder):
            return (self.base / "etc" / folder / "90-siso-disk.conf").read_text().splitlines()
        self.assertEqual(read("sysctl.d"), ["fs.inotify.max_user_watches = 524288",
                                            "fs.inotify.max_user_instances = 1024",
                                            "vm.max_map_count = 1048576"])
        self.assertEqual(read("security/limits.d"), ["* soft nofile 65536", "* hard nofile 1048576"])
        for folder in ("systemd/system.conf.d", "systemd/user.conf.d"):
            self.assertEqual(read(folder), ["[Manager]", "DefaultLimitNOFILE=65536:1048576"])
        with self.assertRaises(ValueError):
            tune.emit_dropins(self.base)

    def test_staging_refuses_redirect_to_live_settings(self):
        stage = self.base / "stage"
        stage.mkdir()
        (stage / "etc").symlink_to(self.base)
        with self.assertRaises(ValueError):
            tune.emit_dropins(stage)
        self.assertFalse((self.base / "sysctl.d").exists())

    def test_cold_home_cli(self):
        home = self.base / "empty"
        home.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.startswith(("XDG_", "SISO_DISK_"))}
        env["HOME"] = str(home)
        for command in (["tune", "--check"], ["seed", "status"]):
            raw = subprocess.check_output([sys.executable, "-B", str(CLI), *command, "--json"],
                                          env=env, cwd=self.base)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertFalse((home / ".cache").exists())
            self.assertEqual(list(home.iterdir()), [])

    def test_resolver_propagates_build_policy(self):
        with patch.object(native_fast, "is_native_disabled", return_value=False), \
             patch.object(native_fast, "ensure_native_bin", return_value=None) as binary:
            for name, args in (("capacity", ()), ("live_procs", ()), ("fingerprint", ()),
                               ("walk", (".",)), ("git_scan", (["."],)), ("region_sizes", (["."],))):
                native_fast.resolve_native_fn("native_" + name)(*args)
                binary.assert_called_with(build=False)
            native_fast.resolve_native_fn("native_capacity", build=True)()
            binary.assert_called_with(build=True)
