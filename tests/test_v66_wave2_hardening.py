"""Regression checks for read-only probes, partial clones and the public release boundary."""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

from disk_os import cli, clones, fleet_plane, propose, reapers, release
from disk_os.autopilot import report_big_folders
from disk_os.policy import Policy

ROOT = Path(__file__).resolve().parents[1]
GIB = 1 << 30


class Hardening(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.state = self.home / "state/siso-disk"
        self.env = dict(HOME=str(self.home), XDG_STATE_HOME=str(self.home / "state"),
                        XDG_CONFIG_HOME=str(self.home / "config"), XDG_CACHE_HOME=str(self.home / ".cache"),
                        SISO_DISK_POLICY=str(self.home / "policy.json"), PATH=os.environ["PATH"])
        (self.home / "policy.json").write_text("{}")

    def test_ssh_poll_leaves_timer_heartbeat_and_history_untouched(self):
        pressure = dict(os="linux", engine="ext4", vm={},
                        memory=dict(status="ok", avail_pct=50, swap_on_disk_bytes=0),
                        disk=dict(total_bytes=100 * GIB, free_bytes=40 * GIB, free_structural_bytes=40 * GIB))

        def ssh(cmd, **kwargs):
            self.assertEqual(cmd[0], "ssh")
            args = shlex.split(cmd[-1])[1:]
            self.assertIn("--no-record", args)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(cli.main(args), 0)
            return subprocess.CompletedProcess(cmd, 0, output.getvalue())

        with mock.patch.dict(os.environ, self.env, clear=True), \
                mock.patch.object(fleet_plane, "collect_pressure", return_value=pressure):
            fleet_plane.build_heartbeat(Policy())
            paths = [self.state / name for name in ("heartbeat.json", "history.jsonl")]
            for path in paths:
                os.utime(path, (1, 1))

            def snapshot():
                return [(p.read_bytes(), p.stat().st_mtime_ns) for p in paths]

            before = snapshot()
            for profile in ("linux-workstation", fleet_plane.LOCAL_ONLY):
                with mock.patch.object(fleet_plane.subprocess, "run", side_effect=ssh):
                    answer = fleet_plane._fetch_remote_heartbeat(dict(id="n7", ssh="node", profile=profile))
                self.assertEqual(answer["status"], "ok")
                self.assertEqual(snapshot(), before)

    def test_pipe_browser_and_its_parent_are_held_without_tcp(self):
        browser = "/bin/chromium --headless --user-data-dir=/tmp/browser"
        root = f"101 1 1024 01:00:00 {browser}"
        rows = reapers.parse_browser_ps_rows
        self.assertEqual(len(reapers.detect_orphaned_headless_browsers(
            rows(root), has_cdp_client=lambda pid: False)), 1)
        for extra in (" --remote-debugging-pipe", " --remote-debugging-pipe=ieee",
                      f"\n102 101 1024 01:00:00 {browser} --remote-debugging-pipe"):
            with mock.patch.object(reapers.os, "kill") as kill:
                result = reapers.reap_orphaned_headless_browsers(
                    procs=rows(root + extra), dry_run=False, has_cdp_client=lambda pid: False)
                self.assertEqual(result["detected_count"], 0)
                kill.assert_not_called()

    def test_real_folder_alert_and_held_tmp_reach_read_only_cli(self):
        tmp = self.home / "scratch"
        tmp.mkdir()
        for i in range(3):
            (tmp / f"buildunit-{i}").mkdir()
        policy = self.home / "policy.json"
        policy.write_text(json.dumps({"tmp_roots": [str(tmp)]}))
        path = str(self.home / "shared artifacts")
        db = self.home / "survey.sqlite"
        with contextlib.closing(sqlite3.connect(db)) as conn, conn:
            conn.executescript("""
                CREATE TABLE snapshots(id INTEGER, ts INTEGER);
                CREATE TABLE usage(snapshot_id INTEGER, kind TEXT, path TEXT, bytes INTEGER);
                INSERT INTO snapshots VALUES(1, 1);
            """)
            conn.execute("INSERT INTO usage VALUES(1, 'folder', ?, ?)", (path, 3 * GIB))
        issues = self.state / "issues.jsonl"
        with mock.patch.dict(os.environ, self.env, clear=True):
            for _ in range(2):
                found = report_big_folders(str(db), Policy.load(str(policy)), None, str(issues))
            self.assertEqual(found[0]["reason_code"], "unowned")
            self.assertIn("has no owner", json.loads(issues.read_text())["title"])

        def snapshot():
            return {p: (p.stat().st_mtime_ns, p.stat().st_size) for p in self.home.rglob("*")}

        before = snapshot()
        run = subprocess.run([sys.executable, "-B", ROOT / "bin/siso-disk", "propose-policy", "--json"],
                             env=self.env, capture_output=True, text=True, check=True, timeout=30)
        data = json.loads(run.stdout)["data"]
        self.assertTrue(data["read_only"])
        self.assertEqual(data["patch_preview"]["owners"], {path: "<owner>"})
        self.assertEqual(data["patch_preview"]["tmp_classes"], {"fixture": ["buildunit-"]})
        self.assertEqual(snapshot(), before)
        self.assertFalse((self.home / ".cache").exists())

    def test_ownership_codes_and_legacy_titles_observe_repeat_threshold(self):
        path = "/data/artifacts"
        for issue in (dict(reason_code="unowned", path=path), dict(title=f"unowned {path}")):
            args = dict(policy=Policy(), home=str(self.home))
            self.assertFalse(propose.propose_policy(**args, issues=[issue])["proposals"])
            out = propose.propose_policy(**args, issues=[issue, issue])
            self.assertEqual(out["patch_preview"]["owners"], {path: "<owner>"})

    def test_release_tar_and_digest_use_only_public_files(self):
        root = self.home / "release"
        for name in ("bin/siso-disk", "disk_os/cli.py", "hooks/bin/git"):
            (root / name).parent.mkdir(parents=True)
            (root / name).write_text("public")
        (root / "DEPLOYED.json").write_text(json.dumps({"commit": "a" * 40, "private": "local-only"}))
        expected = release.manifest(root)
        for name in ("house.json", ".env", "bin/.env", "hooks/house.json", "disk_os/state.sqlite",
                     "disk_os/settings.local.json", "bin/unlisted", "hooks/bin/extra", "ops/ISSUES.jsonl"):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text("local-only")
        (root / "release.json").write_text(json.dumps(dict(expected, private="local-only")))
        self.assertEqual(release.manifest(root), expected)
        ssh = self.home / "ssh"
        ssh.write_text('#!/bin/sh\ncase "$2" in cat*) exit 0;; esac\ncat > "$HOME/sent.tgz"\n')
        ssh.chmod(0o755)
        env = dict(self.env, SISO_DISK_SSH=str(ssh), SISO_DISK_RELEASE=str(root))
        subprocess.run([ROOT / "bin/push-release", "node", "mac-client"], env=env, check=True)
        with tarfile.open(self.home / "sent.tgz") as tar:
            self.assertEqual(set(tar.getnames()), {"bin/siso-disk", "disk_os/cli.py", "hooks/bin/git", "release.json"})
            self.assertEqual(json.load(tar.extractfile("release.json")), expected)
            self.assertTrue(tar.getmember("bin/siso-disk").mode & 0o100)
            self.assertTrue(all(m.isfile() and not m.uname and not m.gname for m in tar))
        (root / "bin/born").symlink_to(root / "house.json")
        with self.assertRaises(ValueError):
            release.manifest(root)

    def test_private_check_from_unrelated_cwd_and_explicit_checkout(self):
        script = ROOT / "tests/private-check.sh"
        subprocess.run(["git", "init", "-q"], cwd=self.home, check=True)
        (self.home / "fixture").write_text("/home/" + "fixture-account")
        subprocess.run(["git", "add", "fixture"], cwd=self.home, check=True)
        subprocess.run(["bash", script], cwd=self.home, env=self.env, check=True)
        result = subprocess.run(["bash", script, self.home], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("private-check: home", result.stderr)
        self.assertNotIn("fixture-account", result.stderr)


class Fiemap(unittest.TestCase):
    @staticmethod
    def reply(buf, extents):
        header, extent = clones._FIEMAP_HDR, clones._FIEMAP_EXT
        start, length, flags, _, count, _ = header.unpack_from(buf)
        header.pack_into(buf, 0, start, length, flags, len(extents), count, 0)
        for i, (logical, physical, size, flags) in enumerate(extents):
            extent.pack_into(buf, header.size + i * extent.size, logical, physical, size, 0, 0, flags, 0, 0, 0)

    def test_one_shared_page_is_not_a_gib_of_clones(self):
        starts = []

        def ioctl(fd, op, buf, mutate):
            self.assertEqual(op, clones.FS_IOC_FIEMAP)
            start = clones._FIEMAP_HDR.unpack_from(buf)[0]
            starts.append(start)
            if start == 0:
                self.reply(buf, [(0, 4096, 4096, clones.FIEMAP_EXTENT_SHARED)])
            else:
                self.assertEqual(start, 4096)
                private = (2 + int(os.fstat(fd).st_ino == first_inode)) * GIB
                self.reply(buf, [(4096, private, GIB - 4096, clones.FIEMAP_EXTENT_LAST)])
            return 0

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(clones, "_SYSTEM", "Linux"), \
                mock.patch.object(clones.fcntl, "ioctl", side_effect=ioctl), \
                mock.patch.object(clones, "_alloc", return_value=GIB):
            paths = [Path(tmp) / name for name in ("one", "two")]
            for path in paths:
                with path.open("wb") as f:
                    f.truncate(GIB)
            first_inode = paths[0].stat().st_ino
            one, two = [clones.physical_key(str(path)) for path in paths]
            self.assertNotEqual(one, two)
            self.assertEqual(one.shared_bytes, 4096)
            self.assertFalse(one.is_fully_cloned)
            report = clones.unique_usage([tmp])
            self.assertEqual(starts, [0, 4096] * 4)
            self.assertEqual(report["clone_saved_bytes"], 4096)
            self.assertEqual(report["total_physical_bytes"], 2 * GIB - 4096)
            self.assertEqual(report["cross_shared_bytes"], 4096)

    def test_multiple_extents_per_page_and_incomplete_maps(self):
        first = (0, 4096, 4096, clones.FIEMAP_EXTENT_SHARED)
        last = (4096, 16384, 4096, clones.FIEMAP_EXTENT_SHARED | clones.FIEMAP_EXTENT_LAST)
        with tempfile.TemporaryFile() as f, mock.patch.object(clones, "_SYSTEM", "Linux"):
            f.truncate(8192)
            for page in ([first, last], [first], [], [first, (4096, 0, 0, 1)]):
                with mock.patch.object(clones.fcntl, "ioctl", side_effect=lambda fd, op, buf, m: self.reply(buf, page)):
                    result = clones.physical_key_fd(f.fileno())
                if page == [first, last]:
                    self.assertTrue(result.is_fully_cloned)
                    self.assertEqual(result.shared_bytes, 8192)
                else:
                    self.assertIsNone(result)

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("cc"), "Linux FIEMAP ABI")
    def test_native_fingerprint_splits_shared_prefix_from_worktree_bytes(self):
        # Exercise the real native accounting path with two short ioctl pages per file.
        source = r"""
#define main native_main
#include "siso_disk_native.c"
#undef main
#include <stdarg.h>
static int calls;
int __wrap_ioctl(int fd, unsigned long op, ...) {
    (void)fd;
    if (op != SISO_FS_IOC_FIEMAP) return -1;
    va_list args;
    va_start(args, op);
    struct siso_fiemap_req *r = va_arg(args, struct siso_fiemap_req *);
    va_end(args);
    calls++;
    r->fm_mapped_extents = 1;
    struct siso_fiemap_extent *e = &r->ext[0];
    e->fe_logical = r->fm_start;
    e->fe_physical = r->fm_start ? (uint64_t)calls << 30 : 4096;
    e->fe_length = r->fm_start ? (1ULL << 30) - 4096 : 4096;
    e->fe_flags = r->fm_start ? SISO_FIEMAP_LAST : SISO_FIEMAP_SHARED;
    return 0;
}
int main(void) {
    fp_ctx_t ctx = {0};
    seen128_init(&ctx.seen_inodes);
    seen128_init(&ctx.seen_ranges);
    int dir = open(".", O_RDONLY | O_DIRECTORY);
    for (int i = 1; i <= 2; i++)
        fp_account_file(&ctx, dir, "sample", false, true, 0, i, 1ULL << 30, false, 0);
    close(dir);
    seen128_destroy(&ctx.seen_ranges);
    seen128_destroy(&ctx.seen_inodes);
    return !(calls == 4 && ctx.c_clones == 4096 && ctx.c_worktrees == (2ULL << 30) - 4096);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "sample").touch()
            subprocess.run(["cc", "-std=c11", "-pthread", "-I", ROOT / "native", "-x", "c", "-",
                            "-Wl,--wrap=ioctl", "-o", "check"], cwd=tmp, input=source, text=True, check=True)
            subprocess.run(["./check"], cwd=tmp, check=True, timeout=10)
