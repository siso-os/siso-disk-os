"""Exercise disposable spaces against real child processes, Git and SQLite."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

from disk_os import spaces

CLI = Path(__file__).resolve().parents[1] / "bin" / "siso-disk"
PY = sys.executable


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args])


class Spaces(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "sessions"
        self.state = self.base / "state" / "state.sqlite"
        self.db = self.state.with_name("spaces.db")
        self.opts = dict(spaces_root=self.root, state_db=self.state)
        self.cli = [PY, str(CLI), "--state-db", str(self.state), "space"]
        env = patch.dict(os.environ, {"HOME": str(self.base), "GIT_CONFIG_NOSYSTEM": "1",
                                     "XDG_STATE_HOME": str(self.base / "xdg")})
        env.start()
        self.addCleanup(env.stop)
        for key in ("SISO_DISK_POLICY", "XDG_CACHE_HOME", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
            os.environ.pop(key, None)

    def update(self, **fields):
        with contextlib.closing(sqlite3.connect(self.db)) as con, con:
            self.assertEqual(con.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            con.execute("UPDATE spaces SET " + ",".join(f"{name}=?" for name in fields), tuple(fields.values()))

    def seed(self):
        repo = self.base / "seed"
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        git(repo, "config", "user.name", "Test")
        git(repo, "config", "user.email", "test@example.invalid")
        (repo / "file").write_text("initial\n")
        (repo / ".gitignore").write_text("ignored\n.env\n")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "base")
        return repo

    def command(self, *args):
        output = subprocess.check_output([*self.cli, *args, "--spaces-root", str(self.root), "--json"])
        return json.loads(output)["data"]["spaces"]

    def test_environment_and_exit(self):
        report = self.base / "report"
        script = """
import json, os, sys
with open(sys.argv[1], "w") as out:
    json.dump([os.getcwd(), {k: os.environ[k] for k in sys.argv[3:]}], out)
sys.exit(int(sys.argv[2]))
"""
        for code in (0, 17):
            paths = dict(SISO_DISK_SPACE_DIR="", TMPDIR="tmp", TMP="tmp", TEMP="tmp", XDG_CACHE_HOME="cache",
                         CARGO_TARGET_DIR="build/cargo", NODE_COMPILE_CACHE="cache/node-compile")
            result = spaces.run_space([PY, "-c", script, report, str(code), *paths, "SISO_DISK_SPACE_ID"], **self.opts)
            self.assertEqual(result["exit_code"], code)
            self.assertEqual(result["state"], "quarantined")
            cwd, env = json.loads(report.read_text())
            self.assertEqual(cwd, result["work_dir"])
            self.assertEqual(env.pop("SISO_DISK_SPACE_ID"), result["space_id"])
            space = Path(result["space_dir"])
            self.assertEqual(env, {k: str(space / v) for k, v in paths.items()})
            self.assertFalse(space.exists())
            self.assertEqual(set(os.listdir(result["quarantine_dir"])), {"tmp", "work", "cache", "build"})
            self.assertGreater(result["quarantine_expires_at"], time.time() + 86300)

    def test_separate_binary_rescue_and_replay(self):
        seed = self.seed()
        script = """
from pathlib import Path
import subprocess
Path('file').write_bytes(b'staged\\x00')
subprocess.run(['git', 'add', 'file'], check=True)
Path('file').write_bytes(b'work\\x00')
Path('new\\nfile').write_bytes(b'untracked\\x00')
Path('ignored').write_bytes(b'ignore')
"""
        result = spaces.run_space([PY, "-c", script], seed_from=seed, immediate=True, **self.opts)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["state"], "quarantined")
        directory = Path(result["rescue_dir"])
        self.assertEqual(directory, self.root / "_rescued" / result["space_id"])
        manifest = json.loads((directory / "rescue.json").read_text())
        self.assertEqual(manifest["head"], git(seed, "rev-parse", "HEAD").decode().strip())
        self.assertEqual(manifest["branch"], "main")
        self.assertEqual(set(manifest["sha256"]), {"staged.patch", "unstaged.patch", "untracked.tar.gz"})
        for name, digest in manifest["sha256"].items():
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(git(seed, "status", "--porcelain"), b"")
        git(seed, "apply", "--index", directory / "staged.patch")
        git(seed, "apply", directory / "unstaged.patch")
        self.assertEqual(git(seed, "show", ":file"), b"staged\0")
        self.assertEqual((seed / "file").read_bytes(), b"work\0")
        with tarfile.open(directory / "untracked.tar.gz") as archive:
            self.assertEqual(archive.getnames(), ["new\nfile"])
            self.assertEqual(archive.extractfile("new\nfile").read(), b"untracked\0")
        self.update(quarantine_expires_at=0)
        (directory / "staged.patch").write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "checksum"):
            spaces.reconcile_spaces(apply=True, **self.opts)
        self.assertTrue(Path(result["quarantine_dir"]).is_dir())

    def test_undo_collision_and_atomic_move(self):
        result = spaces.run_space([PY, "-c", "open('keep','w').close()"], **self.opts)
        dest = Path(result["space_dir"])
        src = Path(result["quarantine_dir"])
        identity = src.stat().st_ino
        dest.mkdir()
        with self.assertRaises(FileExistsError):
            spaces.undo_space(result["space_id"], **self.opts)
        dest.rmdir()
        restored, = self.command("undo", result["space_id"])
        self.assertEqual(restored["state"], "restored")
        self.assertEqual(dest.stat().st_ino, identity)
        self.assertTrue((dest / "work" / "keep").exists())
        self.assertFalse(src.exists())
        self.assertEqual(spaces.reconcile_spaces(apply=True, **self.opts), [])

    def test_crash_dry_run_recovery_and_expiry(self):
        row = spaces.create_space(seed_from=self.seed(), **self.opts)
        work = Path(row["work_dir"])
        (work / "file").write_text("saved")
        self.assertEqual(self.command("reconcile"), [])
        self.update(owner_pid=99999999)
        dry, = self.command("reconcile")
        self.assertEqual(dry["action"], "quarantine")
        self.assertTrue(work.exists())
        self.assertFalse((self.root / "_rescued").exists())
        saved, = self.command("reconcile", "--apply")
        self.assertEqual(saved["state"], "quarantined")
        self.assertFalse(work.exists())
        rescue = Path(saved["rescue_dir"]) / "unstaged.patch"
        self.assertIn(b"+saved", rescue.read_bytes())
        self.update(quarantine_expires_at=0)
        self.assertEqual(self.command("reconcile")[0]["action"], "purge")
        self.assertTrue(Path(saved["quarantine_dir"]).is_dir())
        self.assertEqual(self.command("reconcile", "--apply")[0]["state"], "destroyed")
        self.assertFalse(Path(saved["quarantine_dir"]).exists())
        self.assertTrue(rescue.exists())

    def test_index_only_and_cold_home(self):
        self.assertEqual(json.loads(subprocess.check_output([PY, CLI, "space", "list", "--json"]))["data"]["spaces"], [])
        self.assertEqual(list(self.base.iterdir()), [])
        row = spaces.create_space(label="demo", **self.opts)
        self.assertEqual(self.command("list")[0]["label"], "demo")
        self.assertFalse(self.db.is_relative_to(self.root))
        with patch("os.scandir", side_effect=AssertionError("unexpected crawl")):
            self.assertEqual(spaces.list_spaces(**self.opts), [row])
        self.update(owner_start_ts="different")
        self.assertEqual(len(self.command("reconcile", "--apply")), 1)
        self.assertEqual(self.command("list"), [])
        self.assertEqual(self.command("list", "--all")[0]["space_id"], row["space_id"])
        self.assertFalse((self.base / ".cache").exists())

    def test_immediate_clean_and_cli_return_code(self):
        result = subprocess.run([*self.cli, "run", "--spaces-root", self.root, "--immediate", "--json",
                                 "--", PY, "-c", "print('child'); raise SystemExit(6)"], capture_output=True)
        self.assertEqual(result.returncode, 6, result.stderr)
        row, = json.loads(result.stdout)["data"]["spaces"]
        self.assertEqual(row["state"], "destroyed")
        self.assertFalse(Path(row["quarantine_dir"]).exists())
        self.assertIn(b"child", result.stderr)

    def test_signal_and_background_child(self):
        ready = self.base / "ready"
        escaped = self.base / "escaped"
        script = """
import signal, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
Path(sys.argv[1]).touch()
time.sleep(1.5)
Path(sys.argv[2]).touch()
"""
        with subprocess.Popen([*self.cli, "run", "--spaces-root", self.root, "--", PY, "-c", script, ready, escaped],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            deadline = time.monotonic() + 5
            while not ready.exists() and proc.poll() is None and time.monotonic() < deadline:
                time.sleep(.02)
            proc.terminate()
            out, err = proc.communicate(timeout=5)
            self.assertTrue(ready.exists(), (out, err))
            self.assertEqual(proc.returncode, 128 + signal.SIGTERM, (out, err))
        self.assertFalse(escaped.exists())
        self.assertEqual(self.command("list", "--all")[0]["state"], "quarantined")

    def test_failed_spawn_still_quarantines(self):
        with self.assertRaises(FileNotFoundError):
            spaces.run_space([self.base / "missing"], **self.opts)
        self.assertEqual(self.command("list", "--all")[0]["state"], "quarantined")

    def test_refuses_replaced_space_and_unsafe_seed(self):
        row = spaces.create_space(**self.opts)
        path = Path(row["space_dir"])
        path.rename(self.base / "original")
        path.symlink_to(self.base / "original", target_is_directory=True)
        self.update(owner_pid=-1)
        with self.assertRaises(ValueError):
            spaces.reconcile_spaces(apply=True, **self.opts)
        self.assertTrue(path.is_symlink())
        seed = self.base / "linked"
        seed.mkdir()
        (seed / ".git").write_text("gitdir: ../index")
        with self.assertRaisesRegex(ValueError, "independent"):
            spaces.create_space(seed_from=seed, **self.opts)
        with self.assertRaisesRegex(ValueError, "outside"):
            spaces.create_space(self.root, state_db=self.root / "state")

    def test_rescue_failure_leaves_work_in_place(self):
        row = spaces.create_space(seed_from=self.seed(), **self.opts)
        work = Path(row["work_dir"])
        (work / "draft").write_text("important")
        self.update(owner_pid=-1)
        with patch.object(spaces, "_verify", side_effect=OSError("cannot verify")), self.assertRaises(OSError):
            spaces.reconcile_spaces(apply=True, **self.opts)
        self.assertEqual((work / "draft").read_text(), "important")
        self.assertEqual(self.command("list")[0]["state"], "active")

    def test_expiry_refuses_newer_untracked_contents(self):
        row = spaces.run_space([PY, "-c", "from pathlib import Path; Path('note').write_text('first')"],
                               seed_from=self.seed(), **self.opts)
        note = Path(row["quarantine_dir"]) / "work" / "note"
        note.write_text("later")
        self.update(quarantine_expires_at=0)
        with self.assertRaisesRegex(ValueError, "untracked contents"):
            spaces.reconcile_spaces(apply=True, **self.opts)
        self.assertEqual(note.read_text(), "later")

    def test_new_commit_bundle_survives_expiry(self):
        repo = self.seed()
        row = spaces.run_space(["git", "commit", "-qm", "local", "--allow-empty"],
                               seed_from=repo, immediate=True, **self.opts)
        bundle = Path(row["rescue_dir"]) / "commits.bundle"
        self.update(quarantine_expires_at=0)
        spaces.reconcile_spaces(apply=True, **self.opts)
        git(repo, "fetch", "-q", bundle, "HEAD")
        self.assertEqual(git(repo, "log", "-1", "--format=%s", "FETCH_HEAD"), b"local\n")

    def test_recover_interrupted_move_in_both_directions(self):
        row = spaces.create_space(**self.opts)
        dest = self.root / "_quarantine" / row["space_id"]
        dest.parent.mkdir()
        path = Path(row["space_dir"])
        self.update(owner_pid=-1, intent="quarantine", quarantine_dir=str(dest),
                    quarantine_expires_at=time.time() + 60)
        path.replace(dest)
        recovered, = spaces.reconcile_spaces(apply=True, **self.opts)
        self.assertEqual(recovered["state"], "quarantined")
        self.update(intent="undo")
        dest.replace(path)
        restored, = spaces.reconcile_spaces(apply=True, **self.opts)
        self.assertEqual(restored["state"], "restored")
        self.assertTrue(path.is_dir())

    def test_external_checkout_rescue_and_ignored_secret_hold(self):
        repo = self.seed()
        (repo / "draft").write_text("keep")
        row = spaces.run_space([PY, "-c", "pass"], repo=repo, **self.opts)
        self.assertEqual((repo / "draft").read_text(), "keep")
        self.assertTrue((Path(row["rescue_dir"]) / "untracked.tar.gz").exists())
        (repo / "draft").unlink()
        (repo / ".env").write_text("local")
        with self.assertRaisesRegex(ValueError, "sensitive ignored"):
            spaces.run_space([PY, "-c", "pass"], seed_from=repo, immediate=True, **self.opts)
        self.assertEqual((repo / ".env").read_text(), "local")

    def test_background_writer_cannot_outlive_command(self):
        report = self.base / "pid"
        code = """
import subprocess, sys
from pathlib import Path
p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'])
Path(sys.argv[1]).write_text(str(p.pid))
"""
        spaces.run_space([PY, "-c", code, report], **self.opts)
        pid = int(report.read_text())
        end = time.monotonic() + 2
        while time.monotonic() < end:
            status = subprocess.run(["ps", "-p", str(pid), "-o", "state="], capture_output=True).stdout.strip()
            if not status or status.startswith(b"Z"):
                return
            time.sleep(.02)
        self.fail("a background writer survived teardown")

    def test_scope_probe_failure_never_replays_the_command(self):
        marker = self.base / "runs"
        with patch("disk_os.spaces.shutil.which", return_value=None):
            row = spaces.run_space([PY, "-c", "import sys; open(sys.argv[1], 'a').write('x')", marker],
                                   slice=True, mem_max="64M", **self.opts)
        self.assertIsNone(row["slice_name"])
        self.assertEqual(marker.read_text(), "x")
