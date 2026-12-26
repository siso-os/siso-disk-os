"""Public installation and upgrade contract, exercised through the real CLI."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from disk_os import fleet, update

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "bin/siso-disk"


class DistributionTests(unittest.TestCase):
    def test_open_in_t3_and_copy_are_identical(self):
        page = json.loads((ROOT / "site/page.json").read_bytes())
        prompt = page["install"]["prompt"]
        action = page["install"]["action"]
        self.assertEqual(action["label"], "Open in T3 Code")
        self.assertEqual(page["action"]["href"], action["href"])
        url = urlsplit(action["href"])
        self.assertEqual((url.scheme, url.netloc, url.path), ("https", "app.t3.codes", "/new"))
        self.assertEqual(parse_qs(url.query), {"prompt": [prompt]})
        readme = (ROOT / "README.md").read_bytes()
        self.assertIn(f"[Open in T3 Code]({action['href']})".encode(), readme)
        self.assertEqual(readme.split(b"```text\n", 1)[1].split(b"\n```", 1)[0], prompt.encode())
        self.assertIn("Never enable automatic deletion without my consent.", prompt)

    def test_release_contract(self):
        self.assertEqual(update.read_version(ROOT), "5.1.0")
        with self.assertRaises(ValueError):
            update.version("5.1")
        notes, = update.changes(ROOT, "5.0.0", "5.1.0")
        self.assertEqual(update.changes(ROOT, "5.1.0", "5.1.0"), [])
        for section in ("Upgrades", "Fresh installs only"):
            self.assertIn("### " + section, notes)
        items = notes.split("\n#### ")[1:]
        self.assertTrue(items)
        for item in items:
            self.assertEqual(re.findall(r"^- (.*?): ", item, re.M),
                             ["Why", "Do", "Only when", "Restarts", "Check"])


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self.env = {"HOME": str(self.home), "PATH": os.environ["PATH"],
                    "XDG_STATE_HOME": str(self.home / "state")}

    def cli(self, *args, details=None):
        proc = subprocess.run([str(CLI), "update", "--json", *args], env=self.env,
                              text=True, capture_output=True, input=json.dumps(details))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        return json.loads(proc.stdout)["data"]

    def test_three_way(self):
        file = self.base / "file"
        self.assertEqual(update.classify_file(file, b"", b"new"), "user-removed-keep")
        self.assertEqual(update.classify_file(file, None, b"new"), "new-file")
        file.write_bytes(b"local")
        self.assertEqual(update.classify_file(file, b"old", b"new"), "user-modified-keep")
        self.assertEqual(update.classify_file(file, b"old", b"local"), "already-current")
        self.assertEqual(update.classify_file(file, b"local", b"new"), "unmodified-upgrade")
        self.assertEqual(update.classify_file(file, None, b"new"), "conflict")
        self.assertEqual(update.classify_file(file, b"old", None), "conflict")
        link = self.base / "link"
        link.symlink_to(file)
        self.assertEqual(update.classify_file(link, b"local", b"new"), "conflict")

    def test_cold_home_is_empty_after_status_and_plan(self):
        status = self.cli("--status")
        self.assertEqual(status["new_version"], "5.1.0")
        if (ROOT / ".git").exists():
            self.assertEqual(status["commit"], subprocess.check_output(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip())
        self.assertIsNone(status["interrupted"])
        self.assertFalse((self.home / ".cache").exists())
        self.assertEqual(list(self.home.iterdir()), [])
        self.assertEqual(self.cli("--plan")["files"]["VERSION"], "already-current")
        self.assertEqual(list(self.home.iterdir()), [])

    def test_plan_and_changelog_interval(self):
        old, new, live = (self.base / d for d in ("old", "new", "live"))
        for directory in old, new, live:
            directory.mkdir()
        (old / "VERSION").write_text("1.2.0")
        (new / "VERSION").write_text("1.10.0")
        (new / "CHANGELOG.md").write_text("## v2.0.0\n## v1.10.0\n## v1.3.0\n## v1.2.0\n")
        (old / "tool").write_bytes(b"old")
        (new / "tool").write_bytes(b"new")
        (new / "sub").mkdir()
        (new / "sub/file").write_bytes(b"new")
        (live / "sub").symlink_to(new / "sub")
        args = ("--plan", "--new-dir", new, "--installed-dir", live)
        result = self.cli(*args, "--old-dir", old)
        self.assertEqual(result["changes"], ["## v1.3.0", "## v1.10.0"])
        self.assertEqual(result["files"]["tool"], "user-removed-keep")
        self.assertEqual(result["files"]["sub/file"], "conflict")
        self.assertEqual(self.cli(*args)["files"]["tool"], "conflict")
        self.assertEqual(list(self.home.iterdir()), [])

    def test_receipts_survive_interruption_and_torn_tail(self):
        history = self.home / "state/siso-disk/history.jsonl"
        args = ("--from-version", "5.0.0", "--to-version", "5.1.0", "--record-event")
        before = {"doctor_before": {"status": "watch"}}
        start = self.cli(*args, "started", "--receipt", "-", details=before)["recorded"]
        self.assertEqual(self.cli("--status")["interrupted"], start)
        with history.open("ab") as stream:
            stream.write(b'{"partial"')
        original = history.read_bytes()
        with self.assertRaises(ValueError):
            update.record_event(history, "completed", "5.0.0", "5.2.0")
        self.assertEqual(history.read_bytes(), original)
        result = {"applied": ["tool"], "skipped": [], "kept": ["policy"], "doctor_after": {"status": "healthy"}}
        end = self.cli(*args, "completed", "--receipt", "-", details=result)["recorded"]
        self.assertEqual(end["id"], start["id"])
        self.assertEqual(end["old_version"], "5.0.0")
        self.assertEqual(end["new_version"], "5.1.0")
        self.assertEqual({k: end[k] for k in before | result}, before | result)
        self.assertTrue(history.read_bytes().startswith(original + b"\n"))
        self.assertIsNone(self.cli("--status")["interrupted"])
        self.cli(*args, "started")
        self.cli(*args, "stopped")
        self.cli(*args, "declined")
        self.assertIsNone(self.cli("--status")["interrupted"])
        self.assertEqual(history.stat().st_mode & 0o777, 0o600)

    def test_empty_lists_are_deliberate(self):
        current = {"cache_paths": [], "tmp_roots": [], "cache_roots": [], "worktree_roots": [],
                   "dedupe_groups": [], "tmp_classes": {"logs": []}}
        defaults = {key: ["default"] for key in current}
        defaults.update(tmp_classes={"logs": ["*.log"]}, dedupe_groups=[{"name": "deps"}],
                        scan_roots=["project"])
        merged, added = fleet.merge_policy(current, defaults)
        self.assertEqual(merged, {**current, "scan_roots": ["project"]})
        self.assertEqual(added, ["scan_roots+=project"])

    def test_sandbox_install_ignores_host_config_home(self):
        profile = "mac-client" if platform.system() == "Darwin" else "linux-workstation"
        config = self.base / "config"
        with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(config)}):
            info = fleet.install_agent(profile, home_dir=str(self.home), enable_schedulers=False)
        expected = self.home / ".config/siso-disk/policy.json"
        self.assertEqual(Path(info["policy_path"]), expected)
        self.assertTrue(expected.is_file())
        self.assertFalse(config.exists())

    def test_installer_uses_config_home_by_default(self):
        profile = "mac-client" if platform.system() == "Darwin" else "linux-workstation"
        config = self.base / "config"
        with patch.dict(os.environ, {"HOME": str(self.home), "XDG_CONFIG_HOME": str(config)}):
            info = fleet.install_agent(profile, home_dir=None, enable_schedulers=False)
        expected = config / "siso-disk/policy.json"
        self.assertEqual(Path(info["policy_path"]), expected)
        self.assertTrue(expected.is_file())
        self.assertFalse((self.home / ".config/siso-disk/policy.json").exists())

    @unittest.skipUnless(shutil.which("gitleaks"), "publish requires gitleaks")
    def test_publish_verifies_committed_tree_without_pushing(self):
        repo, out = self.base / "repo", self.base / "out"
        for name in ("bin/publish", "disk_os/update.py", "disk_os/__init__.py",
                     "disk_os/release.py", "CHANGELOG.md", "VERSION"):
            (repo / name).parent.mkdir(exist_ok=True, parents=True)
            shutil.copy2(ROOT / name, repo / name)
        def run(*args, success=True):
            result = subprocess.run(args, cwd=repo, env=self.env, capture_output=True, text=True)
            self.assertEqual(result.returncode == 0, success, result.stderr)
            return result.stdout.strip()
        run("git", "init", "-q")
        run("git", "add", ".")
        run("git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "test")
        publish = ("bin/publish", "--out-dir", str(out))
        run(*publish, "--dry-run")
        self.assertFalse(out.exists())
        run(*publish)
        archive, = out.glob("*.tar.gz")
        self.assertIn(run("git", "rev-parse", "HEAD"), archive.name)
        self.assertEqual((out / "SHA256SUMS").read_text(),
                         f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
        (repo / "VERSION").write_text("bad")
        run(*publish, success=False)
