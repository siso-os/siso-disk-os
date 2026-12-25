"""bin/push-release: a machine that takes no updates by itself gets this machine's release, or keeps the one it had."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from disk_os.release import manifest

ROOT = Path(__file__).resolve().parents[1]
DOCTOR = '[ "$1" = doctor ] && exit 1\n'


class PushRelease(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="disk-push-")
        self.addCleanup(tmp.cleanup)
        self.top = Path(os.path.realpath(tmp.name))
        self.release, self.there = self.top / "release", self.top / "there"
        (self.there / ".local/bin").mkdir(parents=True)
        self.asked = self.there / "asked"
        self.ssh = self.top / "ssh"  # Runs the words in the other machine's home, without a network.
        self.ssh.write_text(f'#!/bin/sh\nshift\nHOME="{self.there}" exec sh -c "$*"\n')
        self.ssh.chmod(0o755)
        self.make("one")

    def make(self, what: str, broken: str = "") -> None:
        """A release whose program notes how it was called, and installs itself like the real one."""
        shutil.rmtree(self.release, ignore_errors=True)
        for name in ("bin", "disk_os", "hooks", "native", "ops", "tests"):
            (self.release / name).mkdir(parents=True)
        (self.release / "disk_os/cli.py").write_text(what)
        (self.release / "tests/private").write_text("stays here")
        program = self.release / "bin/siso-disk"
        program.write_text(f'''#!/bin/sh
echo "{what} $*" >> "$HOME/asked"
{broken}
if [ "$1" = install-agent ]; then
  here=$(cd "$(dirname "$0")/.." && pwd); mkdir -p "$HOME/.local/share/siso-disk"
  cp -R "$here/." "$HOME/.local/share/siso-disk/"; ln -sf "$HOME/.local/share/siso-disk/bin/siso-disk" "$HOME/.local/bin/siso-disk"
fi
''')
        program.chmod(0o755)

    def push(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([ROOT / "bin/push-release", *(args or ("client", "mac-client-local-only"))], capture_output=True, text=True,
                              timeout=60, check=False, env={**os.environ, "SISO_DISK_RELEASE": str(self.release), "SISO_DISK_SSH": str(self.ssh)})

    def live(self) -> str:
        return (self.there / ".local/share/siso-disk/disk_os/cli.py").read_text()

    def test_it_goes_there_once_and_again_when_the_code_changed(self) -> None:
        said = [self.push().stdout.split()[0], self.push().stdout.split()[0]]
        self.make("two")
        said.append(self.push().stdout.split()[0])
        self.assertEqual((said, self.live()), (["updated", "current", "updated"], "two"))
        self.assertIn("one install-agent --profile mac-client-local-only --json", self.asked.read_text())
        self.assertFalse((self.there / ".local/share/siso-disk/tests").exists())

    def test_one_that_does_not_start_there_is_never_installed(self) -> None:
        self.push()
        self.make("two", broken="exit 9")
        self.assertNotEqual(self.push().returncode, 0)
        self.assertEqual(self.live(), "one")
        self.assertNotIn("two install-agent", self.asked.read_text())

    def test_when_it_does_not_work_afterwards_the_one_before_comes_back(self) -> None:
        self.push()
        self.make("two", broken=DOCTOR)
        done = self.push()
        self.assertEqual((done.returncode, self.live()), (1, "one"))
        self.assertIn("the release before it is back", done.stderr)

    def test_a_deployed_copy_without_git_knows_its_commit(self) -> None:
        # The first push to a client's Mac came back: the installer wants a commit, and found neither git nor a note.
        with self.assertRaises(ValueError):
            manifest(self.release)
        (self.release / "DEPLOYED.json").write_text(json.dumps({"commit": "a" * 40}))
        self.assertEqual(manifest(self.release)["source_commit"], "a" * 40)

    def test_a_host_that_is_more_than_a_name_is_refused(self) -> None:
        for args in (("-oProxyCommand=x", "mac-client"), ("a b", "mac-client"), ("client", "x;y"), ("client",)):
            self.assertEqual(self.push(*args).returncode, 2, args)
        self.assertFalse(self.asked.exists())


if __name__ == "__main__":
    unittest.main()
