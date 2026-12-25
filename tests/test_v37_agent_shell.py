"""hooks/agent-shell.sh: an agent's test run asks for a place, and nothing else about any command changes. Real shells."""
from __future__ import annotations

import os
from pathlib import Path
import resource
import shutil
import subprocess
import tempfile
import unittest

HOOK = Path(__file__).resolve().parents[1] / "hooks/agent-shell.sh"
WRAPPED = "source /s.sh 2>/dev/null || true && : && eval '{}' < /dev/null && pwd -P >| /tmp/claude-{}-cwd"
AGENTS = ("CLAUDECODE", "CODEX_THREAD_ID", "ANTIGRAVITY_AGENT")  # What each agent's program sets in its shells.
SHELLS = [name for name in ("bash", "zsh") if shutil.which(name)]


class AgentShellTests(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name)
        (self.home / ".local/bin").mkdir(parents=True)
        gate = self.home / ".local/bin/siso-disk"  # Says who asked, and with which words.
        gate.write_text('#!/bin/sh\n{ echo "$*"; cat; echo; } >> "$HOME/asked"\n')
        gate.chmod(0o755)
        for name in (".zshenv", "env.sh"):
            (self.home / name).write_text(f". {HOOK}\n")

    def run_in(self, shell, command, *args, agent="CLAUDECODE", **env):
        """What the shell printed, its exit code, and what the gate was asked: the process it waits for, and the words."""
        (self.home / "asked").unlink(missing_ok=True)
        clean = {k: v for k, v in os.environ.items() if k not in (*AGENTS, "SISO_DISK_JOB")}
        clean |= {"HOME": str(self.home), "ZDOTDIR": str(self.home), "BASH_ENV": str(self.home / "env.sh"), **env}
        done = subprocess.run([shell, "-c", command, *args], capture_output=True, text=True, input="in\n", timeout=20,
                              env={**clean, **({agent: "1"} if agent else {})})
        asked = self.home / "asked"
        return done, asked.read_text().splitlines() if asked.exists() else []

    def test_a_test_run_asks_once_for_its_own_process(self):
        for shell in SHELLS:
            done, asked = self.run_in(shell, "echo $$; echo $SISO_DISK_JOB\n: node --test a.mjs | tail -3")
            pid, job = done.stdout.split()
            self.assertEqual(job, pid)
            self.assertEqual(asked, [f"wait --pid {pid} --task-class -", ": node --test a.mjs | tail -3"])

    def test_what_counts_as_heavy(self):
        heavy = ("node --test a.mjs", "cd x && python3 -m unittest y", "npm test", "npm run build", "node_modules/.bin/tsgo -p .",
                 "npx tsc", "tsc -p .", "yarn test", "bun test", "make test", "ops/ci/check apps/box", "cargo test",
                 "bin/land", "bin/land --prove", "ops/bin/land", "node bin/siso.ts check", "knip", "npx knip --production")
        light = ("git status", "npm run dev", "rg tsconfig", "cat go.mod", "ls node_modules", "ssh pitt npm test",
                 "limactl shell ci-vm node --test", "cat bin/landing.md", "ls knipping")
        for shell in SHELLS:
            self.assertEqual([c for c in heavy if not self.run_in(shell, f"false && {c}; :")[1]], [])  # Named, never run.
            self.assertTrue(self.run_in(shell, "false &&\\\ntsc -p .; :")[1])  # Nothing in front of it.
            self.assertTrue(self.run_in(shell, WRAPPED.format("tsc", "1a2b").replace("&& eval", "&& false && eval"))[1])
            self.assertEqual([c for c in light if self.run_in(shell, f": {c}")[1]], [])

    def test_the_same_command_has_the_same_name_inside_claude_codes_wrapper(self):
        for shell in SHELLS:
            names = {self.run_in(shell, WRAPPED.format("true npm test", mark))[1][1] for mark in ("1a2b", "3c4d")}
            self.assertEqual(names, {"true npm test' < /dev/null"})

    @staticmethod
    def worked():
        """Processor time of the shells so far: a busy machine doesn't change it."""
        return sum(resource.getrusage(resource.RUSAGE_CHILDREN)[:2])

    def test_a_long_script_loses_no_time(self):
        long = ": one ordinary line of a script\n" * 1500 + ": " + "word " * 12000  # Linux takes 128 KB at most.
        for shell in SHELLS:
            for command in (long, long + "\nfalse && npm test; :"):
                before = self.worked()
                asked = self.run_in(shell, command)[1]
                self.assertLess(self.worked() - before, 5)
                self.assertEqual(bool(asked), command != long)

    def test_every_agents_test_run_asks(self):
        for shell in SHELLS:
            self.assertEqual([a for a in AGENTS if not self.run_in(shell, ": npm test", agent=a)[1]], [])

    def test_a_person_and_a_part_of_a_job_never_ask(self):
        for shell in SHELLS:
            self.assertEqual(self.run_in(shell, ": npm test", agent=None)[1], [])
            self.assertEqual(self.run_in(shell, ": npm test", SISO_DISK_JOB="1")[1], [])

    def test_a_strict_shell_runs_its_command_without_a_gate(self):
        for name in (".zshenv", "env.sh"):
            (self.home / name).write_text(f"set -eu\nset -o pipefail\n. {HOOK}\n")
        for gate in ("#!/bin/sh\nexit 9\n", None):
            path = self.home / ".local/bin/siso-disk"
            path.write_text(gate) if gate else path.unlink()
            for shell in SHELLS:
                self.assertEqual(self.run_in(shell, "echo ran # npm test")[0].stdout, "ran\n", (shell, gate))

    def test_the_command_is_otherwise_the_same_and_runs_without_a_gate(self):
        command = 'read x; echo "$x|$0|$1|$2|${line-unset}|${text-unset}"; echo err >&2; exit 7 # npm test'
        for shell in SHELLS:
            for gate in ("there", "broken", "gone"):
                path = self.home / ".local/bin/siso-disk"
                if gate == "broken":
                    path.write_text("#!/bin/sh\nexit 9\n")
                elif gate == "gone":
                    path.unlink()
                done, _ = self.run_in(shell, command, "name", "a", "b  c")
                self.assertEqual((done.returncode, done.stdout, done.stderr.splitlines()[-1]),
                                 (7, "in|name|a|b  c|unset|unset\n", "err"), gate)
            path.write_text("#!/bin/sh\n")
            path.chmod(0o755)


if __name__ == "__main__":
    unittest.main()
