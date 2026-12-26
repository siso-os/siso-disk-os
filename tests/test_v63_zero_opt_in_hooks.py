"""Run unmodified hooks and CLI against disposable agent homes and local tool doubles."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import tomllib
import unittest

from disk_os import zones
from disk_os.policy import Policy

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "hooks/agent-shell.sh"
BIN = HOOK.parent / "bin"
CLI = ROOT / "bin/siso-disk"
KEYS = "TMPDIR XDG_CACHE_HOME PNPM_STORE_DIR UV_CACHE_DIR CARGO_TARGET_DIR NODE_COMPILE_CACHE".split()


class AgentTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / "home with spaces"
        self.home.mkdir()
        self.env = {"HOME": str(self.home), "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin"}
        self.claude = self.home / ".claude/settings.json"
        self.codex = self.home / ".codex/config.toml"

    def call(self, *args, stdin=subprocess.DEVNULL, check=True, **env):
        return subprocess.run(args, text=True, cwd=self.home, env=self.env | env, check=check,
                              capture_output=True, stdin=stdin, timeout=10)

    def inject(self, *flags):
        return json.loads(self.call(CLI, "inject", *flags, "--home", self.home, "--json").stdout)["data"]

    def bash(self, command, **env):
        return self.call("/bin/bash", "-eu", "-c", command, BASH_ENV=str(HOOK), **env).stdout.strip()

    def test_zone_scopes_quotes_and_protected_roots(self):
        proj_a, proj_b = self.home / "proj_a", self.home / "proj_b"
        proj_a.mkdir()
        proj_b.mkdir()
        def plan(session="s", tenant="one", project=proj_a, tool="stable", **kw):
            return zones.layout(session, project, tenant=tenant, root=self.home / "agent's storage",
                                toolchain=tool, **kw)
        env = plan()
        self.assertEqual(json.loads(zones.manifest(env)), env)
        self.assertEqual(set(env), set(KEYS))
        self.assertEqual(self.call("/bin/bash", "-c", zones.shell_exports(env) + 'echo "$TMPDIR"').stdout.strip(),
                         env["TMPDIR"])
        for other, changed in [(plan("t"), KEYS[:1]), (plan(tenant="two"), KEYS),
                               (plan(project=proj_b), KEYS[4:]), (plan(tool="next"), KEYS[4:])]:
            self.assertEqual([key for key in KEYS if env[key] != other[key]], changed)
        with self.assertRaises(ValueError):
            plan(policy=Policy(sacred_paths=(str(self.home),)))
        with self.assertRaises(ValueError):
            plan("..")
        (self.home / "agent's storage").symlink_to(ROOT)
        with self.assertRaises(ValueError):
            plan()

    def test_agent_only_and_builtin_reuse(self):
        cmd = 'printf "%s\\n" ' + " ".join(f'"${key}"' for key in KEYS) + '; command -v git'
        self.assertNotIn(str(BIN), self.bash('echo "$PATH"'))
        # Without explicit SISO_DISK_ZONES=1 opt-in, legacy BASH_ENV hooks must never create zones/.
        self.assertEqual(self.bash('echo "${TMPDIR-unset}"', CLAUDECODE="1", CODEX_THREAD_ID="legacy"), "unset")
        self.assertFalse((self.home / ".local/state/siso-disk/zones").exists())
        env = dict(CODEX_THREAD_ID="ab.c_1-2", SISO_DISK_ZONES="1")
        paths = self.bash(cmd, **env).splitlines()
        self.assertEqual(paths[-1], str(BIN / "git"))
        self.assertTrue(all(Path(p).is_dir() and Path(p).is_relative_to(self.home) for p in paths[:-1]))
        self.assertIn("ab.c_1-2", paths[0])
        # XDG_CACHE_HOME is shared per tenant (never duplicated per session).
        self.assertNotIn("ab.c_1-2", paths[1])
        # A second invocation can find no external program except the wrappers.
        self.assertEqual(self.bash(cmd, PATH=str(BIN), **env).splitlines(), paths)
        self.assertEqual(self.bash('echo "$TMPDIR"', SISO_DISK_KEEP_ENV="1", TMPDIR="mine", **env), "mine")
        for key in ("CLAUDECODE", "SISO_DISK_AGENT", "CODEX_CI", "T3_THREAD_ID", "GEMINI_CLI", "ANTIGRAVITY_AGENT"):
            self.assertEqual(self.bash("command -v git", SISO_DISK_ZONES="1", **{key: "1"}), str(BIN / "git"))
        # Unidentified subshells must reuse a single shared session dir instead of minting shell-$PPID sprawl.
        t1 = self.bash('echo "$TMPDIR"', CLAUDECODE="1", SISO_DISK_ZONES="1")
        t2 = self.bash('echo "$TMPDIR"', CLAUDECODE="1", SISO_DISK_ZONES="1")
        self.assertEqual(t1, t2)
        self.assertIn("/sessions/shared/tmp", t1)
        self.assertNotIn("shell-", t1)

    def test_nested_sessions_and_chain(self):
        old = self.home / "original"
        old.write_text('export PREV="${PREV:-}x"\n. "$BASH_ENV"\n')
        for outer, inner, key in [("claude", "codex", "CODEX_THREAD_ID"), ("codex", "claude", "CLAUDE_CODE_SESSION_ID")]:
            cmd = f"""echo "$TMPDIR"
SISO_DISK_AGENT={inner} {key}=inner /bin/bash -eu -c 'echo "$TMPDIR"; echo "$PREV"'"""
            lines = self.bash(cmd, SISO_DISK_AGENT=outer, SISO_DISK_ZONES="1", CODEX_THREAD_ID="outer",
                              CLAUDE_CODE_SESSION_ID="outer", SISO_DISK_CHAIN_BASH_ENV=str(old)).splitlines()
            self.assertIn("/outer/", lines[0])
            self.assertIn("/inner/", lines[1])
            self.assertEqual(lines[2], "xx")

    def test_reject_symlinks_and_traversal(self):
        cmd = 'echo "${TMPDIR-unset}"'
        for key in ("..", ".", "a/b", "a b"):
            self.assertEqual(self.bash(cmd, CODEX_THREAD_ID=key, SISO_DISK_ZONES="1"), "unset")
        outside = self.home / "outside"
        outside.mkdir()
        (self.home / ".local").symlink_to(outside)
        self.assertEqual(self.bash(cmd, CODEX_THREAD_ID="s", SISO_DISK_ZONES="1"), "unset")
        self.assertFalse(list(outside.iterdir()))
        (self.home / ".local").unlink()
        tmp = Path(self.bash(cmd, CODEX_THREAD_ID="s", SISO_DISK_ZONES="1"))
        tmp.rmdir()
        tmp.symlink_to(outside)
        self.assertEqual(self.bash(cmd, CODEX_THREAD_ID="s", SISO_DISK_ZONES="1"), "unset")

    def test_check_never_writes_and_apply_remove_round_trip(self):
        self.assertEqual(self.inject()["mode"], "check")
        self.assertEqual(self.inject("--check")["changed"], 0)
        self.assertEqual(list(self.home.iterdir()), [])
        originals = {
            self.claude: '{"env":{"BASH_ENV":"/prior","A":"b"},"hooks":{"SessionStart":[{"hooks":[]}]}}',
            self.codex: '# keep\n[features]\nshell_snapshot = true\nother = true\n'
                        '[shell_environment_policy.set]\nBASH_ENV = "/previous"\nOTHER = "ok"\n',
            self.home / ".bashrc": "export TEST=kept",
        }
        for path, content in originals.items():
            path.parent.mkdir(exist_ok=True)
            path.write_text(content)
        self.assertEqual(self.inject("--apply")["changed"], 4)
        snapshots = {p: p.stat().st_mtime_ns for p in self.home.rglob("*")}
        self.assertEqual(self.inject("--apply")["changed"], 0)
        self.assertEqual(self.inject("--check")["changed"], 0)
        self.assertEqual(snapshots, {p: p.stat().st_mtime_ns for p in self.home.rglob("*")})
        claude = json.loads(self.claude.read_text())
        codex = tomllib.loads(self.codex.read_text())
        self.assertEqual(claude["env"]["SISO_DISK_CHAIN_BASH_ENV"], "/prior")
        self.assertEqual(len(claude["hooks"]["SessionStart"]), 2)
        self.assertEqual(codex["features"], {"shell_snapshot": False, "other": True})
        env = codex["shell_environment_policy"]["set"]
        self.assertEqual(env["BASH_ENV"], str(HOOK))
        self.assertEqual(env["SISO_DISK_CHAIN_BASH_ENV"], "/previous")
        self.assertIn("# keep", self.codex.read_text())
        self.assertEqual(len(list(self.home.rglob("*.bak"))), 3)
        self.assertEqual(self.inject("--remove")["changed"], 4)
        for path, content in originals.items():
            self.assertEqual(path.read_text(), content)
        self.assertFalse((self.home / ".zshrc").exists())
        self.assertEqual(self.inject("--remove")["changed"], 0)

    def test_socket_heredoc_and_real_interactive_profile(self):
        self.inject("--apply")
        settings = json.loads(self.claude.read_text())
        session = self.home / "session-env/inner/sessionstart-hook-0.sh"
        session.parent.mkdir(parents=True)
        command = settings["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        self.call("/bin/sh", "-c", command, CLAUDE_ENV_FILE=str(session))
        sock, peer = socket.socketpair()
        with sock, peer:
            result = self.call("/bin/bash", "-eu", "-c", '''. "$CLAUDE_ENV_FILE"
read -r word <<EOF
heredoc
EOF
echo "$word $TMPDIR"''', stdin=sock, CLAUDE_ENV_FILE=str(session),
                               CLAUDE_CODE_SESSION_ID="inner", SISO_DISK_AGENT="claude", SISO_DISK_ZONES="1")
        self.assertIn("heredoc ", result.stdout)
        self.assertIn("/inner/", result.stdout)
        for env in ({}, {"GEMINI_CLI": "1"}):
            result = self.call("/bin/bash", "--rcfile", self.home / ".bashrc", "-ic", "command -v git", **env)
            self.assertEqual(str(BIN) in result.stdout, bool(env))

    def test_no_overwrite_after_user_edits_or_bad_config(self):
        self.codex.parent.mkdir()
        self.codex.write_text("[broken")
        self.assertNotEqual(self.call(CLI, "inject", "--apply", check=False).returncode, 0)
        self.assertFalse(self.claude.exists())
        self.codex.unlink()
        self.inject("--apply", "--no-shell-rc")
        self.assertFalse((self.home / ".bashrc").exists())
        self.codex.write_text("# new\n")
        self.assertNotEqual(self.call(CLI, "inject", "--remove", check=False).returncode, 0)
        self.assertEqual(self.codex.read_text(), "# new\n")
        self.assertTrue(self.claude.exists())

    def test_reap_zones_cleans_dead_and_idle_while_holding_active(self):
        zroot = self.home / "zones"
        dead = zroot / "default/sessions/shell-999999"
        old = zroot / "default/sessions/idle-uuid-1"
        fresh = zroot / "default/sessions/fresh-uuid-2"
        held = zroot / "default/sessions/held-uuid-3"
        for d in (dead, old, fresh, held):
            (d / "tmp").mkdir(parents=True)
            (d / "tmp/blob.bin").write_bytes(b"x" * 2048)
        old_ts = 1_000_000_000
        for p in (old, old / "tmp", old / "tmp/blob.bin", held, held / "tmp", held / "tmp/blob.bin"):
            os.utime(p, (old_ts, old_ts))
        live = {str(held / "tmp/blob.bin")}
        dry = zones.reap_zones(zroot, max_age_s=3600, apply=False, live_paths=live)
        self.assertEqual(dry["reaped_count"], 2)
        self.assertGreaterEqual(dry["reaped_bytes"], 4096)
        self.assertTrue(dead.exists() and old.exists())
        applied = zones.reap_zones(zroot, max_age_s=3600, apply=True, live_paths=live)
        self.assertEqual(applied["reaped_count"], 2)
        self.assertFalse(dead.exists())
        self.assertFalse(old.exists())
        self.assertTrue(fresh.exists())
        self.assertTrue(held.exists())


class WrapperTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        for name in ("git", "pnpm", "docker"):
            tool = self.home / name
            tool.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            tool.chmod(0o755)
        alias = self.home / "alias"
        alias.symlink_to(BIN)
        self.env = dict(PATH=f"{BIN}:{alias}:{BIN}:{self.home}:{Path(sys.executable).parent}:/usr/bin:/bin",
                        HOME=str(self.home), SISO_DISK_FLOOR_GIB="0")

    def run_tool(self, *args, refused=False, **env):
        result = subprocess.run(args, env=self.env | env, cwd=self.home, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 3 if refused else 0, result.stderr)
        if refused:
            self.assertFalse(result.stdout)
            return result.stderr
        return result.stdout.splitlines()

    def test_no_python_and_no_recursion_for_fast_paths(self):
        trap = self.home / "python3"
        trap.write_text("#!/bin/sh\nexit 99\n")
        trap.chmod(0o755)
        for command in ("git status", "git -C . diff clone", "git worktree list", "docker ps",
                        "docker exec build", "docker system prune", "docker compose logs"):
            args = shlex.split(command)
            self.assertEqual(self.run_tool(*args), args[1:])

    def test_missing_real_tool_stops_even_in_wrapper_directory(self):
        for name in ("git", "pnpm", "docker"):
            result = subprocess.run([name], cwd=BIN, env={"PATH": str(BIN)}, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 127)

    def test_duplicate_and_alternates(self):
        repo = self.home / "repos/existing/.git"
        repo.mkdir(parents=True)
        (repo / "config").write_text('[remote "origin"]\n url = git@example.invalid:org/sample.git\n')
        policy = self.home / "policy.json"
        policy.write_text(json.dumps({"primary_repo_roots": [str(repo.parent.parent)]}))
        self.env["SISO_DISK_POLICY"] = str(policy)
        args = ["clone", "--depth", "1", "https://example.invalid/org/sample", "elsewhere"]
        self.assertIn("git worktree add", self.run_tool("git", *args, refused=True))
        self.assertEqual(self.run_tool("git", *args, SISO_DISK_ALLOW_DUP_CLONE="1"), args)
        for flag in ("--shared", "-s", "--reference=other", "--reference-if-able"):
            self.assertIn("independent", self.run_tool("git", "clone", flag, "repo", refused=True))

    def test_floor_and_override(self):
        self.env["SISO_DISK_FLOOR_GIB"] = "999999999"
        for command in ("git -C . worktree add -b branch lane", "git clone upstream", "docker build .",
                        "docker buildx build .", "docker load", "docker pull image", "docker compose pull",
                        "docker compose -f spec build"):
            args = shlex.split(command)
            self.assertIn("ALLOW_LOW_DISK", self.run_tool(*args, refused=True))
            self.assertEqual(self.run_tool(*args, SISO_DISK_ALLOW_LOW_DISK="1"), args[1:])

    def test_pnpm(self):
        self.env["PNPM_STORE_DIR"] = "store with spaces"
        for action in ("install", "i", "add"):
            self.assertEqual(self.run_tool("pnpm", action),
                             ["--store-dir", "store with spaces", "--package-import-method=clone-or-copy", action])
        for flags in (["--store-dir", "mine"], ["--store-dir=mine"]):
            self.assertEqual(self.run_tool("pnpm", "install", *flags), ["install", *flags])
        self.assertEqual(self.run_tool("pnpm", "add", "--package-import-method=copy"),
                         ["--store-dir", "store with spaces", "add", "--package-import-method=copy"])
