"""Regression coverage for read-only stdio tools, probes and diagnostic privacy."""
import ast
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from disk_os import cli, mcp_server as mcp, probe, redact, spaces

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "bin/siso-disk"
SERVER = ROOT / "bin/siso-disk-mcp"
TOOLS = ("disk_hud", "disk_doctor", "disk_capacity", "disk_space_list", "disk_probe")
PRIVATE = "opaque-fixture"
ROLE = "mac-client-local-only"


def request(method, **params):
    return {"jsonrpc": "2.0", "id": 0, "method": method, "params": params}


def call(name, **arguments):
    return request("tools/call", name=name, arguments=arguments)


class Sandbox(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.state = self.home / ".local/state/siso-disk"
        self.enterContext(patch.dict(os.environ, {"HOME": str(self.home), "SISO_DISK_POLICY": "",
                                                 "XDG_STATE_HOME": str(self.state.parent),
                                                 "XDG_CONFIG_HOME": str(self.home / ".config"),
                                                 "XDG_CACHE_HOME": str(self.home / ".cache")}))

    def restrict(self):
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "machine.json").write_text(json.dumps({"profile": ROLE}))


class Redaction(Sandbox):
    def test_nested_structure_layout_and_keys(self):
        paths = [f"/{root}/{PRIVATE}/src" for root in ("Users", "home")]
        data = {"files": paths, "host": PRIVATE, "username": PRIVATE,
                "metrics": [0, 1.5, None, True, False], "user_count": 2,
                "map": {paths[0]: 1, "/Users/example/src": 2}}
        masked = redact.redact_obj(data)
        self.assertNotIn(PRIVATE, json.dumps(masked))
        self.assertEqual(masked["files"], ["/Users/<redacted>/src", "/home/<redacted>/src"])
        self.assertEqual(len(masked["map"]), 2)
        self.assertEqual(masked["metrics"], data["metrics"])
        self.assertEqual(masked["user_count"], 2)
        self.assertEqual(redact.redact_obj(masked), masked)
        self.assertEqual(redact.redact_text("a\nextra/word", ["extra"]), "a\n<redacted>/word")
        self.assertEqual(redact.redact_text("/home/<user>"), "/home/<user>")

    def test_address_boundaries(self):
        for subnet in (63, 64, 127, 128):
            ip = f"100.{subnet}.1.2"
            self.assertEqual(redact.redact_text(ip), "100.x.x.x" if 64 <= subnet < 128 else ip)
        for first, second in [(10, 1), (172, 16), (172, 31), (192, 168)]:
            ip = f"{first}.{second}.2.3"
            self.assertEqual(redact.redact_text(ip), ip)
            self.assertNotIn(ip, redact.redact_text(ip, private_ips=True))

    def test_tokens_pem_email_and_host(self):
        key = "PRIVATE KEY"
        tokens = [prefix + "a" * 32 for prefix in ("ghp_", "github_pat_", "sk-", "AIza")]
        tokens.extend([f"-----BEGIN {key}-----\n{PRIVATE}\n-----END {key}-----",
                       PRIVATE + "@example.org", PRIVATE + ".internal"])
        for token in tokens:
            self.assertEqual(redact.redact_text("before " + token + " after"), "before <redacted> after")
        with patch.dict(os.environ, USER="user"):
            self.assertEqual(redact.redact_payload({"user": PRIVATE, "note": "user logged in"}),
                             {"user": "<redacted>", "note": "<redacted> logged in"})


class Probe(Sandbox):
    def test_payload_and_cold_home(self):
        self.assertLessEqual(len(probe.PROBE_SCRIPT.encode()), 16384)
        ast.parse(probe.PROBE_SCRIPT, feature_version=(3, 9))
        for result in (probe.probe_local(), json.loads(subprocess.check_output(
                [CLI, "probe", "--local", "--json"], timeout=10))["data"]):
            self.assertEqual(set(result), {"os", "arch", "mounts", "mem", "cpu_count", "loadavg",
                                           "top_home_dirs", "disk_os_installed", "elapsed_ms"})
            self.assertTrue({"total", "available"} <= result["mem"].keys())
            self.assertEqual(len(result["loadavg"]), 3)
            self.assertIsInstance(result["disk_os_installed"], bool)
            mount = result["mounts"][0]
            self.assertEqual(mount["path"], "/")
            self.assertTrue({"free", "used", "size", "fstype"} <= mount.keys())
        self.assertEqual(list(self.home.iterdir()), [])

    def test_bounded_summary_and_links(self):
        root = self.home / PRIVATE
        root.mkdir()
        (root / "file").write_bytes(b"abc")
        (self.home / "link").symlink_to(root)
        (root / "link").symlink_to(root / "file")
        report = probe.probe_local()
        self.assertEqual(report["top_home_dirs"], [
            {"name": PRIVATE, "entries": 2, "direct_bytes": 3, "truncated": False}])
        self.assertNotIn(PRIVATE, json.dumps(redact.redact_payload(report)))

    def test_ssh_stdin_and_shared_cli(self):
        report = probe.probe_local()
        report["mounts"][0]["path"] = "/home/" + PRIVATE
        with patch("disk_os.probe.subprocess.run") as run:
            run.return_value.stdout = json.dumps(report)
            self.assertEqual(probe.probe_ssh(PRIVATE), report)
            self.assertEqual(run.call_args.args[0], [
                "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", PRIVATE,
                "env", "PYTHONDONTWRITEBYTECODE=1", "PYTHONNOUSERSITE=1", "python3", "-"])
            self.assertEqual(run.call_args.kwargs["input"], probe.PROBE_SCRIPT)
            self.assertEqual(run.call_args.kwargs["timeout"], 10)
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.main(["probe", PRIVATE, "second", "--timeout", "7",
                                           "--share", "--json"]), 0)
            self.assertNotIn(PRIVATE, out.getvalue())
            self.assertEqual(len(json.loads(out.getvalue())["data"]["hosts"]), 2)
            self.assertEqual(run.call_args.kwargs["timeout"], 7)

    def test_remote_python_startup_does_not_cache_bytecode(self):
        with patch("disk_os.probe.subprocess.run") as run:
            run.return_value.stdout = "{}"
            probe.probe_ssh("fixture")
            command = run.call_args.args[0][6:]
        env = dict(os.environ, PYTHONPYCACHEPREFIX=str(self.home / "bytecode"))
        output = subprocess.check_output(command, input=probe.PROBE_SCRIPT, text=True, env=env, timeout=10)
        self.assertIn("mounts", json.loads(output))
        self.assertEqual(list(self.home.iterdir()), [])

    def test_options_timeouts_and_bad_output(self):
        with patch("disk_os.probe.subprocess.run") as run:
            for name in ("-V", "bad name", "bad\nname", "bad;name"):
                with self.assertRaises(ValueError):
                    probe.probe_ssh(name)
            run.assert_not_called()
            for output in ("{}", "[]", "bad"):
                run.return_value.stdout = output
                self.assertIn("error", probe.probe_ssh("fixture"))
            run.side_effect = subprocess.TimeoutExpired(PRIVATE, 1)
            self.assertEqual(probe.probe_ssh("fixture"), {"error": "probe timed out"})

    def test_local_only_both_ends(self):
        self.restrict()
        with patch("disk_os.probe.subprocess.run") as run:
            with self.assertRaises(ValueError):
                probe.probe_ssh("fixture")
            run.assert_not_called()
        remote = subprocess.check_output([sys.executable, "-"], input=probe.PROBE_SCRIPT, text=True)
        self.assertEqual(set(json.loads(remote)), {"error"})
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["probe", "--local", "--share", "--json"]), 2)
        self.assertNotIn("mounts", out.getvalue())


class Server(Sandbox):
    def setUp(self):
        super().setUp()
        self.state.mkdir(parents=True)
        self.hb = {"v": 2, "ts": int(time.time()), "free_mib": 4096, "total_mib": 8192,
                   "floor_mib": 1024, "ram_pct": 50, "swap_mib": 0, "state": 0}
        (self.state / "heartbeat.json").write_text(json.dumps(self.hb))
        root, db = spaces._paths(None, None)
        with spaces._ledger(db, write=True) as con, con:
            for state in ("active", "quarantined", "rescued", "destroyed"):
                con.execute("INSERT INTO spaces(space_id,root,label,state) VALUES(?,?,?,?)",
                            (state, str(root), PRIVATE, state))

    def requests(self):
        return [request("initialize", protocolVersion="2025-06-18"),
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                request("ping"), request("tools/list"),
                *(call(name, share=True) for name in TOOLS), call("disk_delete")]

    def verify(self, replies):
        self.assertEqual(len(replies), 9)
        self.assertTrue(all(r["jsonrpc"] == "2.0" and r["id"] == 0 for r in replies))
        self.assertNotIn(PRIVATE, json.dumps(replies))
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(replies[1]["result"], {})
        self.assertEqual([t["name"] for t in replies[2]["result"]["tools"]], list(TOOLS))
        data = []
        for reply in replies[3:-1]:
            result = reply["result"]
            self.assertFalse(result.get("isError"), reply)
            self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
            data.append(result["structuredContent"])
        self.assertEqual(data[0]["heartbeat"], self.hb)
        self.assertIn("DISK OK", data[0]["line"])
        self.assertEqual(set(data[1]), {"score", "status", "findings"})
        self.assertIn("decision", data[2])
        self.assertEqual({row["state"] for row in data[3]["spaces"]}, {"active", "quarantined", "rescued"})
        self.assertIn("mounts", data[4])
        self.assertEqual(replies[-1]["error"]["code"], -32602)

    def test_handler(self):
        self.verify([r for msg in self.requests() if (r := mcp.handle_request(msg)) is not None])
        for msg in (call("disk_doctor", apply=True), call("disk_probe", host="fixture"),
                    call("disk_hud", share="yes")):
            self.assertEqual(mcp.handle_request(msg)["error"]["code"], -32602)
        self.assertEqual(mcp.handle_request(request("shutdown"))["error"]["code"], -32601)
        self.assertTrue(mcp.handle_request(call("disk_capacity", jobs=True))["result"]["isError"])

    def test_spaces_cold_read_creates_no_files_and_live_read_sees_commits(self):
        before = set(self.state.iterdir())
        self.assertEqual(len(mcp._spaces(None)), 3)
        self.assertEqual(set(self.state.iterdir()), before)
        _, ledger = spaces._paths(None, None)
        with spaces._ledger(ledger, write=True) as con:
            con.execute("UPDATE spaces SET state='destroyed' WHERE state='active'")
            con.commit()
            self.assertEqual(len(mcp._spaces(None)), 2)

    def test_stdio(self):
        for framed in (False, True):
            messages = [json.dumps(msg).encode() for msg in self.requests()]
            wire = b"".join(b"Content-Length: %d\r\n\r\n" % len(m) + m if framed else m + b"\n"
                            for m in messages)
            raw = subprocess.check_output([SERVER], input=wire, timeout=25)
            replies = []
            while raw:
                if framed:
                    header, raw = raw.split(b"\r\n\r\n", 1)
                    self.assertTrue(header.startswith(b"Content-Length: "))
                    length = int(header.split(b":")[1])
                    body, raw = raw[:length], raw[length:]
                else:
                    body, raw = raw.split(b"\n", 1)
                replies.append(json.loads(body))
            self.verify(replies)

    def test_schemas_and_parse_error_recovery(self):
        schemas = json.loads(subprocess.check_output([CLI, "mcp", "--list-tools", "--json"], timeout=5))
        self.assertEqual(schemas["data"]["tools"], mcp.TOOLS)
        wire = b"bad\n" + json.dumps(request("ping")).encode() + b"\n"
        first, second = subprocess.check_output([CLI, "mcp"], input=wire, timeout=5).splitlines()
        self.assertEqual(json.loads(first)["error"]["code"], -32700)
        self.assertEqual(json.loads(second)["result"], {})

    def test_local_only_heartbeat_or_refusal(self):
        self.restrict()
        self.assertEqual(mcp.handle_request(call("disk_hud", share=True))["result"]["structuredContent"], self.hb)
        (self.state / "heartbeat.json").write_text(json.dumps({**self.hb, "host": PRIVATE}))
        for name in TOOLS:
            reply = mcp.handle_request(call(name, share=True))
            self.assertTrue(reply["result"]["isError"])
            self.assertNotIn(PRIVATE, json.dumps(reply))


if __name__ == "__main__":
    unittest.main()
