"""Read-only Disk OS tools over newline or Content-Length framed JSON-RPC."""
from __future__ import annotations

import json
import sys

from disk_os import __version__, hud
from disk_os.fleet import GUARD_FLOOR_GIB, installed_profile
from disk_os.fleet_plane import default_heartbeat_path, validate_heartbeat, validate_numeric_heartbeat
from disk_os.policy import Policy
from disk_os.redact import local_only, redact_payload

_LIMIT = 1024 * 1024
_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


def _tool(name, description, **properties):
    properties["share"] = {"type": "boolean", "default": False, "description": "Mask private identifiers"}
    return {"name": name, "description": description,
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
            "inputSchema": {"type": "object", "properties": properties, "additionalProperties": False}}


TOOLS = [
    _tool("disk_hud", "Read the cached local HUD and heartbeat, without scanning."),
    _tool("disk_doctor", "Read health score, status and findings without repairs."),
    _tool("disk_capacity", "Check admission for one CPU per job. Specify both per-job budgets or neither.",
          jobs={"type": "integer", "minimum": 1, "maximum": 65536, "default": 1},
          disk_gib={"type": "number", "minimum": 0, "default": 0},
          ram_gib={"type": "number", "minimum": 0, "default": 0},
          path={"type": "string", "minLength": 1, "default": "."}),
    _tool("disk_space_list", "List active, quarantined and rescued workspaces from the local ledger."),
    _tool("disk_probe", "Inspect local mounts, memory, load and bounded home directory samples."),
]


def _spaces(state_db):
    from contextlib import closing
    import sqlite3
    from disk_os import spaces
    root, ledger = spaces._paths(None, state_db)
    if not ledger.exists():
        return []
    # SQLite mode=ro alone can create WAL and SHM files on a cold ledger.
    # A live ledger must include pending commits. Never ignore a nonempty WAL.
    wal, shm = ledger.with_name("spaces.db-wal"), ledger.with_name("spaces.db-shm")
    live = wal.exists() and wal.stat().st_size
    if live and not shm.exists():
        raise ValueError("cannot inspect pending transactions without a shared memory file")
    uri = ledger.as_uri() + ("?mode=ro" if live else "?mode=ro&immutable=1")
    # Read the by_state index, skipping historical records and private rescue data.
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as con:
        con.row_factory = sqlite3.Row
        rows = con.execute(
            "SELECT space_id,state,label,created_at,updated_at,quarantine_expires_at "
            "FROM spaces WHERE root=? AND state IN ('active','quarantined','rescued')", (str(root),))
        return [dict(row) for row in rows]


def _call(name, args, *, policy_path=None, db=None, state_db=None):
    policy = Policy.load(policy_path)
    if local_only(policy):
        if name != "disk_hud":
            raise ValueError("numeric heartbeat only")
        return redact_payload(hud._read(default_heartbeat_path()), policy=policy)

    share = args.get("share", False)
    if name == "disk_hud":
        hb = hud._read(default_heartbeat_path())
        valid = validate_numeric_heartbeat if hb.get("v") == 2 else validate_heartbeat
        data = {"line": hud.render(), "heartbeat": hb if valid(hb)[0] else {}}
    elif name == "disk_doctor":
        from disk_os import cli
        report, _ = cli._cmd_doctor(policy, db or cli.default_state_db())
        data = {key: report[key] for key in ("score", "status", "findings")}
        if share:
            # Free-form issue titles can contain arbitrary private text.
            data["findings"] = [{k: v for k, v in row.items() if k != "detail"}
                                for row in data["findings"]]
    elif name == "disk_capacity":
        from disk_os.capacity import Workload, capacity, gib_bytes
        disk, ram = args.get("disk_gib", 0), args.get("ram_gib", 0)
        if (type(args.get("jobs", 1)) is not int or not isinstance(args.get("path", "."), str)
                or not args.get("path", ".") or any(type(v) not in (float, int) for v in (disk, ram))):
            raise ValueError("invalid workload")
        job = Workload(args.get("jobs", 1), gib_bytes(disk), gib_bytes(ram),
                       gib_bytes(GUARD_FLOOR_GIB[installed_profile()]), 1000)
        data = capacity(job, args.get("path", "."), False)
    elif name == "disk_space_list":
        data = {"spaces": _spaces(state_db)}
    elif name == "disk_probe":
        from disk_os.probe import probe_local
        data = probe_local()
        if "error" in data:
            raise RuntimeError("probe failed")
    else:
        raise ValueError("no such tool")
    return redact_payload(data, policy=policy) if share else data


def _error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def handle_request(request, **options):
    if (not isinstance(request, dict) or request.get("jsonrpc") != "2.0"
            or not isinstance(request.get("method"), str)
            or type(request.get("id")) not in (int, str, type(None))):
        return _error(None, -32600, "Invalid Request")
    if "id" not in request:
        return None
    rid, method, params = request["id"], request["method"], request.get("params", {})
    if not isinstance(params, dict):
        return _error(rid, -32602, "Expected object parameters")
    if method == "initialize":
        version = params.get("protocolVersion")
        result = {"protocolVersion": version if version in _VERSIONS else _VERSIONS[0],
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "siso-disk", "version": __version__}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name, args = params.get("name"), params.get("arguments", {})
        tool = next((t for t in TOOLS if t["name"] == name), None)
        if not tool:
            return _error(rid, -32602, "Unknown tool")
        if (not isinstance(args, dict) or not args.keys() <= tool["inputSchema"]["properties"].keys()
                or type(args.get("share", False)) is not bool):
            return _error(rid, -32602, "Invalid tool arguments")
        try:
            data = _call(name, args, **options)
            body = json.dumps(data, separators=(",", ":"), allow_nan=False)
            result = {"content": [{"type": "text", "text": body}], "structuredContent": data}
        except Exception:
            # Exceptions may contain raw filenames, diagnostics or private policy values.
            result = {"isError": True, "content": [{"type": "text", "text":
                      "Read refused or unavailable. Check local policy and tool arguments."}]}
    else:
        return _error(rid, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def serve(**options):
    source, sink = sys.stdin.buffer, sys.stdout.buffer
    while line := source.readline(_LIMIT + 1):
        if not line.strip():
            continue
        framed = line.lower().startswith(b"content-length:")
        if framed:
            try:
                length = int(line.split(b":", 1)[1])
            except ValueError:
                return 2
            if not 0 < length <= _LIMIT:
                return 2
            while header := source.readline(8193):
                if header in (b"\n", b"\r\n"):
                    break
                if len(header) > 8192 or not header.lower().startswith(b"content-type:"):
                    return 2
            line = source.read(length)
            if len(line) != length:
                return 2
        elif len(line) > _LIMIT:
            return 2
        try:
            reply = handle_request(json.loads(line), **options)
        except (ValueError, RecursionError):
            reply = _error(None, -32700, "Parse error")
        if reply is None:
            continue
        raw = json.dumps(reply, separators=(",", ":")).encode()
        sink.write(b"Content-Length: %d\r\n\r\n" % len(raw) + raw if framed else raw + b"\n")
        sink.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve())
