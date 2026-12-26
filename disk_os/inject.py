"""Reversible agent setup. Preview all changes before writing any configuration."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import tempfile
import tomllib

from disk_os.zones import check_path

HOOK = str(Path(__file__).resolve().parents[1] / "hooks/agent-shell.sh")
START = "# >>> siso-disk-os >>>"
END = "# <<< siso-disk-os <<<"


def _settings(old: dict, owner: str, tenant: str) -> dict:
    env = {"BASH_ENV": HOOK, "SISO_DISK_AGENT": owner, "SISO_DISK_TENANT": tenant, "SISO_DISK_ZONES": "1"}
    previous = old.get("BASH_ENV")
    if previous and previous != HOOK:
        env["SISO_DISK_CHAIN_BASH_ENV"] = previous
    return env


def _claude(text: str, tenant: str) -> str:
    settings = json.loads(text or "{}")
    if not isinstance(settings, dict):
        raise ValueError("expected a Claude settings object")
    env = settings.setdefault("env", {})
    hooks = settings.setdefault("hooks", {})
    if not isinstance(env, dict) or not isinstance(hooks, dict):
        raise ValueError("expected Claude env and hooks objects")
    env.update(_settings(env, "claude", tenant))
    sessions = hooks.setdefault("SessionStart", [])
    if not isinstance(sessions, list):
        raise ValueError("expected a SessionStart list")
    # Bash can skip BASH_ENV on socket stdin. Claude sources this file before its command.
    line = shlex.quote("source " + shlex.quote(HOOK))
    command = ('case "${CLAUDE_ENV_FILE:-}" in */session-env/*/sessionstart-hook-*.sh) '
               f'[ ! -L "$CLAUDE_ENV_FILE" ] && printf "%s\\n" {line} >> "$CLAUDE_ENV_FILE" ;; esac')
    entry = {"hooks": [{"type": "command", "command": command}]}
    if entry not in sessions:
        sessions.append(entry)
    return json.dumps(settings, ensure_ascii=False, indent=2) + "\n"


def _codex(text: str, tenant: str) -> str:
    """Edit only ordinary TOML tables. Verify the complete parsed result, including unrelated keys."""
    expected = tomllib.loads(text)
    features = expected.setdefault("features", {})
    shell = expected.setdefault("shell_environment_policy", {})
    if not isinstance(features, dict) or not isinstance(shell, dict) or not isinstance(shell.setdefault("set", {}), dict):
        raise ValueError("expected Codex features and shell_environment_policy.set tables")
    env = shell["set"]
    updates = {"features": {"shell_snapshot": False}, "shell_environment_policy.set": _settings(env, "codex", tenant)}
    features.update(updates["features"])
    env.update(updates["shell_environment_policy.set"])
    if text and not text.endswith("\n"):
        text += "\n"
    lines = text.splitlines(keepends=True)
    for table, entries in updates.items():
        header = re.compile(r"^\s*\[\s*" + re.escape(table) + r"\s*\]\s*(?:#.*)?$")
        start = next((i + 1 for i, line in enumerate(lines) if header.match(line)), None)
        if start is None:
            lines.append(f"\n[{table}]\n")
            start = len(lines)
        end = next((i for i in range(start, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
        for key, value in entries.items():
            assignment = f"{key} = {json.dumps(value, ensure_ascii=False)}\n"
            for i in range(start, end):
                if re.match(r"^\s*" + key + r"\s*=", lines[i]):
                    lines[i] = assignment
                    break
            else:
                lines.insert(end, assignment)
                end += 1
    result = "".join(lines)
    if tomllib.loads(result) != expected:
        raise ValueError("cannot safely merge Codex TOML tables")
    return result


def _profile(text: str, tenant: str) -> str:
    if START in text or END in text:
        raise ValueError("untracked siso-disk profile block")
    hook = shlex.quote(HOOK)
    return text + f"""
{START}
if [ -r {hook} ]; then
  if [ -n "${{BASH_ENV:-}}" ] && [ "$BASH_ENV" != {hook} ]; then
    export SISO_DISK_CHAIN_BASH_ENV="$BASH_ENV"
  fi
  export BASH_ENV={hook}
  export SISO_DISK_TENANT={shlex.quote(tenant)}
  export SISO_DISK_ZONES=1
  . "$BASH_ENV"
fi
{END}
"""


def _read(path: Path) -> bytes | None:
    check_path(path)
    if not path.exists():
        return None
    if not path.is_file() or path.stat().st_uid != os.getuid():
        raise ValueError(f"expected an owned regular file: {path}")
    return path.read_bytes()


def _replace(path: Path, payload: bytes, mode: int = 0o600) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(payload)
        os.fchmod(stream.fileno(), mode)
    os.replace(stream.name, path)


def inject(args, policy) -> dict:
    home = Path(args.home or Path.home()).expanduser().absolute()
    targets = [(Path(args.claude_settings or home / ".claude/settings.json"), _claude),
               (Path(args.codex_config or home / ".codex/config.toml"), _codex)]
    if args.shell_rc:
        targets.extend((home / rc, _profile) for rc in (".bashrc", ".zshrc"))
    if not re.fullmatch(r"[A-Za-z0-9._-]+", policy.tenant) or policy.tenant in (".", ".."):
        raise ValueError("invalid tenant")
    mode = args.inject_mode
    report, plans = [], []
    seen = set()
    for target, edit in targets:
        path = target.expanduser().absolute()
        if path in seen:
            raise ValueError("injection targets must be distinct")
        seen.add(path)
        receipt = path.with_name(f".{path.name}.siso-disk.json")
        original, state = _read(path), _read(receipt)
        installed = state is not None
        status = "installed" if installed else "absent"
        if installed:
            meta = json.loads(state)
            if original is None or hashlib.sha256(original).hexdigest() != meta["applied"]:
                status = "modified"
                if mode != "check":
                    raise ValueError(f"{path} changed since apply. Preserve your edits and reconcile the backup first.")
        change = (mode == "remove" and installed) or (mode == "apply" and not installed)
        report.append({"path": str(path), "status": status, "changed": change})
        if not change:
            continue
        if mode == "apply":
            updated = edit((original or b"").decode(), policy.tenant).encode()
        elif meta["backup"]:
            backup = path.with_name(meta["backup"])
            updated = _read(backup)
            if updated is None or hashlib.sha256(updated).hexdigest() != meta["before"]:
                raise ValueError("missing or modified injection backup")
        else:
            updated = None
        plans.append((path, receipt, original, updated))

    for path, receipt, original, updated in plans:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if _read(path) != original:
            raise ValueError(f"{path} changed during injection")
        permissions = stat.S_IMODE(path.stat().st_mode) if original is not None else 0o600
        backup = None
        if original is not None:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
            backup = f"{path.name}.siso-disk-{stamp}.bak"
            with open(path.with_name(backup), "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
                out.write(original)
        if mode == "apply":
            details = {"backup": backup, "before": hashlib.sha256(original or b"").hexdigest(),
                       "applied": hashlib.sha256(updated).hexdigest()}
            _replace(receipt, json.dumps(details).encode())
        if updated is None:
            path.unlink()
        else:
            _replace(path, updated, permissions)
        if mode == "remove":
            receipt.unlink()
    return {"mode": mode, "changed": len(plans), "files": report}
