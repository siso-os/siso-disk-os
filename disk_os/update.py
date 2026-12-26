"""Offline release inspection and an explicit, append-only update journal."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
VERSION_PATTERN = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"
EVENTS = ("started", "completed", "stopped", "declined")


def version(value: str) -> str:
    value = value.strip().removeprefix("v")
    if not re.fullmatch(VERSION_PATTERN, value):
        raise ValueError("expected a version such as 5.1.0")
    return value


def _read(path: Path) -> bytes | None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(mode):
        raise ValueError(f"not a plain file: {path}")
    return path.read_bytes()


def read_version(root: Path = ROOT) -> str | None:
    raw = _read(root / "VERSION")
    return version(raw.decode()) if raw is not None else None


def _revision(root: Path) -> tuple[str | None, str | None]:
    if (root / ".git").exists():
        def git(*args):
            proc = subprocess.run(["git", "--no-optional-locks", "-C", str(root), *args],
                                  env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
                                  text=True, capture_output=True, timeout=5)
            return proc.stdout.strip() if not proc.returncode else None

        return git("rev-parse", "--verify", "HEAD"), git("describe", "--tags", "--exact-match", "HEAD")
    manifest = json.loads(_read(root / "DEPLOYED.json") or _read(root / "release.json") or b"{}")
    commit = manifest.get("commit") or manifest.get("source_commit")
    if commit is not None and not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", commit):
        raise ValueError("invalid release commit")
    return commit, None


def changes(root: Path, old: str | None, new: str | None) -> list[str]:
    def number(v):
        return tuple(map(int, v.split(".")))

    notes = (_read(root / "CHANGELOG.md") or b"").decode()
    entries = {}
    for block in re.split(r"(?m)(?=^## )", notes):
        match = re.match(rf"## v?({VERSION_PATTERN})\b", block)
        if match:
            key = number(match[1])
            if (not old or number(old) < key) and (not new or key <= number(new)):
                entries[key] = block.strip()
    return [entries[k] for k in sorted(entries)]


def classify_file(installed_path: Path, old_bytes: bytes | None, new_bytes: bytes | None) -> str:
    """None means absent in a known release. Only plain files can be upgrade candidates."""
    try:
        installed = _read(Path(installed_path))
    except (ValueError, OSError):
        return "conflict"
    if installed is None:
        if new_bytes is None:
            return "already-current"
        return "new-file" if old_bytes is None else "user-removed-keep"
    digest = hashlib.sha256(installed).digest()
    if new_bytes is not None and digest == hashlib.sha256(new_bytes).digest():
        return "already-current"
    if old_bytes is None or new_bytes is None:
        return "conflict"
    if digest == hashlib.sha256(old_bytes).digest():
        return "unmodified-upgrade"
    return "user-modified-keep"


def _inventory(root: Path) -> set[Path]:
    paths = set()
    def fail(error):
        raise error

    for folder, dirs, files in os.walk(root, onerror=fail):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".out")]
        for name in list(dirs):
            if (Path(folder) / name).is_symlink():
                dirs.remove(name)
                files.append(name)
        paths.update((Path(folder) / f).relative_to(root) for f in files
                     if f != ".git" and not f.endswith(".pyc"))
    return paths


def plan(old: Path | None, new: Path, installed: Path) -> dict[str, str]:
    """No OLD tree means no proof of addition or removal. Never follow linked directories."""
    baseline = _inventory(old) if old else set()
    target = _inventory(new)
    result = {}
    for path in sorted(baseline | target):
        try:
            if any((installed / parent).is_symlink() for parent in path.parents):
                raise ValueError("linked parent")
            before = _read(old / path) if old and path in baseline else None
            after = _read(new / path) if path in target else None
            state = classify_file(installed / path, before, after)
            if old is None and state == "new-file":
                state = "conflict"
        except (ValueError, OSError):
            state = "conflict"
        result[str(path)] = state
    return result


def history_path() -> Path:
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "siso-disk/history.jsonl"


def _events(raw: bytes) -> list[dict]:
    entries = []
    for line in raw.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue  # Keep torn lines intact. A later append starts on a fresh line.
        if isinstance(event, dict) and event.get("kind") in EVENTS:
            entries.append(event)
    return entries


def interrupted(entries: list[dict]) -> dict | None:
    pending = {}
    for entry in entries:
        key = entry["id"]
        if entry["kind"] == "started":
            pending[key] = entry
        else:
            pending.pop(key, None)
    return next(reversed(pending.values()), None)


def record_event(path: Path, kind: str, old_version: str | None, new_version: str | None,
                 *, commit: str | None = None, details: dict | None = None) -> dict:
    fields = {"applied": [], "skipped": [], "kept": [], "doctor_before": None, "doctor_after": None}
    if details is None:
        details = {}
    if kind not in EVENTS or not isinstance(details, dict) or details.keys() - fields.keys():
        raise ValueError("invalid receipt fields or event")
    for key in ("applied", "skipped", "kept"):
        if key in details and not isinstance(details[key], list):
            raise ValueError(f"{key} must be a list")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a+b") as stream:
        fcntl.flock(fd, fcntl.LOCK_EX)
        stream.seek(0)
        raw = stream.read()
        start = interrupted(_events(raw))
        if start:
            if kind == "started" or (old_version, new_version) != (start["old_version"], start["new_version"]):
                raise ValueError("resolve the unfinished update first")
            if start["commit"] and commit and start["commit"] != commit:
                raise ValueError("release commit changed during the update")
            commit = start["commit"] or commit
            fields.update({k: start[k] for k in fields})
        elif kind in ("completed", "stopped"):
            raise ValueError("no update started")
        event = {"id": start["id"] if start else uuid4().hex, "kind": kind,
                 "time": datetime.now(timezone.utc).isoformat(), "commit": commit,
                 "old_version": old_version, "new_version": new_version, **fields, **details}
        if raw and not raw.endswith(b"\n"):
            stream.write(b"\n")
        stream.write(json.dumps(event, allow_nan=False).encode() + b"\n")
        stream.flush()
        os.fsync(fd)
    return event


def run(args) -> dict:
    if args.receipt and not args.record_event:
        raise ValueError("--receipt requires --record-event")
    old = Path(args.old_dir) if args.old_dir else None
    new = Path(args.new_dir or ROOT)
    installed = Path(args.installed_dir or ROOT)
    for root in (old, new, installed):
        if root is not None and (root.is_symlink() or not root.is_dir()):
            raise ValueError(f"expected a release directory: {root}")
    path = Path(args.history) if args.history else history_path()
    entries = _events(_read(path) or b"")
    pending = interrupted(entries)
    last = next((e for e in reversed(entries) if e["kind"] == "completed"), None)
    previous = version(args.from_version) if args.from_version else (
        read_version(old) if old else pending["old_version"] if pending else
        read_version(installed) or (last and last["new_version"]))
    target = version(args.to_version) if args.to_version else read_version(new)
    commit, tag = _revision(new)
    data = {"old_version": previous, "new_version": target, "commit": commit, "tag": tag,
            "history": str(path), "interrupted": pending, "last_completed": last,
            "changes": changes(new, previous, target)}
    if args.plan:
        data["files"] = plan(old, new, installed)
    if args.record_event:
        details = None
        if args.receipt:
            details = json.load(sys.stdin) if args.receipt == "-" else json.loads(Path(args.receipt).read_bytes())
        event = record_event(path, args.record_event, previous, target, commit=commit, details=details)
        data["recorded"] = event
        data["interrupted"] = event if args.record_event == "started" else None
        if args.record_event == "completed":
            data["last_completed"] = event
    return data
