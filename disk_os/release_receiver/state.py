"""Where everything is kept, and the one number that only goes up.

    keys.json  config.json                      written by the operator
    current -> releases/<id>  previous -> ...    <id> is <version>-seq<sequence>
    releases/ quarantine/ backups/ incoming/ logs/
    state.json  journal.jsonl                   what is installed; everything that happened
    PENDING                                      an install or rollback is under way, and how far it got
    HALTED_NEEDS_HUMAN.json  OUTBOUND_PAUSED.json
"""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

from .disk import Disk
from .errors import NeedsHuman, Refused
from .trust import UINT64_MAX, strict_json, whole

STATE_SCHEMA = "siso.bedrock-machine-state/1"
PAUSE_SCHEMA = "siso.outbound-paused/1"
Json = Dict[str, Any]


def stamp(now: dt.datetime) -> str:
    return now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Home:
    def __init__(self, root: Path, disk: Disk) -> None:
        self.root, self.disk = root, disk
        self.releases, self.quarantine, self.backups, self.incoming, self.logs = (
            root / name for name in ("releases", "quarantine", "backups", "incoming", "logs"))
        self.state_file, self.journal_file = root / "state.json", root / "journal.jsonl"
        self.pending_file = root / "PENDING"
        self.halted_file = root / "HALTED_NEEDS_HUMAN.json"
        self.pause_file = root / "OUTBOUND_PAUSED.json"

    def make(self) -> None:
        self.disk.mkdir(self.root)
        for folder in (self.releases, self.quarantine):
            self.disk.mkdir(folder)
        for folder in (self.backups, self.incoming, self.logs):  # these hold customer data
            self.disk.mkdir(folder, 0o700)

    def read(self, path: Path) -> Optional[Json]:
        """None when it is not there. A file that is there and unreadable stops the receiver: it is never read as empty."""
        try:
            return strict_json(path.read_bytes())
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            raise NeedsHuman("unreadable_record", file=path.name) from None

    def _burned_in_journal(self) -> int:
        highest = 0
        try:
            lines = self.journal_file.read_bytes().splitlines()
        except FileNotFoundError:
            return 0
        for line in lines:
            try:
                entry = json.loads(line)
            except ValueError:  # a line torn by a power cut; the state file is written after the journal
                continue
            if isinstance(entry, dict) and entry.get("event") == "sequence_burned" and whole(entry.get("sequence"), 1):
                highest = max(highest, entry["sequence"])
        return highest

    def state(self) -> Json:
        """The highest sequence is the larger of two records, so losing or editing one of them does not free a number."""
        state = self.read(self.state_file) or {"schema": STATE_SCHEMA, "highest_sequence": 0, "active": None,
                                               "previous": None, "db_schema_version": None}
        if state.get("schema") != STATE_SCHEMA or not whole(state.get("highest_sequence"), 0, UINT64_MAX):
            raise NeedsHuman("unreadable_record", file=self.state_file.name)
        state["highest_sequence"] = max(state["highest_sequence"], self._burned_in_journal())
        return state

    def save_state(self, now: dt.datetime, highest: int = 0, **changes: Any) -> None:
        """No caller can lower `highest_sequence`: the largest number seen anywhere wins."""
        state = self.state()
        state.update(changes, highest_sequence=max(highest, state["highest_sequence"]), updated_at=stamp(now))
        self.disk.write_json(self.state_file, state)

    def burn(self, now: dt.datetime, sequence: int, release_id: str) -> None:
        self.journal(now, "sequence_burned", sequence=sequence, release_id=release_id)
        self.save_state(now, highest=sequence)

    def journal(self, now: dt.datetime, event: str, **facts: Any) -> None:
        self.disk.append_line(self.journal_file, {"at": stamp(now), "event": event, **facts})

    def pointer(self, name: str) -> Optional[str]:
        """The release id `current` or `previous` points at."""
        link = self.root / name
        if not link.is_symlink():
            if link.exists():
                raise Refused("pointer_is_not_a_link", name=name)
            return None
        folder, _, release_id = os.readlink(link).partition("/")
        return release_id if folder == "releases" and release_id and (self.releases / release_id).is_dir() else None

    def point(self, name: str, release_id: Optional[str]) -> None:
        if release_id is not None and not (self.releases / release_id).is_dir():
            release_id = None
        self.disk.link(self.root / name, release_id and f"releases/{release_id}")

    def pause(self, now: dt.datetime, reason: str, **facts: Any) -> None:
        """Senders stop while this file exists. A second reason is added; it never replaces the first."""
        try:
            held = self.read(self.pause_file) or {}
        except NeedsHuman:
            held = {}  # unreadable still means paused; write it whole again
        event = {"reason": reason, "paused_at": stamp(now), **facts}
        events = held.get("events", [])
        if not events or {**events[-1], "paused_at": ""} != {**event, "paused_at": ""}:
            events = [*events, event]
        self.disk.write_json(self.pause_file, {"schema": PAUSE_SCHEMA, "paused": True, **event, "events": events})
