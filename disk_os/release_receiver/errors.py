"""How the receiver says no."""
from __future__ import annotations

from typing import Any


class Refused(Exception):
    """A named reason to stop. `code` is stable; `detail` never holds a secret or a file's content."""

    def __init__(self, code: str, **detail: Any) -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


class NeedsHuman(Refused):
    """Going on could lose data or leave the old code on a database it cannot open."""
