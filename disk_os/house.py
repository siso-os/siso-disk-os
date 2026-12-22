"""Names that belong to one company: its workspaces, clients, products and test folders.

They live in `house.json` beside the engine, and the public copy goes out without that file. A copy without it knows
no such name: an unknown workspace stays whole (L0), and an unknown folder in /tmp is left alone.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FILE = Path(__file__).resolve().parent.parent / "house.json"


def read(file: Path = FILE) -> dict[str, Any]:
    try:
        return json.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


HOUSE = read()
TENANTS = ("siso", *HOUSE.get("tenants", ()))


def policy(profile: str, home: str) -> dict[str, Any]:
    """What this company adds to the policy of a machine role."""
    own = HOUSE.get("profiles", {}).get(profile, {})
    return {"tmp_classes": HOUSE.get("tmp_classes", {}),
            **{key: [home + path[1:] if path.startswith("~/") else path for path in paths] for key, paths in own.items()}}
