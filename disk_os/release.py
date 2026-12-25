"""Reproducible digest of the executable payload, independent of pycache and build location."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess

VERSION = "3.0.0"
ROOT = Path(__file__).resolve().parents[1]


def manifest(root: Path = ROOT) -> dict:
    digest = hashlib.sha256()
    for pattern in ("bin/*", "disk_os/**/*.py", "native/*.c", "hooks/*"):
        for path in sorted(root.glob(pattern)):
            if path.is_file() and not path.name.startswith("."):
                digest.update(path.relative_to(root).as_posix().encode() + b"\0")
                digest.update(hashlib.sha256(path.read_bytes()).digest())
    sha = digest.hexdigest()
    receipt = root / "release.json"
    if receipt.is_file():
        installed = json.loads(receipt.read_text())
        if installed["artifact_sha256"] != sha:
            raise ValueError("installed Disk OS payload differs from release manifest")
        commit = installed["source_commit"]
    elif (root / "DEPLOYED.json").is_file():  # a deployer's copy has no git, and says where it came from
        commit = str(json.loads((root / "DEPLOYED.json").read_text()).get("commit"))
    else:
        git = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
                             capture_output=True, text=True, timeout=5)
        commit = git.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", commit):
        raise ValueError("release source commit unavailable")
    return {"schema": "siso.resource.release.v1", "version": VERSION, "source_commit": commit,
            "artifact_sha256": sha, "policy_abi": 3, "claim_abi": 1, "telemetry_abi": 1}
