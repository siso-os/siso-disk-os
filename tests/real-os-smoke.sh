#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from disk_os.kernels import _linux_reflink_clone, _macos_clonefile, _open_holders_for_sqlite
from disk_os.mutator import SafetyRefusal

with tempfile.TemporaryDirectory() as work:
    root = Path(work).resolve()
    home = root / "home"
    home.mkdir()
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1"}
    for command in ("doctor", "capacity", "hud"):
        argv = ["bin/siso-disk", command] + ([] if command == "hud" else ["--json"])
        run = subprocess.run(argv, env=env, text=True, stdout=subprocess.PIPE, timeout=30)
        if command == "hud":
            assert run.returncode == 0 and run.stdout.strip() == "DISK IDLE | no heartbeat yet"
        else:
            data = json.loads(run.stdout)["data"]
            if command == "doctor":
                assert run.returncode == int(data["status"] == "CRITICAL")
            else:
                assert run.returncode in (0, 3) and data["decision"]
        assert not list(home.iterdir()), f"{command} wrote to a cold HOME"
    print("cold HOME clean")

    source = root / "mapped"
    source.write_bytes(b"z" * 65536)
    source.chmod(0o600)
    # mmap duplicates the descriptor on Python <3.13. Drop even that duplicate
    # in a child which holds the mapping until the parent closes its pipe.
    holder = """
import mmap, os, sys
with open(sys.argv[1], 'rb') as f:
    mapping = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
os.closerange(3, 65536)
assert mapping[0] == 122
print('mapped', flush=True)
sys.stdin.read(1)
mapping.close()
"""
    with subprocess.Popen([sys.executable, "-c", holder, str(source)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            assert child.stdout.readline() == b"mapped\n"
            clear, why = _open_holders_for_sqlite(str(source), source.stat())
            marker = f"pid:{child.pid}"
            assert not clear and any(reason == marker or reason.startswith(marker + ":map:") for reason in why), why
        finally:
            child.stdin.close()
    assert child.returncode == 0
    print("mmap-only holder detected")

    dest = root / "clone"
    try:
        clone = _macos_clonefile if sys.platform == "darwin" else _linux_reflink_clone
        clone(str(source), str(dest))
    except SafetyRefusal as exc:
        # ext4 and other non-CoW volumes must refuse without silently copying.
        assert not dest.exists() or dest.stat().st_size == 0
        assert "zero-copy unavailable" in str(exc)
        print("CoW unavailable, no byte-copy fallback")
    else:
        assert source.read_bytes() == dest.read_bytes() and not source.samefile(dest)
        dest.write_bytes(b"changed")
        assert source.read_bytes() == b"z" * 65536
        print("CoW clone verified")
PY
