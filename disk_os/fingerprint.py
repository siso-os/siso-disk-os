"""Five-minute, per-device growth attribution. Evidence is diagnostic, never a deletion grant."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from disk_os.clones import physical_key
from disk_os.policy import Policy
from disk_os.reapers import git_temp_name
from disk_os.telemetry import connect, MIB

ORDER = ("open_unlinked", "swapfiles", "sqlite", "git_tmp_pack", "worktrees", "clones", "snapshots", "logs")


def unlinked_sizes(output: str) -> dict[tuple[int, int], int]:
    """lsof -FfDis prints one f record per handle. D is the hex device number."""
    files = {}
    fields = {}
    for line in output.splitlines() + ["f"]:
        if line.startswith(("f", "p")):
            if fields.keys() >= {"D", "i", "s"}:
                try:
                    key = int(fields["D"], 16), int(fields["i"])
                    files[key] = max(files.get(key, 0), int(fields["s"]))
                except ValueError:
                    pass
            fields.clear()
        elif line[:1] in ("D", "i", "s"):
            fields[line[0]] = line[1:]
    return files


_REAL_SUBPROCESS_RUN = subprocess.run


def _native_fn(name: str):
    if (
        os.environ.get("SISO_DISK_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_NATIVE_DISABLE") == "1"
        or os.environ.get("SISO_DISK_NO_NATIVE") == "1"
        or subprocess.run is not _REAL_SUBPROCESS_RUN
    ):
        return None
    try:
        from disk_os import native_fast
    except Exception:
        return None
    fn = getattr(native_fast, name, None)
    return fn if callable(fn) else None


def _probe(*argv: str) -> str | None:
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=1.5)
        if result.returncode == 0 or (argv[0].endswith("lsof") and result.returncode == 1 and not result.stderr):
            return result.stdout
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    return None


_REAL_PROBE = _probe


def _probe_snapshots(mac: bool, path: str) -> int | None:
    if mac:
        snapshots = _probe("/usr/bin/tmutil", "listlocalsnapshots", path)
    elif os.geteuid() == 0:
        snapshots = _probe("btrfs", "subvolume", "list", "-s", path)
    else:
        # Unprivileged `btrfs subvolume list -s` always fails with EPERM; skip the doomed subprocess.
        return None
    return (
        len([s for s in snapshots.splitlines() if s.startswith(("ID ", "com.apple."))])
        if snapshots is not None else None
    )


def counters(policy: Policy, path: str, dev: int) -> dict:
    mac = sys.platform == "darwin"
    roots = tuple(dict.fromkeys(policy.git_garbage_roots + policy.worktree_roots + policy.scan_roots))
    if _probe is _REAL_PROBE:
        native_fp = _native_fn("native_fingerprint")
        if native_fp is not None:
            try:
                res = native_fp(
                    path=path,
                    watches=tuple(policy.sqlite_watches),
                    worktree_roots=tuple(policy.worktree_roots),
                    roots=roots,
                    sacred=tuple(policy.sacred_paths),
                    threads=4,
                    budget_ms=1500,
                )
            except Exception:
                res = None
            if isinstance(res, dict) and isinstance(res.get("counters"), dict):
                res_dev = res.get("dev")
                if res_dev is None or int(res_dev) == dev:
                    raw = res["counters"]
                    values = {k: raw.get(k) for k in ORDER}
                    if "snapshots" not in raw:
                        values["snapshots"] = _probe_snapshots(mac, path)
                    if res.get("walk_incomplete"):
                        for k in ("sqlite", "git_tmp_pack", "worktrees", "clones", "logs"):
                            values[k] = None
                    return values

    values = dict.fromkeys(ORDER, 0)
    records = _probe("/usr/sbin/lsof" if mac else "lsof", "-nP", "+L1", "-FfDis")
    values["open_unlinked"] = (sum(size for (d, _), size in unlinked_sizes(records).items() if d == dev)
                                if records is not None else None)
    if mac:
        try:
            values["swapfiles"] = sum(f.stat().st_blocks * 512 for f in Path("/System/Volumes/VM").glob("swapfile*"))
        except OSError:
            values["swapfiles"] = None
    # Snapshot counts are supporting evidence, never passed off as byte estimates.
    values["snapshots"] = _probe_snapshots(mac, path)

    seen, extents = set(), set()
    deadline = time.monotonic() + 2
    incomplete = False

    def failed(_):
        nonlocal incomplete
        incomplete = True

    def inspect(file: Path, worktree: bool = False) -> None:
        try:
            info = file.lstat()
        except OSError as exc:
            failed(exc)
            return
        if not stat.S_ISREG(info.st_mode) or info.st_dev != dev or info.st_ino in seen:
            return
        seen.add(info.st_ino)
        size = info.st_blocks * 512
        if re.search(r"\.(?:sqlite3?|db)(?:$|[-.])", file.name):
            kind = "sqlite"
        elif git_temp_name(file.name, file.parent.name == "pack"):
            kind = "git_tmp_pack"
        elif re.search(r"\.log(?:\.|$)", file.name):
            kind = "logs"
        elif not mac and file.name.startswith("swapfile"):
            kind = "swapfiles"
        elif size >= MIB and (offset := physical_key(str(file))) is not None:
            if offset in extents:
                values["clones"] += size
                return
            extents.add(offset)
            kind = "worktrees" if worktree else None
        else:
            kind = "worktrees" if worktree else None
        if kind:
            values[kind] += size

    for watch in policy.sqlite_watches:
        if time.monotonic() > deadline or len(seen) > 60000:
            incomplete = True
            break
        p = Path(watch)
        for f in p.parent.glob(p.name + "*"):
            if time.monotonic() > deadline or len(seen) > 60000:
                incomplete = True
                break
            if f.name == p.name or f.name[len(p.name):].startswith((".", "-")):
                inspect(f)
        if incomplete:
            break
    if not incomplete:
        for root in roots:
            if time.monotonic() > deadline or len(seen) > 60000:
                incomplete = True
                break
            if not os.path.isdir(root) or os.path.islink(root):
                continue
            for cur, dirs, files in os.walk(root, onerror=failed):
                if time.monotonic() > deadline or len(seen) > 60000:
                    incomplete = True
                    break
                if policy.classify(cur)[0] == "L0" and root not in policy.git_garbage_roots:
                    dirs.clear()
                    continue
                lane = any(cur == r or cur.startswith(r + os.sep) for r in policy.worktree_roots)
                for name in files:
                    if time.monotonic() > deadline or len(seen) > 60000:
                        incomplete = True
                        break
                    inspect(Path(cur, name), lane)
                if incomplete:
                    break
            if incomplete:
                break
    if incomplete:
        # Keep already-collected open_unlinked, swapfiles, and snapshots; only mark walk counters incomplete.
        for k in ("sqlite", "git_tmp_pack", "worktrees", "clones", "logs"):
            values[k] = None
    return values


def fingerprint(policy: Policy, path: str = "/", state_db: str | None = None, *, now: int | None = None) -> dict:
    now = int(time.time()) if now is None else now
    dev = os.stat(path).st_dev
    fs = os.statvfs(path)
    free = fs.f_bavail * fs.f_frsize
    result = {"window_s": 300, "signatures": []}
    with connect(policy.tenant, state_db) as db:
        old = db.execute("SELECT * FROM growth_samples WHERE dev=?", (dev,)).fetchone()
        if old and 0 <= now - old["ts"] < 300:
            return dict(result, status="waiting", retry_s=old["ts"] + 300 - now)
        current = counters(policy, path, dev)
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT * FROM growth_samples WHERE dev=?", (dev,)).fetchone() != old:
            return dict(result, status="sampled-concurrently")
        db.execute("INSERT OR REPLACE INTO growth_samples VALUES(?,?,?,?)", (dev, now, free, json.dumps(current)))
        if not old or not 300 <= now - old["ts"] <= 600:
            return dict(result, status="baseline")
        args = dev, old["ts"], now
        allocs = db.execute("""SELECT coalesce(sum(net_disk_mib),0) FROM interactions
                               WHERE dev=? AND ts>? AND ts<=?""", args).fetchone()[0] * MIB
        releases = db.execute("""SELECT coalesce(sum(observed_net_df_delta),0) FROM disposition_events
                                 WHERE dev=? AND ts>? AND ts<=?""", args).fetchone()[0]
        growth = old["free"] - free - round(allocs) + releases
        previous = json.loads(old["counters"])
        result.update(status="measured", window_s=now - old["ts"], known_allocs=round(allocs),
                      known_releases=releases, unexplained_bytes=growth,
                      unavailable=[k for k in ORDER if None in (previous.get(k), current.get(k))])
        if growth <= 0:
            return result
        changes = {k: current[k] - previous[k] for k in ORDER if k not in result["unavailable"]
                   and current[k] > previous[k]}
        kind = next(iter(changes), "unknown")
        signature = hashlib.sha256(f"{dev}:{kind}".encode()).hexdigest()[:24]
        evidence = dict(schema="siso.bloat.v1", signature=signature, cause=kind,
                        unexplained_bytes=growth, increases=changes)
        inserted = db.execute("INSERT OR IGNORE INTO bloat_signatures VALUES(?,?,?,1,?)",
                              (signature, now, now, json.dumps(evidence))).rowcount
        if inserted:
            result["signatures"].append(evidence)
        else:
            db.execute("UPDATE bloat_signatures SET last_seen=?, occurrences=occurrences+1, evidence=? WHERE signature=?",
                       (now, json.dumps(evidence), signature))
        return result
