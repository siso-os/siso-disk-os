"""Merge many small git packs into one (INV-34).

A repository with `gc.auto=0` is never tidied by git, and `optimize-audit` advises exactly that where a fetch would
start a background repack each time. Its packs then only pile up. In a partial clone they pile up fast: asked about a
commit it lacks, git downloads that commit's whole history again. 22 Dec: 17 such packs in one day held the same
430,000 objects, and 268 packs became 6 with none of 1,039,937 objects lost (4.12 to 3.16 GiB, 25 s, one processor).

Git does the work: `repack --geometric` copies every object of the packs it is given, also those no branch reaches,
and removes a pack only once the new one is in place, which is safe beside running git commands.
"""
from __future__ import annotations

import os
import re
import struct
from typing import Any

from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.reapers import _repo_root, discover_git_dirs
from disk_os.scratch import git_run

SMALL = 100 * 1024**2
MANY = 50  # git's own limit, `gc.autoPackLimit`
OBJECTS_A_ROUND = 2_000_000  # git holds about 100 bytes for each, and the guard may run under a 512 MB limit
SPARE = 1024**3


def small_packs(git_dir: str) -> dict[str, tuple[int, int]]:
    """name -> (objects, bytes) of the packs under `SMALL`. A pack somebody marked `.keep` is not ours to merge."""
    out: dict[str, tuple[int, int]] = {}
    folder = os.path.join(git_dir, "objects", "pack")
    try:
        names = set(os.listdir(folder))
    except OSError:
        return out
    for name in names:
        stem = os.path.join(folder, name[:-5])
        if not name.endswith(".pack") or name[:-5] + ".keep" in names:
            continue
        try:
            size = os.path.getsize(stem + ".pack")
            with open(stem + ".idx", "rb") as fh:
                head = fh.read(8 + 256 * 4)
        except OSError:
            continue
        if size < SMALL and head[:4] == b"\xfftOc" and len(head) == 8 + 256 * 4:
            out[name] = (struct.unpack(">I", head[-4:])[0], size)
    return out


def _git_can(git_dir: str) -> bool:
    """Before 2.53 `repack --geometric` could not handle the packs of a partial clone."""
    if not any(n.endswith(".promisor") for n in os.listdir(os.path.join(git_dir, "objects", "pack"))):
        return True
    found = re.search(rb"(\d+)\.(\d+)", git_run(None, ["version"])[1])
    return bool(found) and (int(found[1]), int(found[2])) >= (2, 53)


def merge_small_packs(policy: Policy, store: LeaseStore | None, dry_run: bool = True) -> dict[str, Any]:
    """`repos`: what was, or would be, merged; `freed_bytes` counts packs only. The smallest go first, so a round that
    stops early still helped, and the next run carries on."""
    repos: list[dict[str, Any]] = []
    opted_in = {os.path.realpath(p) for p in policy.git_garbage_l0_ok}
    for git_dir in discover_git_dirs(policy.git_garbage_roots):
        packs = small_packs(git_dir)
        if len(packs) < MANY:
            continue
        repo = os.path.realpath(_repo_root(git_dir))
        if policy.classify(repo)[0] == "L0" and repo not in opted_in:
            continue
        if git_run(git_dir, ["config", "--type=int", "gc.auto"])[1].strip() != b"0" or not _git_can(git_dir):
            continue
        row = {"path": git_dir, "packs": len(packs), "bytes": sum(b for _, b in packs.values())}
        repos.append(row)
        if dry_run:
            continue
        while len(packs) > 1:
            disk = os.statvfs(git_dir)
            batch: list[str] = []
            objects = size = 0
            for name, (n, b) in sorted(packs.items(), key=lambda p: p[1]):
                if len(batch) > 1 and objects + n > OBJECTS_A_ROUND:
                    break
                batch, objects, size = [*batch, name], objects + n, size + b
            if disk.f_bavail * disk.f_frsize < size + SPARE:
                row["error"] = "too little free space to write the merged pack"
                break
            others = {n for n in os.listdir(os.path.join(git_dir, "objects", "pack")) if n.endswith(".pack")}
            code, _, err = git_run(git_dir, [
                "-c", "pack.threads=1", "repack", "-d", "-q", "--geometric=2", "--window=0",
                *(f"--keep-pack={n}" for n in sorted(others - set(batch)))], timeout=300.0)
            left = small_packs(git_dir)
            if code:
                row["error"] = err.strip()[-300:]
            if code or len(left) >= len(packs) or len(batch) == len(packs):
                packs = left
                break
            packs = left
        row.update(packs_after=len(packs), freed_bytes=row["bytes"] - sum(b for _, b in packs.values()))
        if store is not None:
            store.record_receipt(tenant="local", action="MERGE_GIT_PACKS", level="L1", path=git_dir,
                                 dest_kind="merged-git-packs", dest_ref=git_dir, proofs=[{"check": "git-repack", **row}])
    return {"dry_run": dry_run, "repos": repos, "freed_bytes": sum(r.get("freed_bytes", 0) for r in repos)}
