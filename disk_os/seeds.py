"""Publish an installed dependency tree once, then clone it into fresh worktrees."""
from __future__ import annotations

from contextlib import nullcontext
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tempfile
import time

from disk_os import kernels
from disk_os.fs_ops import run_lock, safe_rename, safe_rmdir_beneath
from disk_os.mutator import SafetyRefusal
from disk_os.policy import DEFAULT_SACRED_BASENAMES
from disk_os.scratch import LOCKFILES

_CONFIG = (".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml", "bunfig.toml",
           ".cargo/config.toml", "package.json")
_MARKER = ".siso-seed-v1"


def _runtime(locks):
    if os.getenv("SISO_DISK_RUNTIME_ABI"):
        return os.environ["SISO_DISK_RUNTIME_ABI"]
    command = ["rustc", "-vV"] if "Cargo.lock" in locks else ["node", "-p", "process.versions.modules"]
    try:
        return subprocess.check_output(command, timeout=3, text=True, stderr=subprocess.DEVNULL,
                                       env={"PATH": os.environ.get("PATH", os.defpath)},
                                       cwd="/").strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def seed_key(project_dir, *, runtime_abi=None, pkg_manager_config=None) -> str:
    """Hash named inputs and their contents, never store raw configuration."""
    project = Path(project_dir)
    locks = [name for names in LOCKFILES.values() for name in names if (project / name).is_file()]
    if not locks:
        raise SafetyRefusal("no supported dependency lockfile")
    inputs = {name: kernels._sha256_file(str(project / name))
              for name in [*locks, *_CONFIG] if (project / name).is_file()}
    identity = [inputs, platform.system(), platform.machine(), runtime_abi or _runtime(locks), pkg_manager_config]
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def _root(seeds_root):
    state = Path(os.getenv("XDG_STATE_HOME") or Path.home() / ".local/state")
    root = Path(seeds_root or os.getenv("SISO_DISK_SEEDS_ROOT") or state / "siso-disk/seeds").expanduser()
    if root.is_symlink():
        raise SafetyRefusal("seed store must not be a symlink")
    root = root.resolve()
    if root == Path.home().resolve() or root == Path("/") or set(root.parts) & set(DEFAULT_SACRED_BASENAMES):
        raise SafetyRefusal("protected seed store path")
    if root.exists():
        st = root.stat()
        if not root.is_dir() or st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise SafetyRefusal("seed store requires an owned directory without shared write access")
    return root


def _valid(entry):
    if not re.fullmatch("[0-9a-f]{64}", entry.name) or entry.is_symlink() or not entry.is_dir():
        return False
    deps, marker = entry / "deps", entry / _MARKER
    return (not deps.is_symlink() and deps.is_dir() and not marker.is_symlink() and marker.is_file()
            and marker.stat().st_size == 64 and marker.read_bytes() == entry.name.encode()
            and set(entry.iterdir()) == {deps, marker})


def _publish(stage, dest):
    st = stage.lstat()
    safe_rename(str(stage.parent), stage.name, str(dest.parent), dest.name, st.st_dev, st.st_ino)


def _set_access(tree, *, writable):
    """Seal seed contents or reopen the private clone. Never chmod a symlink target."""
    def on_error(exc):
        raise exc

    for folder, _, files in os.walk(tree, topdown=False, onerror=on_error):
        for path in [*(Path(folder, name) for name in files), Path(folder)]:
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                continue
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)) or mode & (stat.S_ISUID | stat.S_ISGID):
                raise SafetyRefusal("unsafe file in dependency tree")
            path.chmod((mode | 0o200) if writable else (mode & ~0o222), follow_symlinks=False)


def _clone(src, dest, allow_copy):
    if kernels._is_dataless(str(src)):
        raise SafetyRefusal("cloud-only dependency source")
    try:
        if platform.system() == "Darwin":
            kernels._macos_clonefile(str(src), str(dest))
            return "clonefile"
        if platform.system() == "Linux":
            kernels._linux_reflink_clone(str(src), str(dest))
            return "reflink"
        raise SafetyRefusal("unsupported clone platform")
    except SafetyRefusal:
        if not allow_copy:
            raise
    # cp --reflink=always may leave a partial tree in our private stage.
    if dest.is_dir():
        st = dest.lstat()
        safe_rmdir_beneath(str(dest.parent), dest.name, st.st_dev, st.st_ino)
    shutil.copytree(src, dest, symlinks=True)
    return "copy"


def ensure_seed(project_dir, dep_dir, seeds_root=None, *, allow_copy=False) -> dict:
    project = Path(project_dir).resolve()
    src = project / dep_dir
    root = _root(seeds_root)
    if src.is_symlink() or not src.is_dir() or src.name.endswith(".venv"):
        raise SafetyRefusal("expected an installed dependency directory, excluding symlinks and virtualenvs")
    src = src.resolve()
    if set(src.parts) & {".git", *DEFAULT_SACRED_BASENAMES}:
        raise SafetyRefusal("protected dependency source")
    if not src.is_relative_to(project) or src == project or root.is_relative_to(src) or src.is_relative_to(root):
        raise SafetyRefusal("source must be within the project and separate from the seed store")
    key = seed_key(project)
    if src == project / "node_modules" and ((src / ".pnpm/lock.yaml").is_file()
                                             or (src / ".package-lock.json").is_file()):
        ok, reason, _ = kernels._verify_lockfile_match(str(project), str(project), "node_modules")
        if not ok:
            raise SafetyRefusal(f"installed dependencies do not match the project ({reason})")
    entry = root / key
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with run_lock(str(root / ".lock")):
        if _valid(entry):
            os.utime(entry, follow_symlinks=False)
            return dict(action="reused", key=key, path=str(entry / "deps"))
        if os.path.lexists(entry):
            raise SafetyRefusal("unrecognized seed entry")
        with tempfile.TemporaryDirectory(dir=root, prefix=".build-") as tmp:
            stage = Path(tmp) / "seed"
            stage.mkdir()
            method = _clone(src, stage / "deps", allow_copy)
            if seed_key(project) != key:
                raise SafetyRefusal("dependency inputs changed while seeding")
            (stage / _MARKER).write_text(key)
            (stage / _MARKER).chmod(0o400)
            _set_access(stage / "deps", writable=False)
            _publish(stage, entry)
            entry.chmod(0o500)
        return dict(action="created", key=key, path=str(entry / "deps"), method=method)


def clone_from_seed(project_dir, dst_dir, seeds_root=None, *, allow_copy=False) -> dict:
    project = Path(project_dir).resolve()
    key = seed_key(project)
    root = _root(seeds_root)
    entry = root / key
    dst = project / dst_dir
    if os.path.lexists(dst) or dst.name.endswith(".venv") or dst.resolve().is_relative_to(root):
        raise SafetyRefusal("expected an absent dependency destination outside the store")
    dst = dst.resolve()
    if not root.is_dir():
        raise SafetyRefusal("seed store missing")
    with run_lock(str(root / ".lock")):
        if not _valid(entry):
            raise SafetyRefusal("no matching seed")
        with tempfile.TemporaryDirectory(dir=dst.parent, prefix=".clone-") as tmp:
            stage = Path(tmp) / "deps"
            method = _clone(entry / "deps", stage, allow_copy)
            _set_access(stage, writable=True)
            if seed_key(project) != key:
                raise SafetyRefusal("dependency inputs changed while cloning")
            _publish(stage, dst)
        os.utime(entry, follow_symlinks=False)
        return dict(action="cloned", key=key, path=str(dst), method=method)


def seed_status(seeds_root=None) -> dict:
    root = _root(seeds_root)
    now = time.time()
    seeds = [{"key": entry.name, "age_days": (now - entry.stat().st_mtime) / 86400}
             for entry in sorted(root.iterdir()) if _valid(entry)] if root.is_dir() else []
    return dict(action="status", root=str(root), seeds=seeds, count=len(seeds))


def prune_seeds(max_age_days, apply=False, *, seeds_root=None, policy=None) -> dict:
    """Only remove recognized published entries, serializing against clones and creators."""
    if not math.isfinite(max_age_days) or max_age_days < 0:
        raise ValueError("expected a nonnegative age")
    root = _root(seeds_root)
    selected = []
    if root.is_dir():
        with run_lock(str(root / ".lock")) if apply else nullcontext():
            for item in seed_status(root)["seeds"]:
                if item["age_days"] < max_age_days:
                    continue
                entry = root / item["key"]
                if policy and (policy.classify(str(entry))[0] == "L0" or
                               any(Path(p).is_relative_to(entry) for p in policy.sacred_paths)):
                    continue
                st = entry.lstat()
                if not _valid(entry):
                    continue
                if apply:
                    safe_rmdir_beneath(str(root), entry.name, st.st_dev, st.st_ino)
                selected.append(item)
    return dict(action="pruned" if apply else "would prune", dry_run=not apply,
                root=str(root), seeds=selected, count=len(selected))
