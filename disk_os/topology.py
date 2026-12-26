"""Mount identity and live, strictly copy-on-write capability checks."""
from __future__ import annotations

import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile


def _existing(path):
    here = Path(path).resolve()
    while True:
        try:
            here.stat()
            return here
        except FileNotFoundError:
            if here == here.parent:
                raise
            here = here.parent


def same_filesystem(path_a, path_b) -> bool:
    """Compare devices even before a worktree or its store has been created."""
    return _existing(path_a).stat().st_dev == _existing(path_b).stat().st_dev


def _unescape(field):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), field)


def _mounts(info, output):
    for line in info.splitlines():
        left, _, right = line.partition(" - ")
        fields, fs = left.split(), right.split()
        if len(fields) >= 6 and len(fs) >= 2:
            yield _unescape(fields[4]), fs[0], _unescape(fs[1]), fields[5].split(",")
    for line in output.splitlines():
        match = re.fullmatch(r"(.+?) on (/.*?) (?:type (\S+) )?\((.*)\)", line)
        if match:
            source, point, kind, flags = match.groups()
            options = [opt.strip() for opt in flags.split(",")]
            yield _unescape(point), kind or options.pop(0), _unescape(source), options


def mount_for(path, mountinfo_text=None, mount_output=None) -> dict:
    """Resolve the deepest covering mount, preferring the last stacked entry."""
    target = Path(path).resolve()
    live = mountinfo_text is None and mount_output is None
    if live:
        try:
            mountinfo_text = Path("/proc/self/mountinfo").read_text(errors="surrogateescape")
        except OSError:
            try:
                mount_output = subprocess.check_output(
                    ["/sbin/mount"], text=True, timeout=2, stderr=subprocess.DEVNULL)
            except (OSError, subprocess.SubprocessError):
                pass
    best = None
    depth = -1
    for point, kind, source, options in _mounts(mountinfo_text or "", mount_output or ""):
        # A fixture may describe /home on a host where /home is itself a symlink.
        prefix = Path(point) if live else Path(point).resolve()
        if target.is_relative_to(prefix) and len(prefix.parts) >= depth:
            depth = len(prefix.parts)
            best = dict(mountpoint=point, fstype=kind.lower(), source=source, options=options)
    if not live or sys.platform != "darwin":
        return best or dict(mountpoint=None, fstype="unknown", source=None, options=[])

    # Darwin firmlinks can put a path under / on the separate Data volume.
    here = _existing(target)
    fsid = os.statvfs(here).f_fsid
    if best and fsid == os.statvfs(best["mountpoint"]).f_fsid:
        return best
    for point, kind, source, options in _mounts("", mount_output or ""):
        try:
            if os.statvfs(point).f_fsid == fsid:
                return dict(mountpoint=point, fstype=kind.lower(), source=source, options=options)
        except OSError:
            continue
    while here != here.parent and os.statvfs(here.parent).f_fsid == fsid:
        here = here.parent
    try:
        info = plistlib.loads(subprocess.check_output(
            ["/usr/sbin/diskutil", "info", "-plist", str(here)], timeout=2, stderr=subprocess.DEVNULL))
        return dict(mountpoint=info.get("MountPoint", str(here)), fstype=info.get("FilesystemType", "unknown"),
                    source=info.get("DeviceNode"), options=[])
    except (OSError, subprocess.SubprocessError, plistlib.InvalidFileException):
        return dict(mountpoint=str(here), fstype="unknown", source=None, options=[])


def probe_clone(directory) -> dict:
    """Try a real clone in a private temporary directory on the requested mount."""
    from disk_os import kernels

    path = Path(directory).resolve()
    mount = mount_for(path)
    result = dict(supported=False, method=None, fstype=mount["fstype"],
                  mountpoint=mount["mountpoint"], reason=None)
    home = Path.home().resolve()
    if path == home or path.is_relative_to((home / ".cache").resolve()):
        return {**result, "reason": "home or cache protected"}
    try:
        if os.statvfs(path).f_flag & os.ST_RDONLY:
            return {**result, "reason": "read-only mount"}
        with tempfile.TemporaryDirectory(dir=path, prefix=".siso-probe-") as tmp:
            src, dst = Path(tmp, "src"), Path(tmp, "dst")
            src.write_bytes(b"x" * 4096)
            if sys.platform == "darwin":
                result["method"] = "clonefile"
                kernels._macos_clonefile(str(src), str(dst))
            elif sys.platform.startswith("linux"):
                result["method"] = "reflink"
                kernels._linux_reflink_clone(str(src), str(dst))
            else:
                return {**result, "reason": "no strict clone method"}
            if src.samefile(dst) or dst.read_bytes() != src.read_bytes():
                return {**result, "reason": "clone verification failed"}
        result["supported"] = True
    except (OSError, kernels.SafetyRefusal, kernels.FsOpError) as exc:
        result["reason"] = str(exc)
    return result


def audit_layout(roots, cache_dirs=()) -> dict:
    """Report root/store boundaries, including bind mounts on the same device."""
    roots = list(dict.fromkeys(map(os.fspath, roots)))
    caches = list(dict.fromkeys(map(os.fspath, cache_dirs)))
    mounts = {p: mount_for(p) for p in roots + caches}
    splits = []
    for i, root in enumerate(roots):
        for other in roots[i + 1:] + caches:
            if not same_filesystem(root, other) or mounts[root]["mountpoint"] != mounts[other]["mountpoint"]:
                splits.append({"root": root, "other": other, "reason": "EXDEV"})
    return {"roots": [{"path": p, **probe_clone(p), "options": mounts[p]["options"]} for p in roots],
            "caches": caches, "cross_mounts": splits}
