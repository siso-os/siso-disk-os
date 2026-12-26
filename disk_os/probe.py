"""Bounded host inspection. The same Python 3.9 program runs locally and over SSH."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import math
import re
import subprocess
import sys

PROBE_SCRIPT = r'''
import sys
sys.dont_write_bytecode = True
import json
import os
import re
import shutil
import subprocess
import time

start = time.monotonic()
local = len(sys.argv) == 2
deadline = start + (float(sys.argv[1]) if local else 3.0)
home = os.path.expanduser("~")
system, _, _, _, arch = os.uname()


def restricted():
    state = os.path.join(home, ".local", "state")
    config = os.path.join(home, ".config")
    paths = [os.getenv("SISO_DISK_POLICY")]
    for root in (state, os.getenv("XDG_STATE_HOME") or state):
        paths.append(os.path.join(root, "siso-disk", "machine.json"))
    for root in (config, os.getenv("XDG_CONFIG_HOME") or config):
        paths.append(os.path.join(root, "siso-disk", "policy.json"))
    for path in set(filter(None, paths)):
        try:
            with open(os.path.expanduser(path)) as stream:
                doc = json.load(stream)
            if any(str(doc.get(k)).strip() in ("mac-client-local-only", "local-only")
                   for k in ("profile", "role")):
                return True
        except FileNotFoundError:
            continue
        except (OSError, ValueError, AttributeError):
            return True
    return False


if not local and restricted():
    print(json.dumps({"error": "remote policy refuses probe"}))
    sys.exit()


def command(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL,
                                       timeout=max(0.01, min(1, deadline-time.monotonic())))
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""


def mounts():
    types = {}
    if system == "Darwin":
        for line in command("/sbin/mount").splitlines():
            match = re.search(r" on (.+) \(([^,)]+)", line)
            if match:
                types[match[1]] = match[2]
    else:
        try:
            with open("/proc/self/mountinfo") as stream:
                for line in stream:
                    info, _, kind = line.partition(" - ")
                    types[info.split()[4].replace(r"\040", " ")] = kind.split()[0]
        except (OSError, IndexError):
            pass
    rows = []
    for path in ("/", "/System/Volumes/Data", "/System/Volumes/VM", "/tmp", "/var", "/dev/shm", home):
        if not os.path.isdir(path):
            continue
        path = os.path.realpath(path)
        mount = path
        while mount not in types and mount != "/":
            mount = os.path.dirname(mount)
        if any(row["path"] == mount for row in rows):
            continue
        try:
            usage = shutil.disk_usage(mount)
        except OSError:
            continue
        rows.append(dict(path=mount, fstype=types.get(mount, "unknown"),
                         size=usage.total, used=usage.used, free=usage.free))
    return rows


def memory():
    total = available = None
    if system == "Darwin":
        raw = command("/usr/sbin/sysctl", "-n", "hw.memsize").strip()
        if raw.isdigit():
            total = int(raw)
        vm = command("/usr/bin/vm_stat")
        pages = re.findall(r"Pages (?:free|inactive|speculative):\s+(\d+)", vm)
        if pages:
            available = sum(map(int, pages)) * os.sysconf("SC_PAGE_SIZE")
    else:
        try:
            with open("/proc/meminfo") as stream:
                values = {line.split(":")[0]: int(line.split()[1]) * 1024 for line in stream
                          if line.startswith(("MemTotal:", "MemAvailable:", "MemFree:"))}
            total = values.get("MemTotal")
            available = values.get("MemAvailable", values.get("MemFree"))
        except (OSError, ValueError, IndexError):
            pass
    return dict(total=total, available=available)


def directories():
    # One level of children per directory. No recursive walks, symlinks or file contents.
    rows = []
    try:
        with os.scandir(home) as roots:
            for n, root in enumerate(roots):
                if n >= 128 or time.monotonic() >= deadline:
                    break
                if not root.is_dir(follow_symlinks=False):
                    continue
                count = size = 0
                truncated = False
                try:
                    fd = os.open(root.path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
                    try:
                        with os.scandir(fd) as children:
                            for entry in children:
                                if count >= 256 or time.monotonic() >= deadline:
                                    truncated = True
                                    break
                                count += 1
                                if entry.is_file(follow_symlinks=False):
                                    size += entry.stat(follow_symlinks=False).st_size
                    finally:
                        os.close(fd)
                except OSError:
                    truncated = True
                rows.append(dict(name=root.name, entries=count, direct_bytes=size, truncated=truncated))
    except OSError:
        pass
    return sorted(rows, key=lambda row: (-row["direct_bytes"], -row["entries"], row["name"]))[:10]


print(json.dumps(dict(os=system, arch=arch, mounts=mounts(), mem=memory(),
                      cpu_count=os.cpu_count(), loadavg=os.getloadavg(),
                      top_home_dirs=directories(), disk_os_installed=bool(shutil.which("siso-disk")),
                      elapsed_ms=int((time.monotonic()-start)*1000)), allow_nan=False))
'''


def _run(argv, timeout_s):
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("timeout must be finite and positive")
    try:
        result = subprocess.run(argv, input=PROBE_SCRIPT, text=True, capture_output=True,
                                timeout=timeout_s, check=True)
        report = json.loads(result.stdout)
    except subprocess.TimeoutExpired:
        return {"error": "probe timed out"}
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        return {"error": "probe failed"}
    if not isinstance(report, dict) or "error" in report:
        return {"error": "probe refused or invalid response"}
    try:
        if (report["os"] not in ("Linux", "Darwin") or not isinstance(report["arch"], str)
                or not isinstance(report["mounts"], list) or not isinstance(report["top_home_dirs"], list)
                or type(report["disk_os_installed"]) is not bool or type(report["elapsed_ms"]) is not int
                or not isinstance(report["loadavg"], list) or type(report["cpu_count"]) not in (int, type(None))
                or type(report["mem"]["available"]) not in (int, type(None))
                or any(not isinstance(m[key], str) for m in report["mounts"] for key in ("path", "fstype"))
                or any(type(m[key]) is not int for m in report["mounts"] for key in ("size", "free", "used"))):
            return {"error": "invalid probe response"}
    except (KeyError, TypeError):
        return {"error": "invalid probe response"}
    return report


def probe_local(budget_s=3.0):
    return _run([sys.executable, "-I", "-B", "-S", "-", str(budget_s)], budget_s)


def probe_ssh(host, timeout_s=10.0):
    if not re.fullmatch(r"(?:[\w.][\w.-]*@)?[\w.:\[][\w.:\]-]*", host, re.ASCII):
        raise ValueError("expected an SSH destination, not options or a command")
    from disk_os.policy import Policy
    from disk_os.redact import local_only
    if local_only(Policy.load()):
        raise ValueError("local-only profile refuses remote probes")
    # Apple's Python caches site.py before the first instruction on stdin.
    return _run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", host,
                 "env", "PYTHONDONTWRITEBYTECODE=1", "PYTHONNOUSERSITE=1", "python3", "-"], timeout_s)


def probe_hosts(hosts, max_workers=8, *, timeout_s=10.0):
    hosts = list(dict.fromkeys(hosts))
    with ThreadPoolExecutor(max_workers=min(max_workers, 8)) as pool:
        reports = pool.map(lambda host: probe_ssh(host, timeout_s), hosts)
        return [{**report, "host": host} for host, report in zip(hosts, reports)]
