"""Leak reapers for bytes that pile up outside any declared cache (INV-17), plus below-floor native prunes.

- Git temp-pack garbage: an aborted `git fetch`/`index-pack` leaves `objects/pack/tmp_pack_*` (and tmp_idx/tmp_rev/
  tmp_obj) behind. Git itself reports them as garbage (`git count-objects -v`) and only `git prune` after two weeks
  removes them. 11 Dec: one clone held 4.09 GiB of them from fetches killed on 8 and 10 Dec. A killed
  `git repack` strands `objects/pack/.tmp-<pid>-pack-*` instead; those go only once that pid is gone.
- Browser code-sign clones & orphaned headless test browsers: Chrome clones its bundle into
  `$TMPDIR/../X/com.google.Chrome.code_sign_clone/` at each launch and deletes it at a clean exit. Automation that kills
  its harness without killing Chrome leaves both an orphaned `PPID=1` headless browser (eating RAM/APFS swapfiles and
  holding `/tmp` + `code_sign_clone` locks) and dead clones. `reap_orphaned_headless_browsers` terminates verified
  abandoned headless test browsers (`PPID=1`, `--headless`, disposable temp `--user-data-dir`, age >= gate, `0` TCP CDP
  clients), and `clone_belongs_to_live_browser` keeps the clone of any browser that is genuinely still running.
- macOS's file watcher: `fseventsd` holds missed work in memory when many files change, never gives it back and keeps
  a processor busy. 22 Dec: 6.6 GiB after 22 hours, 4 MiB after a restart. macOS starts a new one at once.
- Native prunes: tool-owned cleanup (`brew cleanup`, `pnpm store prune`, ...) declared in policy, run only below
  the floor, each bounded and measured by the free-space delta.
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import signal
import stat as stat_mod
import subprocess
import time
from typing import Any, Callable

from disk_os.native_fast import resolve_native_fn
from disk_os.btrfs import detect_engine
from disk_os.house import HOUSE
from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.scanner import ProbeError, discover_live_proc_paths

_REAL_SUBPROCESS_RUN = subprocess.run
_REAL_CHECK_OUTPUT = subprocess.check_output
_REAL_ISDIR = os.path.isdir
_REAL_PLATFORM_SYSTEM = platform.system

GIT_GARBAGE_PREFIXES = ("tmp_pack_", "tmp_idx_", "tmp_rev_", "tmp_mtimes_", "tmp_obj_")
# `git repack` writes into `objects/pack/.tmp-<pid>-pack-<hash>.{pack,idx,rev,...}` and renames at the end. It only
# ever cleans temp files carrying its *own* pid, so a repack killed mid-flight strands them forever (14 Dec, Mini:
# 28 files / 368.9 MiB in ci-mirrors/siso.git from one hash retried 9 times). Git never reads these names.
_REPACK_TMP_RE = re.compile(r"^\.tmp-(\d+)-pack-[0-9a-f]{40,64}\.(?:pack|idx|rev|bitmap|mtimes|promisor|keep)$")


def _pid_alive(pid: int) -> bool:
    """True when `pid` exists or we cannot tell (fail closed): a live repack may still rename its temp pack."""
    if pid <= 0:
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def git_temp_name(name: str, in_pack_dir: bool) -> bool:
    """True for git's own temp-file names: `tmp_*` prefixes anywhere, `.tmp-<pid>-pack-*` from repack in objects/pack."""
    if name.startswith(GIT_GARBAGE_PREFIXES):
        return True
    return in_pack_dir and _REPACK_TMP_RE.match(name) is not None


def _abandoned_repack_tmp(name: str) -> bool:
    """A repack temp file is abandoned only when the pid in its name is no longer running."""
    m = _REPACK_TMP_RE.match(name)
    return m is None or not _pid_alive(int(m.group(1)))
BROWSER_HINTS = ("Chrome", "Chromium", "Edge", "Brave", "Arc")
SKIP_DIRS = frozenset({"node_modules", ".next", "target", ".venv", "dist", ".turbo", "__pycache__", ".cache"})
_BARE_TRUE_RE = re.compile(r"^\s*bare\s*=\s*true\s*$", re.IGNORECASE | re.MULTILINE)


def _is_bare_git_dir(path: str) -> bool:
    """True when `path` is a genuine bare git repository directory (e.g. a CI mirror `repo.git`)."""
    if os.path.basename(path) == ".git":
        return False
    head = os.path.join(path, "HEAD")
    cfg = os.path.join(path, "config")
    obj = os.path.join(path, "objects")
    refs = os.path.join(path, "refs")
    try:
        if not (
            os.path.isfile(head)
            and not os.path.islink(head)
            and os.path.isfile(cfg)
            and not os.path.islink(cfg)
            and os.path.isdir(obj)
            and not os.path.islink(obj)
            and os.path.isdir(refs)
            and not os.path.islink(refs)
        ):
            return False
        with open(cfg, "r", encoding="utf-8", errors="ignore") as f:
            return bool(_BARE_TRUE_RE.search(f.read(8192)))
    except OSError:
        return False


def discover_git_dirs(roots: tuple[str, ...], max_depth: int = 5) -> list[str]:
    """Real `.git` directories and bare git mirrors (`bare = true`), excluding linked-worktree `.git` files."""
    found: list[str] = []
    scan_roots: list[str] = []
    for root in roots:
        real_root = os.path.realpath(root)
        if not os.path.isdir(real_root):
            continue
        if _is_bare_git_dir(real_root):
            found.append(real_root)
            continue
        scan_roots.append(real_root)

    if scan_roots:
        native_git_scan = resolve_native_fn("native_git_scan")
        used_native = False
        if native_git_scan is not None:
            try:
                data = native_git_scan(
                    scan_roots,
                    max_depth=max_depth,
                    skip_dirs=tuple(SKIP_DIRS),
                    include_bare=True,
                )
            except Exception:
                data = None
            if isinstance(data, dict) and isinstance(data.get("repos"), list) and (
                not data.get("truncated") or data["repos"]
            ):
                for repo in data["repos"]:
                    if not isinstance(repo, dict):
                        continue
                    if repo.get("is_worktree"):
                        continue
                    is_bare = bool(repo.get("is_bare") or repo.get("bare"))
                    raw_gd = repo.get("git_dir")
                    raw_path = repo.get("path")
                    if isinstance(raw_gd, str) and raw_gd:
                        gd = os.path.realpath(raw_gd)
                    elif isinstance(raw_path, str) and raw_path:
                        rp = os.path.realpath(raw_path)
                        gd = rp if is_bare else os.path.join(rp, ".git")
                    else:
                        continue
                    if not os.path.isdir(gd) or os.path.islink(gd):
                        continue
                    # Skip entries inside internal `.siso-*` staging/quarantine directories.
                    rel_has_siso = False
                    for sr in scan_roots:
                        if gd == sr or gd.startswith(sr + os.sep):
                            rel = os.path.relpath(gd, sr)
                            if any(part.startswith(".siso-") for part in rel.split(os.sep)):
                                rel_has_siso = True
                            break
                    if rel_has_siso:
                        continue
                    if os.path.basename(gd) == ".git" or _is_bare_git_dir(gd):
                        found.append(gd)
                used_native = True

        if not used_native:
            for real_root in scan_roots:
                stack = [(real_root, 0)]
                while stack:
                    cur, depth = stack.pop()
                    try:
                        with os.scandir(cur) as it:
                            for e in it:
                                if not e.is_dir(follow_symlinks=False) or e.name in SKIP_DIRS:
                                    continue
                                if e.name == ".git" or _is_bare_git_dir(e.path):
                                    found.append(e.path)
                                elif depth < max_depth and not e.name.startswith(".siso-"):
                                    stack.append((e.path, depth + 1))
                    except OSError:
                        continue
    return sorted(set(found))


def _snapshot_open_paths_darwin(timeout_s: float = 30.0) -> set[str] | None:
    """Single open-file snapshot on macOS/BSD. Returns None on any error/timeout/empty output (fail closed)."""
    if subprocess.run is _REAL_SUBPROCESS_RUN and os.path.isdir is _REAL_ISDIR:
        native_live = resolve_native_fn("native_live_procs")
        if native_live is not None:
            try:
                data = native_live(
                    include_fds=True,
                    include_browsers=True,
                    timeout_s=min(float(timeout_s), 4.0),
                )
            except Exception:
                data = None
            if isinstance(data, dict) and data.get("ok") and not data.get("truncated"):
                raw_paths = data.get("paths")
                if isinstance(raw_paths, list):
                    paths = {p for p in raw_paths if isinstance(p, str) and p.startswith("/")}
                    if paths:
                        return paths
    lsof = shutil.which("lsof") or "/usr/sbin/lsof"
    try:
        r = subprocess.run(
            [lsof, "-nP", "-u", str(os.getuid()), "-Fn"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    paths = {line[1:] for line in r.stdout.splitlines() if line.startswith("n/")}
    return paths if paths else None


def _file_is_open(path: str, live: set[str] | None) -> bool:
    """True when any process holds `path` open (fail closed: True when snapshot is unavailable)."""
    if live is None:
        return True
    if path in live:
        return True
    return os.path.realpath(path) in live


def _git_garbage_in(git_dir: str, cutoff: float, my_uid: int) -> list[tuple[str, str, os.stat_result]]:
    """(dir, name, stat) for temp files directly in objects/pack and objects/ (and objects/xx/ loose dirs)."""
    out: list[tuple[str, str, os.stat_result]] = []
    obj = os.path.join(git_dir, "objects")
    pack_dir = os.path.join(obj, "pack")
    dirs = [pack_dir, obj]
    try:
        dirs += [e.path for e in os.scandir(obj) if e.is_dir(follow_symlinks=False) and len(e.name) == 2]
    except OSError:
        return out
    for d in dirs:
        try:
            with os.scandir(d) as it:
                for e in it:
                    if not git_temp_name(e.name, d == pack_dir):
                        continue
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if not stat_mod.S_ISREG(st.st_mode) or st.st_uid != my_uid or st.st_mtime > cutoff:
                        continue
                    if not _abandoned_repack_tmp(e.name):
                        continue
                    out.append((d, e.name, st))
        except OSError:
            continue
    return out


def _repo_root(git_dir: str) -> str:
    return os.path.dirname(git_dir) if os.path.basename(git_dir) == ".git" else git_dir


def prune_git_garbage(
    policy: Policy,
    store: LeaseStore | None,
    min_age_hours: float = 24.0,
    dry_run: bool = True,
    live_paths: set[str] | None = None,
) -> dict[str, Any]:
    """Remove git's own abandoned temp files (older than `min_age_hours`, open by no process) under declared roots."""
    cutoff = time.time() - min_age_hours * 3600.0
    my_uid = os.getuid()
    removed: list[dict[str, Any]] = []
    held: list[dict[str, str]] = []
    reclaimed = 0
    l0_ok = {os.path.realpath(p) for p in policy.git_garbage_l0_ok}
    pending: list[tuple[str, list[tuple[str, str, os.stat_result]]]] = []
    for git_dir in discover_git_dirs(policy.git_garbage_roots):
        items = _git_garbage_in(git_dir, cutoff, my_uid)
        if not items:
            continue
        repo = os.path.realpath(_repo_root(git_dir))
        level, why = policy.classify(repo)
        if level == "L0" and repo not in l0_ok:
            # INV-01: an L0 repo is never touched unless the policy names it in git_garbage_l0_ok.
            held.append({"path": git_dir, "reason": f"L0-repo:{why} (opt in via git_garbage_l0_ok)"})
            continue
        pending.append((git_dir, items))

    live: set[str] | None = live_paths
    if pending and live is None:
        if os.path.isdir("/proc"):
            try:
                live = discover_live_proc_paths()
            except ProbeError:
                live = None
        else:
            live = _snapshot_open_paths_darwin()

    for git_dir, items in pending:
        repo_bytes = 0
        repo_files: list[str] = []
        for d, name, st in items:
            path = os.path.join(d, name)
            if _file_is_open(path, live):
                held.append({"path": path, "reason": "open-probe-failed" if live is None else "open-by-process"})
                continue
            if not dry_run:
                try:
                    dfd = os.open(d, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
                    try:
                        cur = os.lstat(name, dir_fd=dfd)
                        if (cur.st_dev, cur.st_ino, cur.st_mtime_ns) != (st.st_dev, st.st_ino, st.st_mtime_ns):
                            held.append({"path": path, "reason": "changed-before-unlink"})
                            continue
                        os.unlink(name, dir_fd=dfd)
                    finally:
                        os.close(dfd)
                except OSError as exc:
                    held.append({"path": path, "reason": f"unlink-failed:{exc}"})
                    continue
            size = int(getattr(st, "st_blocks", 0)) * 512 or st.st_size
            repo_bytes += size
            repo_files.append(name)
            removed.append({"path": path, "bytes": size, "age_h": round((time.time() - st.st_mtime) / 3600, 1)})
        reclaimed += repo_bytes
        if repo_files and not dry_run and store is not None:
            store.record_receipt(
                tenant="local",
                action="PRUNE_GIT_GARBAGE",
                level="L1",
                path=git_dir,
                dest_kind="dropped-git-garbage",
                dest_ref=git_dir,
                proofs=[
                    {"check": "git-temp-prefix", "prefixes": list(GIT_GARBAGE_PREFIXES),
                     "repack_tmp": _REPACK_TMP_RE.pattern, "repack_pid": "dead"},
                    {"check": "age-gt-hours", "hours": min_age_hours},
                    {"check": "no-open-fd", "count": len(repo_files), "bytes": repo_bytes, "sample": repo_files[:10]},
                ],
            )
    return {
        "dry_run": dry_run,
        "removed_count": len(removed),
        "reclaimed_bytes": reclaimed,
        "removed": removed[:50],
        "held": held[:50],
    }


def _running_browser_starts() -> list[float] | None:
    """Start times of running browser main processes (macOS `*.app/Contents/MacOS/<name>`, not helpers)."""
    if platform.system() != "Darwin":
        return []
    if subprocess.check_output is _REAL_CHECK_OUTPUT and platform.system is _REAL_PLATFORM_SYSTEM:
        native_live = resolve_native_fn("native_live_procs")
        if native_live is not None:
            try:
                data = native_live(include_fds=True, include_browsers=True)
            except Exception:
                data = None
            if isinstance(data, dict) and data.get("ok") and isinstance(data.get("browser_starts"), list):
                starts_nat: list[float] = []
                for item in data["browser_starts"]:
                    if isinstance(item, (int, float)) and not isinstance(item, bool):
                        starts_nat.append(float(item))
                    elif isinstance(item, dict):
                        val = item.get("start_ts", item.get("start", item.get("started_at")))
                        if isinstance(val, (int, float)) and not isinstance(val, bool):
                            starts_nat.append(float(val))
                return starts_nat
    try:
        out = subprocess.check_output(
            ["ps", "-axo", "lstart=,args="], text=True, stderr=subprocess.DEVNULL, timeout=5.0
        )
    except (OSError, subprocess.SubprocessError):
        return None  # unknown: every clone is treated as live
    starts: list[float] = []
    for line in out.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        args = parts[5]
        exe = args.split(" --", 1)[0]
        if ".app/Contents/MacOS/" not in exe or "Helper" in exe or "crashpad" in exe:
            continue
        if not any(b in exe for b in BROWSER_HINTS):
            continue
        try:
            starts.append(time.mktime(time.strptime(" ".join(parts[:5]), "%a %b %d %H:%M:%S %Y")))
        except ValueError:
            continue
    return starts


def clone_belongs_to_live_browser(st: os.stat_result, starts: list[float] | None, window_s: float = 1800.0) -> bool:
    """Chromium makes its code-sign clone while the browser process starts up. Keep every clone born within
    `window_s` after a still-running browser started; `starts=None` (process list unreadable) keeps them all."""
    if starts is None:
        return True
    born = getattr(st, "st_birthtime", None) or st.st_mtime
    return any(s - 120.0 <= born <= s + window_s for s in starts)


HEADLESS_BROWSER_MARKERS = (
    "Google Chrome.app/Contents/MacOS/Google Chrome",
    "Chromium.app/Contents/MacOS/Chromium",
    "/google-chrome",
    "/chromium",
    "chrome-headless-shell",
)
DISPOSABLE_BROWSER_TMP_ROOTS = ("/tmp/", "/private/tmp/", "/dev/shm/")
DISPOSABLE_BROWSER_DIR_PREFIXES = ("puppeteer_dev_chrome_profile-", "playwright_", *HOUSE.get("browser_dirs", ()))
PROTECTED_BROWSER_PATH_MARKERS = (
    "Library/Application Support",
    ".config/google-chrome",
    ".config/chromium",
    ".t3/userdata",
)


def _parse_etime_seconds(etime: str) -> int:
    s = (etime or "").strip()
    if not s:
        return 0
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        if not d_part.isdigit():
            return 0
        days = int(d_part)
    parts = s.split(":")
    if not all(p.isdigit() for p in parts):
        return 0
    nums = [int(p) for p in parts]
    if len(nums) == 2:
        return days * 86400 + nums[0] * 60 + nums[1]
    if len(nums) == 3:
        return days * 86400 + nums[0] * 3600 + nums[1] * 60 + nums[2]
    return 0


def _collect_browser_ps_rows() -> list[dict[str, Any]]:
    cmd = (
        ["ps", "-eo", "pid=,ppid=,rss=,etime=,args="]
        if platform.system() == "Linux"
        else ["ps", "-Ao", "pid=,ppid=,rss=,etime=,args="]
    )
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=4.0)
    except (OSError, subprocess.SubprocessError):
        return []
    if r.returncode != 0:
        return []
    return parse_browser_ps_rows(r.stdout)


def parse_browser_ps_rows(raw: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in raw.splitlines():
        m = re.match(r"\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.*)$", line)
        if not m:
            continue
        rows.append(
            {
                "pid": int(m.group(1)),
                "ppid": int(m.group(2)),
                "rss_kb": int(m.group(3)),
                "etime": m.group(4),
                "age_s": _parse_etime_seconds(m.group(4)),
                "args": m.group(5).strip(),
            }
        )
    return rows


def _browser_has_cdp_client(pid: int) -> bool:
    """True when `pid` has any ESTABLISHED TCP client or when lsof is unavailable/errors (fail-closed)."""
    lsof = shutil.which("lsof") or ("/usr/sbin/lsof" if os.path.exists("/usr/sbin/lsof") else None)
    if not lsof:
        return True
    try:
        r = subprocess.run(
            [lsof, "-Pan", "-p", str(pid), "-iTCP", "-sTCP:ESTABLISHED"],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    if r.returncode not in (0, 1):
        return True
    if r.returncode == 1 and (r.stderr or "").strip():
        return True
    lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
    return len(lines) > 1


def _is_disposable_browser_udir(udir: str, home_tmp: str) -> bool:
    if any(m in udir for m in PROTECTED_BROWSER_PATH_MARKERS):
        return False
    if any(udir.startswith(r) for r in (*DISPOSABLE_BROWSER_TMP_ROOTS, home_tmp)):
        return True
    if "/var/folders/" in udir and "/T/" in udir:
        tail = udir.split("/T/", 1)[1]
        return tail.startswith(DISPOSABLE_BROWSER_DIR_PREFIXES)
    return False


def detect_orphaned_headless_browsers(
    procs: list[dict[str, Any]] | None = None,
    min_age_s: int = 600,
    has_cdp_client: Callable[[int], bool] = _browser_has_cdp_client,
) -> list[dict[str, Any]]:
    """INV-17 fail-closed detector for orphaned headless test Chrome/Chromium instances.

    Requires: main browser executable (not `--type=` helper or crashpad), explicit `--headless`, `--user-data-dir=`
    under a disposable temp root (never `.t3/userdata` or user profile), `PPID == 1` (or parent is itself a `PPID == 1`
    orphaned headless browser), `age_s >= min_age_s`, no CDP pipe and `0` established TCP CDP sockets.
    """
    rows = _collect_browser_ps_rows() if procs is None else procs
    home_tmp = os.path.expanduser("~/tmp/")
    children_map: dict[int, list[dict[str, Any]]] = {}
    candidates: list[tuple[dict[str, Any], str]] = []

    for p in rows:
        children_map.setdefault(p["ppid"], []).append(p)
        a = p["args"]
        if "--type=" in a or "chrome_crashpad_handler" in a:
            continue
        if not any(m in a for m in HEADLESS_BROWSER_MARKERS):
            continue
        if not re.search(r"(?:^|\s)--headless(?:=\S+|\s|$)", a):
            continue
        m_udir = re.search(r"--user-data-dir=(\S+)", a)
        if not m_udir:
            continue
        udir = m_udir.group(1).strip("\"'")
        if not _is_disposable_browser_udir(udir, home_tmp):
            continue
        candidates.append((p, udir))

    # A pipe client has no TCP connection. Protect its ancestors too, since reaping
    # a browser also signals every descendant, including nested browsers.
    parents = {p["pid"]: p["ppid"] for p in rows}
    pipe_held: set[int] = set()
    for p in rows:
        if re.search(r"(?:^|\s)--remote-debugging-pipe(?:=|\s|$)", p["args"]):
            pid = p["pid"]
            while pid > 1 and pid in parents and pid not in pipe_held:
                pipe_held.add(pid)
                pid = parents[pid]
    candidates = [(p, udir) for p, udir in candidates if p["pid"] not in pipe_held]
    root_orphan_pids = {p["pid"] for p, _ in candidates if p["ppid"] == 1}
    orphans: list[dict[str, Any]] = []
    for p, udir in candidates:
        if p["ppid"] != 1 and p["ppid"] not in root_orphan_pids:
            continue
        if p["age_s"] < min_age_s:
            continue
        if has_cdp_client(p["pid"]):
            continue
        desc: list[dict[str, Any]] = []
        stack = list(children_map.get(p["pid"], []))
        seen = {p["pid"]}
        while stack:
            cur = stack.pop()
            cpid = cur["pid"]
            if cpid in seen:
                continue
            seen.add(cpid)
            desc.append(cur)
            stack.extend(children_map.get(cpid, []))
        helper_pids = [d["pid"] for d in desc]
        rss_bytes = (p["rss_kb"] + sum(d["rss_kb"] for d in desc)) * 1024
        orphans.append(
            {
                "pid": p["pid"],
                "ppid": p["ppid"],
                "age_s": p["age_s"],
                "etime": p["etime"],
                "user_data_dir": udir,
                "helper_pids": helper_pids,
                "helper_count": len(helper_pids),
                "rss_bytes": rss_bytes,
            }
        )
    return orphans


def reap_orphaned_headless_browsers(
    store: LeaseStore | None = None,
    min_age_s: int = 600,
    dry_run: bool = True,
    procs: list[dict[str, Any]] | None = None,
    has_cdp_client: Callable[[int], bool] = _browser_has_cdp_client,
) -> dict[str, Any]:
    """Terminate verified orphaned 0-CDP-client headless test browser trees so RAM/swap and temp/clone locks release."""
    orphans = detect_orphaned_headless_browsers(procs=procs, min_age_s=min_age_s, has_cdp_client=has_cdp_client)
    stopped_pids: list[int] = []
    helper_pids_all: list[int] = []
    total_rss = sum(int(o["rss_bytes"]) for o in orphans)

    if orphans and not dry_run:
        targets: list[int] = []
        for o in orphans:
            pid = int(o["pid"])
            hpids = [int(h) for h in o.get("helper_pids", [])]
            for h in hpids:
                try:
                    os.kill(h, signal.SIGTERM)
                except OSError:
                    pass
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            stopped_pids.append(pid)
            helper_pids_all.extend(hpids)
            targets.extend(hpids)
            targets.append(pid)

        deadline = time.monotonic() + 1.0
        while targets and time.monotonic() < deadline:
            alive = []
            for t in targets:
                try:
                    os.kill(t, 0)
                    alive.append(t)
                except OSError:
                    pass
            if not alive:
                targets = []
                break
            targets = alive
            time.sleep(0.08)

        for t in targets:
            try:
                os.kill(t, signal.SIGKILL)
            except OSError:
                pass

        if store is not None:
            for o in orphans:
                store.record_receipt(
                    tenant="local",
                    action="REAP_ORPHANED_HEADLESS_BROWSER",
                    level="L1",
                    path=str(o["user_data_dir"]),
                    dest_kind="terminated-orphaned-browser",
                    dest_ref=f"pid:{o['pid']}",
                    proofs=[
                        {"check": "ppid-orphaned", "ppid": o["ppid"]},
                        {"check": "age-gt-seconds", "age_s": o["age_s"], "min_age_s": min_age_s},
                        {"check": "no-cdp-tcp-client", "helper_count": o["helper_count"], "rss_bytes": o["rss_bytes"]},
                    ],
                )

    return {
        "dry_run": dry_run,
        "detected_count": len(orphans),
        "stopped_pids": stopped_pids,
        "helper_count": sum(int(o["helper_count"]) for o in orphans),
        "rss_bytes": total_rss,
        "orphans": orphans[:25],
    }


_GIT_CACHE_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".schema")


def _is_clean_readonly_git_cache(path: str) -> bool:
    """Fail-closed proof that a git cache dir has no dirty state, unpushed commits, or top-level secrets/DBs."""
    if not path or os.path.islink(path) or not os.path.isdir(path):
        return False
    if not os.path.exists(os.path.join(path, ".git")):
        return False
    try:
        with os.scandir(path) as it:
            for entry in it:
                low = entry.name.lower()
                if low.startswith(".env") and not low.endswith(_GIT_CACHE_TEMPLATE_SUFFIXES):
                    return False
                if ".sqlite" in low:
                    return False
    except OSError:
        return False

    git_env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
    try:
        st = subprocess.run(
            ["git", "-C", path, "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=5.0,
            env=git_env,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if st.returncode != 0 or st.stdout.strip():
        return False

    try:
        sym = subprocess.run(
            ["git", "-C", path, "symbolic-ref", "-q", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5.0,
            env=git_env,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if sym.returncode == 1:
        # Detached HEAD: verify HEAD resolves cleanly (reject unborn/corrupt repos).
        try:
            rev = subprocess.run(
                ["git", "-C", path, "rev-parse", "--verify", "-q", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5.0,
                env=git_env,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return rev.returncode == 0 and bool(rev.stdout.strip())
    if sym.returncode != 0:
        return False

    try:
        unpushed = subprocess.run(
            ["git", "-C", path, "log", "--branches", "--not", "--remotes", "--oneline", "-n", "1"],
            capture_output=True,
            text=True,
            timeout=5.0,
            env=git_env,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return unpushed.returncode == 0 and not unpushed.stdout.strip()


def run_native_prunes(policy: Policy, dry_run: bool = True, timeout_s: float = 600.0) -> list[dict[str, Any]]:
    """Run declared tool-native prune commands, each bounded, measuring the real free-space delta."""
    results: list[dict[str, Any]] = []
    eng = detect_engine("/")
    for cmd in policy.native_prunes:
        entry: dict[str, Any] = {"cmd": list(cmd)}
        if dry_run:
            entry["skipped"] = "dry-run"
            results.append(entry)
            continue
        before = eng.fs_health("/").df_free_bytes
        try:
            r = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout_s)
            entry["rc"] = r.returncode
            tail = (r.stdout or r.stderr or "").strip().splitlines()
            entry["tail"] = tail[-1][:200] if tail else ""
        except (OSError, subprocess.SubprocessError) as exc:
            entry["error"] = str(exc)[:200]
        entry["free_delta_bytes"] = eng.fs_health("/").df_free_bytes - before
        results.append(entry)
    return results


FILE_WATCHER = "fseventsd"
RESTART_FILE_WATCHER = ("/usr/bin/sudo", "-n", "/usr/bin/killall", "-TERM", FILE_WATCHER)


def _said(*command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)


def file_watcher() -> tuple[int, int] | None:
    """(pid, bytes) of macOS's file watcher, or None. `top` counts what macOS compressed, too: `ps` showed 2 of 6.5 GiB."""
    try:
        pid = _said("/usr/bin/pgrep", "-x", FILE_WATCHER).stdout.split()[:1]
        rows = _said("/usr/bin/top", "-l", "1", "-pid", *pid, "-stats", "pid,mem").stdout if pid else ""
    except (OSError, subprocess.SubprocessError):
        return None
    found = re.search(r"^(\d+)\s+([\d.]+)([BKMG])[+-]?\s*$", rows, re.M)
    return (int(found[1]), int(float(found[2]) * 1024 ** "BKMG".index(found[3]))) if found else None


def restart_file_watcher(pid: int, wait_s: float = 10.0) -> str:
    """Empty when a new one runs, else what went wrong."""
    try:
        done = _said(*RESTART_FILE_WATCHER)
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)[:200]
    if done.returncode:
        return (done.stderr or done.stdout).strip()[:200] or f"exit {done.returncode}"
    until = time.monotonic() + wait_s
    while time.monotonic() < until:
        now = file_watcher()
        if now and now[0] != pid:
            return ""
        time.sleep(0.5)
    return f"process {pid} did not stop"
