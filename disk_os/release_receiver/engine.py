"""Install, go back, recover. One release at a time, and every step can be cut off and picked up again.

`PENDING` names the step that is about to run. `_undo` is the only way back: a failed install, a power cut and a
manual rollback all go through it, so there is one set of rules for when old data may replace live data.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import errno
import fcntl
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import tempfile
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from . import archive, database, library
from .disk import Disk, sha256_file
from .errors import NeedsHuman, Refused
from .fetch import Fetcher, host_of, save_to
from .state import Home, Json, stamp
from .trust import MANIFEST_MAX_BYTES, KeyStore, arch_name, platform_name, read_manifest, strict_json

STAGE, BACKUP, MIGRATE, FLIP, HEALTHCHECK, COMMITTED = PHASES = (
    "STAGE", "BACKUP", "MIGRATE", "FLIP", "HEALTHCHECK", "COMMITTED")
HALTED = "HALTED_NEEDS_HUMAN"
EXIT_OK, EXIT_REFUSED, EXIT_USAGE, EXIT_WENT_BACK, EXIT_NEEDS_HUMAN = 0, 1, 2, 3, 4
BREAKING = "breaking-no-auto-rollback"
MIN_FREE_MIB = 64
ARTIFACT_MAX_BYTES = 8 << 30
CONFIG_KEYS = frozenset(("profile", "db_path", "library_dir", "sources", "service_stop", "service_start", "health_check"))
MIB = 1 << 20
Answer = Tuple[int, Json]


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class Receiver:
    def __init__(self, root: Path, *, keys: Optional[Path] = None, profile: Optional[str] = None,
                 db_path: Optional[Path] = None, library_dir: Optional[Path] = None, sources: Optional[List[str]] = None,
                 production: bool = True, now: Callable[[], dt.datetime] = utc_now, disk: Optional[Disk] = None,
                 opener: Any = None) -> None:
        root = Path(os.path.realpath(root))
        self.disk = disk or Disk()
        self.home = Home(root, self.disk)
        self.keys_file = keys or root / "keys.json"
        self.now, self.production, self.opener = now, production, opener
        config = self.home.read(root / "config.json") or {}
        if set(config) - CONFIG_KEYS:
            raise Refused("config_invalid", unknown=sorted(set(config) - CONFIG_KEYS))
        self.profile = profile or config.get("profile")
        self.db = self._outside(db_path or config.get("db_path"), "db_path")
        self.library = self._outside(library_dir or config.get("library_dir"), "library_dir")
        self.sources = sources or config.get("sources") or []
        self.commands = {name: config.get(name) for name in ("service_stop", "service_start", "health_check")}
        for name, argv in self.commands.items():
            if argv is not None and not (isinstance(argv, list) and argv and all(isinstance(arg, str) for arg in argv)):
                raise Refused("config_invalid", field=name)

    def _outside(self, value: Any, field: str) -> Optional[Path]:
        """Live data must not sit in the folder this program swaps, and must be a full path."""
        if value is None:
            return None
        if not isinstance(value, (str, Path)) or not os.path.isabs(value):
            raise Refused("config_invalid", field=field, why="needs a full path")
        path, root = Path(os.path.realpath(value)), self.home.root
        if path == root or root in path.parents or path in root.parents:
            raise Refused("config_invalid", field=field, why="must be outside the install folder, and not around it")
        return path

    # ---------------------------------------------------------------- shared pieces

    @contextlib.contextmanager
    def _alone(self) -> Iterator[None]:
        self.home.make()
        fd = os.open(self.home.root / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                if error.errno in (errno.EWOULDBLOCK, errno.EACCES):
                    raise Refused("another_run_is_active") from None
                raise
            yield
        finally:
            os.close(fd)

    def _sweep(self) -> None:
        """Remove unfinished copies this program made. Finished releases and backups are never touched."""
        for folder, pattern in ((self.home.incoming, "*"), (self.home.releases, ".staging-*"), (self.home.backups, ".partial-*")):
            for leftover in folder.glob(pattern):
                self.disk.discard(leftover)

    def _save(self, rec: Json, phase: Optional[str] = None, **facts: Any) -> None:
        rec.update(facts, **({"phase": phase} if phase else {}))
        self.disk.write_json(self.home.pending_file, rec)

    def _paths(self, rec: Json) -> Tuple[Optional[Path], Optional[Path]]:
        """The paths this install began with, whatever the config says now."""
        return tuple(Path(rec[name]) if rec.get(name) else None for name in ("db_path", "library_dir"))  # type: ignore[return-value]

    def _skip(self, db: Optional[Path]) -> frozenset:
        return frozenset(database.sides(db)) if db else frozenset()

    def _scratch(self) -> Path:
        return self.home.incoming / "fingerprint.sqlite"

    def _live(self, rec: Json) -> Tuple[Optional[str], library.Tree]:
        db, folder = self._paths(rec)
        return (database.read_fingerprint(db, self._scratch()) if db else None,
                library.scan(folder, self._skip(db)) if folder else {})

    def _tree(self, rec: Json, which: str) -> library.Tree:
        path = self.home.backups / rec["backup_id"] / f"library.{which}.json"
        return dict(strict_json(path.read_bytes())) if path.exists() else {}

    def _run(self, argv: List[str], cwd: Path, rec: Json, timeout: int, log: str, **paths: Optional[Path]) -> bool:
        """Run a program with a short, known environment. What it prints stays in `logs/` on this machine."""
        env = {"PATH": "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.environ.get("HOME", "/"),
               "LANG": "C.UTF-8", "SISO_RELEASE_ROOT": str(self.home.root), "SISO_RELEASE_VERSION": rec["version"],
               "SISO_RELEASE_SEQUENCE": str(rec["sequence"]), **{name: str(path) for name, path in paths.items() if path}}
        with open(self.home.logs / f"{rec['release_id']}.{log}.log", "ab") as out:
            try:
                child = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out,
                                         stderr=subprocess.STDOUT, start_new_session=True)
            except OSError:
                return False
            try:
                return child.wait(timeout) == 0
            except subprocess.TimeoutExpired:
                return False
            finally:
                if child.returncode is None:  # too slow, or we are being stopped: take its children with it
                    with contextlib.suppress(OSError):
                        os.killpg(child.pid, signal.SIGKILL)
                    child.wait()

    def _service(self, what: str, rec: Json) -> bool:
        argv = self.commands[f"service_{what}"]
        return argv is None or self._run(argv, self.home.root, rec, 120, "service")

    def _meta(self, release_id: Optional[str]) -> Optional[Json]:
        return self.home.read(self.home.releases / release_id / archive.META_NAME) if release_id else None

    def _summary(self, release_id: Optional[str]) -> Optional[Json]:
        meta = self._meta(release_id)
        return meta and meta["release"]

    # ---------------------------------------------------------------- apply

    def apply(self, *, manifest: Optional[Path] = None, artifact: Optional[Path] = None, manifest_name: Optional[str] = None,
              auto_rollback: bool = True, allow_breaking_stop: bool = False, dry_run: bool = False) -> Answer:
        if dry_run:
            return self._apply(manifest, artifact, manifest_name, auto_rollback, allow_breaking_stop, True)
        with self._alone():
            if self.home.pending_file.exists() and not self.home.halted_file.exists():
                code, receipt = self._recover()
                return code or EXIT_WENT_BACK, {**receipt, "ok": False, "error": "recovered_an_interrupted_run_first"}
            self._sweep()
            try:
                return self._apply(manifest, artifact, manifest_name, auto_rollback, allow_breaking_stop, False)
            finally:
                self._sweep()

    def _apply(self, manifest_file: Optional[Path], artifact_file: Optional[Path], manifest_name: Optional[str],
               auto_rollback: bool, allow_breaking_stop: bool, dry_run: bool) -> Answer:
        if self.home.halted_file.exists():
            raise NeedsHuman("halted")
        if self.home.pending_file.exists():
            raise Refused("recovery_needed_first")
        state, keys = self.home.state(), KeyStore.load(self.keys_file)
        state["active"] = self._summary(self.home.pointer("current"))  # the link decides what runs, not our note of it
        if state["db_schema_version"] is None and state["active"]:
            state["db_schema_version"] = state["active"]["schema_version"]
        fetcher = Fetcher(self.sources, self.production, self.opener)
        # A dry run leaves the install folder alone, so its downloads go to the system's temporary folder.
        with contextlib.ExitStack() as stack:
            if dry_run:
                folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="siso-release-")))
            else:
                folder = self.home.incoming
            manifest, origin = self._get_manifest(folder, fetcher, manifest_file, manifest_name, keys, state)
            active = state["active"]
            if active and active["manifest_sha256"] == manifest["_digest"]:
                return EXIT_OK, {"ok": True, "action": "already_current", "changed": False, "release": active["release_id"]}
            self._check_host(manifest, state)
            can_go_back = self._check_way_back(manifest, state, auto_rollback, allow_breaking_stop)
            local = artifact_file or (manifest_file.parent / manifest["artifact_name"] if manifest_file and not self.sources else None)
            package, came_from = self._get_artifact(folder, fetcher, local, manifest)
            files = archive.inspect(package)
            health = self._health_command(manifest, files)
            self._check_space(manifest, sum(files.values()))
            release_id = f"{manifest['version']}-seq{manifest['sequence']}"
            facts = {"release": release_id, "sequence": manifest["sequence"], "key_id": manifest["key_id"],
                     "manifest_from": origin, "artifact_from": came_from, "auto_rollback": can_go_back}
            if dry_run:
                return EXIT_OK, {"ok": True, "action": "would_apply", "changed": False, **facts}
            code, receipt = self._install(manifest, package, release_id, health, state, auto_rollback)
            return code, {**receipt, **facts}

    def _get_manifest(self, folder: Path, fetcher: Fetcher, file: Optional[Path], name: Optional[str], keys: KeyStore,
                      state: Json) -> Tuple[Json, str]:
        """The first place with a manifest we may install wins. A bad copy in one place never hides a good one in the next."""
        system, arch = platform_name(platform.system()), arch_name(platform.machine())
        name = name or f"bedrock-machine-{system}-{arch}.json"
        installed = state["active"] and state["active"]["manifest_sha256"]
        running: Optional[Tuple[Json, str]] = None
        places = [None] if file else fetcher.sources
        if not places:
            raise Refused("no_source", why="give --manifest or --source, or set sources in config.json")
        refusals = []
        for place in places:
            try:
                if file:
                    try:
                        with open(file, "rb") as handle:
                            raw = handle.read(MANIFEST_MAX_BYTES + 1)
                    except OSError as error:
                        raise Refused("manifest_unreadable", why=type(error).__name__) from None
                else:
                    save_to(fetcher, str(place), name, folder / "manifest.json", MANIFEST_MAX_BYTES)
                    raw = (folder / "manifest.json").read_bytes()
                manifest = read_manifest(raw, keys, self.now(), installed)
                found = manifest, host_of(str(place)) if place else "file"
                if manifest["_digest"] == installed:  # nothing new here, but the next place may be ahead
                    running = found
                    continue
                if manifest["sequence"] <= state["highest_sequence"]:
                    raise Refused("sequence_not_newer", sequence=manifest["sequence"], highest_sequence=state["highest_sequence"])
                return found
            except Refused as refusal:
                refusals.append((place, refusal))
        if running:
            return running
        if len(refusals) == 1:
            raise refusals[0][1]
        raise Refused("no_source_has_a_good_manifest", tried=[
            {"host": host_of(str(place)), "error": refusal.code} for place, refusal in refusals])

    def _get_artifact(self, folder: Path, fetcher: Fetcher, file: Optional[Path], manifest: Json) -> Tuple[Path, str]:
        """Always work on our own copy: the file that was hashed is the file that is unpacked."""
        package, tried = folder / "artifact.tar.gz", []
        room = max(0, shutil.disk_usage(folder).free - self._floor(manifest) * MIB)
        for place in [None] if file else fetcher.sources:
            try:
                if file:
                    try:
                        if file.stat().st_size > room:
                            raise Refused("disk_too_full")
                        shutil.copyfile(file, package)
                    except OSError as error:
                        raise Refused("artifact_unreadable", why=type(error).__name__) from None
                else:
                    save_to(fetcher, str(place), manifest["artifact_name"], package, min(room, ARTIFACT_MAX_BYTES))
                if sha256_file(package) != manifest["artifact_sha256"]:
                    raise Refused("artifact_sha256_mismatch")
                return package, host_of(str(place)) if place else "file"
            except Refused as refusal:
                tried.append((place, refusal))
        if len(tried) == 1:
            raise tried[0][1]
        if not tried:
            raise Refused("no_source", why="give --artifact or --source")
        raise Refused("no_source_has_the_artifact", tried=[
            {"host": host_of(str(place)), "error": refusal.code} for place, refusal in tried])

    def _check_host(self, manifest: Json, state: Json) -> None:
        if not self.profile:
            raise Refused("profile_not_set", why="set profile in config.json or give --profile")
        host = {"profile": self.profile, "platform": platform_name(platform.system()), "arch": arch_name(platform.machine())}
        for field, mine in host.items():
            if manifest[field] != mine:
                raise Refused(f"wrong_{field}", manifest=manifest[field], machine=mine)
        have, new = state["db_schema_version"], manifest["schema_version"]
        if have is not None and new < have:
            raise Refused("schema_older_than_database", database=have, manifest=new)
        if have is not None and new != have and manifest["db_migration_mode"] == "none":
            raise Refused("schema_changes_but_mode_is_none", database=have, manifest=new)
        for name in ("current", "previous"):
            self.home.pointer(name)

    def _way_back(self, rec: Json) -> Optional[str]:
        """Why the old code may not come back after the flip, or None when it may."""
        if rec["db_migration_mode"] == BREAKING:
            return "breaking_migration"
        before = rec["previous"]
        if before and before["schema_version"] < rec["min_compatible_schema_version"]:
            return "previous_release_cannot_read_new_schema"
        return None

    def _check_way_back(self, manifest: Json, state: Json, auto_rollback: bool, allow_breaking_stop: bool) -> bool:
        why = self._way_back({**manifest, "previous": state["active"]})
        if why and auto_rollback and not allow_breaking_stop:
            raise Refused("automatic_rollback_impossible", why=why,
                          fix="a person must accept that a failed health check stops this machine: --allow-breaking-stop")
        return auto_rollback and why is None

    def _health_command(self, manifest: Json, files: Dict[str, int]) -> Json:
        if "migrate" in manifest:
            if manifest["migrate"]["command"] not in files:
                raise Refused("command_not_in_artifact", command=manifest["migrate"]["command"])
            if not self.db:
                raise Refused("migration_needs_a_database", why="set db_path in config.json or give --db-path")
        health = manifest.get("health_check")
        if health is None:
            if not self.commands["health_check"]:
                raise Refused("no_health_check", why="a release that nothing checks cannot be called healthy")
            return {"argv": self.commands["health_check"]}
        if health["command"] not in files:
            raise Refused("command_not_in_artifact", command=health["command"])
        return dict(health)

    def _floor(self, manifest: Json) -> int:
        return max(MIN_FREE_MIB, manifest["min_free_mib"])

    def _check_space(self, manifest: Json, unpacked: int) -> None:
        copies = 3 if "migrate" in manifest else 2  # the backup, one to read back, and the one that is migrated
        data = database.size(self.db) * copies if self.db else 0
        if self.library and self.library.is_dir():
            data += (copies - 1) * sum(path.lstat().st_size for path in self.library.rglob("*") if path.is_file())
        place = self.home.root
        while not place.exists():
            place = place.parent
        free, need = shutil.disk_usage(place).free // MIB, self._floor(manifest) + (unpacked + data) // MIB + 1
        if free < need:
            raise Refused("disk_too_full", free_mib=free, need_mib=need)

    def _install(self, manifest: Json, package: Path, release_id: str, health: Json, state: Json, auto_rollback: bool) -> Answer:
        now = self.now()
        sequence = manifest["sequence"]
        rec: Json = {
            "phase": STAGE, "release_id": release_id, "started_at": stamp(now), "auto_rollback": auto_rollback, "health": health,
            "manifest_sha256": manifest["_digest"], "migrate": manifest.get("migrate"), "migrated": False,
            "previous": self._summary(self.home.pointer("current")), "prior_previous_id": self.home.pointer("previous"),
            "db_schema_before": state["db_schema_version"], "backup_id": f"{now.strftime('%Y%m%dT%H%M%SZ')}-seq{sequence}",
            "db_path": self.db and str(self.db), "library_dir": self.library and str(self.library),
            **{name: manifest[name] for name in ("version", "sequence", "schema_version", "min_compatible_schema_version",
                                                 "db_migration_mode")}}
        # From here the number is used up, whatever happens next.
        self.home.burn(now, sequence, release_id)
        self._save(rec)
        try:
            self._stage(rec, manifest, package)
            self._save(rec, BACKUP)
            self._backup(rec)
            self._save(rec, MIGRATE)
            self._migrate(rec)
            self._save(rec, FLIP)
            self._flip(rec)
            self._save(rec, HEALTHCHECK)
            if not self._service("start", rec):
                raise Refused("service_did_not_start")
            if not self._healthy(rec):
                raise Refused("health_check_failed")
        except Exception as error:  # a fault of any kind must not leave a client on a half-installed release
            return self._undo(rec, _code(error))
        self._save(rec, COMMITTED)
        self._commit(rec)
        return EXIT_OK, {"ok": True, "action": "applied", "changed": True, "backup": rec["backup_id"],
                         "outbound_paused": self.home.pause_file.exists()}

    def _stage(self, rec: Json, manifest: Json, package: Path) -> None:
        staging = self.home.releases / f".staging-{rec['release_id']}"
        self.disk.mkdir(staging)
        archive.unpack(package, staging, self.disk)
        release = {name: rec[name] for name in ("release_id", "version", "sequence", "schema_version", "manifest_sha256")}
        self.disk.write_json(staging / archive.META_NAME, {
            "release": release, "manifest": {key: value for key, value in manifest.items() if key != "_digest"}})
        self.disk.rename(staging, self.home.releases / rec["release_id"])

    def _backup(self, rec: Json) -> None:
        if not self._service("stop", rec):
            raise Refused("service_did_not_stop")
        db, folder = self._paths(rec)
        partial = self.home.backups / f".partial-{rec['backup_id']}"
        self.disk.mkdir(partial, 0o700)
        facts = database.snapshot(db, partial / "db.sqlite", self.disk) if db else {}
        tree = library.scan(folder, self._skip(db)) if folder else {}
        if folder:
            library.mirror(folder, partial / "library", tree, self.disk)
            if library.scan(partial / "library") != tree:
                raise Refused("library_changed_during_backup", why="stop what writes to it: set service_stop in config.json")
            self.disk.write_json(partial / "library.pre.json", tree)
        self.disk.write_json(partial / "snapshot.json", {
            "snapshot_id": rec["backup_id"], "release_id": rec["release_id"], "sequence": rec["sequence"], "taken_at": rec["started_at"],
            "db_path": rec["db_path"], "library_dir": rec["library_dir"], "library_sha256": library.digest(tree), **facts})
        self.disk.rename(partial, self.home.backups / rec["backup_id"])
        rec.update(snapshot=facts, db_pre=facts.get("content"), db_flip=None, library_pre=library.digest(tree))

    def _migrate(self, rec: Json) -> None:
        """Migrate a copy, then publish it in one transaction, and only if the live data is still what was backed up."""
        db, folder = self._paths(rec)
        backup = self.home.backups / rec["backup_id"]
        if not rec["migrate"]:
            live, tree = self._live(rec)
            self._remember(rec, live, tree)
            return
        assert db is not None  # _health_command refused the release otherwise
        work = self.home.incoming / "migrate"
        work.mkdir()
        if rec["db_pre"] != database.ABSENT:
            shutil.copyfile(backup / "db.sqlite", work / "db.sqlite")
        if folder:
            library.mirror(backup / "library", work / "library", self._tree(rec, "pre"), self.disk)
        release, spec = self.home.releases / rec["release_id"], rec["migrate"]
        if not self._run([str(release / spec["command"]), *spec.get("args", [])], release, rec, spec.get("timeout_s", 600), "migrate",
                         SISO_DB_PATH=work / "db.sqlite", SISO_LIBRARY_DIR=work / "library" if folder else None):
            raise Refused("migration_failed")
        facts = database.snapshot(work / "db.sqlite", work / "ready.sqlite", self.disk)
        if facts["content"] == database.ABSENT:
            raise Refused("migration_removed_the_database")
        tree = library.scan(work / "library") if folder else {}
        self._remember(rec, facts["content"], tree)
        rec["migrated"] = True
        same_library = not folder or library.digest(library.scan(folder, self._skip(db))) == rec["library_pre"]
        if rec["db_pre"] == database.ABSENT:
            if not same_library:
                raise Refused("library_changed_during_migration")
            self._save(rec, publishing=True)
            try:
                database.create(db, work / "ready.sqlite", self._new_db(rec, db), self.disk)
            except Refused:
                self._save(rec, publishing=False)
                raise
            if folder:
                library.mirror(work / "library", folder, tree, self.disk, self._skip(db))
            return
        with database.hold(db) as live:
            if not same_library or database.fingerprint(live, self._scratch()) != rec["db_pre"]:
                raise Refused("data_changed_during_migration", why="stop what writes to it: set service_stop in config.json")
            self._save(rec, publishing=True)
            database.overwrite(live, work / "ready.sqlite", rec["db_flip"], self._scratch(), self.disk)
            if folder:
                library.mirror(work / "library", folder, tree, self.disk, self._skip(db))

    def _remember(self, rec: Json, db: Optional[str], tree: library.Tree) -> None:
        """Write down exactly what the data looks like at the flip. Any difference later is somebody's work."""
        self.disk.write_json(self.home.backups / rec["backup_id"] / "library.flip.json", tree)
        rec.update(db_flip=db, library_flip=library.digest(tree))

    def _new_db(self, rec: Json, db: Path) -> Path:
        return db.with_name(f".{db.name}.new-seq{rec['sequence']}")

    def _flip(self, rec: Json) -> None:
        self.home.point("previous", rec["previous"] and rec["previous"]["release_id"])
        self.home.point("current", rec["release_id"])

    def _healthy(self, rec: Json) -> bool:
        self.disk.tick("health check")
        health, release = rec["health"], self.home.releases / rec["release_id"]
        db, folder = self._paths(rec)
        argv = health.get("argv") or [str(release / health["command"]), *health.get("args", [])]
        return self._run(argv, release, rec, health.get("timeout_s", 60), "health", SISO_DB_PATH=db, SISO_LIBRARY_DIR=folder)

    def _commit(self, rec: Json) -> None:
        """Everything here can run twice."""
        rec = {key: value for key, value in rec.items() if key not in ("unwinding", "restoring", "manual", "keep_live_data", "reason")}
        meta = self._meta(rec["release_id"])
        assert meta is not None
        self.disk.write_json(self.home.releases / rec["release_id"] / archive.META_NAME, {**meta, "install": rec})
        self.home.save_state(self.now(), active=meta["release"], previous=rec["previous"], db_schema_version=rec["schema_version"])
        self.home.journal(self.now(), "applied", release_id=rec["release_id"], sequence=rec["sequence"], backup_id=rec["backup_id"])
        self.disk.unlink(self.home.pending_file)

    # ---------------------------------------------------------------- the way back

    def _undo(self, rec: Json, reason: str) -> Answer:
        """Bring the release before back, or stop for a person. Can be cut off and run again at any point."""
        phase, flipping = rec["phase"], rec["phase"] in (FLIP, HEALTHCHECK)
        touched = flipping or bool(rec.get("publishing"))
        # In FLIP the link tells whether the new code could have run. If it never did, this is still a plain undo,
        # and stopping here would leave the old code on a database it may not be able to open.
        live_release = phase == HEALTHCHECK or (phase == FLIP and self._is_current(rec))
        if touched:
            self._service("stop", rec)
        if live_release and not rec.get("manual"):
            why = self._way_back(rec) or (None if rec["auto_rollback"] else "automatic_rollback_is_off")
            if why:
                return self._halt(rec, reason, why)
        with contextlib.ExitStack() as held:
            put_db = put_library = False
            live: Any = None
            if touched and not rec.get("keep_live_data"):
                try:
                    put_db, put_library = self._what_to_restore(rec, flipping)
                    if put_db:
                        # Hold the database from this last look until the old content is back.
                        live = held.enter_context(database.hold(self._paths(rec)[0]))
                        if database.fingerprint(live, self._scratch()) not in self._expected(rec):
                            raise NeedsHuman("data_written_after_the_flip")
                except Exception as error:
                    if _code(error) == "database_in_use" and rec.get("manual") and not rec.get("unwinding"):
                        self.disk.unlink(self.home.pending_file)  # nothing changed and the release still works
                        self._service("start", rec)
                        raise
                    return self._halt(rec, reason, _code(error))
            restored = bool(put_db or put_library or rec.get("restoring"))
            self._save(rec, unwinding=True, reason=reason, restoring=restored)
            if put_db or put_library:
                self.home.pause(self.now(), "data_restored", restored_snapshot_id=rec["backup_id"], release_id=rec["release_id"])
            if flipping:
                self._point_back(rec)
            try:
                self._restore(rec, live, put_db, put_library)
            except Exception as error:
                return self._halt(rec, reason, _code(error))
        schema = rec["schema_version"] if rec.get("keep_live_data") else rec["db_schema_before"]
        return self._settle(rec, reason, "rolled_back", restored, schema, failed_phase=phase)

    def _is_current(self, rec: Json) -> bool:
        return self.home.pointer("current") == rec["release_id"]

    def _expected(self, rec: Json) -> Tuple[Any, ...]:
        """After the flip only the flip's content proves that nobody wrote. Mid-publish or mid-restore either side may be there."""
        halfway = rec.get("unwinding") or rec["phase"] == MIGRATE
        return (rec["db_flip"], rec["db_pre"]) if halfway else (rec["db_flip"],)

    def _what_to_restore(self, rec: Json, flipped: bool) -> Tuple[bool, bool]:
        """Compare live data with what we recorded. Raises when it holds anything we did not put there."""
        db, tree = self._live(rec)
        now = library.digest(tree)
        halfway = rec.get("unwinding") or not flipped
        mine = now == rec["library_flip"] or (halfway and library.between(tree, self._tree(rec, "pre"), self._tree(rec, "flip")))
        if db not in self._expected(rec) or not mine:
            raise NeedsHuman("data_written_after_the_flip" if flipped else "data_written_during_migration")
        if not rec["migrated"]:  # we changed nothing, so the live data is the data to keep
            return False, False
        return db != rec["db_pre"], now != rec["library_pre"]

    def _restore(self, rec: Json, live: Any, put_db: bool, put_library: bool) -> None:
        db, folder = self._paths(rec)
        backup = self.home.backups / rec["backup_id"]
        if put_db and rec["db_pre"] == database.ABSENT:
            assert db is not None
            database.set_aside(live, db, db.with_name(f"{db.name}.undone-seq{rec['sequence']}"), self.disk)
        elif put_db:
            if sha256_file(backup / "db.sqlite") != rec["snapshot"]["pre_flip_db_sha256"]:
                raise NeedsHuman("backup_is_damaged")
            database.overwrite(live, backup / "db.sqlite", rec["db_pre"], self._scratch(), self.disk)
        if put_library and folder:
            want = self._tree(rec, "pre")
            if library.scan(backup / "library") != want:
                raise NeedsHuman("backup_is_damaged")
            library.mirror(backup / "library", folder, want, self.disk, self._skip(db))

    def _point_back(self, rec: Json) -> None:
        self.home.point("current", rec["previous"] and rec["previous"]["release_id"])
        self.home.point("previous", rec["prior_previous_id"])

    def _settle(self, rec: Json, reason: str, action: str, restored: bool, schema: Any, **facts: Any) -> Answer:
        """Quarantine the release, record where we are, and let the old code run."""
        release_id = rec["release_id"]
        cell = self.home.quarantine / release_id
        if not cell.exists() and (self.home.releases / release_id).is_dir():
            self.disk.rename(self.home.releases / release_id, cell)
        self.disk.mkdir(cell)  # a release that never finished unpacking still gets its record
        self.disk.write_json(cell / ".quarantine.json", {"release_id": release_id, "sequence": rec["sequence"], "reason": reason,
                                                         "quarantined_at": stamp(self.now())})
        if rec.get("db_path"):
            self.disk.discard(self._new_db(rec, Path(rec["db_path"])))
        active = self._summary(self.home.pointer("current"))
        self.home.save_state(self.now(), highest=rec["sequence"], active=active,
                             previous=self._summary(self.home.pointer("previous")), db_schema_version=schema)
        self.home.journal(self.now(), action, release_id=release_id, sequence=rec["sequence"], reason=reason, restored=restored)
        self.disk.unlink(self.home.pending_file)
        self.disk.unlink(self.home.halted_file)
        started = self._service("start", rec) if active else True
        return EXIT_WENT_BACK, {
            "ok": False, "action": action, "changed": True, "error": reason, "active": active and active["release_id"],
            "quarantined": f"quarantine/{release_id}", "restored_snapshot": rec["backup_id"] if restored else None,
            "outbound_paused": self.home.pause_file.exists(), "service_started": started, **facts}

    def _halt(self, rec: Json, reason: str, why: str) -> Answer:
        """Change no data. Hold sending, keep the evidence, and say what a person can choose."""
        rec["reason"] = reason
        self.home.pause(self.now(), "halted", snapshot_id=rec["backup_id"], release_id=rec["release_id"], why=why)
        self.disk.write_json(self.home.halted_file, {
            "state": HALTED, "halted_at": stamp(self.now()), "reason": reason, "why": why, "phase": rec["phase"],
            "release_id": rec["release_id"], "backup": f"backups/{rec['backup_id']}", "release_is_current": self._is_current(rec), "install": rec,
            "choices": ["recover --resolve keep-current", "recover --resolve flip-back", "recover --resolve restore-snapshot"]})
        self.home.save_state(self.now(), highest=rec["sequence"])
        self.home.journal(self.now(), "halted", release_id=rec["release_id"], sequence=rec["sequence"], reason=reason, why=why)
        self.disk.unlink(self.home.pending_file)
        return self._halted()

    def _halted(self) -> Answer:
        note = self.home.read(self.home.halted_file) or {}
        return EXIT_NEEDS_HUMAN, {
            "ok": False, "action": "halted", "state": HALTED, "outbound_paused": self.home.pause_file.exists(),
            "active": self.home.pointer("current"),
            **{name: note.get(name) for name in ("reason", "why", "phase", "release_id", "release_is_current", "backup", "choices")}}

    # ---------------------------------------------------------------- recover, rollback, status, resume

    def recover(self, *, resolve: Optional[str] = None, operator: Optional[str] = None, dry_run: bool = False) -> Answer:
        if dry_run:
            pending = self.home.read(self.home.pending_file)
            return EXIT_OK, {"ok": True, "action": "would_recover" if pending else "nothing_to_recover", "changed": False,
                             "phase": pending and pending["phase"], "halted": self.home.halted_file.exists()}
        with self._alone():
            if resolve:
                return self._resolve(resolve, _named(operator))
            code, receipt = self._recover()
            if code == EXIT_WENT_BACK:  # asked to make it safe, and it is
                return EXIT_OK, {**receipt, "ok": True, "action": "recovered"}
            return code, receipt

    def _recover(self) -> Answer:
        self._sweep()
        if self.home.halted_file.exists():
            self.disk.unlink(self.home.pending_file)
            return self._halted()
        rec = self.home.read(self.home.pending_file)
        if rec is None:
            return EXIT_OK, {"ok": True, "action": "nothing_to_recover", "changed": False}
        if rec.get("phase") not in PHASES:
            raise NeedsHuman("unreadable_record", file=self.home.pending_file.name)
        if rec["phase"] == COMMITTED:
            self._commit(rec)
            return EXIT_OK, {"ok": True, "action": "recovered", "changed": True, "active": rec["release_id"], "phase": COMMITTED,
                             "service_started": self._service("start", rec)}
        code, receipt = self._undo(rec, rec.get("reason") or f"interrupted_at_{rec['phase'].lower()}")
        self._sweep()
        return code, receipt

    def _resolve(self, choice: str, operator: str) -> Answer:
        """A person decided. Each step can run again if this is cut off, because HALTED goes last."""
        note = self.home.read(self.home.halted_file)
        if note is None:
            raise Refused("not_halted")
        rec = note["install"]
        self._sweep()
        self.home.journal(self.now(), "resolve", choice=choice, operator=operator, release_id=rec["release_id"])
        if choice == "keep-current" and note["release_is_current"]:
            self._commit(rec)
            self.disk.unlink(self.home.halted_file)
            return EXIT_OK, {"ok": True, "action": "resolved", "active": rec["release_id"], "service_started": self._service("start", rec),
                             "outbound_paused": self.home.pause_file.exists()}
        restored, schema = False, rec["schema_version"] if touched_schema(rec) else rec["db_schema_before"]
        if choice == "restore-snapshot":
            self._restore_by_hand(rec)
            restored, schema = True, rec["db_schema_before"]
        elif choice == "flip-back" and self._way_back(rec):
            raise Refused("old_code_cannot_read_this_database", why=self._way_back(rec))
        if rec["phase"] in (FLIP, HEALTHCHECK):
            self._point_back(rec)
        _, receipt = self._settle(rec, note["reason"], "resolved", restored, schema)
        return EXIT_OK, {**receipt, "ok": True}

    def _restore_by_hand(self, rec: Json) -> None:
        """Later writes do leave the live database here, so they are copied to their own backup first."""
        self._service("stop", rec)
        db, folder = self._paths(rec)
        aside = self.home.backups / f"{self.now().strftime('%Y%m%dT%H%M%SZ')}-seq{rec['sequence']}-replaced"
        self.disk.mkdir(aside, 0o700)
        with contextlib.ExitStack() as held:
            live: Any = None
            if db and db.exists():
                live = held.enter_context(database.hold(db))
                database.copy_to(live, aside / "db.sqlite")
                self.disk.sync_path(aside / "db.sqlite")
            elif db and rec["db_pre"] != database.ABSENT:
                raise Refused("live_database_is_missing")
            if folder:
                library.mirror(folder, aside / "library", library.scan(folder, self._skip(db)), self.disk)
            self.home.pause(self.now(), "data_restored", restored_snapshot_id=rec["backup_id"], release_id=rec["release_id"])
            self._restore(rec, live, live is not None, folder is not None)

    def rollback(self, *, keep_live_data: bool = False, operator: Optional[str] = None, dry_run: bool = False) -> Answer:
        """Go back from a release that was already accepted. The same rules apply as after a failed health check."""
        if self.home.halted_file.exists():
            raise NeedsHuman("halted")
        if keep_live_data:
            operator = _named(operator)
        if self.home.pending_file.exists():
            raise Refused("recovery_needed_first")
        meta = self._meta(self.home.pointer("current"))
        if not meta or "install" not in meta or not meta["install"]["previous"]:
            raise Refused("no_previous_release")
        rec = {**meta["install"], "phase": HEALTHCHECK, "manual": True, "keep_live_data": keep_live_data, "reason": "manual_rollback"}
        if not (self.home.releases / rec["previous"]["release_id"]).is_dir():
            raise Refused("no_previous_release")
        if self._way_back(rec):
            raise Refused("old_code_cannot_read_this_database", why=self._way_back(rec))
        if dry_run:
            return EXIT_OK, {"ok": True, "action": "would_roll_back", "changed": False, "from": rec["release_id"],
                             "to": rec["previous"]["release_id"]}
        with self._alone():
            self.home.journal(self.now(), "rollback_asked", release_id=rec["release_id"], keep_live_data=keep_live_data, operator=operator)
            self._save(rec)
            code, receipt = self._undo(rec, "manual_rollback")
            self._sweep()
        return (EXIT_OK, {**receipt, "ok": True}) if code == EXIT_WENT_BACK else (code, receipt)

    def status(self) -> Answer:
        state = self.home.state()
        pending, halted = self.home.read(self.home.pending_file), self.home.halted_file.exists()
        try:
            keys: Any = KeyStore.load(self.keys_file).summary()
        except Refused as refusal:
            keys = {"error": refusal.code}
        return EXIT_NEEDS_HUMAN if halted else EXIT_OK, {
            "ok": not halted and pending is None, "action": "status", "state": HALTED if halted else "PENDING" if pending else "READY",
            "highest_sequence": state["highest_sequence"], "active": state["active"], "previous": state["previous"],
            "db_schema_version": state["db_schema_version"], "pending_phase": pending and pending.get("phase"),
            "outbound_paused": self.home.pause_file.exists(), "halted": self._halted()[1] if halted else None, "keys": keys}

    def clear_outbound_pause(self, reconciled_by: Optional[str], dry_run: bool = False) -> Answer:
        operator = _named(reconciled_by)
        if self.home.halted_file.exists() or self.home.pending_file.exists():
            raise NeedsHuman("resolve_the_release_first")
        if not self.home.pause_file.exists():
            return EXIT_OK, {"ok": True, "action": "not_paused", "changed": False}
        if dry_run:
            return EXIT_OK, {"ok": True, "action": "would_clear_outbound_pause", "changed": False}
        with self._alone():
            held = self.home.read(self.home.pause_file)
            self.home.journal(self.now(), "outbound_pause_cleared", reconciled_by=operator, pause=held)
            self.disk.unlink(self.home.pause_file)
        return EXIT_OK, {"ok": True, "action": "outbound_pause_cleared", "changed": True, "reconciled_by": operator}


def touched_schema(rec: Json) -> bool:
    """Whether the live database may already have the new schema: after the flip, or while a migration was being published."""
    return rec["phase"] in (FLIP, HEALTHCHECK) or bool(rec.get("publishing"))


def _code(error: Exception) -> str:
    return error.code if isinstance(error, Refused) else type(error).__name__


def _named(operator: Optional[str]) -> str:
    if not operator or not operator.strip():
        raise Refused("operator_needed", why="name the person who decided")
    return operator.strip()[:200]
