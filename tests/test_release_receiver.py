"""The release receiver against bad releases, bad luck and power cuts. Real files, real SQLite, real child processes."""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import functools
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from disk_os.release_receiver import ed25519
from disk_os.release_receiver.disk import Disk
from disk_os.release_receiver.engine import PHASES, Receiver
from disk_os.release_receiver.errors import NeedsHuman, Refused
from disk_os.release_receiver.fetch import Fetcher, check_url
from disk_os.release_receiver.trust import arch_name, canonical_bytes, platform_name

REPO = Path(__file__).resolve().parents[1]
CLI = REPO / "bin/siso-release-receive"
SYSTEM, ARCH = platform_name(platform.system()), arch_name(platform.machine())
MIGRATE_V2 = """
db.execute("ALTER TABLE orders ADD COLUMN note TEXT")
db.execute("PRAGMA user_version=2")
if library:
    with open(os.path.join(library, "index-v2.txt"), "w") as index: index.write("built by the migration")
"""
WRITE_ORDER = 'db.execute("INSERT INTO orders(item) VALUES (\'sold after the flip\')")\n'


class PowerCut(BaseException):
    """Not an Exception, so no handler in the receiver can tidy up after it."""


class CutDisk(Disk):
    """Loses power at the nth step. After that nothing works, not even clean-up."""

    def __init__(self, at: int = -1) -> None:
        super().__init__(self._step, full_sync=False)
        self.at, self.steps, self.dead = at, [], False

    def _step(self, name: str) -> None:
        self._alive()
        self.steps.append(name)
        if len(self.steps) - 1 == self.at:
            self.dead = True
            raise PowerCut(name)

    def _alive(self) -> None:
        if self.dead:
            raise PowerCut("already off")

    def discard(self, path: Path) -> None:
        self._alive()
        super().discard(path)

    def sync_fd(self, fd: int) -> None:
        self._alive()  # the cut is made up, so there is no drive cache to empty


@functools.lru_cache(maxsize=None)
def public_key(seed: str) -> bytes:
    return _encode(ed25519.multiply(_secret(seed)[0], ed25519.BASE))


def _secret(seed: str) -> tuple:
    digest = hashlib.sha512(hashlib.sha256(seed.encode()).digest()).digest()
    return (int.from_bytes(digest[:32], "little") & ((1 << 254) - 8)) | (1 << 254), digest[32:]


def _encode(point: tuple) -> bytes:
    x, y, z, _ = point
    inverse = pow(z, ed25519.P - 2, ed25519.P)
    return (y * inverse % ed25519.P | (x * inverse % ed25519.P & 1) << 255).to_bytes(32, "little")


def sign(seed: str, message: bytes) -> bytes:
    scalar, prefix = _secret(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % ed25519.L
    big_r = _encode(ed25519.multiply(r, ed25519.BASE))
    h = int.from_bytes(hashlib.sha512(big_r + public_key(seed) + message).digest(), "little") % ed25519.L
    return big_r + ((r + h * scalar) % ed25519.L).to_bytes(32, "little")


def program(body: str = "") -> bytes:
    if body in ("", "sys.exit(1)"):  # most only say yes or no
        return f"#!/bin/sh\nexit {len(body) and 1}\n".encode()
    return (f"#!{sys.executable} -IS\nimport os, sqlite3, sys\nlibrary = os.environ.get('SISO_LIBRARY_DIR')\n"
            f"path = os.environ.get('SISO_DB_PATH')\ndb = path and sqlite3.connect(path, isolation_level=None)\n{body}\n").encode()


def tarball(files: dict) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name, content in files.items():
            info = content if isinstance(content, tarfile.TarInfo) else tarfile.TarInfo(name)
            if isinstance(content, bytes):
                info.size, info.mode = len(content), 0o755 if name.startswith("bin/") else 0o644
            archive.addfile(info, io.BytesIO(content) if isinstance(content, bytes) else None)
    return out.getvalue()


class Box(unittest.TestCase):
    """One made-up client machine: a WAL database, a library folder and two trusted keys."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.build(Path(self.temp.name).resolve() / "box")

    def build(self, base: Path, database: bool = True) -> None:
        self.base, self.root, self.out = base, base / "install", base / "releases-host"
        self.db, self.library = base / "data/shop.sqlite", base / "data/library"
        for folder in (self.root, self.out, self.library / "photos"):
            folder.mkdir(parents=True)
        (self.library / "photos/one.txt").write_text("first photo")
        (self.library / "readme.txt").write_text("acme-shop library")
        if database:
            with contextlib.closing(sqlite3.connect(self.db, isolation_level=None)) as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, item TEXT)")
                db.execute("INSERT INTO orders(item) VALUES ('before any release')")
                db.execute("PRAGMA user_version=1")
        self.trust({"rel-a": ("active", "a"), "rel-b": ("next", "b"), "rel-old": ("revoked", "old")})
        self.configure()

    def trust(self, keys: dict) -> None:
        (self.root / "keys.json").write_text(json.dumps({"schema": "siso.bedrock-machine-keys/1", "keys": {
            name: {"status": status, "public_key": "ed25519:" + base64.b64encode(public_key(seed)).decode()}
            for name, (status, seed) in keys.items()}}))

    def configure(self, **more) -> None:
        (self.root / "config.json").write_text(json.dumps(
            {"profile": "demo-client", "db_path": str(self.db), "library_dir": str(self.library), **more}))

    def release(self, sequence: int, *, seed: str = "a", files: dict = {}, health: str = "", migrate: str = "", unsigned: dict = {},
                folder: Path = None, **fields) -> Path:
        """Pack and sign a release. `unsigned` is changed after signing."""
        folder = folder or self.out / f"r{sequence}"
        folder.mkdir(exist_ok=True)
        package = tarball({"bin/health": program(health), "app.txt": f"code {sequence}".encode(),
                           **({"bin/migrate": program(migrate)} if migrate else {}), **files})
        manifest = {
            "schema": "siso.bedrock-machine-release/2", "version": f"{sequence}.0.0", "key_id": "rel-a", "sequence": sequence,
            "expires_at": "2099-01-01T00:00:00Z", "profile": "demo-client", "platform": SYSTEM, "arch": ARCH,
            "artifact_sha256": hashlib.sha256(package).hexdigest(), "artifact_name": "app.tar.gz", "db_migration_mode": "none",
            "schema_version": 1, "min_compatible_schema_version": 1, "min_free_mib": 1, "health_check": {"command": "bin/health"},
            **({"migrate": {"command": "bin/migrate"}} if migrate else {}), **fields}
        manifest = {name: value for name, value in manifest.items() if value is not None}
        manifest["signature"] = base64.b64encode(sign(seed, canonical_bytes(manifest))).decode()
        manifest.update(unsigned)
        manifest = {name: value for name, value in manifest.items() if value is not None}
        (folder / "app.tar.gz").write_bytes(package)
        (folder / f"bedrock-machine-{SYSTEM}-{ARCH}.json").write_text(json.dumps(manifest))
        return folder / f"bedrock-machine-{SYSTEM}-{ARCH}.json"

    def upgrade(self, sequence: int = 2, **fields) -> Path:
        """A release that changes the database and the library in a way the old code can live with."""
        return self.release(sequence, **{"migrate": MIGRATE_V2, "db_migration_mode": "expand-compatible", "schema_version": 2, **fields})

    def box(self, disk: Disk = None, **options) -> Receiver:
        return Receiver(self.root, disk=disk or Disk(full_sync=False), **options)

    def apply(self, manifest: Path, disk: Disk = None, **options) -> tuple:
        return self.box(disk).apply(manifest=manifest, **options)

    def refused(self, code: str, manifest: Path = None, **options) -> Refused:
        with self.assertRaises(Refused) as caught:
            self.apply(manifest, **options) if manifest else self.box().apply(**options)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)
        return caught.exception

    def installed(self, sequence: int = 1, **fields) -> None:
        code, receipt = self.apply(self.release(sequence, **fields))
        self.assertEqual((code, receipt["action"]), (0, "applied"), receipt)

    def state(self) -> dict:
        return json.loads((self.root / "state.json").read_text())

    def running(self) -> str:
        return (self.root / "current/app.txt").read_text()

    def data(self) -> tuple:
        """Everything a customer would miss: rows, columns, schema version, journal mode, files."""
        rows: object = None
        if self.db.exists():
            with contextlib.closing(sqlite3.connect(self.db)) as db:
                rows = (db.execute("SELECT * FROM orders").fetchall(), db.execute("PRAGMA user_version").fetchone()[0],
                        db.execute("PRAGMA journal_mode").fetchone()[0])
        return rows, {p.relative_to(self.library).as_posix(): p.read_text() for p in self.library.rglob("*") if p.is_file()}

    def sell(self) -> None:
        with contextlib.closing(sqlite3.connect(self.db, isolation_level=None)) as db:
            db.execute("INSERT INTO orders(item) VALUES ('sold after the flip')")

    def paused(self) -> bool:
        return (self.root / "OUTBOUND_PAUSED.json").exists()

    def halted(self) -> bool:
        return (self.root / "HALTED_NEEDS_HUMAN.json").exists()


class Signatures(unittest.TestCase):
    def test_rfc_8032_vectors(self) -> None:
        for key, message, signature in (
            ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ):
            key, message, signature = (bytes.fromhex(part) for part in (key, message, signature))
            self.assertTrue(ed25519.verify_pure(key, message, signature))
            self.assertFalse(ed25519.verify_pure(key, message + b"x", signature))
            high_s = signature[:32] + (int.from_bytes(signature[32:], "little") + ed25519.L).to_bytes(32, "little")
            self.assertFalse(ed25519.verify_pure(key, message, high_s), "a second valid form of one signature")

    def test_a_small_order_key_signs_nothing(self) -> None:
        self.assertFalse(ed25519.verify_pure((1).to_bytes(32, "little"), b"any", (1).to_bytes(32, "little") + bytes(32)))

    def test_openssl_can_only_turn_a_yes_into_a_no(self) -> None:
        good = sign("a", b"text")
        for openssl, answer in ((None, True), (True, True), (False, False)):
            with mock.patch.object(ed25519, "_verify_openssl", return_value=openssl):
                self.assertEqual(ed25519.verify(public_key("a"), b"text", good), answer)
        with mock.patch.object(ed25519, "_verify_openssl", return_value=True):
            self.assertFalse(ed25519.verify(public_key("a"), b"other", good))


class Trust(Box):
    def test_bad_releases_change_nothing_and_use_up_no_number(self) -> None:
        self.installed()
        before = self.data(), self.state(), sorted(p.name for p in self.root.rglob("*"))
        for code, options in {
            "unsigned_manifest": {"unsigned": {"signature": None}},
            "signature_invalid": {"unsigned": {"sequence": 9}},
            "unknown_key": {"key_id": "rel-nobody"},
            "revoked_key": {"key_id": "rel-old", "seed": "old"},
            "manifest_expired": {"expires_at": "2020-01-01T00:00:00Z"},
            "sequence_not_newer": {"sequence": 1, "version": "1.0.1"},
            "wrong_profile": {"profile": "other-client"},
            "wrong_platform": {"platform": "linux" if SYSTEM == "darwin" else "darwin"},
            "wrong_arch": {"arch": "arm64" if ARCH == "x86_64" else "x86_64"},
            "artifact_sha256_mismatch": {"artifact_sha256": "0" * 64},
            "manifest_schema_unknown": {"schema": "siso.bedrock-machine-release/1"},
            "disk_too_full": {"min_free_mib": 1 << 30},
            "command_not_in_artifact": {"health_check": {"command": "bin/other"}},
            "no_health_check": {"health_check": None},
            "schema_changes_but_mode_is_none": {"schema_version": 2},
        }.items():
            with self.subTest(code):
                sequence = options.pop("sequence", 2)
                self.refused(code, self.release(sequence, **options))
        self.assertEqual((self.data(), self.state(), sorted(p.name for p in self.root.rglob("*"))), before)

    def test_a_key_that_did_not_sign_cannot_be_named(self) -> None:
        self.refused("signature_invalid", self.release(1, seed="b", key_id="rel-a"))

    def test_every_malformed_field_is_refused_even_when_signed(self) -> None:
        for field, values in {
            "sequence": (0, -1, True, "2", 1 << 64), "version": ("../up", "", 1), "platform": ("beos",), "arch": ("mips",),
            "db_migration_mode": ("maybe",), "min_free_mib": (-1,), "schema_version": (-1, "1"), "artifact_name": ("../x", "a/b"),
            "expires_at": ("2099-01-01", "2099-01-01T00:00:00+07:00", 5), "artifact_sha256": ("ABC",), "min_compatible_schema_version": (2,),
            "health_check": ({"command": "/bin/sh"}, {"command": "bin/../../x"}, {"command": "bin/health", "args": "x"}),
            "surprise": (1,), "profile": (None,), "migrate": ({"command": "bin/migrate"},),
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.refused("manifest_invalid", self.release(1, **({field: value} if field != "sequence" else {}), **(
                        {} if field != "sequence" else {"folder": self.out})) if field != "sequence" else self.numbered(value))

    def numbered(self, value: object) -> Path:
        path = self.release(1)
        manifest = json.loads(path.read_text())
        manifest["sequence"] = value
        manifest["signature"] = base64.b64encode(sign("a", canonical_bytes(manifest))).decode()
        path.write_text(json.dumps(manifest))
        return path

    def test_a_manifest_has_one_reading(self) -> None:
        path = self.release(1)
        path.write_text(path.read_text().replace('{"schema"', '{"sequence": 99, "schema"', 1))
        self.refused("manifest_unreadable", path)

    def test_two_keys_let_one_replace_the_other(self) -> None:
        self.installed(1, key_id="rel-a", seed="a")
        self.installed(2, key_id="rel-b", seed="b")  # signed by the next key before the old one is gone
        self.trust({"rel-a": ("revoked", "a"), "rel-b": ("active", "b")})
        self.refused("revoked_key", self.release(3, key_id="rel-a", seed="a"))
        self.installed(3, key_id="rel-b", seed="b")

    def test_a_revoked_key_stays_revoked_under_a_new_name(self) -> None:
        self.trust({"rel-a": ("active", "a"), "again": ("next", "old"), "rel-old": ("revoked", "old")})
        self.refused("revoked_key", self.release(1, key_id="again", seed="old"))

    def test_a_key_store_others_can_write_is_not_trusted(self) -> None:
        (self.root / "keys.json").chmod(0o666)
        self.refused("key_store_world_writable", self.release(1))
        (self.root / "keys.json").unlink()
        self.refused("key_store_missing", self.release(1))

    def test_an_archive_cannot_leave_its_folder(self) -> None:
        def entry(name: str, kind: bytes, target: str = "") -> tarfile.TarInfo:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, target
            return info
        for files in ({"../escape": b"x"}, {"/abs": b"x"}, {"a": entry("a", tarfile.SYMTYPE, "/etc")}, {".bedrock-release.json": b"{}"},
                      {"a": entry("a", tarfile.LNKTYPE, "app.txt")}, {"a": entry("a", tarfile.FIFOTYPE)}, {"./app.txt": b"twice"}):
            with self.subTest(files=list(files)):
                self.refused("archive_unsafe", self.release(1, files=files))
        self.assertEqual(list(self.base.rglob("escape")), [])

    def test_the_running_release_may_be_offered_again_and_may_expire(self) -> None:
        path = self.release(1, expires_at="2030-01-01T00:00:00Z")
        self.apply(path)
        later = self.box(now=lambda: dt.datetime(2031, 1, 1, tzinfo=dt.timezone.utc))
        code, receipt = later.apply(manifest=path)
        self.assertEqual((code, receipt["action"], receipt["changed"]), (0, "already_current", False))
        self.assertEqual(self.state()["highest_sequence"], 1)


class Sequence(Box):
    def test_a_failed_install_uses_up_its_number_for_good(self) -> None:
        self.installed()
        failed = self.release(5, health="sys.exit(1)")
        code, receipt = self.apply(failed)
        self.assertEqual((code, receipt["action"], self.running()), (3, "rolled_back", "code 1"))
        self.assertEqual((self.state()["highest_sequence"], self.state()["active"]["sequence"]), (5, 1))
        self.assertTrue((self.root / "quarantine/5.0.0-seq5/app.txt").is_file())
        self.refused("sequence_not_newer", failed)
        self.refused("sequence_not_newer", self.release(5, version="5.0.1", files={"other": b"different bytes, same number"}))
        self.refused("sequence_not_newer", self.release(4))
        self.installed(6)

    def test_a_failed_first_install_uses_up_its_number_too(self) -> None:
        code, receipt = self.apply(self.release(3, health="sys.exit(1)"))
        self.assertEqual((code, receipt["active"], (self.root / "current").exists()), (3, None, False))
        self.refused("sequence_not_newer", self.release(3))

    def test_going_back_by_hand_does_not_free_the_number(self) -> None:
        self.installed(1)
        self.installed(2)
        code, _ = self.box().rollback()
        self.assertEqual((code, self.running(), self.state()["highest_sequence"]), (0, "code 1", 2))
        self.refused("sequence_not_newer", self.out / "r2" / f"bedrock-machine-{SYSTEM}-{ARCH}.json")

    def test_losing_or_lowering_the_state_file_does_not_free_a_number(self) -> None:
        self.installed(7)
        (self.root / "state.json").write_text(json.dumps({**self.state(), "highest_sequence": 1}))
        self.refused("sequence_not_newer", self.release(6))
        (self.root / "state.json").unlink()
        with open(self.root / "journal.jsonl", "a") as journal:
            journal.write('{"event":"sequence_burned","sequ')  # a power cut tore the last line
        self.refused("sequence_not_newer", self.release(6))
        self.installed(8)
        self.assertEqual(self.state()["highest_sequence"], 8)

    def test_a_damaged_state_file_stops_the_receiver(self) -> None:
        self.installed()
        (self.root / "state.json").write_text("{")
        with self.assertRaises(NeedsHuman):
            self.apply(self.release(2))


class Data(Box):
    def setUp(self) -> None:
        super().setUp()
        self.installed()
        self.before = self.data()

    def test_a_good_migration_changes_database_and_library(self) -> None:
        code, receipt = self.apply(self.upgrade())
        (rows, version, mode), files = self.data()
        self.assertEqual((code, rows, version, mode), (0, [(1, "before any release", None)], 2, "wal"))
        self.assertIn("index-v2.txt", files)
        self.assertEqual((receipt["outbound_paused"], self.state()["db_schema_version"], self.running()), (False, 2, "code 2"))

    def test_the_backup_holds_database_and_library_and_says_what_it_saw(self) -> None:
        _, receipt = self.apply(self.upgrade())
        backup = self.root / "backups" / receipt["backup"]
        facts = json.loads((backup / "snapshot.json").read_text())
        self.assertRegex(receipt["backup"], r"^\d{8}T\d{6}Z-seq2$")
        self.assertEqual(facts["pre_flip_db_sha256"], hashlib.sha256((backup / "db.sqlite").read_bytes()).hexdigest())
        self.assertGreater(facts["pre_flip_mtime_ns"], 0)
        self.assertIsNotNone(facts["data_version"])
        self.assertEqual((backup / "library/photos/one.txt").read_text(), "first photo")
        self.assertEqual((self.root / "backups").stat().st_mode & 0o077, 0)

    def test_rows_still_in_the_wal_are_in_the_backup(self) -> None:
        with contextlib.closing(sqlite3.connect(self.db, isolation_level=None)) as app:
            app.execute("PRAGMA wal_autocheckpoint=0")
            app.execute("INSERT INTO orders(item) VALUES ('only in the WAL')")
            self.assertNotIn(b"only in the WAL", self.db.read_bytes())
            _, receipt = self.apply(self.release(2))
        with contextlib.closing(sqlite3.connect(self.root / "backups" / receipt["backup"] / "db.sqlite")) as copy:
            self.assertEqual(copy.execute("SELECT count(*) FROM orders").fetchone()[0], 2)

    def test_an_expand_release_that_fails_gives_back_database_library_and_code(self) -> None:
        code, receipt = self.apply(self.upgrade(health="sys.exit(1)"))
        self.assertEqual((code, receipt["action"], receipt["error"]), (3, "rolled_back", "health_check_failed"))
        self.assertEqual((self.data(), self.running(), self.state()["db_schema_version"]), (self.before, "code 1", 1))
        self.assertEqual(receipt["restored_snapshot"], json.loads((self.root / "OUTBOUND_PAUSED.json").read_text())["restored_snapshot_id"])

    def test_a_write_after_the_flip_is_never_overwritten(self) -> None:
        for name, make, health in (
            ("database", self.upgrade, WRITE_ORDER),
            ("undone by itself", self.upgrade, WRITE_ORDER + 'db.execute("DELETE FROM orders WHERE id>1")\n'),
            ("library", self.upgrade, 'open(library + "/new.txt", "w").write("a customer file")\n'),
            ("no migration", self.release, WRITE_ORDER),
        ):
            with self.subTest(name):
                self.build(self.base.parent / name.replace(" ", "-"))
                self.installed()
                code, receipt = self.apply(make(2, health=health + "sys.exit(1)"))
                self.assertEqual((code, receipt["state"], receipt["why"]), (4, "HALTED_NEEDS_HUMAN", "data_written_after_the_flip"))
                self.assertTrue(self.paused() and self.halted())
                (rows, _, _), files = self.data()
                self.assertEqual(rows[-1][1], "sold after the flip" if name in ("database", "no migration") else "before any release")
                self.assertEqual("new.txt" in files, name == "library")

    def test_a_breaking_release_needs_a_person_first_and_stops_instead_of_going_back(self) -> None:
        breaking = self.upgrade(health="sys.exit(1)", db_migration_mode="breaking-no-auto-rollback", min_compatible_schema_version=2)
        self.refused("automatic_rollback_impossible", breaking)
        self.assertEqual(self.state()["highest_sequence"], 1)
        code, receipt = self.apply(breaking, allow_breaking_stop=True)
        self.assertEqual((code, receipt["state"], receipt["why"]), (4, "HALTED_NEEDS_HUMAN", "breaking_migration"))
        self.assertEqual((self.running(), self.data()[0][1]), ("code 2", 2), "old code must not meet the new schema")
        self.assertTrue(self.paused())
        with self.assertRaises(NeedsHuman):
            self.apply(self.release(3))
        self.assertEqual(self.box().recover()[0], 4)
        with self.assertRaises(Refused):
            self.box().recover(resolve="flip-back", operator="sam")

    def test_a_good_breaking_release_installs_and_cannot_be_rolled_back(self) -> None:
        code, _ = self.apply(self.upgrade(db_migration_mode="breaking-no-auto-rollback"), allow_breaking_stop=True)
        self.assertEqual(code, 0)
        with self.assertRaises(Refused) as caught:
            self.box().rollback()
        self.assertEqual((caught.exception.code, self.running(), self.halted()), ("old_code_cannot_read_this_database", "code 2", False))

    def test_an_expand_release_too_new_for_the_old_code_does_not_go_back_by_itself(self) -> None:
        manifest = self.upgrade(health="sys.exit(1)", min_compatible_schema_version=2)
        self.refused("automatic_rollback_impossible", manifest)
        code, receipt = self.apply(manifest, allow_breaking_stop=True)
        self.assertEqual((code, receipt["why"]), (4, "previous_release_cannot_read_new_schema"))

    def test_without_automatic_rollback_a_failure_waits_for_a_person(self) -> None:
        code, receipt = self.apply(self.upgrade(health="sys.exit(1)"), auto_rollback=False)
        self.assertEqual((code, receipt["why"], self.running()), (4, "automatic_rollback_is_off", "code 2"))

    def test_code_older_than_the_database_is_refused(self) -> None:
        self.apply(self.upgrade())
        self.refused("schema_older_than_database", self.release(3))

    def test_a_failed_migration_never_touches_live_data(self) -> None:
        for sequence, body in enumerate((MIGRATE_V2 + "sys.exit(1)", MIGRATE_V2 + "os.unlink(path)",
                                         "db.execute('DELETE FROM orders')\nos.kill(os.getpid(), 9)"), 2):
            code, receipt = self.apply(self.upgrade(sequence, migrate=body))
            self.assertEqual((code, receipt["restored_snapshot"], self.running(), self.data()), (3, None, "code 1", self.before))
        self.assertFalse(self.paused(), "nothing was restored, so nothing can be sent twice")

    def test_a_migration_is_not_published_over_a_running_app(self) -> None:
        with contextlib.closing(sqlite3.connect(self.db, isolation_level=None)) as app:
            app.execute("SELECT count(*) FROM orders").fetchone()
            code, receipt = self.apply(self.upgrade())
            self.assertEqual((code, receipt["error"], self.running()), (3, "database_in_use", "code 1"))
            app.execute("INSERT INTO orders(item) VALUES ('still selling')")
        self.assertEqual(self.data()[0][0][-1][1], "still selling")

    def test_an_order_taken_during_the_migration_is_kept(self) -> None:
        sell = f"sqlite3.connect({str(self.db)!r}, isolation_level=None).execute(\"INSERT INTO orders(item) VALUES ('meanwhile')\")\n"
        code, receipt = self.apply(self.upgrade(migrate=MIGRATE_V2 + sell))
        self.assertEqual((code, receipt["error"], self.halted()), (3, "data_changed_during_migration", False))
        self.assertEqual((self.data()[0][0][-1][1], self.data()[0][1]), ("meanwhile", 1))

    def test_a_first_database_is_created_and_set_aside_again(self) -> None:
        make = 'db.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, item TEXT)")'
        for name, health, code, exists in (("works", "", 0, True), ("fails", "sys.exit(1)", 3, False)):
            with self.subTest(name):
                self.build(self.base.parent / name, database=False)
                got, receipt = self.apply(self.upgrade(1, migrate=make, health=health, schema_version=1))
                self.assertEqual((got, self.db.exists(), self.paused()), (code, exists, not exists), receipt)
        self.assertTrue(self.db.with_name("shop.sqlite.undone-seq1").exists())

    def test_a_damaged_backup_is_not_put_back(self) -> None:
        break_it = f"import glob\nopen(glob.glob({str(self.root)!r} + '/backups/*-seq2/db.sqlite')[0], 'ab').write(b'x')\nsys.exit(1)"
        code, receipt = self.apply(self.upgrade(health=break_it))
        self.assertEqual((code, receipt["why"], self.data()[0][1]), (4, "backup_is_damaged", 2))

    def test_the_library_comes_back_exactly(self) -> None:
        (self.library / "link").symlink_to("readme.txt")
        (self.library / "photos").chmod(0o750)
        before = self.data()
        change = MIGRATE_V2 + ("import shutil\nshutil.rmtree(library + '/photos')\nopen(library + '/photos', 'w').write('now a file')\n"
                               "open(library + '/readme.txt', 'a').write('!')\nos.mkdir(library + '/deep')\nopen(library + '/deep/f', 'w')")
        code, _ = self.apply(self.upgrade(migrate=change, health="sys.exit(1)"))
        self.assertEqual((code, self.data()), (3, before))
        self.assertEqual(((self.library / "photos").stat().st_mode & 0o777, os.readlink(self.library / "link")), (0o750, "readme.txt"))
        self.assertFalse((self.library / "deep").exists())

    def test_the_database_may_live_inside_the_library(self) -> None:
        inside = self.library / "shop.sqlite"
        os.rename(self.db, inside)
        self.db = inside
        self.configure()
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            before = db.execute("SELECT * FROM orders").fetchall()
        code, receipt = self.apply(self.upgrade(health="sys.exit(1)"))
        self.assertEqual(code, 3, receipt)
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT * FROM orders").fetchall(), before)
        self.assertFalse((self.library / "index-v2.txt").exists())

    def test_live_data_must_be_outside_the_install_folder(self) -> None:
        for field, value in (("db_path", self.root / "releases/x.sqlite"), ("library_dir", self.base), ("db_path", Path("relative"))):
            with self.subTest(value=value), self.assertRaises(Refused):
                self.box(**{field: value})


class People(Box):
    """What a person can do afterwards."""

    def setUp(self) -> None:
        super().setUp()
        self.installed()
        self.before = self.data()

    def halt(self) -> None:
        self.assertEqual(self.apply(self.upgrade(health=WRITE_ORDER + "sys.exit(1)"))[0], 4)

    def test_sending_stays_off_until_somebody_reconciled(self) -> None:
        self.apply(self.upgrade(2, health="sys.exit(1)"))
        self.assertEqual(self.apply(self.upgrade(3))[1]["outbound_paused"], True, "a later good release does not lift the pause")
        for nobody in (None, "", "  "):
            with self.assertRaises(Refused):
                self.box().clear_outbound_pause(nobody)
        self.assertTrue(self.paused())
        code, receipt = self.box().clear_outbound_pause("sam")
        self.assertEqual((code, receipt["reconciled_by"], self.paused()), (0, "sam", False))
        self.assertIn('"reconciled_by":"sam"', (self.root / "journal.jsonl").read_text())

    def test_two_restores_are_both_written_down(self) -> None:
        self.apply(self.upgrade(2, health="sys.exit(1)"))
        self.apply(self.upgrade(3, health="sys.exit(1)"))
        events = json.loads((self.root / "OUTBOUND_PAUSED.json").read_text())["events"]
        self.assertEqual([event["release_id"] for event in events], ["2.0.0-seq2", "3.0.0-seq3"])

    def test_the_pause_cannot_be_lifted_while_halted(self) -> None:
        self.halt()
        with self.assertRaises(NeedsHuman):
            self.box().clear_outbound_pause("sam")
        self.assertTrue(self.paused())

    def test_keep_current(self) -> None:
        self.halt()
        with self.assertRaises(Refused):
            self.box().recover(resolve="keep-current")  # nobody named
        code, _ = self.box().recover(resolve="keep-current", operator="sam")
        self.assertEqual((code, self.running(), self.halted(), self.paused()), (0, "code 2", False, True))
        self.assertEqual(self.data()[0][0][-1][1], "sold after the flip")
        self.installed(3, schema_version=2)

    def test_flip_back_keeps_the_new_order(self) -> None:
        self.halt()
        code, _ = self.box().recover(resolve="flip-back", operator="sam")
        self.assertEqual((code, self.running(), self.halted(), self.state()["db_schema_version"]), (0, "code 1", False, 2))
        self.assertEqual(self.data()[0][0][-1][1], "sold after the flip")
        self.assertTrue((self.root / "quarantine/2.0.0-seq2").is_dir())

    def test_restore_snapshot_keeps_a_copy_of_what_it_replaces(self) -> None:
        self.halt()
        code, _ = self.box().recover(resolve="restore-snapshot", operator="sam")
        self.assertEqual((code, self.running(), self.data(), self.paused()), (0, "code 1", self.before, True))
        replaced, = (self.root / "backups").glob("*-replaced")
        with contextlib.closing(sqlite3.connect(replaced / "db.sqlite")) as db:
            self.assertEqual(db.execute("SELECT item FROM orders ORDER BY id DESC").fetchone()[0], "sold after the flip")

    def test_rolling_back_by_hand(self) -> None:
        self.apply(self.upgrade())
        self.assertEqual(self.box().rollback(dry_run=True)[1]["to"], "1.0.0-seq1")
        code, receipt = self.box().rollback()
        self.assertEqual((code, self.running(), self.data(), self.paused()), (0, "code 1", self.before, True), receipt)

    def test_rolling_back_by_hand_after_an_order(self) -> None:
        self.apply(self.upgrade(2))
        self.sell()
        code, receipt = self.box().rollback()
        self.assertEqual((code, receipt["state"], self.data()[0][0][-1][1]), (4, "HALTED_NEEDS_HUMAN", "sold after the flip"))
        self.box().recover(resolve="keep-current", operator="sam")
        code, _ = self.box().rollback(keep_live_data=True, operator="sam")
        self.assertEqual((code, self.running(), self.data()[0][0][-1][1]), (0, "code 1", "sold after the flip"))

    def test_rolling_back_under_a_running_app_changes_nothing(self) -> None:
        self.apply(self.upgrade())
        with contextlib.closing(sqlite3.connect(self.db, isolation_level=None)) as app:
            app.execute("SELECT count(*) FROM orders").fetchone()
            with self.assertRaises(Refused) as caught:
                self.box().rollback()
        self.assertEqual((caught.exception.code, self.running(), self.halted()), ("database_in_use", "code 2", False))
        self.assertEqual(self.box().status()[1]["state"], "READY")

    def test_the_service_is_stopped_for_the_copy_and_started_after(self) -> None:
        log = self.base / "service.log"
        say = {what: ["/bin/sh", "-c", f"echo {what} >> '{log}'"] for what in ("stop", "start")}
        self.configure(service_stop=say["stop"], service_start=say["start"])
        self.apply(self.upgrade(2))
        self.assertEqual(log.read_text().split(), ["stop", "start"])
        self.apply(self.release(3, schema_version=2, health="sys.exit(1)"))
        self.assertEqual(log.read_text().split()[2:], ["stop", "start", "stop", "start"])
        self.apply(self.release(4, schema_version=2, health=WRITE_ORDER + "sys.exit(1)"))
        self.assertEqual(log.read_text().split()[6:], ["stop", "start", "stop"], "a halted machine stays stopped")

    def test_one_run_at_a_time(self) -> None:
        with self.box()._alone(), self.assertRaises(Refused) as caught:
            self.apply(self.release(2))
        self.assertEqual(caught.exception.code, "another_run_is_active")

    def test_a_health_check_that_hangs_is_stopped_with_its_children(self) -> None:
        note = self.base / "child"
        hang = f"#!/bin/sh\nsleep 60 &\necho $! > '{note}'\nwait\n".encode()  # a shell starts at once, also on a busy machine
        code, _ = self.apply(self.release(2, files={"bin/health": hang}, health_check={"command": "bin/health", "timeout_s": 4}))
        self.assertEqual((code, self.running()), (3, "code 1"))
        shown = subprocess.run(["ps", "-o", "stat=", "-p", note.read_text().strip()], capture_output=True, text=True).stdout.strip()
        self.assertIn(shown[:1], ("", "Z"))


def run_here(self: Receiver, argv: list, cwd: Path, rec: dict, timeout: int, log: str, **paths: Path) -> bool:
    """The release's own program without a new process, for the sweeps: they run it hundreds of times."""
    text = Path(argv[0]).read_text()
    if text.startswith("#!/bin/sh"):
        return "exit 0" in text
    with mock.patch.dict(os.environ, {name: str(path) for name, path in paths.items() if path}):
        names: dict = {}
        exec(text, names)
        names["db"].close()
    return True


class PowerCuts(Box):
    """Cut the power at every single step, then run recover, itself cut off once."""

    def attempt(self, at: int, **options) -> CutDisk:
        """The same machine, at the same place, as it was before the release came."""
        shutil.rmtree(self.base)
        shutil.copytree(self.base.with_name("ready"), self.base, symlinks=True)
        disk = CutDisk(at)
        with contextlib.suppress(PowerCut):
            self.apply(self.offered, disk, **options)
        return disk

    def manifest(self, name: str) -> Path:
        if name == "first":
            return self.upgrade(2, migrate='db.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, item TEXT)")', schema_version=1)
        return self.upgrade(2, health="" if name == "good" else "sys.exit(1)",
                            db_migration_mode="breaking-no-auto-rollback" if name == "breaking" else "expand-compatible")

    def sweep(self, name: str, **options) -> None:
        with mock.patch.object(ed25519, "_openssl", return_value=None), mock.patch.object(Receiver, "_run", run_here):
            self.build(self.base.with_name(name), database=name != "first")
            before = self.data()
            if name != "first":
                self.installed()
            self.offered = self.manifest(name)
            shutil.copytree(self.base, self.base.with_name("ready"), symlinks=True)
            whole = self.attempt(-1, **options)
            after = self.data()
            self.assertGreater(len(whole.steps), 40)
            for at, step in enumerate(whole.steps):
                with self.subTest(scenario=name, at=at, step=step):
                    self.assertTrue(self.attempt(at, **options).dead)
                    self.check(name, before, after, at)

    def check(self, name: str, before: tuple, after: tuple, at: int) -> None:
        journal = self.root / "journal.jsonl"
        burned = journal.exists() and '"sequence_burned","release_id":"2.0.0-seq2"' in journal.read_text()
        with contextlib.suppress(PowerCut):
            self.box(CutDisk(at % 23)).recover()
        code, receipt = self.box().recover()
        self.assertIn(code, (0, 4), receipt)
        self.assertFalse((self.root / "PENDING").exists())
        self.assertEqual([p for p in self.base.rglob("*") if p.name.startswith((".staging", ".partial", ".siso", ".shop"))], [])
        self.assertEqual(list((self.root / "incoming").glob("*")), [])
        highest = self.box().status()[1]["highest_sequence"]
        self.assertEqual(highest, 2 if burned else 0 if name == "first" else 1)
        current = os.readlink(self.root / "current") if (self.root / "current").is_symlink() else None
        old = None if name == "first" else "releases/1.0.0-seq1"
        if self.halted():
            self.assertEqual((name, code, current, self.data(), self.paused()), ("breaking", 4, "releases/2.0.0-seq2", after, True))
            return
        if current == "releases/2.0.0-seq2":
            self.assertIn(name, ("good", "first"))
            self.assertEqual((self.data(), self.paused()), (after, False))
        else:
            self.assertEqual((current, self.data()), (old, before))
            self.assertEqual(self.paused(), '"restored":true' in journal.read_text() if journal.exists() else False)
        if burned and current == old:
            self.refused("sequence_not_newer", self.offered, allow_breaking_stop=True)
        self.installed(3, schema_version=self.box().status()[1]["db_schema_version"] or 1)

    def test_a_good_release(self) -> None:
        self.sweep("good")

    def test_a_release_that_fails_and_goes_back(self) -> None:
        self.sweep("failing")

    def test_a_breaking_release_that_fails(self) -> None:
        self.sweep("breaking", allow_breaking_stop=True)

    def test_a_first_release_that_creates_the_database(self) -> None:
        self.sweep("first")

    def test_an_order_after_the_cut_is_kept_and_sending_is_held(self) -> None:
        for phase in ("FLIP", "HEALTHCHECK"):
            with self.subTest(phase):
                self.build(self.base.parent / f"order-{phase}")
                self.installed()
                self.kill_at(phase)
                self.sell()  # the machine came back up and the app took an order before anyone ran recover
                code, receipt = self.box().recover()
                self.assertEqual((code, receipt["state"], self.paused()), (4, "HALTED_NEEDS_HUMAN", True))
                self.assertEqual(self.data()[0][0][-1][1], "sold after the flip")

    def kill_at(self, phase: str) -> None:
        """A real SIGKILL in a real process, the moment PENDING names the phase."""
        script = (f"import json, os, sys\nsys.path.insert(0, {str(REPO)!r})\nfrom pathlib import Path\n"
                  "from disk_os.release_receiver.disk import Disk\nfrom disk_os.release_receiver.engine import Receiver\n"
                  f"root = Path({str(self.root)!r})\n"
                  "def tick(step):\n"
                  f"    if step == 'after write PENDING' and json.loads((root / 'PENDING').read_text())['phase'] == {phase!r}:\n"
                  "        os.kill(os.getpid(), 9)\n"
                  f"Receiver(root, disk=Disk(tick)).apply(manifest=Path({str(self.upgrade(2))!r}))\n")
        done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)

    def test_a_killed_process_at_every_phase(self) -> None:
        for phase in PHASES:
            with self.subTest(phase):
                self.build(self.base.parent / f"kill-{phase}")
                self.installed()
                before = self.data()
                self.kill_at(phase)
                self.assertEqual(json.loads((self.root / "PENDING").read_text())["phase"], phase)
                self.refused("recovery_needed_first", self.release(3), dry_run=True)
                done = subprocess.run([sys.executable, str(CLI), "--recover", "--root", str(self.root), "--json"], capture_output=True, text=True)
                receipt = json.loads(done.stdout)
                self.assertEqual((done.returncode, receipt["action"]), (0, "recovered"), receipt)
                if phase == "COMMITTED":
                    self.assertEqual((self.running(), self.data()[0][1], self.paused()), ("code 2", 2, False))
                else:
                    self.assertEqual((self.running(), self.data(), self.paused()), ("code 1", before, phase in ("FLIP", "HEALTHCHECK")))
                self.assertEqual(self.state()["highest_sequence"], 2)

    def test_apply_after_a_cut_recovers_first_and_says_so(self) -> None:
        self.installed()
        self.kill_at("HEALTHCHECK")
        code, receipt = self.apply(self.release(3))
        self.assertEqual((code, receipt["error"], self.running()), (3, "recovered_an_interrupted_run_first", "code 1"))
        self.installed(3)


class Host(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args) -> None:
        return None

    def do_GET(self) -> None:
        if self.path.startswith("/away/"):
            self.send_response(302)
            self.send_header("Location", "https://pub-demo.r2.dev/" + self.path[6:])
            self.end_headers()
        else:
            super().do_GET()


class Sources(Box):
    def setUp(self) -> None:
        super().setUp()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Host, directory=str(self.out)))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}"

    def get(self, *names: str, **options) -> tuple:
        return self.box(sources=[f"{self.url}/{name}" for name in names], production=False, **options).apply()

    def test_development_and_plain_addresses_are_refused_in_production(self) -> None:
        for url, code in {
            "https://pub-demo.r2.dev/x": "development_source_refused", "https://PUB-demo.R2.DEV./x": "development_source_refused",
            "https://r2.dev/x": "development_source_refused", "http://releases.example.com/x": "source_not_https",
            "http://127.0.0.1/x": "source_not_https", "file:///etc/passwd": "source_url_invalid", "ftp://example.com/x": "source_not_https",
            "https://user:pass@example.com/": "source_url_invalid", "https://pub-demo.r2%2Edev/": "source_url_invalid",
        }.items():
            with self.subTest(url), self.assertRaises(Refused) as caught:
                self.box(sources=[url, "https://releases.example.com/ok"]).apply()
            self.assertEqual(caught.exception.code, code)
        for url in ("https://github.com/acme/app/releases/latest/download", "https://releases.example.com/r2.dev", "https://notr2.dev/x"):
            check_url(url, production=True)
        check_url("https://pub-demo.r2.dev/x", production=False)

    def test_a_redirect_cannot_lead_to_a_development_address(self) -> None:
        opener = Fetcher(["https://releases.example.com"], production=True).opener
        handler = next(h for h in opener.handlers if type(h).__name__ == "_CheckedRedirects")
        with self.assertRaises(Refused) as caught:
            handler.redirect_request(None, None, 302, "", {}, "https://pub-demo.r2.dev/x")
        self.assertEqual(caught.exception.code, "development_source_refused")
        # and over a real connection, with only the first address allowed
        import urllib.request
        with self.assertRaises(Refused):
            urllib.request.build_opener(type(handler)(True)).open(f"{self.url}/away/x")

    def test_the_first_place_is_used_when_it_works(self) -> None:
        self.release(1, folder=self.out / "github")
        self.release(1, folder=self.out / "r2")
        code, receipt = self.get("github", "r2")
        self.assertEqual((code, self.running(), receipt["artifact_from"]), (0, "code 1", "127.0.0.1"))

    def test_the_second_place_is_used_when_the_first_is_down_unsigned_or_altered(self) -> None:
        good = self.release(1, folder=self.out / "r2").parent
        altered = self.release(1, folder=self.out / "altered")
        (altered.parent / "app.tar.gz").write_bytes(b"not what was signed")
        self.release(1, folder=self.out / "unsigned", unsigned={"signature": None})
        self.release(1, folder=self.out / "forged", seed="b")
        for bad in ("gone", "altered", "unsigned", "forged"):
            with self.subTest(bad):
                keep = self.out
                self.build(self.base.parent / f"from-{bad}")
                code, receipt = Receiver(self.root, sources=[f"{self.url}/{bad}", f"{self.url}/{good.name}"], production=False).apply()
                self.assertEqual((code, self.running()), (0, "code 1"), receipt)
                self.out = keep

    def test_a_bad_file_is_refused_from_every_place(self) -> None:
        for name in ("github", "r2"):
            (self.release(1, folder=self.out / name).parent / "app.tar.gz").write_bytes(b"altered")
        with self.assertRaises(Refused) as caught:
            self.get("github", "r2")
        self.assertEqual(caught.exception.code, "no_source_has_the_artifact")
        self.assertEqual({tried["error"] for tried in caught.exception.detail["tried"]}, {"artifact_sha256_mismatch"})
        self.assertFalse((self.root / "state.json").exists())

    def test_a_stale_first_place_does_not_hide_a_newer_release(self) -> None:
        self.release(1, folder=self.out / "github")
        self.release(2, folder=self.out / "r2")
        self.get("github")
        code, _ = self.get("github", "r2")
        self.assertEqual((code, self.running()), (0, "code 2"))
        self.assertEqual(self.get("r2", "gone")[1]["action"], "already_current")

    def test_a_manifest_that_never_ends_is_cut_off(self) -> None:
        self.release(1, folder=self.out / "big")
        (self.out / "big" / f"bedrock-machine-{SYSTEM}-{ARCH}.json").write_bytes(b" " * 100_000)
        with self.assertRaises(Refused) as caught:
            self.get("big")
        self.assertEqual(caught.exception.code, "download_too_large")


class CommandLine(Box):
    def run_cli(self, *args: object, code: int = 0) -> dict:
        done = subprocess.run([sys.executable, str(CLI), "--json", "--root", str(self.root), *map(str, args)], capture_output=True, text=True)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        return json.loads(done.stdout)

    def test_a_whole_life_from_the_command_line(self) -> None:
        self.run_cli("apply", "--manifest", self.release(1))
        upgrade = self.upgrade(2, health="sys.exit(1)")
        self.assertEqual(self.run_cli("apply", "--manifest", upgrade, "--dry-run")["action"], "would_apply")
        self.assertEqual(self.run_cli("apply", "--manifest", upgrade, code=3)["action"], "rolled_back")
        self.assertEqual(self.run_cli("apply", "--manifest", upgrade, code=1)["error"], "sequence_not_newer")
        status = self.run_cli("status")
        self.assertEqual((status["highest_sequence"], status["outbound_paused"], status["keys"]["rel-old"]), (2, True, "revoked"))
        self.run_cli("clear-outbound-pause", code=1)
        self.run_cli("--clear-outbound-pause", "--reconciled-by", "sam")
        self.run_cli("apply", "--manifest", self.upgrade(3, db_migration_mode="breaking-no-auto-rollback"), "--auto-rollback", code=1)
        self.run_cli("apply", "--manifest", self.upgrade(4, health=WRITE_ORDER + "sys.exit(1)"), code=4)
        self.assertEqual(self.run_cli("status", code=4)["state"], "HALTED_NEEDS_HUMAN")
        self.run_cli("recover", code=4)
        self.run_cli("recover", "--resolve", "flip-back", "--operator", "sam")
        self.assertEqual(self.run_cli("--recover")["action"], "nothing_to_recover")
        self.run_cli("rollback", code=1)

    def test_a_dry_run_writes_nothing(self) -> None:
        (self.root / "config.json").unlink()
        listing = sorted(self.root.rglob("*"))
        self.run_cli("apply", "--manifest", self.release(1), "--profile", "demo-client", "--db-path", self.db, "--dry-run")
        for command in ("recover", "status"):
            self.run_cli(command, "--dry-run")
        self.assertEqual(sorted(self.root.rglob("*")), listing)

    def test_production_refuses_r2_dev_from_the_command_line(self) -> None:
        self.assertEqual(self.run_cli("apply", "--source", "https://pub-demo.r2.dev", code=1)["error"], "development_source_refused")

    def test_it_runs_alone_on_a_bare_machine(self) -> None:
        """Only the files a release ships, no environment, and only modules that come with Python."""
        from disk_os.release import PUBLIC_FILES
        bare = self.base / "bare"
        shipped = [name for name in PUBLIC_FILES if "release_receiver" in name or name in (
            "bin/siso-release-receive", "disk_os/__init__.py", "disk_os/release.py")]
        self.assertEqual({p.name for p in (REPO / "disk_os/release_receiver").glob("*.py")},
                         {Path(name).name for name in shipped if "release_receiver/" in name})
        for name in shipped:
            (bare / name).parent.mkdir(parents=True, exist_ok=True)
            (bare / name).write_bytes((REPO / name).read_bytes())
        done = subprocess.run([sys.executable, "-S", str(bare / "bin/siso-release-receive"), "apply", "--json", "--root", str(self.root),
                               "--manifest", str(self.release(1))], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)


if __name__ == "__main__":
    unittest.main()
