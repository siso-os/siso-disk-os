"""Which manifests this machine believes: the key store and the signed contract."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import stat
from typing import Any, Dict, Optional

from . import ed25519
from .errors import Refused

MANIFEST_SCHEMA = "siso.bedrock-machine-release/2"
KEYS_SCHEMA = "siso.bedrock-machine-keys/1"
UINT64_MAX = (1 << 64) - 1
MANIFEST_MAX_BYTES = 64 * 1024
MODES = ("none", "expand-compatible", "breaking-no-auto-rollback")
KEY_STATES = ("active", "next", "revoked")
REQUIRED = frozenset((
    "schema", "version", "key_id", "sequence", "expires_at", "profile", "platform", "arch", "artifact_sha256",
    "db_migration_mode", "min_compatible_schema_version", "schema_version", "min_free_mib", "signature",
))
OPTIONAL = frozenset(("issued_at", "artifact_name", "migrate", "health_check", "notes"))
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
_ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COMMAND = re.compile(r"bin/[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?(?:Z|\+00:00)")
_PLATFORMS = {"linux": "linux", "darwin": "darwin", "macos": "darwin"}
_ARCHES = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64", "amd64": "x86_64"}


def _no_duplicates(pairs: list) -> Dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key appears twice")
    return out


def _no_float(text: str) -> None:
    raise ValueError("only whole numbers are allowed")


def strict_json(raw: bytes) -> Dict[str, Any]:
    """One reading only: no repeated keys, no floats, no NaN."""
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_float=_no_float, parse_constant=_no_float)
    if not isinstance(value, dict):
        raise ValueError("not a JSON object")
    return value


def canonical_bytes(manifest: Dict[str, Any]) -> bytes:
    """What the release key signs: everything except `signature`, sorted, no spaces, ASCII."""
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def manifest_digest(manifest: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(manifest)).hexdigest()


def parse_time(value: Any) -> dt.datetime:
    match = _TIME.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError("not an RFC 3339 UTC time")
    return dt.datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)


def platform_name(value: Any) -> str:
    return _PLATFORMS.get(str(value).lower(), "")


def arch_name(value: Any) -> str:
    return _ARCHES.get(str(value).lower(), "")


def whole(value: Any, low: int = 0, high: int = UINT64_MAX) -> bool:
    return type(value) is int and low <= value <= high


class KeyStore:
    """`keys.json`: named public keys. `active` and `next` are both believed, so one can replace the other."""

    def __init__(self, keys: Dict[str, Dict[str, Any]]) -> None:
        self.keys = keys

    @classmethod
    def load(cls, path: Path) -> "KeyStore":
        try:
            if path.stat().st_mode & stat.S_IWOTH:
                raise Refused("key_store_world_writable")
            data = strict_json(path.read_bytes())
        except FileNotFoundError:
            raise Refused("key_store_missing") from None
        except (OSError, ValueError) as error:
            raise Refused("key_store_unreadable", why=type(error).__name__) from None
        entries = data.get("keys")
        if data.get("schema") != KEYS_SCHEMA or not isinstance(entries, dict) or not entries:
            raise Refused("key_store_invalid", expected=KEYS_SCHEMA)
        keys = {}
        for key_id, entry in entries.items():
            if not NAME.fullmatch(key_id) or not isinstance(entry, dict) or entry.get("status") not in KEY_STATES:
                raise Refused("key_store_invalid", key_id=key_id[:64])
            try:
                keys[key_id] = {"status": entry["status"], "public_key": ed25519.parse_public_key(entry["public_key"])}
            except (KeyError, TypeError, AttributeError, ValueError):
                raise Refused("key_store_invalid", key_id=key_id) from None
        return cls(keys)

    def usable(self, key_id: Any) -> bytes:
        entry = self.keys.get(key_id) if isinstance(key_id, str) else None
        if entry is None:
            raise Refused("unknown_key", key_id=str(key_id)[:64])
        # A revoked key stays revoked when someone lists the same bytes under a second name.
        if any(other["status"] == "revoked" and other["public_key"] == entry["public_key"] for other in self.keys.values()):
            raise Refused("revoked_key", key_id=key_id)
        return entry["public_key"]

    def summary(self) -> Dict[str, str]:
        return {key_id: entry["status"] for key_id, entry in sorted(self.keys.items())}


def _command(value: Any, name: str) -> None:
    good = (isinstance(value, dict) and set(value) <= {"command", "args", "timeout_s"}
            and isinstance(value.get("command"), str) and _COMMAND.fullmatch(value["command"])
            and whole(value.get("timeout_s", 1), 1, 3600)
            and isinstance(value.get("args", []), list) and len(value.get("args", [])) <= 16
            and all(isinstance(arg, str) and len(arg) <= 256 and "\0" not in arg for arg in value.get("args", [])))
    if not good:
        raise Refused("manifest_invalid", field=name)


def read_manifest(raw: bytes, keys: KeyStore, now: dt.datetime, installed: Optional[str] = None) -> Dict[str, Any]:
    """Verify first, then believe. Everything after the signature check reads signed bytes only.

    `installed` is the digest of the running release: that one may expire without failing every later look."""
    if len(raw) > MANIFEST_MAX_BYTES:
        raise Refused("manifest_too_large")
    try:
        manifest = strict_json(raw)
    except (ValueError, RecursionError):
        raise Refused("manifest_unreadable") from None
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise Refused("manifest_schema_unknown", expected=MANIFEST_SCHEMA)
    signature = manifest.get("signature")
    if not isinstance(signature, str) or not signature:
        raise Refused("unsigned_manifest")
    public_key = keys.usable(manifest.get("key_id"))
    try:
        raw_signature = base64.b64decode(signature, validate=True)
    except ValueError:
        raise Refused("signature_invalid") from None
    if not ed25519.verify(public_key, canonical_bytes(manifest), raw_signature):
        raise Refused("signature_invalid")

    missing, extra = REQUIRED - set(manifest), set(manifest) - REQUIRED - OPTIONAL
    if missing or extra:
        raise Refused("manifest_invalid", missing=sorted(missing), unknown=sorted(extra))
    digest = manifest_digest(manifest)  # of the signed bytes, so before any field is normalised
    manifest["platform"], manifest["arch"] = platform_name(manifest["platform"]), arch_name(manifest["arch"])
    checks = {
        "version": isinstance(manifest["version"], str) and NAME.fullmatch(manifest["version"]),
        "sequence": whole(manifest["sequence"], 1),
        "profile": isinstance(manifest["profile"], str) and NAME.fullmatch(manifest["profile"]),
        "platform": manifest["platform"],
        "arch": manifest["arch"],
        "artifact_sha256": isinstance(manifest["artifact_sha256"], str) and _SHA256.fullmatch(manifest["artifact_sha256"]),
        "db_migration_mode": manifest["db_migration_mode"] in MODES,
        "schema_version": whole(manifest["schema_version"]),
        "min_compatible_schema_version": whole(manifest["min_compatible_schema_version"]),
        "min_free_mib": whole(manifest["min_free_mib"], 0, 1 << 30),
        "notes": isinstance(manifest.get("notes", ""), str),
    }
    for field, good in checks.items():
        if not good:
            raise Refused("manifest_invalid", field=field)
    if manifest["min_compatible_schema_version"] > manifest["schema_version"]:
        raise Refused("manifest_invalid", field="min_compatible_schema_version")
    for name in ("migrate", "health_check"):
        if name in manifest:
            _command(manifest[name], name)
    if "migrate" in manifest and manifest["db_migration_mode"] == "none":
        raise Refused("manifest_invalid", field="migrate", why="db_migration_mode is none")
    manifest.setdefault("artifact_name", "bedrock-machine-{version}-{platform}-{arch}.tar.gz".format(**manifest))
    if not isinstance(manifest["artifact_name"], str) or not _ASSET.fullmatch(manifest["artifact_name"]):
        raise Refused("manifest_invalid", field="artifact_name")
    try:
        expires = parse_time(manifest["expires_at"])
        issued = parse_time(manifest["issued_at"]) if "issued_at" in manifest else None
    except ValueError:
        raise Refused("manifest_invalid", field="expires_at") from None
    if issued and issued >= expires:
        raise Refused("manifest_invalid", field="issued_at")
    if expires <= now and digest != installed:
        raise Refused("manifest_expired", expires_at=manifest["expires_at"])
    manifest["_digest"] = digest
    return manifest
