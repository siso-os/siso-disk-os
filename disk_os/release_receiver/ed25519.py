"""RFC 8032 Ed25519 verification in pure Python, cross-checked by OpenSSL when the machine has one that can."""
from __future__ import annotations

import base64
import functools
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Optional, Tuple

P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, P - 2, P)) % P
_SQRT_M1 = pow(2, (P - 1) // 4, P)
_NEUTRAL = (0, 1, 1, 0)
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
Point = Tuple[int, int, int, int]


def _recover_x(y: int, sign: int) -> int:
    if y >= P:
        raise ValueError("non-canonical coordinate")
    x2 = (y * y - 1) * pow(_D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        if sign:
            raise ValueError("non-canonical zero")
        return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * _SQRT_M1 % P
    if (x * x - x2) % P:
        raise ValueError("not on the curve")
    return P - x if (x & 1) != sign else x


def _add(a: Point, b: Point) -> Point:
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    m, n = (y1 - x1) * (y2 - x2) % P, (y1 + x1) * (y2 + x2) % P
    c, d = 2 * t1 * t2 * _D % P, 2 * z1 * z2 % P
    e, f, g, h = n - m, d - c, d + c, n + m
    return e * f % P, g * h % P, f * g % P, e * h % P


def multiply(scalar: int, point: Point) -> Point:
    total = _NEUTRAL
    while scalar:
        if scalar & 1:
            total = _add(total, point)
        point = _add(point, point)
        scalar >>= 1
    return total


def _same(a: Point, b: Point) -> bool:
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def _decompress(raw: bytes) -> Point:
    number = int.from_bytes(raw, "little")
    y = number & ((1 << 255) - 1)
    x = _recover_x(y, number >> 255)
    return x, y, 1, x * y % P


_BASE_Y = 4 * pow(5, P - 2, P) % P
_BASE_X = _recover_x(_BASE_Y, 0)
BASE: Point = (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % P)


def verify_pure(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strict: refuses non-canonical points, a scalar at or above the group order, and small-order keys."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    try:
        key, r = _decompress(public_key), _decompress(signature[:32])
    except ValueError:
        return False
    if _same(multiply(8, key), _NEUTRAL):
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % L
    return _same(multiply(s, BASE), _add(r, multiply(h, key)))


@functools.lru_cache(maxsize=1)
def _openssl() -> Optional[str]:
    exe = shutil.which("openssl")
    if not exe:
        return None
    try:
        version = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=5).stdout
        usage = subprocess.run([exe, "pkeyutl", "-help"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return exe if version.startswith("OpenSSL") and "-rawin" in usage.stdout + usage.stderr else None


def _verify_openssl(public_key: bytes, message: bytes, signature: bytes) -> Optional[bool]:
    """None when this machine has no OpenSSL that can answer."""
    exe = _openssl()
    if exe is None:
        return None
    with tempfile.TemporaryDirectory(prefix="siso-verify-") as folder:
        key, text, sig = (Path(folder) / name for name in ("key.der", "message", "signature"))
        key.write_bytes(SPKI_PREFIX + public_key)
        text.write_bytes(message)
        sig.write_bytes(signature)
        try:
            done = subprocess.run([exe, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(key), "-rawin",
                                   "-in", str(text), "-sigfile", str(sig)], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
    return done.returncode == 0


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """The pure check decides. OpenSSL can only turn a yes into a no."""
    return verify_pure(public_key, message, signature) and _verify_openssl(public_key, message, signature) is not False


def parse_public_key(text: str) -> bytes:
    """PEM, `ed25519:<base64>`, 64 hex digits, or base64 of the raw key or its DER form."""
    text = text.strip()
    if "-----BEGIN PUBLIC KEY-----" in text:
        text = "".join(line.strip() for line in text.splitlines() if "-----" not in line)
    elif text.startswith("ed25519:"):
        text = text[len("ed25519:"):]
    raw = bytes.fromhex(text) if re.fullmatch(r"[0-9a-fA-F]{64}", text) else base64.b64decode(text, validate=True)
    if len(raw) == 44 and raw.startswith(SPKI_PREFIX):
        raw = raw[len(SPKI_PREFIX):]
    if len(raw) != 32:
        raise ValueError("not an Ed25519 public key")
    return raw
