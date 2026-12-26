"""Mask diagnostics in memory, including identifiers used as JSON keys."""
from __future__ import annotations

import os
import re
import socket

MASK = "<redacted>"
_HOME = re.compile(r"(/(?:Users|home)/)(?![<{$~])[\w.@+-]+")
_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
_EMAIL = re.compile(r"(?<![\w.+%-])[\w.+%-]+@[\w.-]+\.\w+")
_HOST = re.compile(r"(?i)\b[\w-]+(?:\.[\w-]+)*\.(?:ts\.net|internal|local|lan)\b")
_SECRET = re.compile(r"(?<!\w)(?:gh[pousr]_|github_pat_|sk-|AIza)[\w-]{6,}")
_LOGIN = re.compile(r"(?i)\b((?:host(?:name)?|user(?:name)?|login|password|token|api[_-]?key)\s*[:=]\s*)[^\s,;]+")
_PEM = re.compile(r"-----BEGIN ([A-Z0-9 -]+)-----.*?(?:-----END \1-----|\Z)", re.S)
_FIELD = re.compile(r"(?i)(?:^|[_-])(?:host(?:name)?|node|user(?:name)?|login|tenant|token|"
                    r"secret|password|passphrase|api[_-]?key|authorization|label)$")


def _mask_ip(match, private_ips):
    a, b, c, d = map(int, match[0].split("."))
    if max(a, b, c, d) <= 255:
        if a == 100 and 64 <= b <= 127:
            return "100.x.x.x"
        if private_ips and (a == 10 or (a == 172 and 16 <= b <= 31) or (a, b) == (192, 168)):
            return "x.x.x.x"
    return match[0]


def _masker(extra_tokens, private_ips):
    tokens = sorted(set(filter(None, extra_tokens)), key=lambda t: (-len(t), t))
    extra = re.compile("|".join(map(re.escape, tokens)), re.I) if tokens else None

    def mask(text):
        text = _PEM.sub(MASK, text)
        text = _SECRET.sub(MASK, text)
        text = _EMAIL.sub(MASK, text)
        text = _HOME.sub(r"\1" + MASK, text)
        text = _HOST.sub(MASK, text)
        text = _LOGIN.sub(r"\1" + MASK, text)
        text = _IP.sub(lambda m: _mask_ip(m, private_ips), text)
        return extra.sub(MASK, text) if extra else text

    return mask


def redact_text(text, extra_tokens=(), *, private_ips=False):
    return _masker(extra_tokens, private_ips)(text)


def redact_obj(obj, extra_tokens=(), *, private_ips=False, identifiers=()):
    mask = _masker(extra_tokens, private_ips)
    names = sorted({s for s in identifiers if s}, key=lambda s: (-len(s), s))
    identity = re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, names)) + r")(?!\w)", re.I) if names else None

    def visit(value, sensitive=False):
        if isinstance(value, str):
            if sensitive:
                return MASK
            text = mask(value)
            return identity.sub(MASK, text) if identity else text
        if isinstance(value, list):
            return [visit(item, sensitive) for item in value]
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                safe = mask(key) if isinstance(key, str) else key
                # Distinct hosts or personal paths can become the same key.
                base = safe
                suffix = len(out) + 1
                while safe in out:
                    safe = f"{base}#{suffix}"
                    suffix += 1
                private = bool(_FIELD.search(str(key))) or (key == "name" and "direct_bytes" in value)
                out[safe] = visit(item, sensitive or private)
            return out
        return value

    return visit(obj)


def local_only(policy):
    from disk_os.fleet import LOCAL_ONLY, installed_profile
    return any(str(role).strip() in (LOCAL_ONLY, "local-only")
               for role in (installed_profile(), policy.profile, policy.role))


def redact_payload(payload, extra_tokens=(), *, policy=None):
    """Sharing boundary. Local-only hosts may export only a validated numeric heartbeat."""
    from disk_os.policy import Policy
    if local_only(policy or Policy.load()):
        from disk_os.fleet_plane import validate_numeric_heartbeat
        if not validate_numeric_heartbeat(payload)[0]:
            raise ValueError("local-only profile refuses diagnostic sharing")
        return payload.copy()

    host = socket.gethostname()
    names = (host, host.split(".")[0], os.getenv("USER"), os.getenv("LOGNAME"))
    # Keep structural keys intact even when the local login is e.g. 'user'.
    return redact_obj(payload, extra_tokens, private_ips=True, identifiers=names)
