"""Get bytes from any of several places. The host is never trusted: the signature and the hash decide."""
from __future__ import annotations

import http.client
import ipaddress
from pathlib import Path
import time
from typing import Any, BinaryIO, List, Optional
import urllib.error
import urllib.parse
import urllib.request

from .errors import Refused

DEADLINE_S = 1800
SOCKET_TIMEOUT_S = 30


def check_url(url: str, production: bool) -> None:
    """In production: https only, and never an `r2.dev` address, which Cloudflare limits and means for development."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").rstrip(".").lower()
        parts.port  # raises on a bad port
    except ValueError:
        raise Refused("source_url_invalid") from None
    if not host or not url.isascii() or "%" in parts.netloc or any(c.isspace() for c in url) or parts.username or parts.password:
        raise Refused("source_url_invalid")
    if production and (host == "r2.dev" or host.endswith(".r2.dev")):
        raise Refused("development_source_refused", host=host)
    if parts.scheme == "https":
        return
    try:
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if production or parts.scheme != "http" or not loopback:
        raise Refused("source_not_https", host=host)


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def __init__(self, production: bool) -> None:
        self.production = production

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        check_url(newurl, self.production)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Fetcher:
    def __init__(self, sources: List[str], production: bool = True, opener: Optional[Any] = None) -> None:
        for source in sources:
            check_url(source, production)
            if urllib.parse.urlsplit(source).query or urllib.parse.urlsplit(source).fragment:
                raise Refused("source_url_invalid")
        self.sources = sources
        self.opener = opener or (urllib.request.build_opener(_CheckedRedirects(production)) if sources else None)

    def get(self, source: str, name: str, out: BinaryIO, limit: int) -> None:
        request = urllib.request.Request(f"{source.rstrip('/')}/{name}", headers={"User-Agent": "siso-release-receive"})
        stop, total = time.monotonic() + DEADLINE_S, 0
        try:
            with self.opener.open(request, timeout=SOCKET_TIMEOUT_S) as answer:
                while True:
                    chunk = answer.read(1 << 16)
                    if not chunk:
                        return
                    total += len(chunk)
                    if total > limit:
                        raise Refused("download_too_large", limit_bytes=limit)
                    if time.monotonic() > stop:
                        raise Refused("download_too_slow")
                    out.write(chunk)
        except urllib.error.HTTPError as error:
            error.close()
            raise Refused("download_failed", status=error.code) from None
        except (OSError, ValueError, http.client.HTTPException) as error:  # URLError, timeouts and TLS are OSErrors
            raise Refused("download_failed", why=type(error).__name__) from None


def host_of(source: str) -> str:
    return urllib.parse.urlsplit(source).hostname or ""


def save_to(fetcher: Fetcher, source: str, name: str, path: Path, limit: int) -> None:
    with open(path, "wb") as handle:
        fetcher.get(source, name, handle, limit)
