"""Sites, checked from this machine (no ssh): DNS and HTTPS with its certificate.

Like core/latest.py, results live in a module-level cache that the rules read through the
Context (checks/sites). One HEAD request per site of an asset per refresh, nothing else."""
from __future__ import annotations

import asyncio
import http.client
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

TIMEOUT = 10


@dataclass
class Site:
    host: str
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    dns_error: str | None = None
    https_error: str | None = None      # no answer, or the certificate didn't verify
    status: int | None = None           # HTTP status of HEAD /
    cert_expires: datetime | None = None
    at: datetime | None = None          # when it was checked


_results: dict[str, Site] = {}


def current(hosts: list[str]) -> dict[str, Site]:
    """Results for these hosts that have been checked (missing = not checked yet)."""
    return {h: _results[h] for h in hosts if h in _results}


def restore(checked: list[Site]) -> None:
    """Put earlier results back (from the history) until these sites are checked again."""
    _results.update({s.host: s for s in checked})


def ascii_host(host: str) -> str:
    """IDN → punycode (bücher.example → xn--bcher-kva.example)."""
    return host.encode("idna").decode()


def _resolve(site: Site) -> None:
    try:
        infos = socket.getaddrinfo(ascii_host(site.host), 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        site.dns_error = e.strerror or str(e)
        return
    site.a = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET})
    site.aaaa = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET6})


def _https(site: Site) -> None:
    conn = http.client.HTTPSConnection(ascii_host(site.host), timeout=TIMEOUT,
                                       context=ssl.create_default_context())
    try:
        conn.request("HEAD", "/", headers={"User-Agent": "servershed"})
        site.status = conn.getresponse().status
        cert = conn.sock.getpeercert() if conn.sock else None
        if cert and "notAfter" in cert:
            site.cert_expires = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    except ssl.SSLCertVerificationError as e:
        site.https_error = f"certificate: {e.verify_message}"
    except (OSError, http.client.HTTPException) as e:
        site.https_error = (getattr(e, "strerror", None) or str(e) or type(e).__name__)
    finally:
        conn.close()


def check_one(host: str) -> Site:
    site = Site(host)
    _resolve(site)
    if not site.dns_error:
        _https(site)
    return site


async def check(hosts: list[str], on_done: Callable[[], None] = lambda: None) -> dict[str, Site]:
    """Check these hosts in parallel (threads: socket and ssl block) and cache them.
    `on_done` is called after each one."""
    async def one(host: str) -> Site:
        site = await asyncio.to_thread(check_one, host)
        site.at = datetime.now(timezone.utc)
        on_done()
        return site

    done = await asyncio.gather(*(one(h) for h in dict.fromkeys(hosts)))
    for s in done:
        _results[s.host] = s
    return {s.host: s for s in done}
