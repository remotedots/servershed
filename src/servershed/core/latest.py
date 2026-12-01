"""Latest WordPress and Drupal versions, from their official update services, cached a day.

The only place servershed goes online by itself. It asks for public release data only:
nothing about the inventory or the hosts is sent. Without a connection the last cached
answer is used (however old); without any cache the WordPress / Drupal rules stay quiet.

  WordPress  https://api.wordpress.org/core/version-check/1.7/
             newest release + the latest release of every branch that still gets
             security fixes ("autoupdate" offers)
  Drupal     https://updates.drupal.org/release-history/drupal/current
             supported branches + every release, with "Insecure" / "Security update" terms
             https://endoflife.date/api/drupal.json
             end of security support per branch (drupal.org's feed has no dates)
  Debian, Ubuntu, PHP
             https://endoflife.date/api/{debian,ubuntu,php}.json
             end dates per release; they override the built-in tables in eol.py,
             which stay as the fallback (first start, offline)
"""
from __future__ import annotations

import json
import os
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import httpx

WORDPRESS_URL = "https://api.wordpress.org/core/version-check/1.7/"
DRUPAL_URL = "https://updates.drupal.org/release-history/drupal/current"
DRUPAL_EOL_URL = "https://endoflife.date/api/drupal.json"
ENDOFLIFE_URL = "https://endoflife.date/api/{}.json"
CYCLES = ("debian", "ubuntu", "php")      # cached as "eol_<product>"
MAX_AGE = 24 * 3600         # seconds
TIMEOUT = 15


def cache_path() -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "servershed" / "latest.json"


def vkey(version: str) -> tuple[int, ...]:
    """'6.8.13' -> (6, 8, 13); anything after a non-numeric part is ignored."""
    out = []
    for part in version.split("."):
        m = re.match(r"\d+", part)
        if not m:
            break
        out.append(int(m.group()))
    return tuple(out)


def branch(version: str) -> str:
    """'10.6.23' -> '10.6'."""
    return ".".join(version.split(".")[:2])


# ---------- parsing ----------
def parse_wordpress(data: dict) -> dict:
    offers = data.get("offers") or []
    latest = next((o["current"] for o in offers if o.get("response") == "upgrade"), None)
    branches: dict[str, str] = {}
    for o in offers:
        v = o.get("current")
        if v and o.get("response") in ("upgrade", "autoupdate"):
            b = branch(v)
            if b not in branches or vkey(v) > vkey(branches[b]):
                branches[b] = v
    if not latest and branches:
        latest = max(branches.values(), key=vkey)
    return {"latest": latest, "branches": branches}


def parse_drupal(xml: bytes | str) -> dict:
    root = ET.fromstring(xml)
    supported = [b.rstrip(".") for b in (root.findtext("supported_branches") or "").split(",") if b]
    branch_latest: dict[str, str] = {}
    insecure: list[str] = []
    for rel in root.iter("release"):
        v = rel.findtext("version") or ""
        if not re.fullmatch(r"\d+\.\d+\.\d+", v) or rel.findtext("status") != "published":
            continue            # stable releases only: no alpha / beta / rc / dev
        terms = {t.findtext("value") for t in rel.iter("term")}
        if "Insecure" in terms:
            insecure.append(v)
        b = branch(v)
        if b not in branch_latest or vkey(v) > vkey(branch_latest[b]):
            branch_latest[b] = v
    return {"supported": supported, "branch_latest": branch_latest, "insecure": insecure}


def parse_endoflife(cycles: list) -> dict[str, str]:
    """endoflife.date cycles -> {branch: 'YYYY-MM-DD'} for those with an end date."""
    out = {}
    for c in cycles:
        eol = c.get("eol")
        if c.get("cycle") and isinstance(eol, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", eol):
            out[str(c["cycle"])] = eol
    return out


def parse_cycles(cycles: list) -> dict[str, dict]:
    """endoflife.date cycles -> {cycle: {codename, support, eol, lts}}; dates as
    'YYYY-MM-DD' or None (endoflife.date uses true/false where no date applies)."""
    def day(v):
        return v if isinstance(v, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) else None
    out = {}
    for c in cycles:
        if not c.get("cycle"):
            continue
        out[str(c["cycle"])] = {"codename": c.get("codename") or "", "support": day(c.get("support")),
                                "eol": day(c.get("eol")), "lts": bool(c.get("lts"))}
    return out


# ---------- cache ----------
_current: dict | None = None
_loaded = False


def load() -> dict | None:
    """The cached data (any age), or None."""
    try:
        return json.loads(cache_path().read_text())
    except (OSError, ValueError):
        return None


def current() -> dict | None:
    """What the rules use: the cache, read once per process (refresh() updates it)."""
    global _current, _loaded
    if not _loaded:
        _current, _loaded = load(), True
    return _current


# a cache missing one of these (written by an older servershed) is stale
PARTS = ("wordpress", "drupal", "drupal_eol") + tuple(f"eol_{p}" for p in CYCLES)


def is_fresh(data: dict | None) -> bool:
    return (bool(data) and time.time() - data.get("fetched", 0) < MAX_AGE
            and all(k in data for k in PARTS))


async def refresh(force: bool = False) -> dict | None:
    """Fetch both services unless the cache is fresh. A service that fails keeps its
    previous cached part. Never raises: offline means the old data stays."""
    global _current, _loaded
    old = load()
    if not force and is_fresh(old):
        _current, _loaded = old, True
        return old
    new = dict(old or {})
    got = False
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True,
                                 headers={"User-Agent": "servershed"}) as client:
        try:
            r = await client.get(WORDPRESS_URL)
            r.raise_for_status()
            new["wordpress"] = parse_wordpress(r.json())
            got = True
        except (httpx.HTTPError, ValueError, KeyError):
            pass
        try:
            r = await client.get(DRUPAL_URL)
            r.raise_for_status()
            new["drupal"] = parse_drupal(r.content)
            got = True
        except (httpx.HTTPError, ET.ParseError):
            pass
        try:
            r = await client.get(DRUPAL_EOL_URL)
            r.raise_for_status()
            new["drupal_eol"] = parse_endoflife(r.json())
            got = True
        except (httpx.HTTPError, ValueError, AttributeError):
            pass
        for product in CYCLES:
            try:
                r = await client.get(ENDOFLIFE_URL.format(product))
                r.raise_for_status()
                new[f"eol_{product}"] = parse_cycles(r.json())
                got = True
            except (httpx.HTTPError, ValueError, AttributeError):
                pass
    if got:
        new["fetched"] = time.time()
        path = cache_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(new))
            tmp.replace(path)
        except OSError:
            pass
    _current, _loaded = (new if (got or old) else None), True
    return _current
