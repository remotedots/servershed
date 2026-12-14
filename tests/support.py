"""Shared test helpers: example assets, probe facts, calling one rule, online feed samples.
Only example data (see the leak guard): never real hosts, names or addresses."""
from __future__ import annotations

import time
from datetime import date
from pathlib import Path

from servershed.core import latest
from servershed.core.checks import REGISTRY, Context, run
from servershed.core.collect import ProbeResult, parse
from servershed.core.inventory import Asset
from servershed.core.latest import parse_drupal, parse_endoflife, parse_wordpress

ROOT = Path(__file__).parent.parent
FIX = Path(__file__).parent / "fixtures"

# ---------- example assets ----------
VPS = Asset(name="vps-main", kind="vps", ssh="vps-main")
MANUAL = Asset(name="vps-main", kind="vps", ssh="vps-main", updates="manual")
SHARED = Asset(name="kade-shared", kind="shared", ssh="kade-shared")


# ---------- probe facts ----------
def mk(raw: str) -> ProbeResult:
    """Probe output text -> a successful ProbeResult."""
    return ProbeResult("x", ok=True, facts=parse(raw))


def base(**facts) -> str:
    """Minimal probe output (running kernel, uptime 1 day) plus the given keys."""
    lines = {"kernel": "6.1.0-56-amd64", "uptime_s": "86400", "probe_done": "1"} | facts
    return "".join(f"{k}={v}\n" for k, v in lines.items())


def facts_of(*lines: str, **facts) -> ProbeResult:
    """A ProbeResult on Debian with kernel -54, plus keys (repeat keys via lines "k=v")."""
    base = {"kernel": "6.1.0-54-amd64", "os_id": "debian", "probe_done": "1"} | facts
    raw = "".join(f"{k}={v}\n" for k, v in base.items()) + "".join(f"{l}\n" for l in lines)
    return ProbeResult("x", ok=True, facts=parse(raw))


def by_id(rule_id: str):
    """Call one rule the way the framework does (scope, needs, errors contained)."""
    [rl] = [x for x in REGISTRY if x.id == rule_id]
    return lambda asset, r: run(rl, Context(asset, r, date.today(), {}))


# ---------- online feeds (core/latest.py) ----------
WP_JSON = {"offers": [
    {"response": "upgrade", "current": "7.1.5"},
    {"response": "autoupdate", "current": "7.1.5"},
    {"response": "autoupdate", "current": "7.0.9"},
    {"response": "autoupdate", "current": "6.8.13"},
]}

DRUPAL_XML = """<?xml version="1.0" encoding="utf-8"?>
<project><supported_branches>10.6.,11.4.</supported_branches><releases>
<release><version>12.0.0-rc1</version><status>published</status><terms><term><value>Bug fixes</value></term></terms></release>
<release><version>11.4.14</version><status>published</status><terms><term><value>Security update</value></term></terms></release>
<release><version>11.4.13</version><status>published</status><terms><term><value>Insecure</value></term></terms></release>
<release><version>10.6.23</version><status>published</status><terms><term><value>Bug fixes</value></term></terms></release>
<release><version>10.6.22</version><status>published</status><terms><term><value>Bug fixes</value></term></terms></release>
<release><version>10.5.9</version><status>published</status><terms><term><value>Insecure</value></term></terms></release>
</releases></project>"""

EOL_JSON = [
    {"cycle": "11.4", "eol": "2027-04-21"},
    {"cycle": "10.6", "eol": "2026-12-09"},
    {"cycle": "10.5", "eol": "2026-07-01"},
    {"cycle": "7", "eol": False},
]


def use(wp=True, drupal=True, eol=False):
    """Put the sample feeds into the (test-isolated) latest cache."""
    latest._current = {"fetched": time.time(),
                       **({"wordpress": parse_wordpress(WP_JSON)} if wp else {}),
                       **({"drupal": parse_drupal(DRUPAL_XML)} if drupal else {}),
                       **({"drupal_eol": parse_endoflife(EOL_JSON)} if eol else {})}
