import asyncio
import json
import time

import httpx

from servershed.core import latest
from servershed.core.collect import ProbeResult, parse
from servershed.core.inventory import Asset
from servershed.core.latest import parse_drupal, parse_endoflife, parse_wordpress, refresh as real_refresh
from servershed.core.rules import evaluate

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

VPS = Asset(name="v", kind="vps", ssh="v")


def use(wp=True, drupal=True, eol=False):
    latest._current = {"fetched": time.time(),
                       **({"wordpress": parse_wordpress(WP_JSON)} if wp else {}),
                       **({"drupal": parse_drupal(DRUPAL_XML)} if drupal else {}),
                       **({"drupal_eol": parse_endoflife(EOL_JSON)} if eol else {})}


def cms(**facts):
    raw = "".join(f"{k}={v}\n" for k, vals in facts.items() for v in vals)
    return [f for f in evaluate(VPS, ProbeResult("v", ok=True, facts=parse(raw)))
            if f.rule in ("wordpress", "drupal")]


def test_parse_feeds():
    wp = parse_wordpress(WP_JSON)
    assert wp == {"latest": "7.1.5", "branches": {"7.1": "7.1.5", "7.0": "7.0.9", "6.8": "6.8.13"}}
    d = parse_drupal(DRUPAL_XML)
    assert d["supported"] == ["10.6", "11.4"]
    assert d["branch_latest"] == {"11.4": "11.4.14", "10.6": "10.6.23", "10.5": "10.5.9"}
    assert set(d["insecure"]) == {"11.4.13", "10.5.9"}             # no rc / beta


def test_wordpress_findings():
    use()
    [f] = cms(wordpress=["/srv/www/a 6.8.10"])
    assert (f.severity, f.title) == ("warn", "WordPress 6.8.10 → 6.8.13")
    assert f.cmd == "cd /srv/www/a && wp core update --minor && wp core update-db"
    [f] = cms(wordpress=["/srv/www/a 7.0.9"])                     # patched, older branch
    assert (f.severity, f.title) == ("info", "WordPress 7.1.5 available")
    [f] = cms(wordpress=["/srv/www/a 5.9.3"])                     # branch not maintained
    assert f.severity == "fail" and "no security fixes" in f.title
    assert cms(wordpress=["/srv/www/a 7.1.5", "/srv/www/b 7.2.0"]) == []   # current, pre-release


def test_drupal_findings():
    use()
    assert cms(drupal=["site/web 10.6.23"]) == []
    [f] = cms(drupal=["shop/web 11.4.13"])
    assert (f.severity, f.title) == ("fail", "Drupal 11.4.13 is marked insecure")
    assert f.cmd == ("cd shop && composer update 'drupal/core-*' --with-all-dependencies"
                     " && vendor/bin/drush updatedb")
    [f] = cms(drupal=["/var/www/site 10.6.22"])                   # not the composer layout
    assert (f.severity, f.cmd) == ("info", None)
    [f] = cms(drupal=["x/web 10.5.9"])
    assert f.severity == "fail" and f.title == "Drupal 10.5.9: branch 10.5 is no longer supported"
    assert f.action == "update to 10.6.23"


def test_no_data_no_findings():
    latest._current = None
    assert cms(wordpress=["/srv/www/a 4.0.0"], drupal=["x/web 8.0.0"]) == []


REAL_CLIENT = httpx.AsyncClient


def serve(monkeypatch, handler):
    monkeypatch.setattr(latest.httpx, "AsyncClient",
                        lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw))


def test_refresh_fetches_caches_and_keeps_old_data_offline(monkeypatch):
    calls = []

    def ok(request):
        calls.append(request.url.host)
        if "wordpress" in request.url.host:
            return httpx.Response(200, json=WP_JSON)
        if "endoflife" in request.url.host:
            return httpx.Response(200, json=EOL_JSON)
        return httpx.Response(200, text=DRUPAL_XML)
    serve(monkeypatch, ok)
    data = asyncio.run(real_refresh())
    assert data["wordpress"]["latest"] == "7.1.5" and "10.6" in data["drupal"]["supported"]
    assert json.loads(latest.cache_path().read_text())["wordpress"]["latest"] == "7.1.5"
    asyncio.run(real_refresh())                                   # fresh cache: no requests
    assert len(calls) == 3
    assert data["drupal_eol"] == {"11.4": "2027-04-21", "10.6": "2026-12-09", "10.5": "2026-07-01"}

    def offline(request):
        raise httpx.ConnectError("no network")
    serve(monkeypatch, offline)
    data = asyncio.run(real_refresh(force=True))                  # offline: old data stays
    assert data["wordpress"]["latest"] == "7.1.5"


def test_drupal_branch_end_date(monkeypatch):
    from datetime import date
    from servershed.core import rules
    use(eol=True)
    monkeypatch.setattr(rules, "_today", lambda: date(2026, 12, 1))
    [f] = cms(drupal=["site/web 10.6.23"])        # last Drupal 10 branch, 8 days left
    assert (f.severity, f.title) == ("warn", "Drupal 10.6 support ends 2026-12-09")
    assert f.reason == "site/web: security support ends 2026-12-09 (8 days from now)"
    assert f.action == "upgrade to Drupal 11 (a major upgrade)" and f.cmd is None
    monkeypatch.setattr(rules, "_today", lambda: date(2026, 10, 1))
    assert cms(drupal=["site/web 10.6.23"]) == []  # 69 days: not yet
    monkeypatch.setattr(rules, "_today", lambda: date(2026, 12, 10))
    [f] = cms(drupal=["site/web 10.6.23"])        # past the date, feed not updated yet
    assert (f.severity, f.title) == ("fail", "Drupal 10.6 support ended 2026-12-09")


def test_cache_missing_a_part_is_stale():
    now = time.time()
    assert not latest.is_fresh({"fetched": now, "wordpress": {}, "drupal": {}})
    assert latest.is_fresh({"fetched": now, "wordpress": {}, "drupal": {}, "drupal_eol": {}})
    assert not latest.is_fresh({"fetched": now - 2 * 86400, "wordpress": {}, "drupal": {},
                                "drupal_eol": {}})
