"""Online data: feeds, daily cache, offline fallback (core/latest.py)."""
import asyncio
import json
import time

import httpx
from support import DRUPAL_XML, EOL_JSON, WP_JSON

from servershed.core import latest
from servershed.core.latest import parse_drupal, parse_wordpress, refresh as real_refresh


def test_parse_feeds():
    wp = parse_wordpress(WP_JSON)
    assert wp == {"latest": "7.1.5", "branches": {"7.1": "7.1.5", "7.0": "7.0.9", "6.8": "6.8.13"}}
    d = parse_drupal(DRUPAL_XML)
    assert d["supported"] == ["10.6", "11.4"]
    assert d["branch_latest"] == {"11.4": "11.4.14", "10.6": "10.6.23", "10.5": "10.5.9"}
    assert set(d["insecure"]) == {"11.4.13", "10.5.9"}             # no rc / beta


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
    assert len(calls) == 6                                        # wp, drupal, 4x endoflife
    assert data["drupal_eol"] == {"11.4": "2027-04-21", "10.6": "2026-12-09", "10.5": "2026-07-01"}

    def offline(request):
        raise httpx.ConnectError("no network")
    serve(monkeypatch, offline)
    data = asyncio.run(real_refresh(force=True))                  # offline: old data stays
    assert data["wordpress"]["latest"] == "7.1.5"


def test_cache_missing_a_part_is_stale():
    now = time.time()
    assert not latest.is_fresh({"fetched": now, "wordpress": {}, "drupal": {}})
    full = {"fetched": now, **{k: {} for k in latest.PARTS}}
    assert latest.is_fresh(full)
    assert not latest.is_fresh({**full, "fetched": now - 2 * 86400})
