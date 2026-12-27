"""Results kept between runs: the storage (core/history.py) and the TUI starting from it."""
import asyncio
import sqlite3
import stat
from datetime import datetime, timedelta, timezone

import pytest
from support import VPS, base

from servershed.core import collect, sites
from servershed.core.collect import ProbeResult, parse
from servershed.core.history import History
from servershed.core.inventory import Asset, Client, Inventory
from servershed.core.sites import Site
from servershed.tui import app as tui_app
from servershed.tui.detail import when

NOW = datetime.now(timezone.utc)
EXT = Asset(name="ext", kind="external", sites=["ext.example"])


def result(ok=True, ago=timedelta(0), name=VPS.name, **facts):
    raw = base(**facts) if ok else ""
    return ProbeResult(name, ok, parse(raw), None if ok else "timeout", raw, 1.5, NOW - ago)


@pytest.fixture
def history():
    h = History()               # in the test's own XDG_STATE_HOME (conftest)
    yield h
    h.close()


# ---------- storage ----------
def test_probe_comes_back_as_it_was(history):
    r = result(os_name="Debian")
    history.save_probe(r)
    assert history.last_probe(VPS.name) == r
    assert history.last_probe("other") is None


def test_newest_probe_and_newest_good_one(history):
    history.save_probe(result(ok=False))
    history.save_probe(result(ago=timedelta(days=1), os_name="new"))    # order of saving is no matter
    history.save_probe(result(ago=timedelta(days=2), os_name="old"))
    assert not history.last_probe(VPS.name).ok
    assert history.last_probe(VPS.name, ok_only=True).get("os_name") == "new"


def test_sites_come_back_as_they_were(history):
    old = Site("a.example", dns_error="gone", at=NOW - timedelta(days=1))
    new = Site("a.example", a=["203.0.113.5"], status=200, at=NOW,
               cert_expires=datetime(2027, 3, 1, tzinfo=timezone.utc))
    history.save_sites([new, old])
    assert history.last_sites(["a.example", "never.example"]) == [new]


def test_kept_across_runs_private_and_for_a_year(history):
    history.save_probe(result(name="old", ago=timedelta(days=366)))
    history.save_probe(result(ago=timedelta(days=364)))
    history.close()
    again = History()
    assert again.last_probe("old") is None and again.last_probe(VPS.name).ok
    again.close()
    assert stat.S_IMODE(history.path.stat().st_mode) == 0o600


def test_a_newer_database_is_left_alone(history):
    history.save_probe(result())
    history.close()
    with sqlite3.connect(history.path) as db:
        db.execute("PRAGMA user_version = 99")
    db.close()
    with pytest.raises(sqlite3.DatabaseError, match="newer"):
        history.last_probe(VPS.name)


# ---------- TUI ----------
def run_app(assets, history, check):
    async def go():
        app = tui_app.ServershedApp(Inventory(clients=[Client(name="c", assets=assets)]),
                                    history=history)
        async with app.run_test(size=(120, 50)) as pilot:
            await check(app, pilot)
    asyncio.run(go())


def screen(app):
    return app.export_screenshot().replace("&#160;", " ")


def mark(app, asset):
    label = app._label(asset)
    return label.plain.split()[0], str(label.spans[0].style)


def test_starts_with_the_last_results_dim_until_refreshed(monkeypatch, history):
    history.save_probe(result(ago=timedelta(days=1), os_name="Old OS"))
    go_on = asyncio.Event()

    async def probe(asset, **kw):
        await go_on.wait()
        return result(os_name="New OS")
    monkeypatch.setattr(collect, "probe", probe)

    async def check(app, pilot):
        await pilot.pause()
        assert "Old OS" in screen(app) and f"last updated {when(NOW - timedelta(days=1))}" in screen(app)
        assert "connecting" in screen(app) and mark(app, VPS) == ("●", "dim green")
        await pilot.press("r")                  # already running: no second probe
        go_on.set()
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "New OS" in screen(app) and f"last updated {when(NOW)}" in screen(app)
        assert mark(app, VPS) == ("●", "green")
    run_app([VPS], history, check)
    assert history.last_probe(VPS.name).get("os_name") == "New OS"
    assert history._db().execute("SELECT count(*) FROM probes").fetchone() == (2,)


def test_unreachable_server_shows_its_last_known_details(monkeypatch, history):
    history.save_probe(result(ago=timedelta(days=1), os_name="Old OS",
                              apt_upgradable="3", apt_security="2"))

    async def probe(asset, **kw):
        return result(ok=False)
    monkeypatch.setattr(collect, "probe", probe)

    async def check(app, pilot):
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.pause()
        text = screen(app)
        busy = app.query_one("#status-busy")
        assert str(busy.render()) == "probe failed: timeout" and busy.has_class("failed")
        assert f"last updated {when(NOW - timedelta(days=1))}" in text
        assert "Old OS" in text and mark(app, VPS)[0] == "✖"
        assert "apt-security" in [f.rule for f in app.findings]
    run_app([VPS], history, check)
    run_app([VPS], history, check)              # also when the last run ended unreachable


def test_site_results_are_kept_too(monkeypatch, history):
    history.save_sites([Site("ext.example", dns_error="gone", at=NOW - timedelta(days=1))])

    async def never(hosts, on_done=None):
        await asyncio.Event().wait()
    monkeypatch.setattr(sites, "check", never)

    async def check(app, pilot):
        await pilot.pause()
        await pilot.pause()
        assert mark(app, EXT) == ("■", "dim red")
        assert f"last updated {when(NOW - timedelta(days=1))}" in screen(app)
    run_app([EXT], history, check)


def test_a_broken_history_is_reported_once_and_left_alone(monkeypatch, history):
    history.path.parent.mkdir(parents=True)
    history.path.write_text("not a database " * 100)

    async def probe(asset, **kw):
        return result()
    monkeypatch.setattr(collect, "probe", probe)

    async def check(app, pilot):
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert app.results[VPS.name].ok and app.history is None
        assert len(app._notifications) == 1
    run_app([VPS, EXT], history, check)
    assert history.path.read_text().startswith("not a database")


def test_status_bar_stays_in_place_and_shows_only_the_selected_asset(monkeypatch, history):
    other = Asset(name="other", kind="vps", ssh="other")
    go_on = asyncio.Event()

    async def probe(asset, on_topic, **kw):
        if asset is VPS:
            on_topic("updates", 4, 13)
            await go_on.wait()
        return result(name=asset.name, **{"unit_failed": "x.service"})
    monkeypatch.setattr(collect, "probe", probe)

    async def check(app, pilot):
        def bar():
            return [str(app.query_one(i).render()) for i in ("#status-busy", "#status-updated")]
        await pilot.pause()
        await pilot.pause()
        region = app.query_one("#status").region
        assert region.height == 1 and region.bottom == app.query_one("Footer").region.y
        assert bar() == ["probing 4/13: updates…", ""]
        await pilot.press("down")
        await pilot.pause()
        assert bar() == ["", f"last updated {when(NOW)}"]
        await pilot.press("up")
        go_on.set()
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert bar() == ["", f"last updated {when(NOW)}"]
        assert app.query_one("#status").region == region
    run_app([VPS, other], None, check)
