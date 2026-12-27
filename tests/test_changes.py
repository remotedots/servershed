"""What changed between saved probes (core/changes.py, History.probes_since) and its section."""
import asyncio
from datetime import datetime, timedelta, timezone

from support import SHARED, VPS, base

from servershed.core import collect
from servershed.core.changes import changes
from servershed.core.collect import ProbeResult, parse
from servershed.core.history import History
from servershed.core.inventory import Client, Inventory
from servershed.tui import app as tui_app
from servershed.tui.detail import when

NOW = datetime.now(timezone.utc)


def probe(days_ago, ok=True, **facts):
    """A check that long ago, of a host that started 100 days ago."""
    facts = {"uptime_s": str(int((100 - days_ago) * 86400))} | facts
    raw = base(**facts) if ok else ""
    return ProbeResult(VPS.name, ok, parse(raw), None if ok else "timeout", raw, 1.0,
                       NOW - timedelta(days=days_ago))


def texts(asset, *probes):
    return [f"{c.text} | {c.detail}" for c in changes(asset, list(probes))]


def test_old_and_new_value_newest_first():
    probes = [probe(3, kernel="6.1.0-57-amd64", php_cli="8.4.27 cli"),
              probe(2, kernel="6.1.0-57-amd64", php_cli="8.4.29 cli"),
              probe(1, kernel="6.1.0-59-amd64", php_cli="8.4.29 cli")]
    found = changes(VPS, probes)
    assert [(c.at, c.text, c.detail) for c in found] == [
        (probes[2].at, "kernel", "6.1.0-57-amd64 → 6.1.0-59-amd64"),
        (probes[1].at, "php cli", "8.4.27 → 8.4.29")]


def test_nothing_to_compare_or_nothing_new():
    assert texts(VPS) == texts(VPS, probe(1)) == texts(VPS, probe(2), probe(1)) == []


def test_a_missing_fact_is_no_change_and_is_picked_up_again():
    assert texts(VPS, probe(3, php_cli="8.3.1 cli"), probe(2), probe(1, php_cli="8.4.1 cli")) == [
        "php cli | 8.3.1 → 8.4.1"]


def test_kernel_of_shared_hosting_is_not_tracked():
    assert texts(SHARED, probe(2, kernel="4.4.1", php_local="8.3.1 cli"),
                 probe(1, kernel="4.4.2", php_local="8.3.2 cli")) == ["php local | 8.3.1 → 8.3.2"]


def up(days_ago, days):
    return probe(days_ago, uptime_s=str(int(days * 86400)))


def test_reboot_is_a_start_after_the_previous_check():
    assert texts(VPS, up(3, 10), up(1, 12)) == []
    booted = when(NOW - timedelta(days=2, seconds=1))
    assert texts(VPS, up(3, 10), up(1, 1)) == [f"rebooted | up since {booted}"]
    # up longer than at the check before, and still rebooted in between
    assert len(texts(VPS, up(6, 1), up(1, 3))) == 1
    assert texts(VPS, up(1, 0.5)) == []                         # nothing before to compare with


def test_reboot_is_not_reported_twice_or_without_an_uptime():
    assert len(texts(VPS, up(3, 10), up(2, 0.5), up(1, 1.5))) == 1
    no_uptime = probe(1)
    del no_uptime.facts["uptime_s"]
    assert texts(VPS, up(3, 10), no_uptime) == []
    assert texts(SHARED, up(3, 10), up(1, 1)) == []             # the provider's machine


def test_wordpress_and_drupal_versions_per_site():
    def sites(days_ago, **facts):
        r = probe(days_ago)
        r.facts.update(facts)
        return r
    old = sites(3, wordpress=["/srv/a 7.0.8", "/srv/b c 7.1.4"], drupal=["site/web 10.6.1"])
    gone = sites(2, wordpress=["/srv/b c 7.1.4"])
    new = sites(1, wordpress=["/srv/a 7.0.9", "/srv/b c 7.1.4", "/srv/new 7.2"],
                drupal=["site/web 11.4.2"])
    for asset in (VPS, SHARED):
        assert texts(asset, old, gone, new) == ["wordpress /srv/a | 7.0.8 → 7.0.9",
                                                "drupal site/web | 10.6.1 → 11.4.2"]


def apt(days_ago, *updates, count=None):
    r = probe(days_ago, apt_upgradable=str(len(updates) if count is None else count))
    r.facts["apt_update"] = list(updates)
    return r


def test_installed_updates_are_one_line_per_check():
    assert texts(VPS, apt(2, "nginx 1.0 1.1", "curl 7 8"), apt(1, "curl 7 8")) == ["updated nginx | 1.0 → 1.1"]
    many = [f"p{i} 1 2" for i in range(12)]
    assert texts(VPS, apt(2, *many), apt(1)) == ["12 packages updated | p0, p1, p2, p3, p4 +7 more"]
    assert texts(VPS, apt(2), apt(1, "nginx 1.0 1.1")) == []            # only waiting


def test_update_installed_while_the_next_one_waits():
    assert texts(VPS, apt(3, "nginx 1.0 1.1"), apt(2, "nginx 1.0 1.2")) == []   # a newer one waits
    assert texts(VPS, apt(3, "nginx 1.0 1.1"), apt(1, "nginx 1.1 1.2")) == ["updated nginx | 1.0 → 1.1"]


def test_probes_without_package_names_are_skipped():
    only_counted, apt_failed = apt(2, count=1), probe(2)
    for gap in (only_counted, apt_failed):
        assert texts(VPS, apt(3, "nginx 1.0 1.1"), gap) == []
        assert texts(VPS, apt(3, "nginx 1.0 1.1"), gap, apt(1)) == ["updated nginx | 1.0 → 1.1"]


def test_packages_of_shared_hosting_are_not_tracked():
    assert texts(SHARED, apt(2, "nginx 1.0 1.1"), apt(1)) == []


def test_history_gives_the_window_plus_one_probe_to_compare_with():
    h = History()
    for days, ok in ((20, True), (9, True), (8, False), (3, True), (1, False), (0, True)):
        h.save_probe(probe(days, ok))
    since = NOW - timedelta(days=7)
    assert [(NOW - r.at).days for r in h.probes_since(VPS.name, since)] == [9, 3, 0]
    assert h.probes_since("other", since) == []
    assert [(NOW - r.at).days for r in h.probes_since(VPS.name, NOW - timedelta(days=30))] == [
        20, 9, 3, 0]
    h.close()


def test_tui_shows_changes_after_the_refresh_and_not_in_the_raw_view(monkeypatch):
    h = History()
    h.save_probe(probe(2, php_cli="8.4.27 cli"))
    h.save_probe(probe(1, php_cli="8.4.28 cli"))
    go_on = asyncio.Event()

    async def new(asset, **kw):
        await go_on.wait()
        return probe(0, php_cli="8.4.29 cli")
    monkeypatch.setattr(collect, "probe", new)

    async def go():
        app = tui_app.ServershedApp(Inventory(clients=[Client(name="c", assets=[VPS])]), history=h)
        async with app.run_test(size=(120, 60)) as pilot:
            def screen():
                return app.export_screenshot().replace("&#160;", " ")
            await pilot.pause()
            assert "changes, last 7 days" in screen() and "8.4.27 → 8.4.28" in screen()
            assert "→ 8.4.29" not in screen()
            go_on.set()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert "8.4.28 → 8.4.29" in screen() and when(NOW) in screen()
            await pilot.press("v")
            await pilot.pause()
            assert "changes, last" not in screen()
    asyncio.run(go())
    h.close()
