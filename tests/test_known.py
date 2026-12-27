"""Sites found in nginx: the probe snippet, the saved list, its findings, the TUI."""
import asyncio
import subprocess
from pathlib import Path

from support import SHARED, VPS, base, mk

from servershed.core import collect, known, sites
from servershed.core.checks import evaluate
from servershed.core.collect import ProbeResult, parse
from servershed.core.inventory import Asset, Client, Inventory
from servershed.tui import app as tui_app

CHECKS = Path(__file__).parents[1] / "src/servershed/core/checks"


def nginx(*names, checked=True):
    return mk(base() + "".join(f"nginx_name={n}\n" for n in names) +
              ("nginx_checked=1\n" if checked else ""))


def site_findings(r, asset=VPS):
    return [(f.rule, f.severity, f.title) for f in evaluate(asset, r)
            if f.rule in ("site-gone", "site-new")]


# ---------- probe ----------
def run_probe(root: Path) -> dict:
    script = ((CHECKS / "probe_head.sh").read_text() +
              (CHECKS / "webserver/probe.sh").read_text().replace("/etc/nginx", str(root)))
    return parse(subprocess.run(["sh", "-s"], input=script, capture_output=True, text=True).stdout)


def config(root: Path) -> None:
    (root / "sites-enabled").mkdir()
    (root / "conf.d").mkdir()
    (root / "nginx.conf").write_text("http { include conf.d/*.conf; }\n")
    (root / "sites-enabled/a").write_text(
        "# server_name old.example;\nserver { listen 80; server_name a.example www.a.example; }\n"
        "server {\n\tserver_name\n\t\tb.example\n\t\t\"c.example\"; # both\n}\n")
    (root / "conf.d/d.conf").write_text("server { server_name d.example a.example; }\n")
    (root / "conf.d/off.conf.bak").write_text("server { server_name off.example; }\n")


def test_probe_reads_server_names(tmp_path):
    config(tmp_path)
    facts = run_probe(tmp_path)
    assert facts["nginx_name"] == ["a.example", "b.example", "c.example", "d.example", "www.a.example"]
    assert facts["nginx_checked"] == ["1"] and "nginx_unreadable" not in facts


def test_probe_partly_unreadable_config_is_not_checked(tmp_path):
    config(tmp_path)
    (tmp_path / "sites-enabled/lost").symlink_to(tmp_path / "nowhere")
    facts = run_probe(tmp_path)
    assert facts["nginx_unreadable"] == [str(tmp_path / "sites-enabled/lost")]
    assert "nginx_checked" not in facts and "a.example" in facts["nginx_name"]


def test_probe_without_nginx_says_nothing(tmp_path):
    assert not [k for k in run_probe(tmp_path) if k.startswith("nginx")]


# ---------- the saved list ----------
def test_only_public_hostnames_count():
    assert known.hostnames(["_", "", "localhost", "*.a.example", r"~^x\.example$", "10.0.0.1",
                            ".b.example", "C.example", "c.example"]) == ["b.example", "C.example"]


def test_first_list_is_saved_quietly_then_new_and_gone_are_reported():
    r = nginx("a.example", "www.a.example", "b.example")
    known.update(VPS, r)
    assert known.saved(VPS) == ["a.example", "b.example"]
    assert site_findings(r) == []

    r = nginx("a.example", "c.example")
    known.update(VPS, r)
    assert site_findings(r) == [("site-gone", "warn", "b.example is no longer in nginx"),
                                ("site-new", "info", "new site")]
    known.update(VPS, r)                                # next refresh: gone stays, new doesn't
    assert site_findings(r) == [("site-gone", "warn", "b.example is no longer in nginx")]

    known.path().write_text(known.path().read_text().replace("- b.example\n", ""))
    known.update(VPS, r)
    assert site_findings(r) == [] and known.saved(VPS) == ["a.example", "c.example"]


def test_every_line_deleted_is_still_a_valid_file():
    known.update(VPS, nginx("a.example"))
    known.path().write_text(known.path().read_text().replace("- a.example\n", ""))
    known.load()
    assert known.error is None and known.saved(VPS) == []


def test_failed_or_partial_probe_changes_nothing():
    known.update(VPS, nginx("a.example"))
    for r in (nginx(checked=False), ProbeResult("x", ok=False, error="timeout")):
        known.update(VPS, r)
        assert known.saved(VPS) == ["a.example"] and site_findings(r) == []


def test_shared_hosting_is_never_saved():
    known.update(SHARED, nginx("someone-else.example"))     # the provider's other customers
    assert known.saved(SHARED) == [] and not known.path().exists()


def test_broken_file_is_left_alone():
    known.path().parent.mkdir(parents=True)
    known.path().write_text("vps-main: [a.example\n")
    known.update(VPS, nginx("b.example"))
    assert known.error and known.path().read_text() == "vps-main: [a.example\n"


def test_inventory_and_saved_sites_are_one_list():
    a = Asset(name="vps-main", kind="vps", ssh="v", sites=["gewässer.example", "www.a.example"])
    known.update(a, nginx("xn--gewsser-7wa.example", "a.example", "b.example"))
    assert known.sites_of(a) == ["gewässer.example", "www.a.example", "b.example"]


# ---------- TUI ----------
def run_app(inv, check):
    async def go():
        app = tui_app.ServershedApp(inv)
        async with app.run_test(size=(120, 50)) as pilot:
            await check(app, pilot)
    asyncio.run(go())


def test_sites_found_by_the_probe_are_checked_and_shown(monkeypatch):
    async def probe(asset, **kw):
        return nginx("a.example", "b.example")
    monkeypatch.setattr(collect, "probe", probe)

    async def check(app, pilot):
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert set(sites._results) == {"a.example", "b.example"}
        assert "b.example" in app.export_screenshot()
    run_app(Inventory(clients=[Client(name="c", assets=[VPS])]), check)


def test_saved_sites_are_shown_when_the_server_is_unreachable(monkeypatch):
    known.update(VPS, nginx("a.example"))

    async def probe(asset, **kw):
        return ProbeResult(asset.name, ok=False, error="timeout")
    monkeypatch.setattr(collect, "probe", probe)
    monkeypatch.setattr(sites, "check_one", lambda h: sites.Site(h, dns_error="no such name"))

    async def check(app, pilot):
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.pause()
        assert [f.title for f in app.findings] == ["a.example doesn't resolve"]
    run_app(Inventory(clients=[Client(name="c", assets=[VPS])]), check)


def test_a_slow_site_holds_back_only_its_own_asset(monkeypatch):
    import threading
    release = threading.Event()

    def check_one(host):
        if host == "slow.example":
            release.wait(10)
        return sites.Site(host, dns_error="no such name")
    monkeypatch.setattr(sites, "check_one", check_one)
    slow = Asset(name="slow", kind="external", sites=["slow.example"])
    fast = Asset(name="fast", kind="external", sites=["fast.example"])

    async def check(app, pilot):
        try:
            for _ in range(100):
                await pilot.pause(0.02)
                if tui_app.status(fast, None) == "crit":
                    break
            assert tui_app.status(fast, None) == "crit"
            assert tui_app.status(slow, None) == "external"
        finally:
            release.set()
        await app.workers.wait_for_complete()
        assert tui_app.status(slow, None) == "crit"
    run_app(Inventory(clients=[Client(name="c", assets=[slow, fast])]), check)


def test_progress_of_probe_and_site_checks_is_shown(monkeypatch):
    import threading
    release, go_on = threading.Event(), asyncio.Event()

    def check_one(host):
        if host == "slow.example":
            release.wait(10)
        return sites.Site(host)

    async def probe(asset, on_topic, **kw):
        on_topic("updates", 4, 13)
        await go_on.wait()
        return mk(base())
    monkeypatch.setattr(sites, "check_one", check_one)
    monkeypatch.setattr(collect, "probe", probe)
    a = Asset(name="v", kind="vps", ssh="v", sites=["fast.example", "slow.example"])

    async def check(app, pilot):
        def screen():
            return app.export_screenshot().replace("&#160;", " ")
        try:
            for _ in range(100):
                await pilot.pause(0.02)
                if "checking sites 1/2" in screen():
                    break
            assert "checking sites 1/2" in screen() and "probing 4/13: updates" in screen()
        finally:
            release.set()
            go_on.set()
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "checking sites" not in screen() and "probing" not in screen()
    run_app(Inventory(clients=[Client(name="c", assets=[a])]), check)
