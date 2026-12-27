"""Watched sites from outside (checks/sites)."""
from datetime import date, datetime, timezone

from support import SHARED, base, mk

from servershed.core import sites
from servershed.core.checks import evaluate, unknown_ignores
from servershed.core.inventory import Asset
from servershed.core.sites import Site

TODAY = date(2026, 12, 14)
EXT = Asset(name="e", kind="external", sites=["ext.example"])


def found(asset, *site_list, facts=""):
    for s in site_list:
        sites._results[s.host] = s
    probe = mk(base() + facts) if asset.probes else None
    return [f for f in evaluate(asset, probe, today=TODAY) if f.rule.startswith("site")]


def ok(host, **kw):
    return Site(host, a=["203.0.113.5"], status=200,
                cert_expires=datetime(2027, 3, 1, tzinfo=timezone.utc), **kw)


def test_healthy_site_is_quiet_and_unchecked_sites_are_skipped():
    assert found(EXT, ok("ext.example")) == []
    sites._results.clear()
    assert found(EXT) == []


def test_down_dns_cert_and_server_error_on_an_external_asset():
    [f] = found(EXT, Site("ext.example", dns_error="Name or service not known"))
    assert (f.severity, f.title) == ("fail", "ext.example doesn't resolve")
    [f] = found(EXT, Site("ext.example", a=["203.0.113.5"],
                          https_error="certificate: certificate has expired"))
    assert (f.severity, f.title) == ("fail", "ext.example: certificate not valid")
    assert f.cmd.startswith("echo | openssl s_client -connect ext.example:443")
    [f] = found(EXT, Site("ext.example", a=["203.0.113.5"], https_error="timed out"))
    assert (f.title, f.cmd) == ("ext.example doesn't answer over HTTPS", "curl -sSI https://ext.example/")
    [f] = found(EXT, Site("ext.example", a=["203.0.113.5"], status=502))
    assert (f.severity, f.title) == ("warn", "ext.example answers 502")


def test_certificate_expiring_soon_warns():
    s = ok("ext.example")
    s.cert_expires = datetime(2026, 12, 30, tzinfo=timezone.utc)
    [f] = found(EXT, s)
    assert (f.severity, f.title) == ("warn", "ext.example: certificate expires in 16 days")


def test_idn_commands_use_punycode():
    a = Asset(name="i", kind="external", sites=["gewässer.example"])
    [f] = found(a, Site("gewässer.example", dns_error="no"))
    assert f.cmd == "dig +short xn--gewsser-7wa.example A xn--gewsser-7wa.example AAAA"


def test_dns_against_the_vps_addresses(monkeypatch):
    import servershed.core.checks.sites.rule as r
    # 2001:db8:: / 203.0.113.0 are documentation ranges, not "global": count them here
    monkeypatch.setattr(r, "_public", lambda addrs: {x.split()[0].split("/")[0] for x in addrs})
    vps = Asset(name="v", kind="vps", ssh="v", sites=["a.example", "b.example", "c.example"])
    right = ok("a.example", aaaa=["2001:db8::5"])
    wrong_v4 = ok("b.example")
    wrong_v4.a = ["198.51.100.7"]
    stale_v6 = ok("c.example", aaaa=["2001:db8::dead"])
    got = found(vps, right, wrong_v4, stale_v6,
                facts="ipv4=203.0.113.5/24\nipv6=2001:db8::5/64\n")
    assert [(f.rule, f.title) for f in got] == [
        ("site-dns", "b.example points elsewhere"), ("site-dns", "c.example points elsewhere")]
    assert got[1].reason == "DNS has 2001:db8::dead, not an address of this server"
    vps.ignore = ["site-dns:b.example"]                 # that site only
    got = found(vps, right, wrong_v4, stale_v6,
                facts="ipv4=203.0.113.5/24\nipv6=2001:db8::5/64\n")
    assert [f.title for f in got] == ["c.example points elsewhere"]
    assert unknown_ignores([*vps.ignore, "site-dn:b.example"]) == ["site-dn:b.example"]


def test_dns_is_skipped_behind_nat_and_on_shared_hosting():
    vps = Asset(name="v", kind="vps", ssh="v", sites=["a.example"])
    s = ok("a.example"); s.a = ["198.51.100.7"]
    assert found(vps, s, facts="ipv4=10.0.0.2/32\n") == []        # cloud VM / home server
    shared = SHARED.model_copy(update={"sites": ["a.example"]})
    assert found(shared, s) == []
