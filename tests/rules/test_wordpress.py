"""WordPress versions (checks/wordpress)."""
from support import use

from servershed.core import latest
from servershed.core.checks import evaluate
from servershed.core.collect import ProbeResult, parse
from servershed.core.inventory import Asset

VPS = Asset(name="v", kind="vps", ssh="v")


def cms(**facts):
    raw = "".join(f"{k}={v}\n" for k, vals in facts.items() for v in vals)
    return [f for f in evaluate(VPS, ProbeResult("v", ok=True, facts=parse(raw)))
            if f.rule in ("wordpress",)]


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


def test_no_data_no_findings():
    latest._current = None
    assert cms(wordpress=["/srv/www/a 4.0.0"]) == []
