"""WordPress and Drupal versions (checks/cms)."""
from support import use

from servershed.core import latest
from servershed.core.checks import evaluate
from servershed.core.collect import ProbeResult, parse
from servershed.core.inventory import Asset

VPS = Asset(name="v", kind="vps", ssh="v")


def cms(**facts):
    raw = "".join(f"{k}={v}\n" for k, vals in facts.items() for v in vals)
    return [f for f in evaluate(VPS, ProbeResult("v", ok=True, facts=parse(raw)))
            if f.rule in ("wordpress", "drupal")]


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


def test_drupal_branch_end_date(monkeypatch):
    from datetime import date
    from servershed.core import checks as rules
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
