"""PHP end of life (checks/php)."""
from datetime import date

from support import VPS, base, mk

from servershed.core import checks as rules
from servershed.core.checks import evaluate
from servershed.core.eol import php_branch
from servershed.core.inventory import Asset


DEC1 = date(2026, 12, 1)


def php(monkeypatch, asset, r=None, today=DEC1):
    monkeypatch.setattr(rules, "_today", lambda: today)
    return [f for f in evaluate(asset, r) if f.rule.startswith("php-eol")]


def test_php_branch_parsing():
    assert php_branch("8.4.27 cli") == "8.4" and php_branch("84") == "8.4"
    assert php_branch("7.4-fpm.sock") == "7.4" and php_branch("-fpm.sock") is None


def test_web_php_from_inventory_for_shared_and_external(monkeypatch):
    ext = Asset(name="gyz", kind="external", provider="Slik", php="8.2")
    [f] = php(monkeypatch, ext)                       # no probe needed
    assert (f.rule, f.severity, f.title) == ("php-eol", "warn", "PHP 8.2 support ends soon")
    assert f.reason == "web PHP (inventory): security support ends 2026-12-31 (30 days from now)"
    assert f.action == "ask Slik to switch to PHP 8.4 or newer" and f.cmd is None
    sh = Asset(name="s", kind="shared", ssh="s", provider="All-Inkl", php="8.1")
    [f] = php(monkeypatch, sh, mk(base(php_cli="7.4.33 cli")))   # CLI on shared: not judged
    assert f.severity == "fail" and f.action == "switch to PHP 8.4 or newer in the All-Inkl panel"
    assert php(monkeypatch, Asset(name="ok", kind="shared", ssh="ok", php="8.4"), None) == []


def test_vps_php_only_from_third_party_or_unknown_packages(monkeypatch):
    sury = base(php_cli="8.1.33 cli") + ("php_fpm_sock=php8.1-fpm.sock\nphp_fpm_sock=php-fpm.sock\n"
            "php_pkg=php8.1-fpm 8.1.33-1+0~20250703.101+debian12~1.gbp\n"
            "php_pkg=php8.1-cli 8.1.33-1+0~20250703.101+debian12~1.gbp\n")
    [f] = php(monkeypatch, VPS, mk(sury))            # fpm and cli same branch: one finding
    assert (f.rule, f.severity) == ("php-eol-fpm", "fail")
    distro = base(php_cli="7.4.33 cli") + ("php_fpm_sock=php7.4-fpm.sock\n"
              "php_pkg=php7.4-fpm 7.4.33-1+deb11u8\nphp_pkg=php7.4-cli 7.4.33-1+deb11u8\n")
    assert php(monkeypatch, VPS, mk(distro)) == []   # Debian backports: the OS rule covers it
    old_probe = base(php_cli="7.4.33 cli")           # no package info: judged by php.net dates
    assert [f.rule for f in php(monkeypatch, VPS, mk(old_probe))] == ["php-eol-cli"]
