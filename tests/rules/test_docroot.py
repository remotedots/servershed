"""The inventory's docroots (checks/docroot)."""
from support import SHARED, VPS, base, mk

from servershed.core.checks import evaluate


def docroot(asset, *lines):
    return [f for f in evaluate(asset, mk(base() + "".join(f"{l}\n" for l in lines)))
            if f.rule == "docroot"]


def test_missing_docroot_warns_on_any_kind_with_ls_of_the_parent():
    [f] = docroot(SHARED, "docroot=/www/htdocs/u000000/kade.example",
                  "docroot_missing=/www/htdocs/u000000/old shop")
    assert (f.severity, f.title) == ("warn", "docroot missing: /www/htdocs/u000000/old shop")
    assert f.cmd == "ls -la /www/htdocs/u000000"
    assert f.action == "fix the docroot in inventory.yaml, or find where the site moved"
    assert len(docroot(VPS, "docroot_missing=/srv/www/a", "docroot_missing=/srv/www/b")) == 2


def test_present_docroots_are_quiet():
    assert docroot(VPS, "docroot=/srv/www/a/web") == []
