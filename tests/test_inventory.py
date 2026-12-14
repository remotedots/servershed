"""Inventory model and loading (core/inventory.py)."""
import pytest
from support import ROOT

from servershed.core import inventory
from servershed.core.inventory import Asset


def test_inventory_loads():
    inv = inventory.load(ROOT / "inventory.example.yaml")
    assets = {a.name: a for _, a in inv.assets()}
    assert assets["vps-main"].probes
    assert not assets["nordwerk-vps"].probes   # external is never probed


def test_real_inventory_if_present():
    real = ROOT / "inventory.yaml"
    if real.exists():
        inventory.load(real)


def test_docroot_string_or_list():
    from servershed.core.inventory import Asset
    one = Asset(name="a", kind="shared", ssh="a", docroot="site/web")
    many = Asset(name="b", kind="shared", ssh="b", docroot=["one/web", "two/web"])
    none = Asset(name="c", kind="vps", ssh="c")
    assert one.docroots == ["site/web"]
    assert many.docroots == ["one/web", "two/web"]
    assert none.docroots == []


def test_php_in_inventory_must_be_quoted():
    with pytest.raises(ValueError, match="quote"):
        Asset(name="x", kind="shared", ssh="x", php=8.4)
    with pytest.raises(ValueError, match="branch"):
        Asset(name="x", kind="shared", ssh="x", php="8")


def test_updates_field_is_validated():
    with pytest.raises(ValueError):
        Asset(name="a", kind="vps", ssh="a", updates="sometimes")


def test_missing_inventory_is_a_message_not_a_traceback(monkeypatch, tmp_path, capsys):
    from servershed.__main__ import main
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SERVERSHED_INVENTORY", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setattr("servershed.__main__.source_checkout", lambda: None)   # a pip install
    monkeypatch.setattr("sys.argv", ["servershed", "lint"])
    assert main() == 2
    err = capsys.readouterr().err
    assert err.startswith(f"servershed: no inventory at {tmp_path}/config/servershed/inventory.yaml")
    assert "copy inventory.example.yaml" in err


def test_source_checkout_falls_back_to_the_repo_inventory(monkeypatch, tmp_path):
    from servershed import __main__ as cli
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "inventory.yaml").write_text("clients: []\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SERVERSHED_INVENTORY", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setattr(cli, "source_checkout", lambda: repo)
    assert cli.default_inventory() == repo / "inventory.yaml"
    config = tmp_path / "config" / "servershed"            # a user config still wins
    config.mkdir(parents=True)
    (config / "inventory.yaml").write_text("clients: []\n")
    assert cli.default_inventory() == config / "inventory.yaml"
    monkeypatch.undo()
    assert cli.source_checkout() == ROOT


def test_global_ignore_is_merged_into_every_asset():
    inv = inventory.Inventory.model_validate({"ignore": ["firewall"], "clients": [{"name": "c", "assets": [
        {"name": "a", "kind": "vps", "ssh": "a", "ignore": ["unattended", "firewall"]},
        {"name": "b", "kind": "vps", "ssh": "b"}]}]})
    ignores = {a.name: a.ignore for _, a in inv.assets()}
    assert ignores == {"a": ["firewall", "unattended"], "b": ["firewall"]}


def test_ignore_with_unknown_rule_id_fails_lint(monkeypatch, tmp_path):
    from servershed.__main__ import main
    inv = tmp_path / "inventory.yaml"
    inv.write_text("ignore: [firewal]\nclients: []\n")
    monkeypatch.setattr("sys.argv", ["servershed", "-i", str(inv), "lint"])
    with pytest.raises(ValueError, match=r"unknown rule\(s\): firewal \(known: os-eol, "):
        main()
