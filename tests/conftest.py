import pytest

from servershed.core import latest


@pytest.fixture(autouse=True)
def offline_latest(monkeypatch, tmp_path):
    """Tests never go online and never read the user's cache: no version data unless a
    test sets latest._current itself."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setattr(latest, "_current", None)
    monkeypatch.setattr(latest, "_loaded", True)

    async def no_fetch(force=False):
        return latest._current
    monkeypatch.setattr(latest, "refresh", no_fetch)


@pytest.fixture(autouse=True)
def offline_sites(monkeypatch):
    """No DNS or HTTPS from tests: a site check finds nothing unless a test fills
    sites._results itself."""
    from servershed.core import sites
    monkeypatch.setattr(sites, "_results", {})
    monkeypatch.setattr(sites, "check_one", lambda host: sites.Site(host))


@pytest.fixture(autouse=True)
def no_saved_sites(monkeypatch, tmp_path):
    """Tests never read or write the user's saved sites."""
    from servershed.core import known
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(known, "_saved", {})
    monkeypatch.setattr(known, "_new", {})
    monkeypatch.setattr(known, "error", None)
