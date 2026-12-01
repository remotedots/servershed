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
