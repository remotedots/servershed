"""End-of-life tables: built in, overridden by live data (core/eol.py)."""
import time

from servershed.core import eol, latest


def test_eol_table_is_ordered():
    for table in (eol.DEBIAN, eol.UBUNTU):
        for r in table.values():
            assert r.security_end <= r.end


def test_live_dates_override_builtin_tables_offline_falls_back():
    from datetime import date
    from servershed.core import eol
    assert eol.lookup("debian", "12").security_end == date(2026, 6, 10)   # built-in table
    assert "26.10" not in eol.ubuntu()
    latest._current = {"fetched": time.time(),
        "eol_debian": latest.parse_cycles([
            {"cycle": "12", "codename": "Bookworm", "support": "2026-07-11", "eol": "2028-06-30"}]),
        "eol_ubuntu": latest.parse_cycles([
            {"cycle": "26.10", "codename": "Stonking Stingray", "support": "2027-07-15",
             "eol": "2027-07-15", "lts": False},
            {"cycle": "26.04", "codename": "Resolute Raccoon", "eol": "2031-05-29", "lts": True}]),
        "eol_php": latest.parse_cycles([{"cycle": "8.7", "support": "2029-12-31", "eol": "2031-12-31"},
                                        {"cycle": "9.0", "eol": False}])}
    deb = eol.lookup("debian", "12")
    assert (deb.codename, deb.security_end, deb.end) == ("bookworm", date(2026, 7, 11), date(2028, 6, 30))
    assert eol.lookup("raspbian", "12").security_end == date(2026, 7, 11)  # follows Debian
    u = eol.ubuntu()["26.10"]
    assert (u.codename, u.end, u.lts) == ("stonking", date(2027, 7, 15), False)
    assert eol.latest(eol.ubuntu()).version == "26.04"            # LTS target, not 26.10
    assert eol.php()["8.7"].end == date(2031, 12, 31) and "9.0" not in eol.php()
    assert list(eol.php())[-1] == "8.7"                           # sorted by version
