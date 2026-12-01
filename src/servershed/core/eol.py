"""End-of-life dates: operating systems (os-release ID + VERSION_ID) and PHP branches.

Live dates from endoflife.date (fetched daily with the WordPress / Drupal data, see
latest.py) override the built-in tables below; the tables are the fallback for the first
start and offline use. Source of the tables: endoflife.date / the distributions' own
pages, checked on CHECKED.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from datetime import date

CHECKED = date(2026, 12, 1)


@dataclass(frozen=True)
class Release:
    distro: str             # display name
    version: str
    codename: str
    security_end: date      # regular security support
    end: date               # last support of any kind that needs no paid plan
    lts: bool = True


_D = lambda y, m, d: date(y, m, d)  # noqa: E731

# Debian: security_end = regular security team, end = Debian LTS (free, volunteer/sponsored)
DEBIAN = {r.version: r for r in [
    Release("Debian", "9", "stretch", _D(2020, 7, 6), _D(2022, 6, 30)),
    Release("Debian", "10", "buster", _D(2022, 9, 10), _D(2024, 6, 30)),
    Release("Debian", "11", "bullseye", _D(2024, 8, 14), _D(2026, 8, 31)),
    Release("Debian", "12", "bookworm", _D(2026, 6, 10), _D(2028, 6, 30)),
    Release("Debian", "13", "trixie", _D(2028, 8, 9), _D(2030, 6, 30)),
]}

# Ubuntu: end = standard support. ESM after that needs Ubuntu Pro (not visible to the probe).
UBUNTU = {r.version: r for r in [
    Release("Ubuntu", "18.04", "bionic", _D(2023, 5, 31), _D(2023, 5, 31)),
    Release("Ubuntu", "20.04", "focal", _D(2025, 5, 29), _D(2025, 5, 29)),
    Release("Ubuntu", "22.04", "jammy", _D(2027, 6, 1), _D(2027, 6, 1)),
    Release("Ubuntu", "24.04", "noble", _D(2029, 5, 31), _D(2029, 5, 31)),
    Release("Ubuntu", "24.10", "oracular", _D(2025, 7, 10), _D(2025, 7, 10), lts=False),
    Release("Ubuntu", "25.04", "plucky", _D(2026, 1, 15), _D(2026, 1, 15), lts=False),
    Release("Ubuntu", "25.10", "questing", _D(2026, 7, 9), _D(2026, 7, 9), lts=False),
    Release("Ubuntu", "26.04", "resolute", _D(2031, 5, 31), _D(2031, 5, 31)),
]}


# PHP (php.net supported-versions; older branches from endoflife.date, checked 2026-12-01):
# security_end = end of active support, end = end of security support. These dates hold for
# php.net builds and third-party repos (sury, ondrej); distro packages get backports from
# the distribution as long as its release is supported (the OS rule covers those).
PHP = {r.version: r for r in [
    Release("PHP", "5.6", "", _D(2017, 1, 19), _D(2018, 12, 31)),
    Release("PHP", "7.0", "", _D(2017, 12, 3), _D(2019, 1, 10)),
    Release("PHP", "7.1", "", _D(2018, 12, 1), _D(2019, 12, 1)),
    Release("PHP", "7.2", "", _D(2019, 11, 30), _D(2020, 11, 30)),
    Release("PHP", "7.3", "", _D(2020, 12, 6), _D(2021, 12, 6)),
    Release("PHP", "7.4", "", _D(2021, 11, 28), _D(2022, 11, 28)),
    Release("PHP", "8.0", "", _D(2022, 11, 26), _D(2023, 11, 26)),
    Release("PHP", "8.1", "", _D(2023, 11, 25), _D(2025, 12, 31)),
    Release("PHP", "8.2", "", _D(2024, 12, 31), _D(2026, 12, 31)),
    Release("PHP", "8.3", "", _D(2025, 12, 31), _D(2027, 12, 31)),
    Release("PHP", "8.4", "", _D(2026, 12, 31), _D(2028, 12, 31)),
    Release("PHP", "8.5", "", _D(2027, 12, 31), _D(2029, 12, 31)),
    Release("PHP", "8.6", "", _D(2028, 12, 31), _D(2030, 12, 31)),
]}


def php_branch(version: str | None) -> str | None:
    """'8.4.27' / '8.4' / '84' (All-Inkl binary names) -> '8.4'."""
    if not version:
        return None
    m = re.match(r"^(\d)\.?(\d+)", version.strip())
    return f"{m.group(1)}.{m.group(2)}" if m else None


def _vkey(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", version))


def _merged(table: dict[str, Release], product: str, distro: str) -> dict[str, Release]:
    """The built-in table with endoflife.date's dates on top (where cached), by version."""
    from . import latest                      # late: latest.py needs nothing from here
    live = (latest.current() or {}).get(f"eol_{product}") or {}
    out = dict(table)
    for cycle, c in live.items():
        end = c.get("eol")
        if not end:
            continue                          # no date (e.g. not released): keep the table's
        old = table.get(cycle)
        security = c.get("support") if product != "ubuntu" else end
        out[cycle] = Release(
            distro, cycle,
            (c.get("codename") or "").split(" ")[0].lower() or (old.codename if old else ""),
            date.fromisoformat(security or end), date.fromisoformat(end),
            lts=True if product != "ubuntu" else c.get("lts", False))
    return dict(sorted(out.items(), key=lambda kv: _vkey(kv[0])))


def debian() -> dict[str, Release]:
    return _merged(DEBIAN, "debian", "Debian")


def ubuntu() -> dict[str, Release]:
    return _merged(UBUNTU, "ubuntu", "Ubuntu")


def php() -> dict[str, Release]:
    return _merged(PHP, "php", "PHP")


def lookup(os_id: str | None, version: str | None) -> Release | None:
    """Release for an os-release ID/VERSION_ID pair; Raspbian follows its Debian base."""
    if not os_id or not version:
        return None
    if os_id in ("debian", "raspbian"):
        return debian().get(version.split(".")[0])
    if os_id == "ubuntu":
        return ubuntu().get(version)
    return None


def latest(table: dict[str, Release], lts_only: bool = True) -> Release:
    """Newest release in a table (the upgrade target)."""
    rel = [r for r in table.values() if r.lts or not lts_only]
    return max(rel, key=lambda r: tuple(int(x) for x in r.version.split(".")))
