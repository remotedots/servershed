"""Where a host's packages come from, and which of these sources unattended-upgrades may
install from. Compared with the host's own setting, so nothing here names a distribution's
defaults: allow another source on the host and it counts as automatic.

A source is apt's release line as the probe gives it ("o=Docker,a=noble,l=Docker CE,c=stable,
site=download.docker.com"), a setting a pattern over the same fields ("origin=Debian,
codename=${distro_codename},label=Debian-Security")."""
from __future__ import annotations

from fnmatch import fnmatchcase
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .. import Facts

FIELDS = {"o": "origin", "origin": "origin", "l": "label", "label": "label",
          "a": "archive", "suite": "archive", "archive": "archive",
          "n": "codename", "codename": "codename", "c": "component", "component": "component",
          "site": "site"}
Source = dict[str, str]         # field -> value


def parse(text: str) -> Source:
    parts = (p.partition("=") for p in text.split(","))
    return {FIELDS[k.strip()]: v.strip() for k, _, v in parts if k.strip() in FIELDS}


def _allowed(r: "Facts") -> list[Source]:
    distro, codename = (r.get("os_id") or "").capitalize(), r.get("os_codename") or ""
    return [parse(o.replace("${distro_id}", distro).replace("${distro_codename}", codename))
            for o in r.all("uu_origin")]


def is_automatic(r: "Facts", source: Source) -> bool:
    return any(pattern and all(fnmatchcase(source.get(k, ""), v) for k, v in pattern.items())
               for pattern in _allowed(r))


def is_distro(r: "Facts", source: Source) -> bool:
    """The distribution's own archive (which marks its security updates)."""
    return source.get("origin", "").lower() == r.get("os_id")


def name(r: "Facts", source: Source) -> str:
    """"Docker", "deb.sury.org"; for the distribution's own ones the part: "noble-updates"."""
    if is_distro(r, source):
        codename = source.get("codename", "")
        return codename if "-" in codename else source.get("archive") or codename
    return source.get("origin") or source.get("site") or "unknown source"


def of_package(r: "Facts", package: str) -> list[Source]:
    """Where a pending update comes from (the same version can be in several sources)."""
    return [parse(release) for p, _, release in (l.partition(" ") for l in r.all("apt_from"))
            if p == package]
