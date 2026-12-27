"""Sites each VPS is known to serve: read from its nginx config by the probe, kept in a file.

The file gives the site checks something to work with before (or without) a probe, and lets
a site that disappears from nginx be noticed. servershed adds to it and never removes: a
site taken down on purpose goes away when its line is deleted by hand.

    vps-main:
    - example.org
    - shop.example.org

YAML, so that deleting any line leaves a valid file. Real domains: lives outside the repo."""
from __future__ import annotations

import os
import re
from pathlib import Path

import yaml

from .collect import ProbeResult
from .inventory import Asset, Kind
from .sites import ascii_host

HEADER = ("# Sites found in each server's nginx config, written by servershed.\n"
          "# Removed a site on purpose? Delete its line here.\n")
_HOST = re.compile(r"[\w-]+(\.[\w-]+)+")

_saved: dict[str, list[str]] = {}       # the file, as last read or written
_new: dict[str, list[str]] = {}         # added by the asset's last refresh
error: str | None = None                # the file can't be used (it's left alone then)


def path() -> Path:
    base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    return base / "servershed" / "sites.yaml"


def key(host: str) -> str:
    """One spelling per host for comparing: lower case, punycode."""
    try:
        return ascii_host(host).lower()
    except UnicodeError:
        return host.lower()


def _twin(k: str) -> str:
    return k[4:] if k.startswith("www.") else f"www.{k}"


def hostnames(names: list[str]) -> list[str]:
    """nginx server_names that are real public hostnames: no "_", wildcards, regexes,
    single words (localhost) or IP addresses. ".x.example" covers x.example itself."""
    out: dict[str, str] = {}
    for n in names:
        n = n.removeprefix(".").removesuffix(".")
        if _HOST.fullmatch(n) and not n.rsplit(".", 1)[1].isdigit():
            out.setdefault(key(n), n)
    return list(out.values())


def _merge(first: list[str], more: list[str]) -> list[str]:
    """`first`, plus what `more` adds: no doubles, and no www.x next to x (or the reverse)."""
    out = {key(h): h for h in first}
    for h in sorted(more, key=lambda h: key(h).startswith("www.")):     # bare names first
        if key(h) not in out and _twin(key(h)) not in out:
            out[key(h)] = h
    return list(out.values())


def load() -> None:
    """Read the file. A missing one is empty; a broken one keeps what was read before."""
    global _saved, error
    error = None
    try:
        data = yaml.safe_load(path().read_text()) or {}
        if not isinstance(data, dict):
            raise ValueError("expected a list of sites per server")
        saved = {}
        for name, hosts in data.items():
            hosts = hosts or []         # every line of a server deleted
            if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
                raise ValueError(f"{name}: expected a list of sites")
            saved[str(name)] = hosts
        _saved = saved
    except FileNotFoundError:
        _saved = {}
    except (OSError, ValueError, yaml.YAMLError) as e:
        error = f"{path()}: {e}"


def _save() -> None:
    global error
    p = path()
    tmp = p.with_suffix(".tmp")
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(HEADER + yaml.safe_dump(_saved, allow_unicode=True))
        tmp.replace(p)                  # never a half-written file
    except OSError as e:
        error = f"{p}: {e}"


def update(asset: Asset, probe: ProbeResult) -> None:
    """Add the sites this probe found. Does nothing unless the probe read the whole nginx
    config. The first list of a server isn't reported as new."""
    _new.pop(asset.name, None)
    if asset.kind is not Kind.vps or not probe.ok or probe.get("nginx_checked") is None:
        return
    load()                              # lines deleted by hand since the last refresh
    if error:
        return
    before = _saved.get(asset.name)
    had = {key(h) for h in before or []}
    after = _merge(before or [], hostnames(probe.all("nginx_name")))
    added = [h for h in after if key(h) not in had]
    if before is None or added:
        _saved[asset.name] = after
        _save()
    if before is not None:
        listed = {key(h) for h in asset.sites}
        _new[asset.name] = [h for h in added if key(h) not in listed]


def saved(asset: Asset) -> list[str]:
    return list(_saved.get(asset.name, []))


def new(asset: Asset) -> list[str]:
    return list(_new.get(asset.name, []))


def sites_of(asset: Asset) -> list[str]:
    """Every site to check for this asset: the inventory's, then the saved ones."""
    return _merge(asset.sites, saved(asset))
