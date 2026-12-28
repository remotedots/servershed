"""Make docs/screenshot.png: the real app and rules, fed with fictional servers.

    .venv/bin/python scripts/screenshot.py          # needs chromium (SVG -> PNG)

No ssh, no DNS, no HTTPS to any site, and none of your own inventory, history or cache."""
from __future__ import annotations

import asyncio
import os
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from servershed.core import collect, latest, sites
from servershed.core.collect import ProbeResult, parse
from servershed.core.history import History
from servershed.core.inventory import Inventory
from servershed.tui.app import ServershedApp

OUT = Path(__file__).resolve().parent.parent / "docs" / "screenshot.png"
SIZE = (132, 53)            # columns, rows
SHOW = "kade-web"           # the selected asset
NOW = datetime.now(timezone.utc)

INVENTORY = """
clients:
  - name: Studio Kade
    assets:
      - {name: kade-web, kind: vps, ssh: kade-web, provider: ExampleHost}
      - {name: kade-shared, kind: shared, ssh: kade-shared, provider: ExampleShared,
         php: "8.4", sites: [archive.kade.example]}
  - name: Meridian Audio
    assets:
      - {name: meridian-shop, kind: vps, ssh: meridian-shop, provider: ExampleHost}
      - {name: meridian-staging, kind: vps, ssh: meridian-staging, provider: ExampleHost}
  - name: Nordwerk GmbH
    assets:
      - {name: nordwerk-site, kind: external, php: "8.4", sites: [nordwerk.example]}
  - name: Own infrastructure
    assets:
      - {name: vps-main, kind: vps, ssh: vps-main, provider: ExampleHost}
      - {name: backup, kind: vps, ssh: backup, provider: ExampleHost}
"""

# a healthy Debian server; each asset below adds to it or replaces keys
VPS = """kernel=6.12.63+deb13-amd64
kernel_installed=6.12.63+deb13-amd64
os_id=debian
os_version=13
os_name=Debian GNU/Linux 13 (trixie)
uptime_s=259200
load1=0.12
mem_total_kb=4014000
mem_avail_kb=2650000
disk=/ 81788928 33500000 41%
apt_upgradable=0
apt_security=0
systemd_state=running
uu_installed=1
uu_periodic=1
ssh_auth_offered=publickey
nginx_checked=1
probe_done=1
"""

PROBES = {
    "kade-web": """apt_upgradable=2
apt_security=2
apt_update=nginx 1.26.3-3 1.26.3-3+deb13u1 security
apt_update=libssl3t64 3.5.1-1 3.5.1-1+deb13u1 security
php_cli=8.4.16
nginx_name=kade.example
nginx_name=shop.kade.example
wordpress=/srv/www/kade.example 7.0.8
wordpress=/srv/www/shop.kade.example 7.1.5
""",
    "meridian-shop": "nginx_name=meridian.example\ndrupal=/srv/www/meridian.example 11.4.14\n",
    "meridian-staging": """os_version=11
os_name=Debian GNU/Linux 11 (bullseye)
nginx_name=staging.meridian.example
""",
    "vps-main": "nginx_name=example.org\n",
    "backup": "",
    "kade-shared": "",
}

# the selected server five and two days ago: what "changes" is worked out from
EARLIER = [
    (5, """uptime_s=6000000
kernel=6.12.57+deb13-amd64
wordpress=/srv/www/kade.example 7.0.8
wordpress=/srv/www/shop.kade.example 7.1.4
php_cli=8.4.15
apt_upgradable=0
"""),
    (2, """uptime_s=86400
wordpress=/srv/www/kade.example 7.0.8
wordpress=/srv/www/shop.kade.example 7.1.5
php_cli=8.4.16
apt_upgradable=0
"""),
]
CERT_DAYS = {"shop.kade.example": 9}        # the others: 71


def output(extra: str) -> str:
    """Probe output: the healthy server, with the keys in `extra` in place of its own."""
    own = parse(extra)
    return "".join(f"{line}\n" for line in VPS.splitlines()
                   if line.partition("=")[0] not in own) + extra


def result(name: str, extra: str, at: datetime) -> ProbeResult:
    raw = output(extra)
    return ProbeResult(name, ok=True, facts=parse(raw), raw=raw, seconds=1.8, at=at)


async def fake_probe(asset, **_) -> ProbeResult:
    return result(asset.name, PROBES[asset.name], NOW)


def fake_check(host: str) -> sites.Site:
    return sites.Site(host, status=200,
                      cert_expires=NOW + timedelta(days=CERT_DAYS.get(host, 71)))


async def fake_latest(force: bool = False) -> dict:
    return latest._current


async def screenshot() -> str:
    collect.probe, sites.check_one, latest.refresh = fake_probe, fake_check, fake_latest
    latest._loaded = True
    latest._current = {
        "fetched": time.time(),
        "wordpress": {"latest": "7.1.5", "branches": {"7.1": "7.1.5", "7.0": "7.0.9"}}}
    history = History()
    for days, extra in EARLIER:
        history.save_probe(result(SHOW, extra, NOW - timedelta(days=days)))
    app = ServershedApp(Inventory.model_validate(yaml.safe_load(INVENTORY)), history=history)
    async with app.run_test(size=SIZE) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause(0.5)
        return app.export_screenshot(title="servershed")


def to_png(svg: str, tmp: Path) -> None:
    """Through a browser, which loads the SVG's web font."""
    head = svg[:svg.index(">", svg.index("<svg"))]
    w, h = (float(x) for x in head.split('viewBox="')[1].split('"')[0].split()[2:])
    page = tmp / "page.html"
    page.write_text(f"<!doctype html><meta charset=utf-8><style>body{{margin:0}}"
                    f"svg{{display:block;width:{w}px}}"
                    f"text{{font-variant-ligatures:none}}</style>{svg}")
    subprocess.run(["chromium", "--headless", "--hide-scrollbars", "--disable-gpu",
                    f"--user-data-dir={tmp / 'chromium'}", "--force-device-scale-factor=1.5",
                    "--default-background-color=00000000", "--virtual-time-budget=5000",
                    f"--window-size={round(w)},{round(h)}", f"--screenshot={OUT}",
                    page.as_uri()], check=True, capture_output=True)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="servershed-shot-",
                                     ignore_cleanup_errors=True) as d:
        os.environ["XDG_STATE_HOME"] = os.environ["XDG_CACHE_HOME"] = d
        to_png(asyncio.run(screenshot()), Path(d))
    print(OUT)


if __name__ == "__main__":
    main()
