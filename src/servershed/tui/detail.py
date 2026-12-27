"""Render one asset's probe result as Rich renderables for the detail pane."""
from __future__ import annotations

from datetime import datetime

from rich.console import Group
from rich.rule import Rule
from rich.table import Table
from rich.style import Style
from rich.text import Text

from ..core import known
from ..core.changes import WINDOW, Change
from ..core.collect import ProbeResult
from ..core.inventory import Asset, Client
from ..core.checks import Finding, evaluate
from ..core.checks.containers.rule import container_trouble
from ..core.checks.kernel.rule import newer_kernels


KEY_WIDTH = 16          # same key column in every section, so values line up


def _mb(kb: str | None) -> str:
    try:
        return f"{int(kb) / 1024:,.0f} MB"
    except (TypeError, ValueError):
        return "?"


def _uptime(s: str | None) -> str:
    try:
        sec = int(s)
    except (TypeError, ValueError):
        return "?"
    d, rem = divmod(sec, 86400)
    return f"{d}d {rem // 3600}h"


# Colour in the facts comes only from findings: a row is yellow / red when a warn / critical
# finding is about it (FACT_OF), otherwise plain. So a coloured fact always has a finding below.
FACT_OF = {
    "reboot-pending": "kernel",
    "grub-pin": "kernel",
    "os-eol": "os",
    "systemd": "systemd",
    "systemd-oneoff": "systemd",
    "apt-security": "updates",
    "php-eol": "php (web)",
    "php-eol-fpm": "php-fpm",
    "php-eol-cli": "php cli",
    "docroot": "docroot missing",
}
SEVERITY_STYLE = {"warn": "yellow", "fail": "red"}


def _fact_styles(found: list[Finding]) -> dict[str, str]:
    """Row key -> colour of the worst warn/critical finding about it (found is worst first)."""
    out: dict[str, str] = {}
    for f in found:
        key = FACT_OF.get(f.rule)
        if key and f.severity in SEVERITY_STYLE:
            out.setdefault(key, SEVERITY_STYLE[f.severity])
    return out


def _section(title: str, rows: list[tuple[str, str | Text]],
             styles: dict[str, str] | None = None) -> Table | None:
    rows = [(k, v) for k, v in rows if v is not None and str(v).strip()]
    if not rows:
        return None
    styles = styles or {}
    t = Table.grid(padding=(0, 2))
    t.add_column(style="dim", width=KEY_WIDTH, no_wrap=True)
    t.add_column()
    for k, v in rows:
        style = styles.get(k)
        if style and isinstance(v, (str, Text)):
            v = Text(v) if isinstance(v, str) else v.copy()
            v.stylize(style)          # the value only; the label stays dim
        t.add_row(k, v)
    t.title = title
    t.title_justify = "left"
    t.title_style = "bold"
    return t


def _kernel(r: ProbeResult) -> Text:
    """Running kernel (+ "GRUB pinned" on the same line), newer installed ones below."""
    running = r.get("kernel") or "?"
    out = Text(running)
    grub = r.get("grub_default") or ""
    if running and running in grub:
        out.append(" (GRUB pinned)")
    newer = newer_kernels(r)
    if newer:
        out.append("\n" + "\n".join(newer), style="dim")
    return out


def _disk(r: ProbeResult) -> Text:
    out = Text()
    seen = set()
    for line in r.all("disk"):
        parts = line.split()
        if len(parts) < 4 or parts[1] in seen:      # same fs mounted twice
            continue
        seen.add(parts[1])
        mount, total, _, pct = parts[:4]
        if out:
            out.append("\n")
        out.append(f"{mount}  {pct} of {int(total) / 1048576:,.0f} GB")
    return out


def _php_bins(bins: list[str]) -> Text:
    """Few binaries: one per line. Many (shared hosts ship 4.4 to 8.6): one compact line."""
    if len(bins) <= 4:
        return _lines(bins)
    versions = set()
    for b in bins:
        parts = b.split()
        if len(parts) >= 2:
            versions.add(".".join(parts[1].split(".")[:2]))
    ordered = sorted(versions, key=lambda v: tuple(int(x) for x in v.split(".") if x.isdigit()))
    out = Text("  ".join(ordered))
    out.append(f"   ({len(bins)} binaries)", style="dim")
    return out


def _site_links(sites: list[str]) -> Text:
    """One clickable line per site; a click opens https://<site> in the browser."""
    out = Text()
    for i, site in enumerate(sites):
        if i:
            out.append("\n")
        url = site if "://" in site else f"https://{site}"
        out.append(site, style=Style(meta={"@click": f"app.open_site({url!r})"}))
    return out


def _columns(values: list[str]) -> Table | Text:
    """Facts like "<path> <version>" as an aligned two-column table:
    everything before the last word in the first column, the last word in the second."""
    if not values:
        return Text("")
    t = Table.grid(padding=(0, 2))
    t.add_column()
    t.add_column()
    for v in values:
        head, _, last = v.rpartition(" ")
        t.add_row(head or last, last if head else "")
    return t


def _shared_prefix(names: list[str]) -> str:
    """Longest prefix shared by all names that ends at a '-' or '_' (a whole word)."""
    common = names[0]
    for n in names[1:]:
        while not n.startswith(common):
            common = common[:-1]
    cut = max(common.rfind("-"), common.rfind("_"))
    return common[:cut + 1] if cut >= 0 else ""


def _containers(values: list[str]) -> Table | Text:
    """docker ps lines "<name> <image> <status...>" as name / status / image columns.
    Registry and namespace are dropped from the image (ghcr.io/plausible/x:tag -> x:tag),
    a prefix shared by all names (the compose project, e.g. "plausible-ce-") is dropped,
    and a stopped, restarting or unhealthy container is shown in yellow (the container
    rule has a finding for each of them)."""
    if not values:
        return Text("")
    t = Table.grid(padding=(0, 2))
    # columns: name / status / image. The image matters least, so it is last and is
    # the one that gets shortened (ellipsis) when the pane is narrow.
    # name and status get a guaranteed width (their longest value, capped), so when
    # space runs out only the image column is shortened.
    bad = [container_trouble(v) is not None for v in values]
    rows = [(v.split(" ", 2) + ["", ""])[:3] for v in values]
    prefix = _shared_prefix([r[0] for r in rows]) if len(rows) > 1 else ""
    rows = [((n[len(prefix):] or n), i.rsplit("/", 1)[-1], st) for n, i, st in rows]
    name_w = min(max(len(r[0]) for r in rows), 24)
    status_w = min(max(len(r[2]) for r in rows), 30)   # fits "Up 12 minutes (unhealthy)"
    t.add_column(no_wrap=True, overflow="ellipsis", min_width=name_w, max_width=name_w)
    t.add_column(no_wrap=True, overflow="ellipsis", min_width=status_w, max_width=status_w)
    t.add_column(no_wrap=True, overflow="ellipsis", style="dim")
    for (name, short, status), b in zip(rows, bad):
        t.add_row(name, Text(status, style="yellow" if b else ""), short)
    return t


def _ipv4(addrs: list[str]) -> Text:
    """IPv4 addresses; private ones (10/8, 172.16/12, 192.168/16) get a dim "(private)"
    because on cloud VMs the public address is NAT'ed and not visible on the host."""
    import ipaddress
    out = Text()
    for i, a in enumerate(addrs):
        if i:
            out.append("\n")
        out.append(a)
        try:
            if ipaddress.ip_interface(a).ip.is_private:
                out.append("  (private)", style="dim")
        except ValueError:
            pass
    return out


def _lines(values: list[str], style: str = "") -> Text:
    return Text("\n".join(values), style=style) if values else Text("")


def _systemd(r: ProbeResult) -> Text:
    state = r.get("systemd_state")
    if not state:
        return Text("")
    out = Text(state)
    failed = r.all("unit_failed")
    if failed:
        out.append(f"\nfailed: {', '.join(failed)}")
    return out


def _apt(r: ProbeResult) -> Text:
    up, sec = r.get("apt_upgradable"), r.get("apt_security")
    if up is None:
        return Text("")
    if up == "0":
        return Text("up to date")
    return Text(f"{up} upgradable ({sec or 0} security)")   # yellow via FACT_OF


FINDING_MARK = {"fail": ("■", "red"), "warn": ("▲", "yellow"), "info": ("i", "dim")}
ACTION = "#7FB4E0"          # same light blue as the sidebar hover


def finding_view(f: Finding) -> Table:
    """One finding, as in the mockup: mark + what is wrong, "→ what to do" in light
    blue, "$ command" dimmed. The TUI shows each one as a selectable list item."""
    mark, style = FINDING_MARK[f.severity]
    body = Text()
    body.append(f.title)
    body.append(f" — {f.reason}", style="dim")
    if f.action:
        body.append(f"\n→ {f.action}", style=ACTION)
    if f.cmd:
        body.append(f"\n$ {f.cmd}", style="dim")
        body.append("   ")
        body.append("copy", style=Style(color=ACTION, meta={"@click": f"app.copy_cmd({f.cmd!r})"}))
    t = Table.grid(padding=(0, 2))
    t.add_column(no_wrap=True)
    t.add_column()
    t.add_row(Text(mark, style=style), body)
    return t


FINDINGS_RULE = Rule(Text("─ findings", style="dim"), align="left", style="bright_black")


def changes_view(changes: list[Change]) -> Group:
    """What changed lately, below the findings: when, what, and at the right edge the versions."""
    t = Table.grid(padding=(0, 2), expand=True)
    t.add_column(style="dim", width=KEY_WIDTH, no_wrap=True)
    t.add_column()
    t.add_column(style="dim", justify="right", ratio=1)
    for c in changes:
        t.add_row(when(c.at), c.text, c.detail)
    title = f"─ changes, last {WINDOW.days} days"
    return Group(Rule(Text(title, style="dim"), align="left", style="bright_black"), Text(""), t)


def findings_for(asset: Asset, r: ProbeResult | None, raw: bool = False) -> list[Finding]:
    """What the findings list below the facts shows (nothing in the raw view)."""
    if raw:
        return []
    return evaluate(asset, r if (r is not None and r.ok) else None)


def when(at: datetime) -> str:
    return f"{at.astimezone():%d %b %H:%M}"


def render(client: Client, asset: Asset, r: ProbeResult | None, raw: bool = False,
           last_good: ProbeResult | None = None):
    """The facts. The findings come below, as list items (finding_view).
    `r`: the newest probe; if it failed, the facts are those of `last_good`."""
    head = Text()
    head.append(asset.name, style="bold")
    head.append(f"   {client.name} · {asset.kind.value}")
    if asset.provider:
        head.append(f" · {asset.provider}")
    parts: list = [head]
    if asset.notes:
        parts.append(Text(asset.notes, style="italic dim"))
    if asset.ignore:
        parts.append(Text(f"ignored: {', '.join(asset.ignore)}", style="dim"))

    sites = ("sites", _site_links(known.sites_of(asset)))
    if not asset.probes:
        parts.append(Text("\nNot probed over SSH (external / client-owned).", style="dim"))
        found = evaluate(asset, None)
        styles = _fact_styles(found)
        parts.append(_section("\nWeb", [("php (web)", asset.php), sites], styles) or Text(""))
        return Group(*parts)
    if r is not None and not r.ok:
        parts.append(Text(f"\nprobe failed: {r.error}", style="red"))
        r = last_good
        if r is not None:
            parts.append(Text("The last known details" + (f", from {when(r.at)}:" if r.at else ":"),
                              style="dim"))
    if r is None:                       # the sites are known and checked without the probe
        parts.append(_section("\nWeb", [sites]) or Text(""))
        return Group(*parts)

    if raw:
        parts.append(Text("\n" + r.raw.rstrip(), style="dim"))
        parts.append(Text(f"probed in {r.seconds:.1f}s", style="dim"))
        return Group(*parts)

    php = [b for b in r.all("php_bin")]
    found = evaluate(asset, r)
    styles = _fact_styles(found)
    sections = [
        _section("\nSystem", [
            ("os", r.get("os_name")),
            ("kernel", _kernel(r)),
            ("uptime", _uptime(r.get("uptime_s")) if r.get("uptime_s") else None),
            ("load", r.get("load1")),
            ("systemd", _systemd(r)),
            ("target", r.get("default_target")),
            ("updates", _apt(r)),
        ], styles),
        _section("\nResources", [
            ("memory", f"{_mb(r.get('mem_avail_kb'))} free of {_mb(r.get('mem_total_kb'))}"
                       if r.get("mem_total_kb") else None),
            ("swap", f"{_mb(r.get('swap_free_kb'))} free of {_mb(r.get('swap_total_kb'))}"
                     if r.get("swap_total_kb") not in (None, "0") else None),
            ("disk", _disk(r)),
        ]),
        _section("\nSoftware", [
            ("php (web)", asset.php),
            ("php cli", r.get("php_cli")),
            ("php local", r.get("php_local")),
            ("php binaries", _php_bins(php)),
            ("php-fpm", _lines(r.all("php_fpm_sock"))),
            ("wordpress", _columns(r.all("wordpress"))),
            ("drupal", _columns(r.all("drupal"))),
            ("containers", _containers(r.all("container"))),
            ("htaccess php", _lines(r.all("htaccess_php_handler"))),
            ("docroot missing", _lines(r.all("docroot_missing"))),
        ], styles),
        _section("\nWeb", [sites]),
        _section("\nNetwork", [
            ("ipv4", _ipv4(r.all("ipv4"))),
            ("ipv6", _lines(r.all("ipv6"))),
        ]),
    ]
    parts += [s for s in sections if s is not None]
    return Group(*parts)
