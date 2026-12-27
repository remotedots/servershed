"""servershed TUI: clients and assets on the left, probe details on the right."""
from __future__ import annotations

import asyncio
import os
import shutil
import sqlite3
import subprocess
from datetime import datetime, timezone
from typing import Callable

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.widget import Widget
from textual.widgets import Footer, Header, ListItem, ListView, OptionList, Static
from textual.widgets.option_list import Option

from ..core import collect, known, latest, sites
from ..core.changes import WINDOW, Change, changes
from ..core.collect import ProbeResult
from ..core.history import History
from ..core.inventory import Asset, Client, Inventory
from ..core.checks import evaluate
from . import clipboard, detail
from .statusbar import StatusBar

MARK = {
    "pending": ("…", "dim"),
    "ok": ("●", "green"),
    "warn": ("▲", "yellow"),
    "fail": ("✖", "red"),          # probe failed: unreachable
    "crit": ("■", "red"),          # reachable, but a finding needs action now
    "external": ("○", "dim"),
}


def status(asset: Asset, r: ProbeResult | None) -> str:
    """Status from the worst finding."""
    if not asset.probes:
        found = evaluate(asset, None)
        if found and found[0].severity in ("fail", "warn"):
            return "crit" if found[0].severity == "fail" else "warn"
        return "external"
    if r is None:
        return "pending"
    if not r.ok:
        return "fail"
    found = evaluate(asset, r)
    if found and found[0].severity == "fail":
        return "crit"
    if found and found[0].severity == "warn":
        return "warn"
    return "ok"


SELECTED_BG = "#2E3644"     # same as `#findings .finding` selected in app.tcss


class Edge(Widget):
    """The line between two findings. Next to the selected one it draws half a line of
    its background (▄ above it, ▀ below it): terminals have no half-line padding,
    block characters fake it."""
    DEFAULT_CSS = "Edge { height: 1; background: transparent; }"

    def __init__(self, **kw) -> None:
        super().__init__(**kw)
        self.mode = ""                      # "above" the selected one, "below" it, or ""

    def set_mode(self, mode: str) -> None:
        if mode != self.mode:
            self.mode = mode
            self.refresh()

    def render(self) -> Text:
        if not self.mode:
            return Text("")
        fill = "▄" if self.mode == "above" else "▀"
        return Text(fill * self.size.width, style=SELECTED_BG)


PANE_HEIGHT = "30%"         # ssh pane below the app (tmux split), share of the window


class FindingItem(ListItem):
    """One finding: the edge line above it, then the finding itself."""

    def __init__(self, finding) -> None:
        super().__init__()
        self.finding = finding

    def compose(self) -> ComposeResult:
        yield Edge()
        yield Static(detail.finding_view(self.finding), classes="finding")


class ServershedApp(App):
    TITLE = "servershed"
    CSS_PATH = "app.tcss"
    BINDINGS = [
        Binding("r", "refresh", "refresh"),
        Binding("R", "refresh_all", "refresh all"),
        Binding("s", "ssh", "ssh"),
        Binding("c", "copy_cmd", "copy cmd"),
        Binding("v", "toggle_raw", "raw facts"),
        Binding("q", "quit", "quit"),
    ]

    def __init__(self, inventory: Inventory, concurrency: int = 8, dev: bool = False,
                 history: History | None = None):
        # ANSI mode: the terminal's own background shows through in the main panel
        # (header/footer get their theme colors back in app.tcss)
        # dev: reload app.tcss whenever it is saved
        # history: remembers results between runs (None: every start is a first start)
        super().__init__(ansi_color=True, watch_css=dev)
        self.inventory = inventory
        self.history = history
        self.results: dict[str, ProbeResult | None] = {}    # newest probe, also while refreshing
        self.last_good: dict[str, ProbeResult] = {}         # newest successful one
        self.changes: dict[str, list[Change]] = {}          # lately, newest first
        self.assets: dict[str, tuple[Client, Asset]] = {
            a.name: (c, a) for c, a in inventory.assets()}
        self.raw = False
        self.findings: list = []                    # shown in the list, in order
        self._findings_of: str | None = None        # asset the list belongs to
        self.finding_index: dict[str, int] = {}     # selected finding per asset
        self._sem = asyncio.Semaphore(concurrency)
        self._sites_error: str | None = None        # last one shown
        self.probing: dict[str, str] = {}           # asset -> what its running probe is doing
        self.checking: dict[str, tuple[int, int]] = {}   # asset -> sites done, of how many

    # ---------- layout ----------
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield OptionList(*self._options(), id="estate")
        with Vertical(id="main"):
            # not focusable itself: Tab goes from the sidebar straight to the findings list
            with VerticalScroll(id="detail-scroll", can_focus=False):
                yield Static(id="detail")
                yield Static(detail.FINDINGS_RULE, id="findings-rule")
                yield ListView(id="findings")
                yield Edge(id="findings-end")   # half line below the last finding
                yield Static(id="changes")
            yield StatusBar(id="status")
        yield Footer()

    def _options(self) -> list[Option]:
        """Client headers and blank spacers are disabled, so the cursor skips them."""
        opts: list[Option] = []
        for i, client in enumerate(self.inventory.clients):
            if i:
                opts.append(Option("", disabled=True))
            head = Text()
            head.append("▾ ", style="bright_black")
            head.append(client.name, style="bold")
            opts.append(Option(head, disabled=True))
            for asset in client.assets:
                self.results[asset.name] = None
                opts.append(Option(self._label(asset), id=asset.name))
        return opts

    def on_mount(self) -> None:
        estate = self.query_one("#estate", OptionList)
        estate.focus()
        self._restore()
        estate.action_first()           # first selectable row = first asset
        self.action_refresh_all()
        self.run_worker(self._refresh_latest(), group="latest")
        self._update_subtitle()

    # ---------- labels / detail ----------
    def _label(self, asset: Asset) -> Text:
        """Mark and name; the mark is dim while a refresh may still change it."""
        mark, style = MARK[status(asset, self.results.get(asset.name))]
        if asset.name in self.probing or asset.name in self.checking:
            style = f"dim {style}"
        t = Text("  ")
        t.append(f"{mark} ", style=style)
        t.append(asset.name)
        return t

    def _selected(self) -> tuple[Client, Asset] | None:
        opt = self.query_one("#estate", OptionList).highlighted_option
        if opt is None or opt.id is None:
            return None
        return self.assets.get(opt.id)

    def _show(self) -> None:
        sel = self._selected()
        if sel is None:
            return
        client, asset = sel
        r = self.results.get(asset.name)
        self.query_one("#detail", Static).update(detail.render(
            client, asset, r, self.raw, self.last_good.get(asset.name)))
        self._show_status(asset)
        changed = [] if self.raw else self.changes.get(asset.name, [])
        view = self.query_one("#changes", Static)
        view.display = bool(changed)
        view.update(detail.changes_view(changed))
        found = detail.findings_for(asset, self.last_good.get(asset.name), self.raw)
        if (asset.name, found) != (self._findings_of, self.findings):
            self.call_later(self._fill_findings, asset.name, found)

    def _show_status(self, asset: Asset) -> None:
        """The status bar, if this asset is the selected one."""
        sel = self._selected()
        if sel and sel[1].name == asset.name:
            self.query_one(StatusBar).show(
                asset, self.results.get(asset.name), self.last_good.get(asset.name),
                self.probing.get(asset.name), self.checking.get(asset.name))

    async def _fill_findings(self, name: str, found: list) -> None:
        """Rebuild the findings list; the selection stays on the same index per asset."""
        self.findings, self._findings_of = found, name
        lv = self.query_one("#findings", ListView)
        await lv.clear()
        for w in ("#findings-rule", "#findings-end"):
            self.query_one(w).display = bool(found)
        lv.display = bool(found)
        if not found:
            return
        await lv.extend(FindingItem(f) for f in found)
        lv.index = min(self.finding_index.get(name, 0), len(found) - 1)
        self._update_edges()

    def _update_edges(self) -> None:
        """Half lines around the selected finding: its own edge line above it, the next
        finding's (or the end line) below it."""
        lv = self.query_one("#findings", ListView)
        idx = lv.index
        edges = [item.query_one(Edge) for item in lv.query(FindingItem)]
        edges.append(self.query_one("#findings-end", Edge))
        for i, e in enumerate(edges):
            e.set_mode("above" if i == idx else "below" if idx is not None and i == idx + 1 else "")

    def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        if self._findings_of is not None and event.list_view.index is not None:
            self.finding_index[self._findings_of] = event.list_view.index
        self._update_edges()

    def on_key(self, event) -> None:
        """Esc in the findings list: back to the sidebar."""
        if event.key == "escape" and self.focused is self.query_one("#findings", ListView):
            self.query_one("#estate", OptionList).focus()
            event.stop()

    def selected_finding(self):
        """The finding the list has selected (what `p` will paste), or None."""
        lv = self.query_one("#findings", ListView)
        if lv.index is None or not self.findings or lv.index >= len(self.findings):
            return None
        return self.findings[lv.index]

    def _update_subtitle(self) -> None:
        counts: dict[str, int] = {}
        for _, a in self.inventory.assets():
            s = status(a, self.results.get(a.name))
            counts[s] = counts.get(s, 0) + 1
        parts = [f"{MARK[k][0]} {counts[k]}" for k in ("fail", "crit", "warn", "ok", "pending", "external")
                 if counts.get(k)]
        self.sub_title = "   ".join(parts)

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        self._show()

    # ---------- history ----------
    def _remember(self, use: Callable[[History], object]):
        """Use the history. If that fails, say so once and go on without it."""
        if self.history is None:
            return None
        try:
            return use(self.history)
        except (OSError, sqlite3.Error) as e:
            self.notify(f"{self.history.path}: {e}", title="history is off for this session",
                        severity="warning", timeout=10)
            self.history = None
            return None

    def _restore(self) -> None:
        """Show the last results until the refresh replaces them."""
        self._load_sites()
        for _, asset in self.inventory.assets():
            if asset.probes:
                last = self._remember(lambda h: h.last_probe(asset.name))
                if last:
                    self._set_result(asset, last)
                    if not last.ok:
                        good = self._remember(lambda h: h.last_probe(asset.name, ok_only=True))
                        if good:
                            self.last_good[asset.name] = good
                self._find_changes(asset)
            sites.restore(self._remember(lambda h: h.last_sites(known.sites_of(asset))) or [])
            self._refresh_asset(asset)

    def _find_changes(self, asset: Asset) -> None:
        since = datetime.now(timezone.utc) - WINDOW
        probes = self._remember(lambda h: h.probes_since(asset.name, since)) or []
        self.changes[asset.name] = changes(asset, probes)

    def _set_result(self, asset: Asset, r: ProbeResult) -> None:
        self.results[asset.name] = r
        if r.ok:
            self.last_good[asset.name] = r

    # ---------- probing ----------
    async def _probe(self, asset: Asset) -> None:
        def on_topic(topic: str, i: int, n: int) -> None:
            self.probing[asset.name] = f"probing {i}/{n}: {topic}…"
            self._show_status(asset)

        self._refresh_asset(asset)
        async with self._sem:
            r = await collect.probe(asset, on_topic=on_topic)
        before = known.sites_of(asset)
        known.update(asset, r)
        self._saved_sites_error()
        self._remember(lambda h: h.save_probe(r))
        self._set_result(asset, r)
        self._find_changes(asset)
        del self.probing[asset.name]
        self._refresh_asset(asset)
        added = [h for h in known.sites_of(asset) if h not in before]
        if added:                       # the others are being checked already
            self.run_worker(self._check_sites(asset, added), group="sites")

    def _load_sites(self) -> None:
        known.load()
        self._saved_sites_error()

    def _saved_sites_error(self) -> None:
        """Say once that the saved sites can't be read or written."""
        if known.error and known.error != self._sites_error:
            self.notify(known.error, title="saved sites", severity="warning", timeout=10)
        self._sites_error = known.error

    def _refresh_asset(self, asset: Asset) -> None:
        self.query_one("#estate", OptionList).replace_option_prompt(
            asset.name, self._label(asset))
        self._update_subtitle()
        sel = self._selected()
        if sel and sel[1].name == asset.name:
            self._show()

    async def _refresh_latest(self) -> None:
        """Latest WordPress / Drupal versions (once a day, cached); then re-evaluate."""
        before = latest.current()
        if await latest.refresh() is not before:
            for _, asset in self.inventory.assets():
                self._refresh_asset(asset)

    async def _check_sites(self, asset: Asset, hosts: list[str]) -> None:
        """One asset's sites from this machine (DNS, HTTPS, certificate); then re-evaluate.
        Per asset, so a dead site holds back only its own asset's results."""
        def count(done: int, total: int) -> None:
            # added up: sites found by the probe can join a check that's still running
            d, t = self.checking.get(asset.name, (0, 0))
            self.checking[asset.name] = (d + done, t + total)
            if d + done == t + total:
                del self.checking[asset.name]
            self._show_status(asset)

        count(0, len(hosts))
        self._refresh_asset(asset)
        done = await sites.check(hosts, on_done=lambda: count(1, 0))
        self._remember(lambda h: h.save_sites(list(done.values())))
        self._refresh_asset(asset)

    def _refresh(self, assets: list[Asset]) -> None:
        """Start what isn't already running for these assets."""
        self._load_sites()
        for asset in assets:
            if asset.probes and asset.name not in self.probing:
                self.probing[asset.name] = "connecting…"
                self.run_worker(self._probe(asset), group="probe")
            hosts = known.sites_of(asset)
            if hosts and asset.name not in self.checking:
                self.run_worker(self._check_sites(asset, hosts), group="sites")

    def action_refresh_all(self) -> None:
        self._refresh([a for _, a in self.inventory.assets()])

    def action_refresh(self) -> None:
        sel = self._selected()
        if sel:
            self._refresh([sel[1]])

    # ---------- actions ----------
    def action_open_site(self, url: str) -> None:
        """Clicked a site in the detail pane: open it in the browser."""
        self.open_url(url)
        self.notify(f"opening {url}", timeout=2)

    def action_copy_cmd(self, cmd: str | None = None) -> None:
        """Copy a finding's command (default: the selected finding's) to the clipboard.
        Never runs it."""
        if cmd is None:
            f = self.selected_finding()
            cmd = f.cmd if f else None
        if not cmd:
            self.notify("no command to copy", severity="warning", timeout=2)
            return
        where = clipboard.copy(cmd)
        if not where:
            self.copy_to_clipboard(cmd)       # OSC 52: terminals that support it
            where = ["terminal (OSC 52)"]
        self.notify(f"copied: {cmd}", title=" + ".join(where), timeout=3)

    def action_toggle_raw(self) -> None:
        self.raw = not self.raw
        self._show()

    def action_ssh(self) -> None:
        sel = self._selected()
        if sel is None:
            return
        asset = sel[1]
        if not asset.probes or not asset.ssh:
            self.notify(f"{asset.name}: no ssh for this asset", severity="warning")
            return
        if os.environ.get("TMUX") and shutil.which("tmux"):
            # session in a split below; the TUI keeps running above
            subprocess.run(["tmux", "split-window", "-v", "-l", PANE_HEIGHT,
                            "ssh", asset.ssh], check=False)
            return
        with self.suspend():
            subprocess.run(["ssh", asset.ssh], check=False)
