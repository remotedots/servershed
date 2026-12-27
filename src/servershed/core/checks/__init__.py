"""Checks: one folder per topic (its rules, later its probe snippet). This module is the
contract between the framework and every rule.

A rule is a function `fn(ctx: Context) -> list[Finding]`, registered with `@rule`:

    @rule("firewall", kinds={Kind.vps}, needs={"fw_checked"})
    def host_firewall(ctx): ...

The framework promises the rule: it's called only for assets of `kinds` (default: all),
only when the probe delivered every key in `needs` (so older probe output stays silent),
and only with a successful probe unless `without_probe=True` (rules that work from the
inventory alone, e.g. for external assets). Everything it may read is in the Context.

The rule promises the framework: it reads only the Context, changes nothing, and returns
Findings whose `rule` is its id or starts with "<id>-" (sub-ids such as "systemd-oneoff").
A rule that raises becomes one info finding; it never takes the others down.

The tool never runs a suggested command; it only shows it (and later pastes it with `p`).
"""
from __future__ import annotations

import importlib
import importlib.util
from dataclasses import dataclass, field
from datetime import date
from typing import Callable, Literal, Protocol

from .. import known, latest
from ..sites import current as checked_sites
from ..collect import ProbeResult
from ..inventory import Asset, Kind

Severity = Literal["info", "warn", "fail"]
RANK = {"info": 0, "warn": 1, "fail": 2}

# Built-in topics, in the order their findings are listed within one severity.
# Built-in topics: the order their probe snippets run in, and their findings are listed
# in within one severity. A topic has a probe.sh, a rule.py, or both.
TOPICS = ["system", "kernel", "systemd", "updates", "ssh", "firewall", "containers", "php",
          "webserver", "network", "sites", "docroot", "wordpress", "drupal"]


def _today() -> date:      # tests patch this
    return date.today()


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    title: str
    reason: str
    cmd: str | None = None
    action: str | None = None      # what to do, in words ("→ …" line)


class Facts(Protocol):
    """What helpers need from probe facts: a ProbeResult or a Context."""
    def get(self, key: str, default: str | None = None) -> str | None: ...
    def all(self, key: str) -> list[str]: ...


@dataclass(frozen=True)
class Context:
    """Everything a rule may read. `probe` is None when there is no successful probe
    (only `without_probe` rules run then); get() / all() are None / [] in that case."""
    asset: Asset
    probe: ProbeResult | None
    today: date
    latest: dict = field(default_factory=dict)    # cached online data (core/latest.py)
    sites: dict = field(default_factory=dict)     # host -> its check from here (core/sites.py);
                                                  # unchecked ones are missing
    known_sites: list = field(default_factory=list)   # saved from nginx (core/known.py)
    new_sites: list = field(default_factory=list)     # of those, added by the last refresh

    def get(self, key: str, default: str | None = None) -> str | None:
        return self.probe.get(key, default) if self.probe else default

    def all(self, key: str) -> list[str]:
        return self.probe.all(key) if self.probe else []


RuleFn = Callable[[Context], list[Finding]]


@dataclass(frozen=True)
class Rule:
    id: str
    fn: RuleFn
    kinds: frozenset[Kind] | None      # None: every kind
    needs: frozenset[str]
    without_probe: bool

    def applies(self, ctx: Context) -> bool:
        if self.kinds is not None and ctx.asset.kind not in self.kinds:
            return False
        if ctx.probe is None:
            return self.without_probe and not self.needs
        return all(ctx.probe.get(k) is not None for k in self.needs)


REGISTRY: list[Rule] = []


def rule(id: str, *, kinds: set[Kind] | None = None, needs: set[str] = frozenset(),
         without_probe: bool = False) -> Callable[[RuleFn], RuleFn]:
    """Register a rule. See the module docstring for what both sides promise."""
    def register(fn: RuleFn) -> RuleFn:
        if any(r.id == id for r in REGISTRY):
            raise ValueError(f"rule id {id!r} is already registered")
        REGISTRY.append(Rule(id, fn, frozenset(kinds) if kinds is not None else None,
                             frozenset(needs), without_probe))
        return fn
    return register


def _owned(r: Rule, f: Finding) -> bool:
    return f.rule == r.id or f.rule.startswith(r.id + "-")


def run(r: Rule, ctx: Context) -> list[Finding]:
    """One rule, with the framework's guarantees: scope, needs, errors contained."""
    if not r.applies(ctx):
        return []
    try:
        found = r.fn(ctx)
    except Exception as e:      # a broken rule must not hide the others
        return [Finding(r.id, "info", f"rule {r.id} failed", f"{type(e).__name__}: {e}")]
    bad = [f.rule for f in found if not _owned(r, f)]
    if bad:
        return [Finding(r.id, "info", f"rule {r.id} failed",
                        f"returned findings with foreign ids: {', '.join(bad)}")]
    return found


def evaluate(asset: Asset, probe: ProbeResult | None, today: date | None = None) -> list[Finding]:
    """All findings for one asset, worst first. Without a (successful) probe only the
    rules that work from the inventory alone."""
    ctx = Context(asset, probe if probe is not None and probe.ok else None,
                  today or _today(), latest.current() or {}, checked_sites(known.sites_of(asset)),
                  known.saved(asset), known.new(asset))
    out = [f for r in REGISTRY if r.id not in asset.ignore for f in run(r, ctx)]
    return sorted(out, key=lambda f: -RANK[f.severity])


def unknown_ignores(ids: list[str]) -> list[str]:
    """Ids in an `ignore:` list that name no rule (typos would silently ignore nothing)."""
    known = {r.id for r in REGISTRY}
    return [i for i in ids if i not in known and not i.startswith("site-dns:")]   # one site


for _topic in TOPICS:          # registration happens on import, in TOPICS order
    if importlib.util.find_spec(f"{__name__}.{_topic}.rule"):
        importlib.import_module(f"{__name__}.{_topic}.rule")
