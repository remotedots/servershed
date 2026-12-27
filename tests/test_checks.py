"""The contract between the framework and a rule (core/checks/__init__.py)."""
from datetime import date

import pytest

from servershed.core import checks
from servershed.core.checks import TOPICS, Context, Finding, Rule, evaluate, rule, run
from servershed.core.collect import ProbeResult, parse
from servershed.core.inventory import Asset, Kind
from support import FIX, SHARED, VPS, facts_of, mk as probe_of

EXTERNAL = Asset(name="nordwerk", kind="external", php="8.3")
DAY = date(2026, 12, 14)


def ctx(asset=VPS, raw="probe_done=1\n"):
    probe = ProbeResult("x", ok=True, facts=parse(raw)) if raw is not None else None
    return Context(asset, probe, DAY, {})


def mk(fn, kinds=None, needs=(), without_probe=False, id="demo"):
    return Rule(id, fn, frozenset(kinds) if kinds else None, frozenset(needs), without_probe)


def hit(c):
    return [Finding("demo", "warn", "t", "r")]


def test_kinds_limit_where_a_rule_runs():
    r = mk(hit, kinds={Kind.vps})
    assert run(r, ctx(VPS)) and run(r, ctx(SHARED)) == []
    assert run(mk(hit), ctx(SHARED))                    # no kinds: every kind


def test_needs_keep_old_probe_output_silent():
    r = mk(hit, needs={"fw_checked"})
    assert run(r, ctx(raw="probe_done=1\n")) == []
    assert run(r, ctx(raw="fw_checked=1\nprobe_done=1\n"))


def test_without_probe_only_inventory_rules_run():
    assert run(mk(hit), ctx(EXTERNAL, raw=None)) == []
    assert run(mk(hit, without_probe=True), ctx(EXTERNAL, raw=None))
    # needs can't be met without a probe
    assert run(mk(hit, without_probe=True, needs={"x"}), ctx(EXTERNAL, raw=None)) == []


def test_a_failing_rule_becomes_one_info_finding():
    def boom(c):
        raise KeyError("disk")
    [f] = run(mk(boom), ctx())
    assert (f.rule, f.severity, f.title) == ("demo", "info", "rule demo failed")
    assert f.reason == "KeyError: 'disk'"


def test_findings_must_carry_the_rules_id_or_a_sub_id():
    assert run(mk(lambda c: [Finding("demo-sub", "warn", "t", "r")]), ctx())
    [f] = run(mk(lambda c: [Finding("other", "warn", "t", "r")]), ctx())
    assert f.title == "rule demo failed" and "foreign ids: other" in f.reason
    # a prefix of the id is not enough ("demonstration" is not a sub-id of "demo")
    [f] = run(mk(lambda c: [Finding("demonstration", "warn", "t", "r")]), ctx())
    assert f.title == "rule demo failed"


def test_ids_are_unique():
    with pytest.raises(ValueError, match="already registered"):
        rule("firewall")(hit)


def test_context_without_probe_reads_as_empty():
    c = ctx(raw=None)
    assert c.get("kernel") is None and c.get("kernel", "?") == "?" and c.all("listen") == []


def test_builtin_rules_register_in_topic_order():
    ids = [r.id for r in checks.REGISTRY]
    assert ids == ["os-eol", "reboot-pending", "grub-pin", "systemd", "apt", "unattended",
                   "ssh-password", "firewall", "container", "php-eol", "site", "site-dns",
                   "site-gone", "site-new", "docroot", "wordpress",
                   "drupal"]
    assert TOPICS[0] == "system" and TOPICS[-1] == "drupal"


def test_failed_probe_counts_as_no_probe():
    bad = ProbeResult("x", ok=False, error="timeout")
    vps = Asset(name="v", kind="vps", ssh="v", php="8.1")     # 8.1 ended 2025-12-31
    found = evaluate(vps, bad, today=DAY)
    assert [(f.rule, f.severity) for f in found] == [("php-eol", "fail")]   # inventory rule only


def test_hardening_rules_silent_on_old_probe_output_and_shared_hosting():
    hard = {"unattended", "unattended-pin", "ssh-password", "firewall"}
    rules_of = lambda found: {f.rule for f in found}
    old = probe_of((FIX / "example-vps.txt").read_text())       # probe v1: no hardening keys
    assert not hard & rules_of(evaluate(VPS, old))
    r = facts_of(uu_installed="0", sshd_checked="1", fw_checked="1")
    assert not hard & rules_of(evaluate(SHARED, r))
    assert {"unattended", "ssh-password", "firewall"} <= rules_of(evaluate(VPS, r))


def test_ignored_rules_do_not_run():
    r = facts_of(uu_installed="0", sshd_checked="1", fw_checked="1")
    quiet = VPS.model_copy(update={"ignore": ["firewall", "unattended"]})
    assert {f.rule for f in evaluate(quiet, r)} == {"ssh-password"}
