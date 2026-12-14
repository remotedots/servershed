"""OS end of life (checks/system)."""
import time
from datetime import date

from support import SHARED, VPS, base, mk

from servershed.core import checks as rules
from servershed.core import latest
from servershed.core.checks import evaluate
from servershed.core.collect import ProbeResult, parse


def os_findings(monkeypatch, os_id, version, today=date(2026, 11, 27), asset=VPS):
    monkeypatch.setattr(rules, "_today", lambda: today)
    r = mk(base(os_id=os_id, os_version=version) + "kernel_installed=6.1.0-56-amd64\n")
    return [f for f in evaluate(asset, r) if f.rule == "os-eol"]


def test_os_past_end_is_fail(monkeypatch):
    [f] = os_findings(monkeypatch, "raspbian", "11")
    assert f.severity == "fail" and f.title == "Raspbian 11 (bullseye) is end of life"
    assert "ended 2026-08-31 (3 months ago)" in f.reason
    assert "reinstall" in f.action and f.cmd is None
    [f] = os_findings(monkeypatch, "debian", "10")
    assert f.action == "upgrade to Debian 11 (bullseye) → 12 (bookworm) → 13 (trixie), one release at a time"
    [f] = os_findings(monkeypatch, "ubuntu", "20.04")
    assert f.severity == "fail" and f.cmd == "sudo do-release-upgrade" and "Ubuntu Pro" in f.reason


def test_os_end_soon_is_warn_lts_is_info(monkeypatch):
    [f] = os_findings(monkeypatch, "ubuntu", "22.04", today=date(2027, 1, 15))
    assert f.severity == "warn" and "ends 2027-06-01" in f.reason
    [f] = os_findings(monkeypatch, "debian", "12")
    assert f.severity == "info" and "Debian LTS until 2028-06-30" in f.reason


def test_os_supported_unknown_or_shared_gives_nothing(monkeypatch):
    assert os_findings(monkeypatch, "debian", "13") == []
    assert os_findings(monkeypatch, "ubuntu", "24.04") == []
    assert os_findings(monkeypatch, "alpine", "3.20") == []
    assert os_findings(monkeypatch, "raspbian", "11", asset=SHARED) == []


def test_old_debian_versions_in_live_data_do_not_break_the_os_rule():
    latest._current = {"fetched": time.time(), "eol_debian": latest.parse_cycles([
        {"cycle": "3.1", "codename": "Sarge", "support": "2008-03-31", "eol": "2008-03-31"},
        {"cycle": "13", "codename": "Trixie", "support": "2028-08-09", "eol": "2030-06-30"},
        {"cycle": "11", "codename": "Bullseye", "support": "2024-08-14", "eol": "2026-08-31"}])}
    raw = "kernel=6.1.0-1-amd64\nos_id=debian\nos_version=11\nprobe_done=1\n"
    [f] = [f for f in evaluate(VPS, ProbeResult("v", ok=True, facts=parse(raw))) if f.rule == "os-eol"]
    assert f.action == "upgrade to Debian 12 (bookworm) → 13 (trixie), one release at a time"
