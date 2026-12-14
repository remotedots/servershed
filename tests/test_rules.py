from pathlib import Path

from servershed.core.collect import ProbeResult, parse
from servershed.core.inventory import Asset
from servershed.core.checks import evaluate
from servershed.core.checks.kernel.rule import kernel_split, newer_kernels

FIX = Path(__file__).parent / "fixtures"
VPS = Asset(name="vps-main", kind="vps", ssh="vps-main")
SHARED = Asset(name="kade-shared", kind="shared", ssh="kade-shared")


def mk(raw: str) -> ProbeResult:
    return ProbeResult("x", ok=True, facts=parse(raw))


def base(**facts) -> str:
    lines = {"kernel": "6.1.0-56-amd64", "uptime_s": "86400", "probe_done": "1"} | facts
    return "".join(f"{k}={v}\n" for k, v in lines.items())


def test_kernel_versions_compare_numerically():
    assert kernel_split("6.1.0-56-cloud-amd64") == ((6, 1, 0, 56), "-cloud-amd64")
    r = mk(base(kernel="6.1.0-9-amd64") + "kernel_installed=6.1.0-10-amd64\n"
           "kernel_installed=6.1.0-11-cloud-amd64\nkernel_installed=6.1.0-8-amd64\n")
    assert newer_kernels(r) == ["6.1.0-10-amd64"]      # other flavors and older ones ignored


def test_reboot_pending_to_newest_kernel_without_pin():
    r = mk(base(kernel="6.1.0-54-amd64") + "kernel_installed=6.1.0-54-amd64\n"
           "kernel_installed=6.1.0-56-amd64\n")
    [f] = evaluate(VPS, r)
    assert f.reason == "running 6.1.0-54-amd64, 6.1.0-56-amd64 installed; up 1 day"
    assert f.cmd == "sudo systemctl reboot" and f.action == "reboot into 6.1.0-56-amd64"


# ---------- GRUB pin (deliberate: a regression in newer kernels) ----------
PIN = "Advanced options for Debian GNU/Linux>Debian GNU/Linux, with Linux {}"


def pinned(running, pin, *installed):
    r = mk(base(kernel=running, grub_default=PIN.format(pin)) +
           "".join(f"kernel_installed={k}\n" for k in installed))
    return evaluate(VPS, r)


def test_pin_with_newer_kernel_offers_one_shot_test_not_reboot_pending():
    r = mk((FIX / "example-vps.txt").read_text())   # running -54, pinned -54, -56 installed
    found = evaluate(VPS, r)
    assert not [f for f in found if f.rule == "reboot-pending"]
    [f] = [f for f in found if f.rule == "grub-pin"]
    assert f.severity == "info" and f.title == "GRUB pinned to 6.1.0-54-amd64"
    assert f.cmd == ("sudo grub-reboot 'Advanced options for Debian GNU/Linux>"
                     "Debian GNU/Linux, with Linux 6.1.0-56-amd64' && sudo systemctl reboot")
    assert f.action == ("to test it: reboots now into 6.1.0-56-amd64 once; "
                        "reboot again to return to 6.1.0-54-amd64")


def test_pin_newer_than_running_is_reboot_pending():
    [f] = pinned("6.1.0-54-amd64", "6.1.0-56-amd64", "6.1.0-54-amd64", "6.1.0-56-amd64")
    assert f.rule == "reboot-pending" and f.cmd == "sudo systemctl reboot"
    assert f.reason.startswith("running 6.1.0-54-amd64, GRUB pinned to 6.1.0-56-amd64")


def test_pin_to_removed_kernel_warns():
    [f] = pinned("6.1.0-56-amd64", "6.1.0-54-amd64", "6.1.0-56-amd64")
    assert (f.rule, f.severity, f.cmd) == ("grub-pin", "warn", "sudoedit /etc/default/grub")


def test_running_newer_than_pin_says_next_reboot_goes_back():
    [f] = pinned("6.1.0-56-amd64", "6.1.0-54-amd64", "6.1.0-54-amd64", "6.1.0-56-amd64")
    assert (f.rule, f.severity) == ("grub-pin", "info")
    assert f.reason == "the next reboot goes back to 6.1.0-54-amd64"


def test_pin_on_newest_installed_or_no_kernel_list_is_quiet():
    assert pinned("6.1.0-56-amd64", "6.1.0-56-amd64", "6.1.0-54-amd64", "6.1.0-56-amd64") == []
    assert pinned("6.1.0-54-amd64", "6.1.0-54-amd64") == []


def test_reboot_required_flag_plain_reboot():
    [f] = evaluate(VPS, mk(base(reboot_required="1")))
    assert f.reason == "reboot-required flag set; up 1 day"
    assert f.cmd == "sudo systemctl reboot"


def test_no_reboot_when_current_or_shared():
    assert evaluate(VPS, mk(base() + "kernel_installed=6.1.0-56-amd64\n")) == []
    assert evaluate(SHARED, mk(base(reboot_required="1"))) == []
    assert evaluate(VPS, None) == []


# ---------- OS end of life ----------
from datetime import date

from servershed.core import eol
from servershed.core import checks as rules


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


def test_eol_table_is_ordered():
    for table in (eol.DEBIAN, eol.UBUNTU):
        for r in table.values():
            assert r.security_end <= r.end


# ---------- systemd ----------
def systemd(state, *units, asset=VPS):
    raw = base(systemd_state=state) + "".join(
        u if "=" in u else f"unit_failed={u}\n" for u in units)
    return [f for f in evaluate(asset, mk(raw)) if f.rule.startswith("systemd")]


def test_failed_services_warn_with_status_cmd():
    [f] = systemd("degraded", "dhcpcd.service", "motioneye.service")
    assert f.severity == "warn" and f.title == "2 failed units"
    assert f.reason == "systemd degraded: dhcpcd.service, motioneye.service"
    assert f.cmd == "systemctl status --no-pager -n 5 dhcpcd.service motioneye.service"


def test_oneoff_runs_by_transient_flag_are_warn_with_reset_failed():
    found = systemd("degraded", "run-u178.service", "nginx.service", "stripe-setup.service",
                    "run-backup.service",
                    "unit_transient=run-u178.service node setup-stripe.mjs\n"
                    "unit_transient=stripe-setup.service")
    assert [(f.rule, f.severity) for f in found] == [("systemd", "warn"), ("systemd-oneoff", "warn")]
    # the name does not decide: run-backup.service is a real unit, stripe-setup.service a one-off
    assert found[0].cmd.endswith(" nginx.service run-backup.service")
    assert found[1].title == "2 failed one-off runs"
    assert "node setup-stripe.mjs (run-u178.service), stripe-setup.service" in found[1].reason
    assert found[1].cmd == "sudo systemctl reset-failed run-u178.service stripe-setup.service"
    assert "--collect" in found[1].action


def test_old_probe_without_transient_flag_counts_all_as_real():
    [f] = systemd("degraded", "run-u178.service")
    assert f.rule == "systemd" and f.title == "1 failed unit"


def test_systemd_quiet_cases():
    assert systemd("running") == []
    assert systemd("offline") == []                 # no systemd as init (containers)
    assert systemd("degraded", "x.service", asset=SHARED) == []
    [f] = systemd("starting")
    assert f.severity == "info"
    [f] = systemd("degraded")                       # degraded, but nothing listed
    assert f.severity == "warn" and f.cmd == "systemctl --failed --no-pager"


def test_fact_colour_comes_from_findings():
    from servershed.tui.detail import _fact_styles
    raw = (FIX / "example-vps.txt").read_text()
    styles = _fact_styles(evaluate(VPS, mk(raw)))
    assert "kernel" not in styles               # deliberate GRUB pin: only info
    assert styles["systemd"] == "yellow"        # failed unit
    assert "os" not in styles                   # Debian 12 on LTS is only info
    assert "disk" not in styles                 # no disk rule yet: plain


# ---------- apt updates ----------
def test_security_updates_warn_other_updates_info():
    [f] = evaluate(VPS, mk(base(apt_upgradable="81", apt_security="11")))
    assert (f.rule, f.severity, f.title) == ("apt-security", "warn", "11 security updates pending")
    assert f.reason == "11 of 81 upgradable packages come from the security archive"
    assert f.cmd == "sudo apt update && sudo apt upgrade"
    [f] = evaluate(VPS, mk(base(apt_upgradable="3", apt_security="0")))
    assert (f.rule, f.severity) == ("apt", "info")
    assert evaluate(VPS, mk(base(apt_upgradable="0", apt_security="0"))) == []
    assert evaluate(SHARED, mk(base(apt_upgradable="5", apt_security="2"))) == []


# ---------- containers ----------
def test_container_in_trouble_one_finding_each():
    r = mk(base() +
           "container=app-web-1 example/web:1 Up 5 minutes (healthy)\n"
           "container=app-api-1 example/api:2 Up 5 minutes (unhealthy)\n"
           "container=app-worker-1 example/worker:2 Restarting (1) 5 seconds ago\n"
           "container=app-cron-1 example/cron:2 Exited (137) 2 hours ago\n"
           "container=app-db-1 postgres:16 Up 3 seconds (health: starting)\n")
    found = {f.title: f for f in evaluate(SHARED, r)}       # any kind: the containers are ours
    assert set(found) == {"container app-api-1 unhealthy", "container app-worker-1 restarting",
                          "container app-cron-1 exited"}
    assert all(f.severity == "warn" for f in found.values())
    assert found["container app-api-1 unhealthy"].cmd.startswith("docker inspect --format ")
    assert found["container app-worker-1 restarting"].cmd == "docker logs --tail 50 app-worker-1"
    assert found["container app-cron-1 exited"].reason == "Exited (137) 2 hours ago"


def test_apt_security_colours_updates_row():
    from servershed.tui.detail import _fact_styles
    styles = _fact_styles(evaluate(VPS, mk(base(apt_upgradable="5", apt_security="2"))))
    assert styles == {"updates": "yellow"}
    assert _fact_styles(evaluate(VPS, mk(base(apt_upgradable="5", apt_security="0")))) == {}


# ---------- PHP end of life ----------
import pytest

from servershed.core.eol import php_branch

DEC1 = date(2026, 12, 1)


def php(monkeypatch, asset, r=None, today=DEC1):
    monkeypatch.setattr(rules, "_today", lambda: today)
    return [f for f in evaluate(asset, r) if f.rule.startswith("php-eol")]


def test_php_branch_parsing():
    assert php_branch("8.4.27 cli") == "8.4" and php_branch("84") == "8.4"
    assert php_branch("7.4-fpm.sock") == "7.4" and php_branch("-fpm.sock") is None


def test_web_php_from_inventory_for_shared_and_external(monkeypatch):
    ext = Asset(name="gyz", kind="external", provider="Slik", php="8.2")
    [f] = php(monkeypatch, ext)                       # no probe needed
    assert (f.rule, f.severity, f.title) == ("php-eol", "warn", "PHP 8.2 support ends soon")
    assert f.reason == "web PHP (inventory): security support ends 2026-12-31 (30 days from now)"
    assert f.action == "ask Slik to switch to PHP 8.4 or newer" and f.cmd is None
    sh = Asset(name="s", kind="shared", ssh="s", provider="All-Inkl", php="8.1")
    [f] = php(monkeypatch, sh, mk(base(php_cli="7.4.33 cli")))   # CLI on shared: not judged
    assert f.severity == "fail" and f.action == "switch to PHP 8.4 or newer in the All-Inkl panel"
    assert php(monkeypatch, Asset(name="ok", kind="shared", ssh="ok", php="8.4"), None) == []


def test_vps_php_only_from_third_party_or_unknown_packages(monkeypatch):
    sury = base(php_cli="8.1.33 cli") + ("php_fpm_sock=php8.1-fpm.sock\nphp_fpm_sock=php-fpm.sock\n"
            "php_pkg=php8.1-fpm 8.1.33-1+0~20250703.101+debian12~1.gbp\n"
            "php_pkg=php8.1-cli 8.1.33-1+0~20250703.101+debian12~1.gbp\n")
    [f] = php(monkeypatch, VPS, mk(sury))            # fpm and cli same branch: one finding
    assert (f.rule, f.severity) == ("php-eol-fpm", "fail")
    distro = base(php_cli="7.4.33 cli") + ("php_fpm_sock=php7.4-fpm.sock\n"
              "php_pkg=php7.4-fpm 7.4.33-1+deb11u8\nphp_pkg=php7.4-cli 7.4.33-1+deb11u8\n")
    assert php(monkeypatch, VPS, mk(distro)) == []   # Debian backports: the OS rule covers it
    old_probe = base(php_cli="7.4.33 cli")           # no package info: judged by php.net dates
    assert [f.rule for f in php(monkeypatch, VPS, mk(old_probe))] == ["php-eol-cli"]


def test_php_in_inventory_must_be_quoted():
    with pytest.raises(ValueError, match="quote"):
        Asset(name="x", kind="shared", ssh="x", php=8.4)
    with pytest.raises(ValueError, match="branch"):
        Asset(name="x", kind="shared", ssh="x", php="8")
