"""Package updates: apt, unattended-upgrades (checks/updates)."""
from support import MANUAL, SHARED, VPS, base, by_id, facts_of, mk

from servershed.core.checks import evaluate

unattended_upgrades = by_id("unattended")
PIN = "Advanced options for Debian GNU/Linux>Debian GNU/Linux, with Linux 6.1.0-54-amd64"


def test_security_updates_warn_other_updates_info():
    [f] = evaluate(VPS, mk(base(apt_upgradable="81", apt_security="11")))
    assert (f.rule, f.severity, f.title) == ("apt-security", "warn", "11 security updates pending")
    assert f.reason == "11 of 81 upgradable packages come from the security archive"
    assert f.cmd == "sudo apt update && sudo apt upgrade"
    [f] = evaluate(VPS, mk(base(apt_upgradable="3", apt_security="0")))
    assert (f.rule, f.severity) == ("apt", "info")
    assert evaluate(VPS, mk(base(apt_upgradable="0", apt_security="0"))) == []
    assert evaluate(SHARED, mk(base(apt_upgradable="5", apt_security="2"))) == []


UU_ON = dict(uu_installed="1", uu_periodic="1", uu_timer="enabled")


def test_security_updates_newer_than_the_last_automatic_run_are_info():
    # lists refreshed 1 h ago, automatic run 5 h ago: the next run installs them
    [f] = evaluate(VPS, mk(base(apt_upgradable="9", apt_security="2", apt_lists_age_s="3600",
                                uu_run_age_s="18000", **UU_ON)))
    assert (f.rule, f.severity) == ("apt-security", "info")
    assert f.reason.endswith("they came after the last automatic run (5 h ago), the next one installs them")


def test_security_updates_stay_warn_when_the_automatic_run_left_them_or_is_stale():
    sec = dict(apt_upgradable="9", apt_security="2", **UU_ON)
    # the run came after the refresh and still left them
    [f] = evaluate(VPS, mk(base(apt_lists_age_s="18000", uu_run_age_s="3600", **sec)))
    assert f.severity == "warn" and f.reason.endswith("the last automatic run left them (not in its origins?)")
    # last run 3 days ago: configured but not running
    [f] = evaluate(VPS, mk(base(apt_lists_age_s="3600", uu_run_age_s=str(3 * 86400), **sec)))
    assert f.severity == "warn"
    # unattended-upgrades switched off: newer lists don't help
    [f] = [g for g in evaluate(VPS, mk(base(apt_lists_age_s="3600", uu_run_age_s="18000",
                                            **(sec | dict(uu_periodic="0"))))) if g.rule == "apt-security"]
    assert f.severity == "warn"


def test_unattended_missing_warns_with_setup_command():
    [f] = unattended_upgrades(VPS, facts_of(uu_installed="0", uu_timer="enabled"))
    assert (f.rule, f.severity) == ("unattended", "warn")
    assert f.reason == ("unattended-upgrades is not installed; "
                        "security fixes wait until someone logs in")
    assert f.cmd == ("sudo apt install unattended-upgrades apt-listchanges"
                     " && sudo dpkg-reconfigure --priority=low unattended-upgrades")
    assert "around 06:00" in f.action


def test_unattended_manual_in_inventory_is_info():
    [f] = unattended_upgrades(MANUAL, facts_of(uu_installed="0"))
    assert f.severity == "info" and f.reason.endswith("updates: manual (inventory)")


def test_unattended_installed_but_off_or_timer_disabled():
    [f] = unattended_upgrades(VPS, facts_of(uu_installed="1", uu_periodic="0", uu_timer="disabled"))
    assert "switched off" in f.reason and "apt-daily-upgrade.timer is disabled" in f.reason
    assert f.cmd == ("sudo dpkg-reconfigure --priority=low unattended-upgrades"
                     " && sudo systemctl enable --now apt-daily-upgrade.timer")
    # installed, APT::Periodic not set at all: apt runs nothing
    [f] = unattended_upgrades(VPS, facts_of(uu_installed="1", uu_timer="enabled"))
    assert "switched off" in f.reason


def test_unattended_setup_holds_the_pinned_kernel_first():
    r = facts_of("kernel_installed=6.1.0-54-amd64", "kernel_installed=6.1.0-56-amd64",
           uu_installed="0", grub_default=PIN)
    [f] = unattended_upgrades(VPS, r)
    assert f.cmd.startswith("sudo apt-mark hold linux-image-6.1.0-54-amd64 && sudo apt install")
    assert "holds the GRUB-pinned kernel first" in f.action


def test_unattended_on_with_unheld_pin_warns_held_or_cleanup_off_is_quiet():
    on = dict(uu_installed="1", uu_periodic="1", uu_timer="enabled", grub_default=PIN)
    kern = ["kernel_installed=6.1.0-54-amd64", "kernel_installed=6.1.0-56-amd64"]
    [f] = unattended_upgrades(VPS, facts_of(*kern, **on))
    assert (f.rule, f.severity, f.cmd) == ("unattended-pin", "warn",
                                           "sudo apt-mark hold linux-image-6.1.0-54-amd64")
    assert unattended_upgrades(VPS, facts_of(*kern, "apt_hold=linux-image-6.1.0-54-amd64", **on)) == []
    assert unattended_upgrades(VPS, facts_of(*kern, uu_remove_kernels="false", **on)) == []


def test_unattended_on_but_os_outside_default_origins_is_info():
    [f] = unattended_upgrades(VPS, facts_of(uu_installed="1", uu_periodic="1", os_id="raspbian"))
    assert (f.severity, f.title) == ("info", "automatic updates may not cover this OS")
    assert unattended_upgrades(VPS, facts_of(uu_installed="1", uu_periodic="1")) == []
