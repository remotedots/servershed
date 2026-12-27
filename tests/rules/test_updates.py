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


# ---------- package names ----------
def pending(*updates, security):
    lines = "".join(f"apt_update={u}\n" for u in updates)
    return mk(base(apt_upgradable=str(len(updates)), apt_security=str(security)) + lines)


def test_one_update_shows_both_versions():
    [f] = evaluate(VPS, pending("nginx 1.22.1-9 1.22.1-10", security=0))
    assert f.title == "1 update available"
    assert f.reason == "nginx 1.22.1-9 → 1.22.1-10; not a security update"


def test_several_updates_show_names_and_count_the_rest():
    [f] = evaluate(VPS, pending(*(f"p{i} 1 2" for i in range(5)), security=0))
    assert f.reason == "p0, p1, p2, p3, p4; no security updates among them"
    [f] = evaluate(VPS, pending(*(f"p{i} 1 2" for i in range(17)), security=0))
    assert f.reason.startswith("p0, p1, p2, p3, p4 +12 more; ")


def test_security_finding_names_only_the_security_updates():
    [f] = evaluate(VPS, pending("curl 1 2", "openssl 3.0.1 3.0.2 security", security=1))
    assert (f.rule, f.title) == ("apt-security", "1 security update pending")
    assert f.reason.startswith("openssl 3.0.1 → 3.0.2; 1 of 2 upgradable")


def run_probe(tmp_path, script):
    import os
    import subprocess
    from pathlib import Path
    from servershed.core.collect import parse
    checks = Path(__file__).parents[2] / "src/servershed/core/checks"
    fake = tmp_path / "apt-get"
    fake.write_text("#!/bin/sh\n" + script)
    fake.chmod(0o755)
    out = subprocess.run(
        ["sh", "-s"], capture_output=True, text=True,
        input=(checks / "probe_head.sh").read_text() + (checks / "updates/probe.sh").read_text(),
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}).stdout
    return parse(out)


def test_probe_reads_apts_simulation(tmp_path):
    facts = run_probe(tmp_path, """cat <<'X'
Reading package lists...
Inst php-common [2:108+x] (2:109+x bookworm [all])
Inst debian-security-support [1:12] (1:13 Debian:12.9/stable [all])
Inst openssl [3.0.1] (3.0.2 Debian:12.9/stable, Debian-Security:12/stable-security [amd64])
Inst libnew (1.0-1 Debian:12.9/stable [amd64])
Conf openssl (3.0.2 Debian-Security:12/stable-security [amd64])
X
""")
    assert facts["apt_update"] == ["php-common 2:108+x 2:109+x", "debian-security-support 1:12 1:13",
                                   "openssl 3.0.1 3.0.2 security"]
    assert facts["apt_upgradable"] == ["3"] and facts["apt_security"] == ["1"]


def test_probe_sees_a_kernel_update_that_brings_new_packages(tmp_path):
    # like apt-get: without --with-new-pkgs the kernel is kept back
    facts = run_probe(tmp_path, """echo 'Inst tool [1] (2 Debian:12.9/stable [all])'
case "$*" in *--with-new-pkgs*) cat <<'X'
Inst linux-image-6.1.0-60-amd64 (6.1.9-1 Debian-Security:12/stable-security [amd64])
Inst linux-image-amd64 [6.1.8-1] (6.1.9-1 Debian-Security:12/stable-security [amd64]) []
X
esac
""")
    assert facts["apt_update"] == ["tool 1 2", "linux-image-amd64 6.1.8-1 6.1.9-1 security"]
    assert facts["apt_upgradable"] == ["2"] and facts["apt_security"] == ["1"]


def test_probe_nothing_pending_and_apt_failing(tmp_path):
    facts = run_probe(tmp_path, "echo 'Reading package lists...'\n")
    assert facts["apt_upgradable"] == ["0"] and "apt_update" not in facts
    assert "apt_upgradable" not in run_probe(tmp_path, "exit 100\n")
