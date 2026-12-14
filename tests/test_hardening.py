import subprocess
from datetime import date
from pathlib import Path

import pytest

from servershed.core.collect import ProbeResult, parse
from servershed.core.inventory import Asset
from servershed.core.checks import REGISTRY, Context, evaluate, run


def by_id(rule_id):
    """Call one rule the way the framework does (scope, needs, errors contained)."""
    [rl] = [x for x in REGISTRY if x.id == rule_id]
    return lambda asset, r: run(rl, Context(asset, r, date.today(), {}))


unattended_upgrades = by_id("unattended")
ssh_password_login = by_id("ssh-password")
host_firewall = by_id("firewall")

FIX = Path(__file__).parent / "fixtures"
VPS = Asset(name="vps-main", kind="vps", ssh="vps-main")
MANUAL = Asset(name="vps-main", kind="vps", ssh="vps-main", updates="manual")
SHARED = Asset(name="kade-shared", kind="shared", ssh="kade-shared")
PIN = "Advanced options for Debian GNU/Linux>Debian GNU/Linux, with Linux 6.1.0-54-amd64"


def mk(*lines: str, **facts) -> ProbeResult:
    base = {"kernel": "6.1.0-54-amd64", "os_id": "debian", "probe_done": "1"} | facts
    raw = "".join(f"{k}={v}\n" for k, v in base.items()) + "".join(f"{l}\n" for l in lines)
    return ProbeResult("x", ok=True, facts=parse(raw))


def rules_of(found):
    return [f.rule for f in found]


# ---------- unattended-upgrades ----------
def test_unattended_missing_warns_with_setup_command():
    [f] = unattended_upgrades(VPS, mk(uu_installed="0", uu_timer="enabled"))
    assert (f.rule, f.severity) == ("unattended", "warn")
    assert f.reason == ("unattended-upgrades is not installed; "
                        "security fixes wait until someone logs in")
    assert f.cmd == ("sudo apt install unattended-upgrades apt-listchanges"
                     " && sudo dpkg-reconfigure --priority=low unattended-upgrades")
    assert "around 06:00" in f.action


def test_unattended_manual_in_inventory_is_info():
    [f] = unattended_upgrades(MANUAL, mk(uu_installed="0"))
    assert f.severity == "info" and f.reason.endswith("updates: manual (inventory)")


def test_unattended_installed_but_off_or_timer_disabled():
    [f] = unattended_upgrades(VPS, mk(uu_installed="1", uu_periodic="0", uu_timer="disabled"))
    assert "switched off" in f.reason and "apt-daily-upgrade.timer is disabled" in f.reason
    assert f.cmd == ("sudo dpkg-reconfigure --priority=low unattended-upgrades"
                     " && sudo systemctl enable --now apt-daily-upgrade.timer")
    # installed, APT::Periodic not set at all: apt runs nothing
    [f] = unattended_upgrades(VPS, mk(uu_installed="1", uu_timer="enabled"))
    assert "switched off" in f.reason


def test_unattended_setup_holds_the_pinned_kernel_first():
    r = mk("kernel_installed=6.1.0-54-amd64", "kernel_installed=6.1.0-56-amd64",
           uu_installed="0", grub_default=PIN)
    [f] = unattended_upgrades(VPS, r)
    assert f.cmd.startswith("sudo apt-mark hold linux-image-6.1.0-54-amd64 && sudo apt install")
    assert "holds the GRUB-pinned kernel first" in f.action


def test_unattended_on_with_unheld_pin_warns_held_or_cleanup_off_is_quiet():
    on = dict(uu_installed="1", uu_periodic="1", uu_timer="enabled", grub_default=PIN)
    kern = ["kernel_installed=6.1.0-54-amd64", "kernel_installed=6.1.0-56-amd64"]
    [f] = unattended_upgrades(VPS, mk(*kern, **on))
    assert (f.rule, f.severity, f.cmd) == ("unattended-pin", "warn",
                                           "sudo apt-mark hold linux-image-6.1.0-54-amd64")
    assert unattended_upgrades(VPS, mk(*kern, "apt_hold=linux-image-6.1.0-54-amd64", **on)) == []
    assert unattended_upgrades(VPS, mk(*kern, uu_remove_kernels="false", **on)) == []


def test_unattended_on_but_os_outside_default_origins_is_info():
    [f] = unattended_upgrades(VPS, mk(uu_installed="1", uu_periodic="1", os_id="raspbian"))
    assert (f.severity, f.title) == ("info", "automatic updates may not cover this OS")
    assert unattended_upgrades(VPS, mk(uu_installed="1", uu_periodic="1")) == []


# ---------- SSH password login ----------
def test_ssh_defaults_accept_passwords():
    [f] = ssh_password_login(VPS, mk(sshd_checked="1", sshd_kbd="no", fail2ban="inactive"))
    assert (f.rule, f.severity, f.title) == ("ssh-password", "warn", "SSH accepts passwords")
    assert f.reason == "PasswordAuthentication yes (default); no fail2ban"
    assert f.action.startswith("set PasswordAuthentication no (check that key login works first)")


def test_ssh_root_with_password_and_match_note():
    [f] = ssh_password_login(VPS, mk(sshd_checked="1", sshd_password="yes", sshd_kbd="no",
                                     sshd_root="yes", sshd_match="1", fail2ban="active"))
    assert f.title == "SSH accepts passwords, root included"
    assert f.reason == ("PasswordAuthentication yes; PermitRootLogin yes; "
                        "Match blocks not evaluated")
    assert ", PermitRootLogin prohibit-password" in f.action


def test_ssh_keys_only_is_quiet_even_without_fail2ban():
    r = mk(sshd_checked="1", sshd_password="no", sshd_kbd="no", sshd_root="yes",
           fail2ban="inactive")
    assert ssh_password_login(VPS, r) == []


def test_ssh_unreadable_dropin_before_the_value_is_info():
    r = mk("sshd_unreadable=/etc/ssh/sshd_config.d/50-cloud-init.conf",
           sshd_checked="1", sshd_password="no unsure", sshd_kbd="no unsure")
    [f] = ssh_password_login(VPS, r)
    assert (f.severity, f.title) == ("info", "can't tell whether SSH accepts passwords")
    assert f.cmd.startswith("sudo sshd -T")
    # a value set before the unreadable file is final (first value wins)
    r = mk("sshd_unreadable=/etc/ssh/sshd_config.d/50-cloud-init.conf",
           sshd_checked="1", sshd_password="no", sshd_kbd="no")
    assert ssh_password_login(VPS, r) == []


# ---------- host firewall ----------
def test_no_firewall_is_info_and_lists_public_ports():
    r = mk("listen=0.0.0.0:22", "listen=[::]:443", "listen=*:3306", "listen=0.0.0.0:9002",
           fw_checked="1")
    [f] = host_firewall(VPS, r)
    assert (f.rule, f.severity, f.title) == ("firewall", "info", "no host firewall")
    assert f.reason == "ufw, nftables and firewalld are off; listening publicly on 3306, 9002"


def test_ufw_needs_switch_and_service():
    assert host_firewall(VPS, mk("fw_active=ufw", fw_checked="1", ufw_enabled="yes")) == []
    [f] = host_firewall(VPS, mk("fw_active=ufw", fw_checked="1", ufw_enabled="no"))
    assert f.title == "no host firewall"
    assert host_firewall(VPS, mk("fw_active=nftables", fw_checked="1")) == []


def test_docker_ports_bypass_ufw():
    r = mk("fw_active=ufw", "listen=0.0.0.0:9002", "container=app-1 example/app:v1 Up 2 days",
           fw_checked="1", ufw_enabled="yes")
    [f] = host_firewall(VPS, r)
    assert f.title == "Docker ports bypass ufw" and "9002" in f.reason


# ---------- scope ----------
def test_old_probe_output_and_shared_hosting_give_no_hardening_findings():
    hard = {"unattended", "unattended-pin", "ssh-password", "firewall"}
    old = ProbeResult("x", ok=True, facts=parse((FIX / "example-vps.txt").read_text()))
    assert not hard & set(rules_of(evaluate(VPS, old)))
    r = mk(uu_installed="0", sshd_checked="1", fw_checked="1")
    assert not hard & set(rules_of(evaluate(SHARED, r)))
    assert {"unattended", "ssh-password", "firewall"} <= set(rules_of(evaluate(VPS, r)))


def test_updates_field_is_validated():
    with pytest.raises(ValueError):
        Asset(name="a", kind="vps", ssh="a", updates="sometimes")


# ---------- probe.sh: the sshd parser ----------
def _sshd_awk(root: Path) -> str:
    """The probe's sshd awk program, pointed at a test directory instead of /etc/ssh."""
    src = (Path(__file__).parents[1] / "src/servershed/core/probe.sh").read_text()
    start = src.index("  awk '\n    function rd(")
    body = src[start + len("  awk '\n"):src.index("' 2>/dev/null", start)]
    return body.replace("/etc/ssh/", f"{root}/")


def test_probe_sshd_parser_include_first_value_unreadable_and_match(tmp_path):
    d = tmp_path / "sshd_config.d"
    d.mkdir()
    (tmp_path / "sshd_config").write_text(
        "Include sshd_config.d/*.conf\nPasswordAuthentication yes\n"
        "KbdInteractiveAuthentication no\nMatch User bob\n  PermitRootLogin yes\n")
    (d / "10-a.conf").write_text("  passwordauthentication=no # keys only\n")
    secret = d / "50-b.conf"
    secret.write_text("PermitRootLogin prohibit-password\n")
    secret.chmod(0)
    try:
        out = subprocess.run(["awk", _sshd_awk(tmp_path)], capture_output=True, text=True,
                             check=True).stdout
    finally:
        secret.chmod(0o600)
    facts = parse(out)
    assert facts["sshd_password"] == ["no"]              # the include came first
    assert facts["sshd_kbd"] == ["no unsure"]            # after the unreadable file
    assert facts["sshd_match"] == ["1"] and "sshd_root" not in facts   # Match: skipped
    assert facts["sshd_unreadable"] == [str(secret)]
