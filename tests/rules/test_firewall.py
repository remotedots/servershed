"""Host firewall, Docker ports bypassing ufw (checks/firewall)."""
from support import VPS, by_id, facts_of

host_firewall = by_id("firewall")


def test_no_firewall_is_info_and_lists_public_ports():
    r = facts_of("listen=0.0.0.0:22", "listen=[::]:443", "listen=*:3306", "listen=0.0.0.0:9002",
           fw_checked="1")
    [f] = host_firewall(VPS, r)
    assert (f.rule, f.severity, f.title) == ("firewall", "info", "no host firewall")
    assert f.reason == "ufw, nftables and firewalld are off; listening publicly on 3306, 9002"


def test_ufw_needs_switch_and_service():
    assert host_firewall(VPS, facts_of("fw_active=ufw", fw_checked="1", ufw_enabled="yes")) == []
    [f] = host_firewall(VPS, facts_of("fw_active=ufw", fw_checked="1", ufw_enabled="no"))
    assert f.title == "no host firewall"
    assert host_firewall(VPS, facts_of("fw_active=nftables", fw_checked="1")) == []


def test_docker_ports_bypass_ufw():
    r = facts_of("fw_active=ufw", "listen=0.0.0.0:9002", "container=app-1 example/app:v1 Up 2 days",
           fw_checked="1", ufw_enabled="yes")
    [f] = host_firewall(VPS, r)
    assert f.title == "Docker ports bypass ufw" and "9002" in f.reason
