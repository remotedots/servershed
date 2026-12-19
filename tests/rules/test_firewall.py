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


def test_ufw_enabled_since_boot_counts_before_the_service_ran():
    # `ufw enable` loads the rules; ufw.service stays inactive until the next boot
    assert host_firewall(VPS, facts_of(fw_checked="1", ufw_enabled="yes", ufw_boot="enabled")) == []
    [f] = host_firewall(VPS, facts_of(fw_checked="1", ufw_enabled="yes", ufw_boot="disabled"))
    assert f.title == "no host firewall"


def test_docker_ports_bypass_ufw_only_when_docker_publishes_them_publicly():
    ufw = ("fw_active=ufw",)
    kw = dict(fw_checked="1", ufw_enabled="yes")
    # loopback bindings and a public non-Docker port (LLMNR): ufw handles those, no finding
    quiet = facts_of(*ufw, "listen=0.0.0.0:5355",
                     "container_ports=web 443/tcp, 127.0.0.1:9001->80/tcp",
                     "container_ports=db 127.0.0.1:1434->1433/tcp", **kw)
    assert host_firewall(VPS, quiet) == []
    loud = facts_of(*ufw, "container_ports=app 0.0.0.0:9002->9000/tcp, [::]:9002->9000/tcp",
                    "container_ports=proxy 0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp", **kw)
    [f] = host_firewall(VPS, loud)
    assert (f.severity, f.title) == ("warn", "Docker ports bypass ufw")
    assert f.reason == "published on a public address, ufw doesn't filter them: app 9002"
