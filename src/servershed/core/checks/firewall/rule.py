"""Host firewall, and Docker ports that bypass ufw."""
from __future__ import annotations

from .. import Context, Facts, Finding, rule
from ...inventory import Kind


STANDARD_PORTS = {"22", "80", "443"}


def _public_ports(r: Facts) -> list[str]:
    """Listening TCP ports on a non-loopback address, beyond ssh / http / https."""
    ports = {a.rpartition(":")[2] for a in r.all("listen")}
    return sorted((p for p in ports if p.isdigit() and p not in STANDARD_PORTS), key=int)


def docker_public(r: Facts) -> list[str]:
    """Ports Docker publishes on a public address, beyond ssh / http / https, from
    container_ports "<name> 0.0.0.0:9002->9000/tcp, 127.0.0.1:9001->80/tcp":
    "<name> <port>", once per container and port (IPv4 and IPv6 bindings alike)."""
    out = []
    for line in r.all("container_ports"):
        name, _, ports = line.partition(" ")
        for part in ports.split(","):
            host, arrow, _ = part.strip().partition("->")
            if not arrow:
                continue                    # exposed, not published: "443/tcp"
            ip, _, port = host.rpartition(":")
            ip = ip.strip("[]")
            if ip.startswith("127.") or ip == "::1" or port in STANDARD_PORTS:
                continue
            if f"{name} {port}" not in out:
                out.append(f"{name} {port}")
    return out


@rule("firewall", kinds={Kind.vps}, needs={"fw_checked"})
def host_firewall(ctx: Context) -> list[Finding]:
    """No host firewall: info only, the provider may filter in front of the machine (the
    outside port check, step 2B, is the real test). With ufw on, a port Docker publishes
    on a public address skips ufw's rules: open although ufw says closed (▲)."""
    active = ctx.all("fw_active")
    # ufw.service stays inactive until the next boot after `ufw enable`, which loads the
    # rules at once: enabled at boot counts as running
    ufw_service = "ufw" in active or ctx.get("ufw_boot") == "enabled"
    ufw = ufw_service and (ctx.get("ufw_enabled") or "").lower() == "yes"
    other = [u for u in active if u != "ufw"]
    if not ufw and not other:
        ports = _public_ports(ctx)
        listening = f"; listening publicly on {', '.join(ports)}" if ports else ""
        return [Finding(
            "firewall", "info", "no host firewall",
            "ufw, nftables and firewalld are off" + listening,
            None, "check the provider's firewall, or set up ufw (allow ssh before enabling it)")]
    exposed = docker_public(ctx) if ufw else []
    if exposed:
        return [Finding(
            "firewall", "warn", "Docker ports bypass ufw",
            f"published on a public address, ufw doesn't filter them: {', '.join(exposed)}",
            "docker ps --format '{{.Names}} {{.Ports}}'",
            "publish them on 127.0.0.1 (\"127.0.0.1:9002:9000\") unless they must be public")]
    return []
