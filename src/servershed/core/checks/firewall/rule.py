"""Host firewall, and Docker ports that bypass ufw."""
from __future__ import annotations

from .. import Context, Facts, Finding, rule
from ...inventory import Kind


STANDARD_PORTS = {"22", "80", "443"}


def _public_ports(r: Facts) -> list[str]:
    """Listening TCP ports on a non-loopback address, beyond ssh / http / https."""
    ports = {a.rpartition(":")[2] for a in r.all("listen")}
    return sorted((p for p in ports if p.isdigit() and p not in STANDARD_PORTS), key=int)


@rule("firewall", kinds={Kind.vps}, needs={"fw_checked"})
def host_firewall(ctx: Context) -> list[Finding]:
    """No host firewall: info only, the provider may filter in front of the machine (the
    outside port check, step 2B, is the real test). With ufw on, ports Docker publishes
    bypass it: info when containers run and other ports listen publicly."""
    active = ctx.all("fw_active")
    ufw = "ufw" in active and (ctx.get("ufw_enabled") or "").lower() == "yes"
    other = [u for u in active if u != "ufw"]
    ports = _public_ports(ctx)
    listening = f"listening publicly on {', '.join(ports)}" if ports else ""
    if not ufw and not other:
        return [Finding(
            "firewall", "info", "no host firewall",
            "ufw, nftables and firewalld are off" + (f"; {listening}" if listening else ""),
            None, "check the provider's firewall, or set up ufw (allow ssh before enabling it)")]
    if ufw and ctx.all("container") and ports:
        return [Finding(
            "firewall", "info", "Docker ports bypass ufw",
            f"ufw is on, but ports Docker publishes skip its rules; {listening} "
            f"(which of them are Docker's isn't visible without root)",
            "docker ps --format '{{.Names}} {{.Ports}}'",
            "publish container ports on 127.0.0.1 unless they must be public")]
    return []
