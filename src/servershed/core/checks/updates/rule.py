"""Package updates: pending apt updates, automatic security updates."""
from __future__ import annotations

from .. import Context, Facts, Finding, rule
from ..kernel.rule import grub_pinned_kernel
from ...inventory import Kind


@rule("apt", kinds={Kind.vps})
def apt_updates(ctx: Context) -> list[Finding]:
    """Pending apt updates (simulated `apt-get -s upgrade`, no root). Security updates
    are a warning; other updates only info (no status change). The counts are as of the
    host's last `apt update`, so they can be low; the command refreshes first.
    Shared hosting: the provider's packages, not ours."""
    try:
        up = int(ctx.get("apt_upgradable") or 0)
        sec = int(ctx.get("apt_security") or 0)
    except ValueError:
        return []
    if not up and not sec:
        return []
    cmd = "sudo apt update && sudo apt upgrade"
    if sec:
        title = f"{sec} security update{'s' if sec > 1 else ''} pending"
        reason = f"{sec} of {up} upgradable packages come from the security archive"
        lists, run = _age(ctx, "apt_lists_age_s"), _age(ctx, "uu_run_age_s")
        if _uu_on(ctx) and lists is not None and run is not None:
            if lists < run < UU_STALE_S:
                return [Finding("apt-security", "info", title,
                                f"{reason}; they came after the last automatic run "
                                f"({_hours(run)} ago), the next one installs them",
                                cmd, "nothing to do, or install them now")]
            if run <= lists:
                reason += "; the last automatic run left them (not in its origins?)"
        return [Finding("apt-security", "warn", title, reason,
                        cmd, "install the updates (check for a pending reboot afterwards)")]
    return [Finding("apt", "info", f"{up} update{'s' if up > 1 else ''} available",
                    "no security updates among them", cmd, "install when convenient")]


UU_STALE_S = 36 * 3600     # unattended-upgrades runs daily: older than this, it isn't running


def _age(r: Facts, key: str) -> int | None:
    try:
        return int(r.get(key) or "")
    except ValueError:
        return None


def _hours(s: int) -> str:
    return f"{s // 3600} h" if s >= 3600 else f"{s // 60} min"


def _uu_on(r: Facts) -> bool:
    """unattended-upgrades installed, switched on, and its timer not disabled."""
    return (r.get("uu_installed") == "1" and (r.get("uu_periodic") or "0") != "0"
            and r.get("uu_timer") in (None, "enabled", "static"))


UU_SETUP = ("sudo apt install unattended-upgrades apt-listchanges"
            " && sudo dpkg-reconfigure --priority=low unattended-upgrades")


UU_COVERS = ("debian", "ubuntu")    # the default origins: Debian's / Ubuntu's own archives


def _hold_pin(r: Facts) -> str | None:
    """`apt-mark hold` for the GRUB-pinned kernel when it is installed but not held."""
    pinned = grub_pinned_kernel(r)
    if not pinned or pinned not in r.all("kernel_installed"):
        return None
    pkg = f"linux-image-{pinned}"
    return None if pkg in r.all("apt_hold") else f"sudo apt-mark hold {pkg}"


@rule("unattended", kinds={Kind.vps}, needs={"uu_installed"})
def unattended_upgrades(ctx: Context) -> list[Finding]:
    """Automatic security updates: covers the weeks nobody looks (apt_updates only helps
    when someone does). A policy, not a defect: `updates: manual` in the inventory makes
    it info. On a host with a GRUB pin the pinned kernel is held first: unattended-upgrades
    removes unused kernels by default, and the pin is only noticed once it's gone."""
    installed = ctx.get("uu_installed") == "1"
    periodic = ctx.get("uu_periodic") or "0"          # unset: apt runs nothing
    timer = ctx.get("uu_timer")
    hold = _hold_pin(ctx)
    restarts = "updated services restart on their own, around 06:00"

    off = []
    if not installed:
        off.append("unattended-upgrades is not installed")
    elif periodic == "0":
        off.append("unattended-upgrades is installed but switched off "
                   "(APT::Periodic::Unattended-Upgrade)")
    if timer and timer not in ("enabled", "static"):
        off.append(f"apt-daily-upgrade.timer is {timer}")
    if off:
        cmds = [hold] if hold else []
        if not installed or periodic == "0":
            cmds.append(UU_SETUP if not installed
                        else "sudo dpkg-reconfigure --priority=low unattended-upgrades")
        if timer and timer not in ("enabled", "static"):
            cmds.append("sudo systemctl enable --now apt-daily-upgrade.timer")
        manual = ctx.asset.updates == "manual"
        action = "turn on automatic security updates"
        if hold:
            action += "; holds the GRUB-pinned kernel first (unused kernels get removed)"
        action += f"; {restarts}"
        return [Finding(
            "unattended", "info" if manual else "warn", "no automatic security updates",
            "; ".join(off) + ("; updates: manual (inventory)" if manual
                              else "; security fixes wait until someone logs in"),
            " && ".join(cmds), action)]

    out = []
    if hold and (ctx.get("uu_remove_kernels") or "true").lower() not in ("false", "0"):
        pinned = grub_pinned_kernel(ctx)
        out.append(Finding(
            "unattended-pin", "warn", f"pinned kernel {pinned} can be removed",
            "unattended-upgrades removes unused kernels; GRUB then boots its first entry",
            hold, "hold the pinned kernel"))
    os_id = ctx.get("os_id")
    if os_id and os_id not in UU_COVERS:
        out.append(Finding(
            "unattended", "info", "automatic updates may not cover this OS",
            f"unattended-upgrades is on, but its default origins are Debian's and Ubuntu's "
            f"archives, not {os_id}'s", "apt-config dump | grep -i origins",
            "check its Origins-Pattern against apt-cache policy"))
    return out
