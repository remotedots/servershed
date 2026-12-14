"""Kernels: pending reboot, GRUB pin. kernel_split / newer_kernels / grub_pinned_kernel
are also used by updates and the detail pane."""
from __future__ import annotations

import re
import shlex

from .. import Context, Facts, Finding, rule
from ...inventory import Kind


_KERNEL = re.compile(r"^(\d+(?:\.\d+)*(?:-\d+)?)(.*)$")


def kernel_split(release: str) -> tuple[tuple[int, ...], str]:
    """'6.1.0-56-cloud-amd64' -> ((6, 1, 0, 56), '-cloud-amd64'): version key and flavor."""
    m = _KERNEL.match(release)
    if not m:
        return (), release
    return tuple(int(x) for x in re.split(r"[.-]", m.group(1))), m.group(2)


def newer_kernels(r: Facts, than: str | None = None) -> list[str]:
    """Installed kernels of the same flavor that are newer than `than` (default: the
    running one), oldest first."""
    ref = than or r.get("kernel")
    if not ref:
        return []
    key, flavor = kernel_split(ref)
    if not key:
        return []
    newer = [k for k in set(r.all("kernel_installed"))
             if kernel_split(k)[1] == flavor and kernel_split(k)[0] > key]
    return sorted(newer, key=lambda k: kernel_split(k)[0])


def grub_pinned_kernel(r: Facts) -> str | None:
    """Kernel named in GRUB_DEFAULT ('...>Debian GNU/Linux, with Linux 6.1.0-54-amd64'), if any."""
    m = re.search(r"with Linux (\S+)", r.get("grub_default") or "")
    return m.group(1) if m else None


def _days(r: Facts) -> int | None:
    try:
        return int(r.get("uptime_s") or "") // 86400
    except ValueError:
        return None


@rule("reboot-pending", kinds={Kind.vps})
def reboot_pending(ctx: Context) -> list[Finding]:
    """The kernel GRUB will boot is newer than the running one, or the system asks for a
    reboot (/var/run/reboot-required). GRUB boots the newest installed kernel, or the one
    GRUB_DEFAULT pins. A pin is always deliberate (e.g. a regression in newer kernels),
    so a newer kernel beyond the pin is no pending reboot; grub_pin covers that."""
    running = ctx.get("kernel") or "?"
    pinned = grub_pinned_kernel(ctx)
    if pinned:
        target = pinned if kernel_split(pinned)[0] > kernel_split(running)[0] else None
    else:
        newer = newer_kernels(ctx)
        target = newer[-1] if newer else None
    flagged = bool(ctx.get("reboot_required"))
    if not target and not flagged:
        return []

    why = []
    if target:
        why.append(f"running {running}, " +
                   (f"GRUB pinned to {target}" if pinned else f"{target} installed"))
    if flagged:
        why.append("reboot-required flag set")
    days = _days(ctx)
    if days is not None:
        why.append(f"up {days} day{'' if days == 1 else 's'}")
    action = f"reboot into {target}" if target else "reboot"
    return [Finding("reboot-pending", "warn", "reboot pending", "; ".join(why),
                    "sudo systemctl reboot", action)]


@rule("grub-pin", kinds={Kind.vps}, needs={"grub_default"})
def grub_pin(ctx: Context) -> list[Finding]:
    """GRUB_DEFAULT pins a kernel, deliberately (a regression in newer ones). Says when
    the pin no longer works (kernel removed: GRUB boots its first entry, likely the
    regressed newest), when a newer kernel ran but the next reboot returns to the pin,
    and when a newer kernel is installed that may have the fix: a one-shot test boot."""
    pinned = grub_pinned_kernel(ctx)
    installed = set(ctx.all("kernel_installed"))
    if not pinned or not installed:       # no /boot/vmlinuz-* list: can't tell
        return []
    running = ctx.get("kernel") or ""
    edit = "sudoedit /etc/default/grub"
    if pinned not in installed:
        return [Finding("grub-pin", "warn", "GRUB pin points to a removed kernel",
                        f"GRUB_DEFAULT names {pinned}, which is no longer installed; "
                        f"GRUB boots its first entry instead", edit,
                        "pin an installed kernel in GRUB_DEFAULT, then sudo update-grub")]
    if kernel_split(running)[1] == kernel_split(pinned)[1] \
            and kernel_split(running)[0] > kernel_split(pinned)[0]:
        return [Finding("grub-pin", "info", f"running {running}, GRUB pinned to {pinned}",
                        f"the next reboot goes back to {pinned}", edit,
                        f"if {running} works, pin it in GRUB_DEFAULT, then sudo update-grub")]
    newer = newer_kernels(ctx, pinned)
    if running == pinned and newer:
        entry = (ctx.get("grub_default") or "").replace(pinned, newer[-1])
        return [Finding("grub-pin", "info", f"GRUB pinned to {pinned}",
                        f"{newer[-1]} is installed and may fix the regression; "
                        f"the pinned kernel gets no more fixes",
                        f"sudo grub-reboot {shlex.quote(entry)} && sudo systemctl reboot",
                        f"to test it: reboots now into {newer[-1]} once; "
                        f"reboot again to return to {pinned}")]
    return []
