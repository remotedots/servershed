"""OS release: end of life (later: disk, memory)."""
from __future__ import annotations

from .. import Context, Finding, rule
from ..common import SOON, ago
from ... import eol
from ...inventory import Kind


@rule("os-eol", kinds={Kind.vps}, needs={"os_id"})
def os_end_of_life(ctx: Context) -> list[Finding]:
    """OS release past (fail) or within SOON days of (warn) the end of free security
    support; Debian past regular security support but still on LTS is info.
    Shared hosting: the provider's OS, not ours to upgrade."""
    os_id = ctx.get("os_id")
    rel = eol.lookup(os_id, ctx.get("os_version"))
    if rel is None:
        return []
    today = ctx.today
    name = f"{rel.distro} {rel.version} ({rel.codename})"
    if os_id == "raspbian":
        name = f"Raspbian {rel.version} ({rel.codename})"

    if rel.distro == "Ubuntu":
        target = eol.latest(eol.ubuntu())
        action = f"upgrade to Ubuntu {target.version} LTS ({target.codename})"
        cmd = "sudo do-release-upgrade"
        after = "; after that only Ubuntu Pro (ESM)"
        what = "standard support"
    else:
        table = eol.debian()
        target = eol.latest(table)
        steps = [d for v, d in table.items() if eol._vkey(v) > eol._vkey(rel.version)]
        if os_id == "raspbian":
            action = (f"reinstall with current Raspberry Pi OS (Debian {target.version} "
                      f"based); in-place upgrades are not supported")
        else:
            action = "upgrade to Debian " + " → ".join(f"{d.version} ({d.codename})" for d in steps)
            action += ", one release at a time" if len(steps) > 1 else ""
        cmd = None              # a release upgrade is several steps, not one line
        after = ""
        what = "security support (incl. Debian LTS)"

    if today >= rel.end:
        return [Finding("os-eol", "fail", f"{name} is end of life",
                        f"{what} ended {rel.end} ({ago(rel.end, today)}){after}", cmd, action)]
    if (rel.end - today).days <= SOON:
        return [Finding("os-eol", "warn", f"{name} support ends soon",
                        f"{what} ends {rel.end} ({ago(rel.end, today)}){after}", cmd, action)]
    if rel.distro == "Debian" and today >= rel.security_end:
        return [Finding("os-eol", "info", f"{name} is on LTS",
                        f"regular security support ended {rel.security_end}; "
                        f"Debian LTS until {rel.end}", cmd, action)]
    return []
