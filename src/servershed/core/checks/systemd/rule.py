"""systemd: failed units and failed one-off runs."""
from __future__ import annotations

from .. import Context, Facts, Finding, rule
from ..common import names
from ...inventory import Kind


def _oneoffs(r: Facts) -> dict[str, str]:
    """Failed units systemd marks Transient=yes (systemd-run one-offs) -> what they ran
    ("node setup-stripe.mjs"; empty when unknown). From probe_version 2 on; older
    probe output has none, so every failed unit counts as a real one."""
    out = {}
    for line in r.all("unit_transient"):
        unit, _, ran = line.partition(" ")
        out[unit] = ran
    return out


@rule("systemd", kinds={Kind.vps}, needs={"systemd_state"})
def systemd_failed(ctx: Context) -> list[Finding]:
    """systemd not "running". Failed services: `systemctl status` to see why. Failed one-off
    runs (systemd-run, Transient=yes) are no broken service, but they keep the state
    "degraded" until reset-failed, so the next real failure would go unnoticed: also a warning."""
    state = ctx.get("systemd_state")
    if state in (None, "", "running", "offline", "unknown"):
        return []
    if state in ("initializing", "starting"):
        return [Finding("systemd", "info", "system still booting",
                        f"systemd state is {state}", None, "check again in a minute")]
    failed = ctx.all("unit_failed")
    oneoff = _oneoffs(ctx)
    real = [u for u in failed if u not in oneoff]
    runs = [u for u in failed if u in oneoff]
    out = []
    if real:
        n = len(real)
        out.append(Finding(
            "systemd", "warn", f"{n} failed unit{'s' if n > 1 else ''}",
            f"systemd {state}: {names(real)}",
            "systemctl status --no-pager -n 5 " + " ".join(real),
            "see why it failed, then fix and restart it, or disable it if no longer needed"
            if n == 1 else
            "see why they failed, then fix and restart them, or disable what is no longer needed"))
    if runs:
        n = len(runs)
        what = names([f"{oneoff[u]} ({u})" if oneoff[u] else u for u in runs], 3)
        out.append(Finding(
            "systemd-oneoff", "warn", f"{n} failed one-off run{'s' if n > 1 else ''}",
            f"systemd-run commands that failed keep systemd {state}: {what}",
            "sudo systemctl reset-failed " + " ".join(runs),
            "clear them so a real failure shows again; start one-offs with "
            "`systemd-run --collect` next time"))
    if not failed:
        out.append(Finding("systemd", "warn", f"systemd {state}",
                           "no failed units listed", "systemctl --failed --no-pager",
                           "list what systemd considers broken"))
    return out
