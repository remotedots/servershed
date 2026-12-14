"""PHP branches: end of life (web PHP from the inventory, php-fpm, CLI)."""
from __future__ import annotations

from .. import Context, Finding, rule
from ..common import SOON, ago
from ... import eol
from ...inventory import Kind


def _third_party(pkg_version: str) -> bool:
    """A PHP package from sury / ondrej instead of the distribution itself."""
    return "sury" in pkg_version or "+0~" in pkg_version


def _php_in_use(ctx: Context) -> list[tuple[str, str, str]]:
    """(branch, rule, where) for each PHP that serves or runs our code:
    the web PHP from the inventory (shared hosting / external: set in a panel), and on a
    VPS the php-fpm sockets and the CLI default. Distro packages are left out: the
    distribution backports fixes while its release lives, and the OS rule covers that."""
    out: list[tuple[str, str, str]] = []
    if ctx.asset.php:
        out.append((ctx.asset.php, "php-eol", "web PHP (inventory)"))
    if ctx.probe is None or ctx.asset.kind is not Kind.vps:
        return out
    pkgs = {}
    for line in ctx.all("php_pkg"):
        name, _, ver = line.partition(" ")
        b = eol.php_branch(name.removeprefix("php"))
        if b:
            pkgs.setdefault(b, []).append(ver)
    distro = {b for b, vers in pkgs.items() if not any(_third_party(v) for v in vers)}
    seen = {b for b, _, _ in out}
    socks = [eol.php_branch(s.removeprefix("php")) for s in ctx.all("php_fpm_sock")]
    for b in socks:
        if b and b not in seen and b not in distro:
            out.append((b, "php-eol-fpm", "php-fpm"))
            seen.add(b)
    cli = eol.php_branch(ctx.get("php_cli"))
    if cli and cli not in seen and cli not in distro:
        out.append((cli, "php-eol-cli", "php cli"))
    return out


@rule("php-eol", without_probe=True)
def php_end_of_life(ctx: Context) -> list[Finding]:
    """PHP branch past (critical) or within SOON days of (warn) the end of security
    support. Runs without a probe too: the web PHP of shared / external assets comes
    from the inventory."""
    today = ctx.today
    # suggest the oldest branch with two more years of fixes (fewer code changes than the newest)
    php_table = eol.php()
    supported = [rel for rel in php_table.values() if (rel.end - today).days >= 730]
    target = min(supported, key=lambda rel: rel.end).version if supported else None
    out = []
    for branch, rule, where in _php_in_use(ctx):
        rel = php_table.get(branch)
        if rel is None:
            continue
        if today < rel.end and (rel.end - today).days > SOON:
            continue
        sev = "fail" if today >= rel.end else "warn"
        title = (f"PHP {branch} is end of life" if sev == "fail"
                 else f"PHP {branch} support ends soon")
        verb = "ended" if sev == "fail" else "ends"
        reason = f"{where}: security support {verb} {rel.end} ({ago(rel.end, today)})"
        to = f"PHP {target} or newer" if target else "a supported PHP"
        if rule == "php-eol":
            who = ctx.asset.provider or "the provider"
            action = (f"ask {who} to switch to {to}" if ctx.asset.kind is Kind.external
                      else f"switch to {to} in the {who} panel")
        elif rule == "php-eol-fpm":
            action = f"install {to} (php-fpm) and point the site's pool / nginx at it"
        else:
            action = f"install {to}; drush / composer / cron use the CLI"
        out.append(Finding(rule, sev, title, reason, None, action))
    return out
