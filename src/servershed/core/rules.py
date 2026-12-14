"""Rules: probe facts -> findings (severity, one-line reason, suggested command).

The tool never runs a suggested command; it only shows it (and later pastes it with `p`).
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from datetime import date
from typing import Callable, Literal

from . import eol, latest
from .collect import ProbeResult
from .inventory import Asset, Kind

Severity = Literal["info", "warn", "fail"]
RANK = {"info": 0, "warn": 1, "fail": 2}
SOON = 180          # days before an end date that a warning starts
DRUPAL_SOON = 60    # Drupal ends a minor branch every six months: a shorter warning


def _today() -> date:      # tests patch this
    return date.today()


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    title: str
    reason: str
    cmd: str | None = None
    action: str | None = None      # what to do, in words ("→ …" line)


# ---------- kernel helpers ----------
_KERNEL = re.compile(r"^(\d+(?:\.\d+)*(?:-\d+)?)(.*)$")


def kernel_split(release: str) -> tuple[tuple[int, ...], str]:
    """'6.1.0-56-cloud-amd64' -> ((6, 1, 0, 56), '-cloud-amd64'): version key and flavor."""
    m = _KERNEL.match(release)
    if not m:
        return (), release
    return tuple(int(x) for x in re.split(r"[.-]", m.group(1))), m.group(2)


def newer_kernels(r: ProbeResult, than: str | None = None) -> list[str]:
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


def grub_pinned_kernel(r: ProbeResult) -> str | None:
    """Kernel named in GRUB_DEFAULT ('...>Debian GNU/Linux, with Linux 6.1.0-54-amd64'), if any."""
    m = re.search(r"with Linux (\S+)", r.get("grub_default") or "")
    return m.group(1) if m else None


def _days(r: ProbeResult) -> int | None:
    try:
        return int(r.get("uptime_s") or "") // 86400
    except ValueError:
        return None


# ---------- rules ----------
def reboot_pending(asset: Asset, r: ProbeResult) -> list[Finding]:
    """The kernel GRUB will boot is newer than the running one, or the system asks for a
    reboot (/var/run/reboot-required). GRUB boots the newest installed kernel, or the one
    GRUB_DEFAULT pins. A pin is always deliberate (e.g. a regression in newer kernels),
    so a newer kernel beyond the pin is no pending reboot; grub_pin covers that."""
    if asset.kind is not Kind.vps:          # shared hosting: the provider reboots
        return []
    running = r.get("kernel") or "?"
    pinned = grub_pinned_kernel(r)
    if pinned:
        target = pinned if kernel_split(pinned)[0] > kernel_split(running)[0] else None
    else:
        newer = newer_kernels(r)
        target = newer[-1] if newer else None
    flagged = bool(r.get("reboot_required"))
    if not target and not flagged:
        return []

    why = []
    if target:
        why.append(f"running {running}, " +
                   (f"GRUB pinned to {target}" if pinned else f"{target} installed"))
    if flagged:
        why.append("reboot-required flag set")
    days = _days(r)
    if days is not None:
        why.append(f"up {days} day{'' if days == 1 else 's'}")
    action = f"reboot into {target}" if target else "reboot"
    return [Finding("reboot-pending", "warn", "reboot pending", "; ".join(why),
                    "sudo systemctl reboot", action)]


def grub_pin(asset: Asset, r: ProbeResult) -> list[Finding]:
    """GRUB_DEFAULT pins a kernel, deliberately (a regression in newer ones). Says when
    the pin no longer works (kernel removed: GRUB boots its first entry, likely the
    regressed newest), when a newer kernel ran but the next reboot returns to the pin,
    and when a newer kernel is installed that may have the fix: a one-shot test boot."""
    if asset.kind is not Kind.vps:
        return []
    pinned = grub_pinned_kernel(r)
    installed = set(r.all("kernel_installed"))
    if not pinned or not installed:       # no /boot/vmlinuz-* list: can't tell
        return []
    running = r.get("kernel") or ""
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
    newer = newer_kernels(r, pinned)
    if running == pinned and newer:
        entry = (r.get("grub_default") or "").replace(pinned, newer[-1])
        return [Finding("grub-pin", "info", f"GRUB pinned to {pinned}",
                        f"{newer[-1]} is installed and may fix the regression; "
                        f"the pinned kernel gets no more fixes",
                        f"sudo grub-reboot {shlex.quote(entry)} && sudo systemctl reboot",
                        f"to test it: reboots now into {newer[-1]} once; "
                        f"reboot again to return to {pinned}")]
    return []


def _ago(d: date, today: date) -> str:
    n = (today - d).days
    if abs(n) < 60:
        return f"{abs(n)} days {'ago' if n >= 0 else 'from now'}"
    months = round(abs(n) / 30.4)
    return f"{months} months {'ago' if n >= 0 else 'from now'}"


def os_end_of_life(asset: Asset, r: ProbeResult) -> list[Finding]:
    """OS release past (fail) or within SOON days of (warn) the end of free security
    support; Debian past regular security support but still on LTS is info.
    Shared hosting: the provider's OS, not ours to upgrade."""
    if asset.kind is not Kind.vps:
        return []
    os_id = r.get("os_id")
    rel = eol.lookup(os_id, r.get("os_version"))
    if rel is None:
        return []
    today = _today()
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
                        f"{what} ended {rel.end} ({_ago(rel.end, today)}){after}", cmd, action)]
    if (rel.end - today).days <= SOON:
        return [Finding("os-eol", "warn", f"{name} support ends soon",
                        f"{what} ends {rel.end} ({_ago(rel.end, today)}){after}", cmd, action)]
    if rel.distro == "Debian" and today >= rel.security_end:
        return [Finding("os-eol", "info", f"{name} is on LTS",
                        f"regular security support ended {rel.security_end}; "
                        f"Debian LTS until {rel.end}", cmd, action)]
    return []


def _names(units: list[str], limit: int = 4) -> str:
    shown = ", ".join(units[:limit])
    return shown + (f" +{len(units) - limit} more" if len(units) > limit else "")


def _oneoffs(r: ProbeResult) -> dict[str, str]:
    """Failed units systemd marks Transient=yes (systemd-run one-offs) -> what they ran
    ("node setup-stripe.mjs"; empty when unknown). From probe_version 2 on; older
    probe output has none, so every failed unit counts as a real one."""
    out = {}
    for line in r.all("unit_transient"):
        unit, _, ran = line.partition(" ")
        out[unit] = ran
    return out


def systemd_failed(asset: Asset, r: ProbeResult) -> list[Finding]:
    """systemd not "running". Failed services: `systemctl status` to see why. Failed one-off
    runs (systemd-run, Transient=yes) are no broken service, but they keep the state
    "degraded" until reset-failed, so the next real failure would go unnoticed: also a warning."""
    if asset.kind is not Kind.vps:
        return []
    state = r.get("systemd_state")
    if state in (None, "", "running", "offline", "unknown"):
        return []
    if state in ("initializing", "starting"):
        return [Finding("systemd", "info", "system still booting",
                        f"systemd state is {state}", None, "check again in a minute")]
    failed = r.all("unit_failed")
    oneoff = _oneoffs(r)
    real = [u for u in failed if u not in oneoff]
    runs = [u for u in failed if u in oneoff]
    out = []
    if real:
        n = len(real)
        out.append(Finding(
            "systemd", "warn", f"{n} failed unit{'s' if n > 1 else ''}",
            f"systemd {state}: {_names(real)}",
            "systemctl status --no-pager -n 5 " + " ".join(real),
            "see why it failed, then fix and restart it, or disable it if no longer needed"
            if n == 1 else
            "see why they failed, then fix and restart them, or disable what is no longer needed"))
    if runs:
        n = len(runs)
        what = _names([f"{oneoff[u]} ({u})" if oneoff[u] else u for u in runs], 3)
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


def apt_updates(asset: Asset, r: ProbeResult) -> list[Finding]:
    """Pending apt updates (simulated `apt-get -s upgrade`, no root). Security updates
    are a warning; other updates only info (no status change). The counts are as of the
    host's last `apt update`, so they can be low; the command refreshes first.
    Shared hosting: the provider's packages, not ours."""
    if asset.kind is not Kind.vps:
        return []
    try:
        up = int(r.get("apt_upgradable") or 0)
        sec = int(r.get("apt_security") or 0)
    except ValueError:
        return []
    if not up and not sec:
        return []
    cmd = "sudo apt update && sudo apt upgrade"
    if sec:
        return [Finding("apt-security", "warn",
                        f"{sec} security update{'s' if sec > 1 else ''} pending",
                        f"{sec} of {up} upgradable packages come from the security archive",
                        cmd, "install the updates (check for a pending reboot afterwards)")]
    return [Finding("apt", "info", f"{up} update{'s' if up > 1 else ''} available",
                    "no security updates among them", cmd, "install when convenient")]


BAD_CONTAINER_STATES = ("unhealthy", "restarting", "exited", "dead")


def container_trouble(line: str) -> str | None:
    """A docker ps line "<name> <image> <status...>" -> the state that needs attention
    ("unhealthy", "restarting", "exited", "dead"), or None."""
    status = (line.split(" ", 2) + ["", ""])[2].lower()
    return next((w for w in BAD_CONTAINER_STATES if w in status), None)


def containers(asset: Asset, r: ProbeResult) -> list[Finding]:
    """One warning per container that is unhealthy, restarting, stopped or dead. The
    command shows why: the health check log for an unhealthy one, the logs otherwise.
    docker runs without sudo here (the probe only sees containers when our user may)."""
    out = []
    for line in r.all("container"):
        state = container_trouble(line)
        if not state:
            continue
        name, _, rest = line.partition(" ")
        status = rest.partition(" ")[2]
        q = shlex.quote(name)
        if state == "unhealthy":
            cmd = ("docker inspect --format "
                   "'{{range .State.Health.Log}}{{.End}} {{.ExitCode}} {{.Output}}{{end}}' " + q)
            action = "see which health check fails and why"
        else:
            cmd = f"docker logs --tail 50 {q}"
            action = {"restarting": "see why it keeps crashing",
                      "exited": "see why it stopped, then start it again or remove it",
                      "dead": "see why it died, then remove and recreate it"}[state]
        out.append(Finding("container", "warn", f"container {name} {state}", status, cmd, action))
    return out


def _third_party(pkg_version: str) -> bool:
    """A PHP package from sury / ondrej instead of the distribution itself."""
    return "sury" in pkg_version or "+0~" in pkg_version


def _php_in_use(asset: Asset, r: ProbeResult | None) -> list[tuple[str, str, str]]:
    """(branch, rule, where) for each PHP that serves or runs our code:
    the web PHP from the inventory (shared hosting / external: set in a panel), and on a
    VPS the php-fpm sockets and the CLI default. Distro packages are left out: the
    distribution backports fixes while its release lives, and the OS rule covers that."""
    out: list[tuple[str, str, str]] = []
    if asset.php:
        out.append((asset.php, "php-eol", "web PHP (inventory)"))
    if r is None or asset.kind is not Kind.vps:
        return out
    pkgs = {}
    for line in r.all("php_pkg"):
        name, _, ver = line.partition(" ")
        b = eol.php_branch(name.removeprefix("php"))
        if b:
            pkgs.setdefault(b, []).append(ver)
    distro = {b for b, vers in pkgs.items() if not any(_third_party(v) for v in vers)}
    seen = {b for b, _, _ in out}
    socks = [eol.php_branch(s.removeprefix("php")) for s in r.all("php_fpm_sock")]
    for b in socks:
        if b and b not in seen and b not in distro:
            out.append((b, "php-eol-fpm", "php-fpm"))
            seen.add(b)
    cli = eol.php_branch(r.get("php_cli"))
    if cli and cli not in seen and cli not in distro:
        out.append((cli, "php-eol-cli", "php cli"))
    return out


def php_end_of_life(asset: Asset, r: ProbeResult | None) -> list[Finding]:
    """PHP branch past (critical) or within SOON days of (warn) the end of security
    support. Runs without a probe too: the web PHP of shared / external assets comes
    from the inventory."""
    today = _today()
    # suggest the oldest branch with two more years of fixes (fewer code changes than the newest)
    php_table = eol.php()
    supported = [rel for rel in php_table.values() if (rel.end - today).days >= 730]
    target = min(supported, key=lambda rel: rel.end).version if supported else None
    out = []
    for branch, rule, where in _php_in_use(asset, r):
        rel = php_table.get(branch)
        if rel is None:
            continue
        if today < rel.end and (rel.end - today).days > SOON:
            continue
        sev = "fail" if today >= rel.end else "warn"
        title = (f"PHP {branch} is end of life" if sev == "fail"
                 else f"PHP {branch} support ends soon")
        verb = "ended" if sev == "fail" else "ends"
        reason = f"{where}: security support {verb} {rel.end} ({_ago(rel.end, today)})"
        to = f"PHP {target} or newer" if target else "a supported PHP"
        if rule == "php-eol":
            who = asset.provider or "the provider"
            action = (f"ask {who} to switch to {to}" if asset.kind is Kind.external
                      else f"switch to {to} in the {who} panel")
        elif rule == "php-eol-fpm":
            action = f"install {to} (php-fpm) and point the site's pool / nginx at it"
        else:
            action = f"install {to}; drush / composer / cron use the CLI"
        out.append(Finding(rule, sev, title, reason, None, action))
    return out


def _cms_sites(r: ProbeResult, key: str) -> list[tuple[str, str]]:
    """'wordpress' / 'drupal' facts "<path> <version>" -> (path, version)."""
    out = []
    for line in r.all(key):
        path, _, ver = line.rpartition(" ")
        if path and ver:
            out.append((path, ver))
    return out


def wordpress_versions(asset: Asset, r: ProbeResult) -> list[Finding]:
    """Each WordPress install against api.wordpress.org (cached a day, core/latest.py).
    Behind within its branch: the newer one is a security / maintenance release (▲).
    Branch without updates any more: no security fixes (■). Older branch that is fully
    patched: still gets fixes, a newer major exists (i)."""
    data = (latest.current() or {}).get("wordpress")
    if not data or not data.get("latest"):
        return []
    newest, branches = data["latest"], data["branches"]
    out = []
    for path, ver in _cms_sites(r, "wordpress"):
        b = latest.branch(ver)
        top = branches.get(b)
        cd = f"cd {shlex.quote(path)} && "
        if top is None:
            if latest.vkey(ver) >= latest.vkey(newest):
                continue                # newer than the service knows (pre-release)
            out.append(Finding(
                "wordpress", "fail", f"WordPress {ver} gets no security fixes",
                f"{path}: the {b} branch is no longer maintained; {newest} is current",
                cd + "wp core update && wp core update-db",
                f"update to {newest} (backup first; check theme and plugins)"))
        elif latest.vkey(ver) < latest.vkey(top):
            out.append(Finding(
                "wordpress", "warn", f"WordPress {ver} → {top}",
                f"{path}: {top} is the security and maintenance release of {b}",
                cd + "wp core update --minor && wp core update-db",
                "update in wp-admin or with WP-CLI"))
        elif b != latest.branch(newest):
            out.append(Finding(
                "wordpress", "info", f"WordPress {newest} available",
                f"{path}: {ver} is patched, {b} still gets security fixes",
                cd + "wp core update && wp core update-db",
                "update when convenient (backup first; check theme and plugins)"))
    return out


def drupal_versions(asset: Asset, r: ProbeResult) -> list[Finding]:
    """Each Drupal install against updates.drupal.org (cached a day, core/latest.py).
    Drupal marks releases with known vulnerabilities "Insecure" (■); a branch outside
    the supported ones, or past its end date (endoflife.date), gets no fixes (■); a
    branch ending within DRUPAL_SOON days is (▲); a newer bug-fix release is (i).
    The command assumes the usual composer layout (docroot <project>/web)."""
    cached = latest.current() or {}
    data = cached.get("drupal")
    if not data or not data.get("supported"):
        return []
    supported, tops = data["supported"], data["branch_latest"]
    ends = cached.get("drupal_eol") or {}
    today = _today()
    insecure = set(data.get("insecure", []))
    out = []
    for path, ver in _cms_sites(r, "drupal"):
        if not re.fullmatch(r"\d+\.\d+\.\d+", ver):
            continue
        b = latest.branch(ver)
        top = tops.get(b, ver)
        cmd = None
        if path.rstrip("/").endswith("/web"):
            project = path.rstrip("/")[:-len("/web")]
            cmd = (f"cd {shlex.quote(project)} && composer update 'drupal/core-*' "
                   f"--with-all-dependencies && vendor/bin/drush updatedb")
        if b not in supported:
            same = [s for s in supported if s.split(".")[0] == b.split(".")[0]]
            target = tops.get(max(same or supported, key=latest.vkey) if same
                              else min(supported, key=latest.vkey), "a supported release")
            out.append(Finding(
                "drupal", "fail", f"Drupal {ver}: branch {b} is no longer supported",
                f"{path}: no security fixes; supported branches are {', '.join(supported)}",
                cmd if same else None,
                f"update to {target}" + ("" if same else " (a major upgrade)")))
        elif ver in insecure:
            out.append(Finding(
                "drupal", "fail", f"Drupal {ver} is marked insecure",
                f"{path}: known security issues, fixed in {top}", cmd,
                f"update to {top} (composer), then run the database updates"))
        elif b in ends and (date.fromisoformat(ends[b]) - today).days <= DRUPAL_SOON:
            end = date.fromisoformat(ends[b])
            major = int(b.split(".")[0])
            later = sorted((s for s in supported if latest.vkey(s) > latest.vkey(b)
                            and not (s in ends and date.fromisoformat(ends[s]) <= end)),
                           key=latest.vkey)
            same = [s for s in later if int(s.split(".")[0]) == major]
            if same:
                action, step_cmd = f"update to {tops.get(same[0], same[0])}", cmd
            elif later:
                action = f"upgrade to Drupal {later[0].split('.')[0]} (a major upgrade)"
                step_cmd = None
            else:
                action, step_cmd = "upgrade to a supported Drupal release", None
            past = today >= end
            out.append(Finding(
                "drupal", "fail" if past else "warn",
                f"Drupal {b} support {'ended' if past else 'ends'} {end}",
                f"{path}: security support {'ended' if past else 'ends'} {end} "
                f"({_ago(end, today)})", step_cmd, action))
        elif latest.vkey(ver) < latest.vkey(top):
            out.append(Finding(
                "drupal", "info", f"Drupal {top} available",
                f"{path}: bug-fix release of {b}", cmd, "update when convenient"))
    return out


# ---------- hardening baseline (VPS only; probe v4 facts, silent on older output) ----------
UU_SETUP = ("sudo apt install unattended-upgrades apt-listchanges"
            " && sudo dpkg-reconfigure --priority=low unattended-upgrades")
UU_COVERS = ("debian", "ubuntu")    # the default origins: Debian's / Ubuntu's own archives


def _hold_pin(r: ProbeResult) -> str | None:
    """`apt-mark hold` for the GRUB-pinned kernel when it is installed but not held."""
    pinned = grub_pinned_kernel(r)
    if not pinned or pinned not in r.all("kernel_installed"):
        return None
    pkg = f"linux-image-{pinned}"
    return None if pkg in r.all("apt_hold") else f"sudo apt-mark hold {pkg}"


def unattended_upgrades(asset: Asset, r: ProbeResult) -> list[Finding]:
    """Automatic security updates: covers the weeks nobody looks (apt_updates only helps
    when someone does). A policy, not a defect: `updates: manual` in the inventory makes
    it info. On a host with a GRUB pin the pinned kernel is held first: unattended-upgrades
    removes unused kernels by default, and the pin is only noticed once it's gone."""
    if asset.kind is not Kind.vps or r.get("uu_installed") is None:
        return []
    installed = r.get("uu_installed") == "1"
    periodic = r.get("uu_periodic") or "0"          # unset: apt runs nothing
    timer = r.get("uu_timer")
    hold = _hold_pin(r)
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
        manual = asset.updates == "manual"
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
    if hold and (r.get("uu_remove_kernels") or "true").lower() not in ("false", "0"):
        pinned = grub_pinned_kernel(r)
        out.append(Finding(
            "unattended-pin", "warn", f"pinned kernel {pinned} can be removed",
            "unattended-upgrades removes unused kernels; GRUB then boots its first entry",
            hold, "hold the pinned kernel"))
    os_id = r.get("os_id")
    if os_id and os_id not in UU_COVERS:
        out.append(Finding(
            "unattended", "info", "automatic updates may not cover this OS",
            f"unattended-upgrades is on, but its default origins are Debian's and Ubuntu's "
            f"archives, not {os_id}'s", "apt-config dump | grep -i origins",
            "check its Origins-Pattern against apt-cache policy"))
    return out


def ssh_password_login(asset: Asset, r: ProbeResult) -> list[Finding]:
    """sshd accepts passwords (PasswordAuthentication, or keyboard-interactive via PAM;
    both default to yes). Read from sshd_config without root, so approximate: Match blocks
    are skipped, and a drop-in only root can read (cloud-init's) leaves it open: info.
    fail2ban counts only here: with keys only it just quiets the logs."""
    if asset.kind is not Kind.vps or r.get("sshd_checked") is None:
        return []
    unreadable = r.all("sshd_unreadable")

    def val(key: str) -> tuple[str, bool]:
        """(value, unsure): unset means sshd's default, unsure when a file it can't read
        came before it (that file may set it first)."""
        raw = r.get(key)
        if raw is None:
            return "", bool(unreadable)
        v, _, flag = raw.partition(" ")
        return v, flag == "unsure"

    pw, pw_unsure = val("sshd_password")
    kbd, kbd_unsure = val("sshd_kbd")
    root, root_unsure = val("sshd_root")
    on = [name for name, v in (("PasswordAuthentication", pw),
                               ("KbdInteractiveAuthentication", kbd)) if v in ("", "yes")]
    check = ("sudo sshd -T | grep -Ei "
             "'^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '")
    if pw_unsure or kbd_unsure or (on and root_unsure):
        return [Finding(
            "ssh-password", "info", "can't tell whether SSH accepts passwords",
            f"{_names(unreadable, 2)} is readable by root only", check,
            "see sshd's effective settings")]
    if not on:
        return []
    why = [f"{n} {'yes (default)' if v == '' else 'yes'}"
           for n, v in (("PasswordAuthentication", pw), ("KbdInteractiveAuthentication", kbd))
           if n in on]
    if root == "yes":
        why.append("PermitRootLogin yes")
    if r.get("fail2ban") not in (None, "active"):
        why.append("no fail2ban")
    if r.get("sshd_match"):
        why.append("Match blocks not evaluated")
    return [Finding(
        "ssh-password", "warn",
        "SSH accepts passwords" + (", root included" if root == "yes" else ""),
        "; ".join(why), "sudoedit /etc/ssh/sshd_config",
        f"set {' and '.join(f'{n} no' for n in on)}"
        + (", PermitRootLogin prohibit-password" if root == "yes" else "")
        + " (check that key login works first), then sudo sshd -t && sudo systemctl reload ssh")]


STANDARD_PORTS = {"22", "80", "443"}


def _public_ports(r: ProbeResult) -> list[str]:
    """Listening TCP ports on a non-loopback address, beyond ssh / http / https."""
    ports = {a.rpartition(":")[2] for a in r.all("listen")}
    return sorted((p for p in ports if p.isdigit() and p not in STANDARD_PORTS), key=int)


def host_firewall(asset: Asset, r: ProbeResult) -> list[Finding]:
    """No host firewall: info only, the provider may filter in front of the machine (the
    outside port check, step 2B, is the real test). With ufw on, ports Docker publishes
    bypass it: info when containers run and other ports listen publicly."""
    if asset.kind is not Kind.vps or r.get("fw_checked") is None:
        return []
    active = r.all("fw_active")
    ufw = "ufw" in active and (r.get("ufw_enabled") or "").lower() == "yes"
    other = [u for u in active if u != "ufw"]
    ports = _public_ports(r)
    listening = f"listening publicly on {', '.join(ports)}" if ports else ""
    if not ufw and not other:
        return [Finding(
            "firewall", "info", "no host firewall",
            "ufw, nftables and firewalld are off" + (f"; {listening}" if listening else ""),
            None, "check the provider's firewall, or set up ufw (allow ssh before enabling it)")]
    if ufw and r.all("container") and ports:
        return [Finding(
            "firewall", "info", "Docker ports bypass ufw",
            f"ufw is on, but ports Docker publishes skip its rules; {listening} "
            f"(which of them are Docker's isn't visible without root)",
            "docker ps --format '{{.Names}} {{.Ports}}'",
            "publish container ports on 127.0.0.1 unless they must be public")]
    return []


# Rules that need no probe: they also run for external assets and before a probe returns.
INVENTORY_RULES = [php_end_of_life]

RULES: list[Callable[[Asset, ProbeResult], list[Finding]]] = [
    os_end_of_life,
    reboot_pending,
    grub_pin,
    systemd_failed,
    apt_updates,
    unattended_upgrades,
    ssh_password_login,
    host_firewall,
    containers,
    php_end_of_life,
    wordpress_versions,
    drupal_versions,
]


def evaluate(asset: Asset, r: ProbeResult | None) -> list[Finding]:
    """All findings for one asset, worst first. Without a (successful) probe only the
    rules that work from the inventory alone."""
    if r is None or not r.ok:
        out = [f for rule in INVENTORY_RULES for f in rule(asset, None)]
    else:
        out = [f for rule in RULES for f in rule(asset, r)]
    return sorted(out, key=lambda f: -RANK[f.severity])
