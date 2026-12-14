"""sshd: password login."""
from __future__ import annotations

from .. import Context, Finding, rule
from ..common import names
from ...inventory import Kind


# what sshd offers at login -> the setting that switches it off
PASSWORD_METHODS = {"password": "PasswordAuthentication",
                    "keyboard-interactive": "KbdInteractiveAuthentication"}
FIX = " (check that key login works first), then sudo sshd -t && sudo systemctl reload ssh"


@rule("ssh-password", kinds={Kind.vps})
def ssh_password_login(ctx: Context) -> list[Finding]:
    """sshd accepts passwords. First choice: what sshd itself offered when the probe
    logged in (ssh_auth_offered, from `ssh -v`): its effective config, Match blocks and
    root-only files included, for our user from our address. Without it (older data):
    read from sshd_config, approximately."""
    offered = ctx.get("ssh_auth_offered")
    if offered is not None:
        return _offered_at_login(ctx, offered)
    if ctx.get("sshd_checked") is None:
        return []
    return _from_config(ctx)


def _offered_at_login(ctx: Context, offered: str) -> list[Finding]:
    on = [m for m in offered.split(",") if m in PASSWORD_METHODS]
    if not on:
        return []
    root = (ctx.get("sshd_root") or "").partition(" ")[0] == "yes"
    why = [f"sshd offers {offered} at login"]
    if root:
        why.append("PermitRootLogin yes")
    if ctx.get("fail2ban") not in (None, "active"):
        why.append("no fail2ban")
    return [Finding(
        "ssh-password", "warn", "SSH accepts passwords" + (", root included" if root else ""),
        "; ".join(why), "sudoedit /etc/ssh/sshd_config",
        f"set {' and '.join(f'{PASSWORD_METHODS[m]} no' for m in on)}"
        + (", PermitRootLogin prohibit-password" if root else "") + FIX)]


def _from_config(ctx: Context) -> list[Finding]:
    """sshd_config read without root: Match blocks are skipped, and a drop-in only root
    can read (cloud-init's) leaves it open: info. fail2ban counts only here: with keys
    only it just quiets the logs."""
    unreadable = ctx.all("sshd_unreadable")

    def val(key: str) -> tuple[str, bool]:
        """(value, unsure): unset means sshd's default, unsure when a file it can't read
        came before it (that file may set it first)."""
        raw = ctx.get(key)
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
            f"{names(unreadable, 2)} is readable by root only", check,
            "see sshd's effective settings")]
    if not on:
        return []
    why = [f"{n} {'yes (default)' if v == '' else 'yes'}"
           for n, v in (("PasswordAuthentication", pw), ("KbdInteractiveAuthentication", kbd))
           if n in on]
    if root == "yes":
        why.append("PermitRootLogin yes")
    if ctx.get("fail2ban") not in (None, "active"):
        why.append("no fail2ban")
    if ctx.get("sshd_match"):
        why.append("Match blocks not evaluated")
    return [Finding(
        "ssh-password", "warn",
        "SSH accepts passwords" + (", root included" if root == "yes" else ""),
        "; ".join(why), "sudoedit /etc/ssh/sshd_config",
        f"set {' and '.join(f'{n} no' for n in on)}"
        + (", PermitRootLogin prohibit-password" if root == "yes" else "")
        + FIX)]
