"""sshd: password login."""
from __future__ import annotations

from .. import Context, Finding, rule
from ..common import names
from ...inventory import Kind


@rule("ssh-password", kinds={Kind.vps}, needs={"sshd_checked"})
def ssh_password_login(ctx: Context) -> list[Finding]:
    """sshd accepts passwords (PasswordAuthentication, or keyboard-interactive via PAM;
    both default to yes). Read from sshd_config without root, so approximate: Match blocks
    are skipped, and a drop-in only root can read (cloud-init's) leaves it open: info.
    fail2ban counts only here: with keys only it just quiets the logs."""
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
        + " (check that key login works first), then sudo sshd -t && sudo systemctl reload ssh")]
