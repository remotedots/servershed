"""sshd: password login (checks/ssh)."""
from support import VPS, by_id, facts_of

ssh_password_login = by_id("ssh-password")


def test_ssh_defaults_accept_passwords():
    [f] = ssh_password_login(VPS, facts_of(sshd_checked="1", sshd_kbd="no", fail2ban="inactive"))
    assert (f.rule, f.severity, f.title) == ("ssh-password", "warn", "SSH accepts passwords")
    assert f.reason == "PasswordAuthentication yes (default); no fail2ban"
    assert f.action.startswith("set PasswordAuthentication no (check that key login works first)")


def test_ssh_root_with_password_and_match_note():
    [f] = ssh_password_login(VPS, facts_of(sshd_checked="1", sshd_password="yes", sshd_kbd="no",
                                     sshd_root="yes", sshd_match="1", fail2ban="active"))
    assert f.title == "SSH accepts passwords, root included"
    assert f.reason == ("PasswordAuthentication yes; PermitRootLogin yes; "
                        "Match blocks not evaluated")
    assert ", PermitRootLogin prohibit-password" in f.action


def test_ssh_keys_only_is_quiet_even_without_fail2ban():
    r = facts_of(sshd_checked="1", sshd_password="no", sshd_kbd="no", sshd_root="yes",
           fail2ban="inactive")
    assert ssh_password_login(VPS, r) == []


def test_ssh_unreadable_dropin_before_the_value_is_info():
    r = facts_of("sshd_unreadable=/etc/ssh/sshd_config.d/50-cloud-init.conf",
           sshd_checked="1", sshd_password="no unsure", sshd_kbd="no unsure")
    [f] = ssh_password_login(VPS, r)
    assert (f.severity, f.title) == ("info", "can't tell whether SSH accepts passwords")
    assert f.cmd.startswith("sudo sshd -T")
    # a value set before the unreadable file is final (first value wins)
    r = facts_of("sshd_unreadable=/etc/ssh/sshd_config.d/50-cloud-init.conf",
           sshd_checked="1", sshd_password="no", sshd_kbd="no")
    assert ssh_password_login(VPS, r) == []


# ---------- what sshd offered at login (ssh -v), preferred over the config ----------
def test_offered_publickey_only_is_quiet_even_when_config_is_unsure():
    r = facts_of("sshd_unreadable=/etc/ssh/sshd_config.d/50-cloud-init.conf",
                 sshd_checked="1", sshd_password="no unsure", ssh_auth_offered="publickey")
    assert ssh_password_login(VPS, r) == []


def test_offered_password_warns_with_the_setting_to_change():
    [f] = ssh_password_login(VPS, facts_of(ssh_auth_offered="publickey,password",
                                           sshd_root="yes", fail2ban="inactive"))
    assert (f.severity, f.title) == ("warn", "SSH accepts passwords, root included")
    assert f.reason == "sshd offers publickey,password at login; PermitRootLogin yes; no fail2ban"
    assert f.action.startswith("set PasswordAuthentication no, PermitRootLogin prohibit-password")
    [f] = ssh_password_login(VPS, facts_of(ssh_auth_offered="publickey,keyboard-interactive"))
    assert f.action.startswith("set KbdInteractiveAuthentication no (check")
