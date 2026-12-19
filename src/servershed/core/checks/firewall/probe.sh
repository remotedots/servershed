# probe: firewall (host firewall, fail2ban, listening ports).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# Root-only views are out: only what any user can read.

# host firewall: ufw switch (ufw.conf is world-readable), which firewall services run
if has systemctl; then
  kv fw_checked 1
  [ -r /etc/ufw/ufw.conf ] && kv ufw_enabled "$(sed -n 's/^ENABLED=//p' /etc/ufw/ufw.conf | tr -d '"' | tail -n1)"
  # `ufw enable` loads the rules at once, but ufw.service only runs at the next boot
  kv ufw_boot "$(systemctl is-enabled ufw 2>/dev/null)"
  for u in ufw nftables firewalld; do
    [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] && kv fw_active "$u"
  done
  kv fail2ban "$(systemctl is-active fail2ban 2>/dev/null)"
fi
# listening TCP sockets (no root: no process names); loopback left out
if has ss; then
  ss -Htln 2>/dev/null | awk '{print $4}' |
    grep -Ev '^(127\.|\[::1\]|\[::ffff:127\.)' | sort -u | sed 's/^/listen=/'
fi
