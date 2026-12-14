# servershed probe: read-only, no sudo, POSIX sh. Run as: ssh -T host sh -s -- [docroot...] < probe.sh
# Extra arguments are web roots to scan (from the inventory's docroot field).
# Output: one "key=value" per line. Repeated keys form lists. Never prints secrets.
# Everything is best-effort: a missing tool just means a missing key.

kv() { printf '%s=%s\n' "$1" "$(printf '%s' "$2" | tr '\n\r' '  ')"; }
has() { command -v "$1" >/dev/null 2>&1; }

kv probe_version 4
kv hostname "$(hostname 2>/dev/null || uname -n)"
kv kernel "$(uname -r)"
kv arch "$(uname -m)"

if [ -r /etc/os-release ]; then
  . /etc/os-release
  kv os_id "$ID"
  kv os_version "$VERSION_ID"
  kv os_name "$PRETTY_NAME"
fi

[ -r /proc/uptime ] && kv uptime_s "$(cut -d. -f1 /proc/uptime)"
[ -r /proc/loadavg ] && kv load1 "$(cut -d' ' -f1 /proc/loadavg)"

if [ -r /proc/meminfo ]; then
  kv mem_total_kb "$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
  kv mem_avail_kb "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)"
  kv swap_total_kb "$(awk '/^SwapTotal:/{print $2}' /proc/meminfo)"
  kv swap_free_kb "$(awk '/^SwapFree:/{print $2}' /proc/meminfo)"
fi

# disk usage of / and the home dir (shared hosting: home is what counts)
for m in / "$HOME"; do
  df -Pk "$m" 2>/dev/null | awk -v m="$m" 'NR==2{printf "disk=%s %s %s %s\n", m, $2, $3, $5}'
done

# kernels installed vs running
for k in /boot/vmlinuz-*; do [ -e "$k" ] && kv kernel_installed "${k#/boot/vmlinuz-}"; done
[ -e /var/run/reboot-required ] && kv reboot_required 1

if [ -r /etc/default/grub ]; then
  kv grub_default "$(sed -n 's/^GRUB_DEFAULT=//p' /etc/default/grub | tr -d '"' | tail -n1)"
fi

# pending package updates (simulation, works without root)
if has apt-get; then
  up=$(LC_ALL=C timeout 30 apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst ')
  kv apt_upgradable "$up"
  sec=$(LC_ALL=C timeout 30 apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst ' | grep -ci security)
  kv apt_security "$sec"
fi

if has systemctl; then
  kv systemd_state "$(systemctl is-system-running 2>/dev/null)"
  # descriptions can span lines (transient systemd-run units): keep only real unit names
  failed=$(systemctl list-units --state=failed --no-legend --plain --full 2>/dev/null |
    awk '$1 ~ /^[A-Za-z0-9@_.:-]+\.(service|socket|timer|mount|automount|path|scope|slice|swap|target)$/ {print $1}')
  for u in $failed; do kv unit_failed "$u"; done
  # transient units (systemd-run one-offs): systemd says so itself (Transient=yes).
  # "unit_transient=<unit> <program> <script>": basenames only, never arguments (could hold secrets)
  if [ -n "$failed" ]; then
    # shellcheck disable=SC2086
    systemctl show -p Id -p Transient -p Description $failed 2>/dev/null | awk '
      function flush() {
        if (t == "yes" && id != "") print "unit_transient=" id (cmd != "" ? " " cmd : "")
        id = ""; t = ""; cmd = ""
      }
      /^$/ { flush(); next }
      /^Id=/ { id = substr($0, 4) }
      /^Transient=/ { t = substr($0, 11) }
      /^Description=/ {
        n = split(substr($0, 13), w, " "); k = 0
        for (i = 1; i <= n && k < 2; i++) {
          x = w[i]
          if (x ~ /^[[]/ || x ~ /[=@:"\047]/) { if (k == 0) break; continue }
          if (k > 0 && (x ~ /^-/ || x !~ /[\/.]/)) continue   # 2nd word: a file name only
          sub(/.*\//, "", x)
          if (x != "") { cmd = cmd (k ? " " : "") x; k++ }
        }
      }
      END { flush() }'
  fi
  kv default_target "$(systemctl get-default 2>/dev/null)"
fi

# ---- hardening baseline. Root-only views (sshd -T, ufw status, nft list ruleset,
# fail2ban jails) are out: only what any user can read.
# unattended-upgrades: package, apt's switch, the timer that runs it, kernel cleanup, holds
if has dpkg-query && has apt-config; then
  case "$(dpkg-query -W -f '${db:Status-Abbrev}' unattended-upgrades 2>/dev/null)" in
    ii*) kv uu_installed 1 ;;
    *) kv uu_installed 0 ;;
  esac
  apt-config dump 2>/dev/null | sed -n \
    -e 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";$/uu_periodic=\1/p' \
    -e 's/^Unattended-Upgrade::Remove-Unused-Kernel-Packages "\(.*\)";$/uu_remove_kernels=\1/p'
  has systemctl && kv uu_timer "$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null)"
  has apt-mark && apt-mark showhold 2>/dev/null | sed 's/^/apt_hold=/'
fi

# sshd: its config in sshd's own reading order (Include expanded where it stands; the
# first value of a keyword wins). Values after an unreadable file get " unsure": that
# file may set them first. Match blocks are conditional: the rest of that file is skipped.
if [ -r /etc/ssh/sshd_config ]; then
  kv sshd_checked 1
  awk '
    function rd(file,   line, n, w, i, j, k, pat, cmd, g, list, m) {
      if ((getline line < file) < 0) { print "sshd_unreadable=" file; unsure = 1; return }
      do {
        sub(/#.*/, "", line); sub(/^[ \t]+/, "", line)
        n = split(line, w, /[ \t=]+/)
        if (n < 2) continue
        k = tolower(w[1])
        if (k == "match") { print "sshd_match=1"; break }
        if (k == "include") {
          for (i = 2; i <= n; i++) {
            pat = w[i]; if (pat !~ /^\//) pat = "/etc/ssh/" pat
            cmd = "for f in " pat "; do [ -e \"$f\" ] && echo \"$f\"; done"
            m = 0; while ((cmd | getline g) > 0) list[++m] = g
            close(cmd)
            for (j = 1; j <= m; j++) rd(list[j])
          }
          continue
        }
        if (k == "challengeresponseauthentication") k = "kbdinteractiveauthentication"
        key = (k == "passwordauthentication") ? "sshd_password" : \
              (k == "kbdinteractiveauthentication") ? "sshd_kbd" : \
              (k == "permitrootlogin") ? "sshd_root" : ""
        if (key != "" && !(key in seen)) {
          seen[key] = 1
          print key "=" tolower(w[2]) (unsure ? " unsure" : "")
        }
      } while ((getline line < file) > 0)
      close(file)
    }
    BEGIN { rd("/etc/ssh/sshd_config") }' 2>/dev/null
fi

# host firewall: ufw switch (ufw.conf is world-readable), which firewall services run
if has systemctl; then
  kv fw_checked 1
  [ -r /etc/ufw/ufw.conf ] && kv ufw_enabled "$(sed -n 's/^ENABLED=//p' /etc/ufw/ufw.conf | tr -d '"' | tail -n1)"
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

# PHP: CLI default, every versioned binary, fpm sockets.
# Version comes from `-v` ("PHP 8.3.12 (cli) ..."): works for cli and cgi builds,
# unlike `-r`, which cgi builds (e.g. IONOS) answer with their usage text.
phpver() {
  "$1" -v 2>/dev/null | sed -n '1s/^PHP \([0-9][0-9.]*\)[^(]*(\([a-z-]*\)).*/\1 \2/p'
}
if has php; then v=$(phpver php) && [ -n "$v" ] && kv php_cli "$v"; fi
# user-level override some hosts use for drush/composer (e.g. ~/.local/bin/php -> php8.3-cli)
if [ -x "$HOME/.local/bin/php" ]; then v=$(phpver "$HOME/.local/bin/php") && [ -n "$v" ] && kv php_local "$v"; fi
for p in /usr/bin/php[0-9]*; do
  n=${p##*/}; rest=${n#php}; rest=${rest%-cli}
  case "$rest" in ""|*[!0-9.]*) continue ;; esac   # php8.4, php84, php8.3-cli; not php-config
  [ -x "$p" ] || continue
  v=$(phpver "$p") && [ -n "$v" ] && kv php_bin "$n $v"
done
for s in /run/php/*.sock; do [ -S "$s" ] && kv php_fpm_sock "${s##*/}"; done
# where PHP comes from: Debian/Ubuntu package version ("8.2.29-1~deb12u1") or a
# third-party repo ("...+deb.sury.org+1", "...+0~2025...")
if has dpkg-query; then
  dpkg-query -W -f '${db:Status-Abbrev} ${Package} ${Version}\n' 'php*-fpm' 'php*-cli' 2>/dev/null |
    awk '$1 == "ii" {print "php_pkg=" $2 " " $3}'
fi

# web servers and enabled sites
for w in nginx apache2 httpd caddy; do has "$w" && kv webserver "$w"; done
[ -d /etc/nginx/sites-enabled ] && for f in /etc/nginx/sites-enabled/*; do
  [ -e "$f" ] && kv nginx_site "${f##*/}"
done

# docker (only if our user may talk to it)
if has docker; then
  docker ps --format '{{.Names}} {{.Image}} {{.Status}}' 2>/dev/null | sed 's/^/container=/'
fi

# global IPv4 addresses (to compare with A records). Cloud VMs (GCP, AWS) only see
# their internal address here; the public one is NAT'ed outside the machine.
if has ip; then
  # skip container/VM bridges (docker0, br-*, veth*, virbr*, cni*): host-internal only
  ip -4 -o addr show scope global 2>/dev/null |
    awk '$2 !~ /^(docker|br-|veth|virbr|cni|flannel|cali)/ {print "ipv4=" $4}'
fi

# global IPv6 addresses (to compare with AAAA records)
if has ip; then
  ip -6 -o addr show scope global 2>/dev/null | awk '{
    flags=""; for(i=5;i<=NF;i++) if($i=="temporary"||$i=="dynamic"||$i=="mngtmpaddr") flags=flags" "$i;
    print "ipv6=" $4 flags }'
fi

# WordPress versions under common web roots (read-only grep of version.php)
for v in /srv/www/*/wp-includes/version.php /srv/www/*/*/wp-includes/version.php \
         /var/www/*/wp-includes/version.php; do
  [ -r "$v" ] || continue
  wp=$(sed -n "s/^\$wp_version = '\(.*\)';/\1/p" "$v")
  kv wordpress "${v%/wp-includes/version.php} $wp"
done
for d in "$@"; do
  v="$d/wp-includes/version.php"
  dv="$d/core/lib/Drupal.php"
  if [ -r "$v" ]; then
    kv wordpress "$d $(sed -n "s/^\$wp_version = '\(.*\)';/\1/p" "$v")"
  elif [ -r "$dv" ]; then
    kv drupal "$d $(sed -n "s/^ *const VERSION = '\(.*\)';/\1/p" "$dv")"
  elif [ -d "$d" ]; then
    kv docroot "$d"
  else
    kv docroot_missing "$d"
  fi
  [ -r "$d/.htaccess" ] && grep -qi '^[[:space:]]*AddHandler.*php' "$d/.htaccess" &&
    kv htaccess_php_handler "$d $(grep -i '^[[:space:]]*AddHandler.*php' "$d/.htaccess" | head -n1 | awk '{print $2}')"
done

kv probe_done 1
