# probe: php (PHP binaries, fpm sockets, packages).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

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
