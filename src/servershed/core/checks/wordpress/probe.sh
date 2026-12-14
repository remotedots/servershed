# probe: wordpress (version per install: common web roots and the inventory's docroots).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# read-only grep of version.php
for v in /srv/www/*/wp-includes/version.php /srv/www/*/*/wp-includes/version.php \
         /var/www/*/wp-includes/version.php; do
  [ -r "$v" ] || continue
  wp=$(sed -n "s/^\$wp_version = '\(.*\)';/\1/p" "$v")
  kv wordpress "${v%/wp-includes/version.php} $wp"
done
for d in "$@"; do
  v="$d/wp-includes/version.php"
  [ -r "$v" ] && kv wordpress "$d $(sed -n "s/^\$wp_version = '\(.*\)';/\1/p" "$v")"
done
