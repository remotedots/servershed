# probe: cms (WordPress / Drupal versions, docroots).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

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
