# probe: drupal (core version per docroot from the inventory).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

for d in "$@"; do
  dv="$d/core/lib/Drupal.php"
  [ -r "$dv" ] && kv drupal "$d $(sed -n "s/^ *const VERSION = '\(.*\)';/\1/p" "$dv")"
done
