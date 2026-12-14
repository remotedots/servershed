# probe: docroot (the inventory's docroots: present or missing, .htaccess PHP handler).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

for d in "$@"; do
  if [ -d "$d" ]; then kv docroot "$d"; else kv docroot_missing "$d"; fi
  [ -r "$d/.htaccess" ] && grep -qi '^[[:space:]]*AddHandler.*php' "$d/.htaccess" &&
    kv htaccess_php_handler "$d $(grep -i '^[[:space:]]*AddHandler.*php' "$d/.htaccess" | head -n1 | awk '{print $2}')"
done
