# probe: webserver (web servers, nginx sites).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

for w in nginx apache2 httpd caddy; do has "$w" && kv webserver "$w"; done

# every server_name in the nginx config (the usual places, as `nginx -T` needs root).
# nginx_checked only when all of it was readable: a partial list would look like lost sites
ng=/etc/nginx
if [ -f "$ng/nginx.conf" ]; then
  all=1
  for d in "$ng/sites-enabled" "$ng/conf.d"; do
    [ -d "$d" ] || continue
    { [ -r "$d" ] && [ -x "$d" ]; } || { all=; kv nginx_unreadable "$d"; }
  done
  set -- "$ng/nginx.conf" "$ng"/sites-enabled/* "$ng"/conf.d/*.conf
  for f in "$@"; do
    # a link whose target can't be seen counts as unreadable, an unmatched * doesn't
    { [ -e "$f" ] || [ -L "$f" ]; } && [ ! -r "$f" ] && { all=; kv nginx_unreadable "$f"; }
  done
  for f in "$@"; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    # one statement per line, so a server_name over several lines or after a { is found
    sed 's/#.*//' "$f" | tr '\n\r\t' '   ' | tr ';{}' '\n\n\n' |
      awk '$1 == "server_name" { for (i = 2; i <= NF; i++) { gsub(/["\047]/, "", $i); print $i } }'
  done | sort -u | while read -r n; do kv nginx_name "$n"; done
  [ -n "$all" ] && kv nginx_checked 1
fi
