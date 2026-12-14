# probe: webserver (web servers, nginx sites).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# web servers and enabled sites
for w in nginx apache2 httpd caddy; do has "$w" && kv webserver "$w"; done
[ -d /etc/nginx/sites-enabled ] && for f in /etc/nginx/sites-enabled/*; do
  [ -e "$f" ] && kv nginx_site "${f##*/}"
done
