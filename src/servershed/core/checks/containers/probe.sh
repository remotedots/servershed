# probe: containers (docker containers).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# docker (only if our user may talk to it)
if has docker; then
  docker ps --format '{{.Names}} {{.Image}} {{.Status}}' 2>/dev/null | sed 's/^/container=/'
  # published ports ("0.0.0.0:9002->9000/tcp, 127.0.0.1:..."): which ones are public
  docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | awk 'NF > 1' | sed 's/^/container_ports=/'
fi
