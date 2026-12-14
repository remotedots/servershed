# probe: containers (docker containers).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# docker (only if our user may talk to it)
if has docker; then
  docker ps --format '{{.Names}} {{.Image}} {{.Status}}' 2>/dev/null | sed 's/^/container=/'
fi
