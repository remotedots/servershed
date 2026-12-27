# probe: containers (docker containers).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# docker (only if our user may talk to it)
if has docker; then
  docker ps --format '{{.Names}} {{.Image}} {{.Status}}' 2>/dev/null | sed 's/^/container=/'
  # not running although set to restart (on-failure: only after an error); the many finished or
  # abandoned ones, with no restart policy, aren't listed
  stopped="--filter status=exited --filter status=dead --filter status=created"
  ids=$(docker ps -aq $stopped 2>/dev/null)
  if [ -n "$ids" ]; then
    { docker inspect --format '{{.Name}} {{.HostConfig.RestartPolicy.Name}} {{.State.ExitCode}}' $ids
      echo "=== list"
      docker ps -a $stopped --format '{{.Names}} {{.Image}} {{.Status}}'; } 2>/dev/null |
      awk '
        $0 == "=== list" { list = 1; next }
        !list { sub(/^\//, "", $1)
                if ($2 == "always" || $2 == "unless-stopped" || ($2 == "on-failure" && $3 != 0)) policy[$1] = $2
                next }
        $1 in policy { print "container=" $0; print "container_restart=" $1 " " policy[$1] }'
  fi
  # published ports ("0.0.0.0:9002->9000/tcp, 127.0.0.1:..."): which ones are public
  docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | awk 'NF > 1' | sed 's/^/container_ports=/'
fi
