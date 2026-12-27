# probe: system (hostname, kernel, OS, uptime, load, memory, disk).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

kv hostname "$(hostname 2>/dev/null || uname -n)"
kv kernel "$(uname -r)"
kv arch "$(uname -m)"

if [ -r /etc/os-release ]; then
  . /etc/os-release
  kv os_id "$ID"
  kv os_version "$VERSION_ID"
  kv os_name "$PRETTY_NAME"
  [ -n "$VERSION_CODENAME" ] && kv os_codename "$VERSION_CODENAME"
fi

[ -r /proc/uptime ] && kv uptime_s "$(cut -d. -f1 /proc/uptime)"
[ -r /proc/loadavg ] && kv load1 "$(cut -d' ' -f1 /proc/loadavg)"

if [ -r /proc/meminfo ]; then
  kv mem_total_kb "$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
  kv mem_avail_kb "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)"
  kv swap_total_kb "$(awk '/^SwapTotal:/{print $2}' /proc/meminfo)"
  kv swap_free_kb "$(awk '/^SwapFree:/{print $2}' /proc/meminfo)"
fi

# disk usage of / and the home dir (shared hosting: home is what counts)
for m in / "$HOME"; do
  df -Pk "$m" 2>/dev/null | awk -v m="$m" 'NR==2{printf "disk=%s %s %s %s\n", m, $2, $3, $5}'
done
