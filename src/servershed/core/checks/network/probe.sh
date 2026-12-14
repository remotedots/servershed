# probe: network (IPv4 / IPv6 addresses, to compare with DNS).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# global IPv4 addresses (to compare with A records). Cloud VMs (GCP, AWS) only see
# their internal address here; the public one is NAT'ed outside the machine.
if has ip; then
  # skip container/VM bridges (docker0, br-*, veth*, virbr*, cni*): host-internal only
  ip -4 -o addr show scope global 2>/dev/null |
    awk '$2 !~ /^(docker|br-|veth|virbr|cni|flannel|cali)/ {print "ipv4=" $4}'
fi

# global IPv6 addresses (to compare with AAAA records)
if has ip; then
  ip -6 -o addr show scope global 2>/dev/null | awk '{
    flags=""; for(i=5;i<=NF;i++) if($i=="temporary"||$i=="dynamic"||$i=="mngtmpaddr") flags=flags" "$i;
    print "ipv6=" $4 flags }'
fi
