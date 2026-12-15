#!/bin/sh
set -eux
exec > /tmp/init.log 2>&1

# Block LAN clients until the tunnel is up. All traffic entering via
# the LAN bridge uses table 111, which has only an unreachable default
# until the tunnel default is added by udptunnel.sh. The router itself
# is unaffected (its traffic enters via lo, not the LAN bridge).
# Table 111 avoids clashing with the hysteria scripts' table 100.
iptables -P FORWARD DROP || true
ip6tables -P FORWARD DROP || true
[ -w /proc/sys/net/ipv4/ip_forward ] && echo 0 > /proc/sys/net/ipv4/ip_forward || true
[ -w /proc/sys/net/ipv6/conf/all/disable_ipv6 ] && echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6 || true
[ -w /proc/sys/net/ipv6/conf/default/disable_ipv6 ] && echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6 || true
lan="$(ip -4 -o addr show | awk '$2 ~ /^br/ {print $2; exit}')"
if [ -n "$lan" ]; then
    ip route replace unreachable default table 111 metric 1000
    ip rule add iif "$lan" table 111 priority 111
    iptables -I FORWARD 1 -i "$lan" ! -o "$lan" -j DROP
fi

# Work from a writable /tmp: the binary, config, and logs live there, and on
# some routers the filesystem is not ready when this script starts.
cd /tmp
until touch test; do
    echo "waiting for writable fs..."
    sleep 5
done

# Check the WAN is up before anything else that needs it (ntpd, the VPN host
# lookup, the release download). On a router the interface can still be coming
# up at boot, and failing later gives a much less obvious error.
until curl -m 1 -f https://ifconfig.me; do
    echo "waiting for wan_gateway..."
    sleep 5
done

# Download and run the tunnel script. Default to the dhcp branch tip so a
# bare paste in LuCI Local Startup works without pre-setting the variable;
# a caller-set TUNNEL_SCRIPT_URL still wins.
: "${TUNNEL_SCRIPT_URL:=https://raw.githubusercontent.com/ameir/udptunnel/dhcp/scripts/router/udptunnel.sh}"
curl --retry 5 -m 10 -C - -fLo tunnel.sh "${TUNNEL_SCRIPT_URL}"
chmod +x tunnel.sh
exec ./tunnel.sh
