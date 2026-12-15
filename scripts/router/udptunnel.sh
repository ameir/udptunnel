#!/bin/sh

set -eu
exec > /tmp/vpn.log 2>&1
export PATH="/tmp:${PATH}"

# bootstrap.sh must have run first: it blocks LAN clients (table 111
# unreachable default, FORWARD drop, ip_forward=0) until this script
# adds the tunnel routes below.


# Client config for the authenticated daemon, per its README: Server is the
# endpoint, Secret authenticates, and the server assigns this client's tunnel
# address from its pool. TunnelAddress is a server-mode field (ignored in
# client mode) and NetworkAddress was renamed to Server, so neither is set
# here. Nothing below branches on the version except the download URL.

: "${UDPTUNNEL_VERSION:=latest}"
: "${VPN_HOST:=vpn.ameir.net}"

# Resolve the VPN host's IPv4 address before going further: DNS can lag at
# boot, and proceeding with an empty address would write a useless Server
# into the config. Retry for a while (falling back to nslookup/getent if
# ping's output cannot be parsed), then fail clearly rather than continue.
# The tunnel is IPv4-only (the daemon pins the server's /32), so only
# dotted-quad results are accepted.
VPN_IP=""
attempt=0
until [ -n "${VPN_IP}" ]; do
    VPN_IP="$(ping -c1 -w 5 "${VPN_HOST}" 2>/dev/null | awk -F"[()]" '$2 ~ /^[0-9.]+$/ {print $2; exit}')" || true
    if [ -z "${VPN_IP}" ]; then
        VPN_IP="$(nslookup "${VPN_HOST}" 2>/dev/null | awk '/^Name:/{name=1; next} name && /Address/ && $NF ~ /^[0-9.]+$/ {print $NF; exit}')" || true
    fi
    if [ -z "${VPN_IP}" ] && command -v getent >/dev/null 2>&1; then
        VPN_IP="$(getent hosts "${VPN_HOST}" 2>/dev/null | awk '$1 ~ /^[0-9.]+$/ {print $1; exit}')" || true
    fi
    if [ -z "${VPN_IP}" ]; then
        attempt=$((attempt + 1))
        if [ "${attempt}" -ge 30 ]; then
            echo "could not resolve ${VPN_HOST}; giving up" >&2
            exit 1
        fi
        echo "waiting to resolve ${VPN_HOST}..."
        sleep 2
    fi
done
echo "Using VPN_IP ${VPN_IP} (udptunnel ${UDPTUNNEL_VERSION})"

# The shape of the secret ("user:pass", one colon, printable halves) is
# validated by the daemon at startup, before it creates the tun device or
# changes any route. The readiness loop below notices that the daemon exited
# and stops here, so a bad password cannot leave the router with the default
# route pointing into a dead tunnel. It is not checked again in the shell.

# A password may contain '"' or '\', which the daemon's validation allows, so
# escape it before it goes into the JSON config.
# If unset, use empty string; the daemon validates it at startup in client
# mode, and the readiness loop below turns a rejection into a prompt exit.
SECRET_JSON="$(printf '%s' "${UDPTUNNEL_SECRET:-}" | sed 's/\\/\\\\/g; s/"/\\"/g')"

if [ -x /etc/init.d/firewall ]; then
    /etc/init.d/firewall status || true
    # /etc/init.d/firewall stop || true
    # /etc/init.d/firewall disable || true
fi

case "$(uname -m)" in
  x86_64|amd64)
    arch=amd64;;
  aarch64|arm64)
    arch=arm64;;
  armv7l)
    arch=armv7sf
    if grep Features /proc/cpuinfo | grep -q fp; then
      arch=armv7hf
    fi;;
  *)
    # Both releases publish the same three hyphenated assets. 0.0.1 also
    # listed mipsle in its docs, but that asset was never uploaded, so bail
    # out instead of downloading a 404 page and exec'ing it.
    echo "unsupported architecture: $(uname -m)" >&2
    exit 1;;
esac

# -f turns a wrong tag or asset into an immediate failure here, rather than
# writing the 404 body ("Not Found") to the binary and failing later with a
# confusing exec error. -C - resumes an interrupted download.
# GitHub's latest-release asset URL is .../releases/latest/download/<asset>;
# the .../releases/download/latest/<asset> form does not work (404).
if [ "${UDPTUNNEL_VERSION}" = "latest" ]; then
    download_url="https://github.com/ameir/udptunnel/releases/latest/download/udptunnel-${arch}"
else
    download_url="https://github.com/ameir/udptunnel/releases/download/${UDPTUNNEL_VERSION}/udptunnel-${arch}"
fi
curl --retry 5 -m 30 -C - -fLo udptunnel "${download_url}"
chmod +x udptunnel

# Server + Secret only. No NoServerRoute: the daemon pins the server's /32
# itself at startup and refuses to run if it cannot, which the readiness
# loop below turns into a prompt exit before any default route is replaced.
cat << EOF > ut.json
{"Server":"${VPN_IP}:8700","Secret":"${SECRET_JSON}"}
EOF

modprobe tun 2>/dev/null || true
./udptunnel ut.json > ut.log 2>&1 &
PID=$!

# Wait for the tunnel to come up, but do not hang forever: a rejected secret
# or an unreachable server would otherwise spin here with no diagnostic. The
# readiness check is the interface itself, not a ping: the address is
# assigned by the server and the device name is not fixed (TunnelDevice is
# unset), so any tun* appearing in the daemon's fds means it got that far.
until grep -q '^iff:' /proc/${PID}/fdinfo/*; do
    if ! kill -0 "${PID}" 2>/dev/null; then
        echo "udptunnel exited unexpectedly, check /tmp/ut.log" >&2
        exit 1
    fi
    echo "waiting for tunnel to come up..."
    sleep 1
done
TUN_DEV="$(awk '/^iff:/{print $2}' /proc/${PID}/fdinfo/*)"
echo "tunnel device: ${TUN_DEV}"
ip -4 addr show dev "${TUN_DEV}"

lan="$(ip -4 -o addr show | awk '$2 ~ /^br/ {print $2; exit}')"

# The tunnel now exists: accept forwarding only for traffic routed out
# the tunnel device, so non-tun traffic (e.g. toward the ISP default gw)
# stays dropped.
iptables -I FORWARD 1 -i "${TUN_DEV}" -o "$lan" -j ACCEPT
iptables -I FORWARD 1 -i "$lan" -o "${TUN_DEV}" -j ACCEPT
# Masquerade only traffic routed out the tunnel device, so if the tunnel
# goes down, LAN clients no longer get internet access via the ISP default gw.
iptables -t nat -A POSTROUTING -o "${TUN_DEV}" -j MASQUERADE

# "default dev <tun>" rather than "via <gateway>": it is a point-to-point
# link, the kernel does not need the gateway once the peer is reachable, and
# it avoids assuming which address the peer has.
ip route replace default dev "${TUN_DEV}"
ip route replace default dev "${TUN_DEV}" table 111

# enable forwarding
echo "enable ip forwarding..."
echo 1 > /proc/sys/net/ipv4/ip_forward
