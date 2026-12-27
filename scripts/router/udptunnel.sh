#!/bin/sh

set -eux
exec &> /tmp/vpn.log
export PATH="/tmp:${PATH}"

# bootstrap.sh must have run first: it blocks LAN clients (table 111
# unreachable default, FORWARD drop, ip_forward=0) until this script
# adds the tunnel routes below.


# Set defaults for the tunnel script. A caller can override these by
# setting the environment variable before calling this script.
: "${UDPTUNNEL_VERSION:=latest}"
: "${VPN_HOST:=vpn.example.com}"

VPN_IP="$(ping -c1 "${VPN_HOST}" | awk -F"[()]" '{print $2}')"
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
    echo "unsupported architecture: $(uname -m)" >&2
    exit 1;;
esac

# GitHub's latest-release asset URL is .../releases/latest/download/<asset>;
# the .../releases/download/latest/<asset> form does not work (404).
if [ "${UDPTUNNEL_VERSION}" = "latest" ]; then
    release_slug="latest/download"
else
    release_slug="download/${UDPTUNNEL_VERSION}"
fi
curl --retry 5 -m 30 -C - -fLo udptunnel "https://github.com/ameir/udptunnel/releases/${release_slug}/udptunnel-${arch}"
chmod +x udptunnel

# Server + Secret only. No NoServerRoute: the daemon pins the server's /32
# itself at startup and refuses to run if it cannot, which the readiness
# loop below turns into a prompt exit before any default route is replaced.
cat << EOF > ut.json
{"Server":"${VPN_IP}:8700","Secret":"${SECRET_JSON}"}
EOF

# A lossy high-RTT link is dominated by loss-triggered window collapse in the
# endpoints' TCP stacks, not by udptunnel itself: with BBR at both endpoints the
# tunnel keeps its window across a loss and retransmits less. Set it live, the
# same way `modprobe tun` below is live only: nothing is persisted across a
# reboot, and a kernel without tcp_bbr keeps its current congestion control
# instead of failing the install. Note that only traffic the router itself
# terminates uses this setting; the BBR that helps a tunnel belongs on the two
# endpoints that terminate the TCP flow (the VPS and the clients behind it).
modprobe tcp_bbr || true
sysctl -w net.core.default_qdisc=fq_codel net.ipv4.tcp_congestion_control=bbr || true
echo "congestion control: $(cat /proc/sys/net/ipv4/tcp_congestion_control), qdisc: $(cat /proc/sys/net/core/default_qdisc)"

# The router's default TCP autotuning ceiling is ~256 KiB, which on a high-RTT
# path caps a single flow at roughly buffer/RTT (measured ~6 Mbit/s at 150 ms).
# Raise the autotuning max so BBR can grow the window; set before the daemon
# starts so its 4 MiB UDP socket request is not clipped by core max either.
sysctl -w net.ipv4.tcp_rmem='4096 131072 4194304' \
           net.ipv4.tcp_wmem='4096 65536 4194304' \
           net.core.rmem_max=4194304 net.core.wmem_max=4194304 \
           net.core.rmem_default=1048576 net.core.wmem_default=1048576 || true
echo "tcp_rmem: $(cat /proc/sys/net/ipv4/tcp_rmem), tcp_wmem: $(cat /proc/sys/net/ipv4/tcp_wmem)"

modprobe tun
./udptunnel ut.json &> ut.log &
PID=$!

# Wait for the tunnel to come up, but do not hang forever: a rejected secret
# or an unreachable server would otherwise spin here with no diagnostic. The
# readiness check is the interface itself, not a ping: the address is
# assigned by the server and the device name is not fixed (TunnelDevice is
# unset), so a "^iff:" line in the daemon's fdinfo means its TUN device
# (udpt0, udpt1, ...) is open and it got that far.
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

# LAN interfaces are usually MTU 1500 while the tunnel device is smaller
# (1420 by default). Remote servers commonly drop the ICMP "frag needed" that
# PMTUD relies on, so without clamping a LAN client's TCP SYN advertises MSS
# 1460 and full-size packets vanish in the tunnel. Clamp the MSS in both
# directions from the tunnel device's MTU, idempotently: the script runs on
# every boot and re-run through LuCI.
#
# Delete any stale TCPMSS rule for this direction/device with a different MSS
# before appending: TCPMSS is a non-terminating target (later rules overwrite
# earlier ones), so inserting at position 1 would let a stale rule further down
# win, and checking only with -C would skip re-adding after an A->B->A MTU
# change. Bumping the MSS upwards is acceptable, so no tcpmss range guard is
# needed.
TUN_MTU="$(cat "/sys/class/net/${TUN_DEV}/mtu" 2>/dev/null || echo 1420)"
TUN_MSS=$((TUN_MTU - 40))
for mangle_dir in -o -i; do
    stale_mss="$(iptables -t mangle -S FORWARD 2>/dev/null \
        | awk -v d="$mangle_dir" -v dev="$TUN_DEV" '
            $1 == "-A" && $2 == "FORWARD" {
                dir_ok = 0; tcpmss = 0; mss = ""
                for (i = 3; i <= NF; i++) {
                    if ($i == d && $(i + 1) == dev) dir_ok = 1
                    if ($i == "TCPMSS" && $(i - 1) == "-j") tcpmss = 1
                    if ($i == "--set-mss") mss = $(i + 1)
                }
                if (dir_ok && tcpmss && mss != "") print mss
            }')"
    for old_mss in $stale_mss; do
        if [ "$old_mss" != "${TUN_MSS}" ]; then
            iptables -t mangle -D FORWARD "$mangle_dir" "${TUN_DEV}" \
                -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "${old_mss}" 2>/dev/null || true
        fi
    done
    if ! iptables -t mangle -C FORWARD "$mangle_dir" "${TUN_DEV}" \
        -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "${TUN_MSS}" 2>/dev/null; then
        iptables -t mangle -A FORWARD "$mangle_dir" "${TUN_DEV}" \
            -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "${TUN_MSS}"
    fi
done
echo "clamped forwarded TCP MSS to ${TUN_MSS} on ${TUN_DEV}"

# "default dev <tun>" rather than "via <gateway>": it is a point-to-point
# link, the kernel does not need the gateway once the peer is reachable, and
# it avoids assuming which address the peer has.
ip route replace default dev "${TUN_DEV}"
ip route replace default dev "${TUN_DEV}" table 111

# enable forwarding
echo "enable ip forwarding..."
echo 1 > /proc/sys/net/ipv4/ip_forward
