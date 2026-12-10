#!/usr/bin/env bash
# Compare the throughput of udptunnel against a userspace WireGuard
# implementation (wireguard-go) in an identical topology, plus a raw
# (no-tunnel) baseline on the same bridge so tunnel overhead against the
# ceiling is visible.
#
# The two tunnel endpoints run in two rootless Podman containers on a shared
# bridge network, each with its own TUN device, exactly as two hosts would be
# separated by a router. Only the tunnel implementation differs between runs:
# the container images, the bridge, the TUN MTU, the IP addresses and the
# iperf3 parameters are the same. The raw baseline runs in the same two
# containers (ethernet MTU set to the tunnel MTU) with traffic sent directly
# over the bridge and no tunnel at all.
#
# Requirements on the host:
#   - podman (rootless is fine) with /dev/net/tun available
#   - a Go toolchain (to build udptunnel and wireguard-go)
#   - internet access from the containers to install iproute2/iperf3 once
#
# Usage:
#   scripts/bench/compare.sh            # default: 3 trials, 5s each, P=1 and P=4
#   TRIALS=5 DURATION=10 scripts/bench/compare.sh
#   MTU=1420 scripts/bench/compare.sh   # ethernet+TUN MTU for every leg (default 1420)
#   SKIP_RAW=1 scripts/bench/compare.sh # skip the no-tunnel baseline leg
#   INTERLEAVE=1 scripts/bench/compare.sh
#                                       # interleaved mode (recommended for
#                                       # headline numbers): for each stream
#                                       # count, every trial round boots every
#                                       # leg fresh and runs one trial per leg,
#                                       # with the starting leg rotated by
#                                       # trial and stream count so order
#                                       # effects balance. Legs sharing a
#                                       # (streams,trial) pair are paired
#                                       # samples taken adjacently in time, so
#                                       # host drift cancels in paired
#                                       # deltas/ratios. Slower (one boot per
#                                       # trial) but the sequential default
#                                       # confounds leg with time-of-day drift.
#
# Output is CSV on stdout:
#   implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s
# The first four columns are the historical throughput record. The CPU
# columns are captured per trial: iperf3's own reported CPU (percent of one
# core; client process = cli_iperf_cpu_pct via JSON host_total, server
# process = srv_iperf_cpu_pct via remote_total), the container cgroup
# cpu.stat usage_usec delta (seconds of user+system CPU for everything in
# each endpoint container, tunnel daemon included) around the trial, and
# the measured wall time of the client invocation. Container CPU excludes
# host kernel work not charged to the container cgroups (e.g. bridge
# forwarding on the host), so treat it as a lower bound on total CPU cost.
# In interleaved mode `trial` is the round number: legs with the same
# streams+trial were measured adjacently in that round.
#
# Caveats (also in docs/BENCHMARKS.md): this measures userspace forwarding
# between two containers on one physical host over a virtual bridge, not a
# real WAN. It compares userspace WireGuard (wireguard-go) to udptunnel, both
# doing their crypto/forwarding in userspace; it is not a comparison against
# the kernel WireGuard module.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-$(mktemp -d)}
mkdir -p "$WORK"
TRIALS=${TRIALS:-3}
DURATION=${DURATION:-5}
NET=${NET:-udptun-bench}
SUBNET=${SUBNET:-192.168.88.0/24}
IMAGE=${IMAGE:-docker.io/library/ubuntu:24.04}
WG_VERSION=${WG_VERSION:-v0.0.0-20261024220952-b3bc704ef0ee}

SRV_IP=192.168.88.2
CLI_IP=192.168.88.3
PORT=18000
MTU=${MTU:-1420}

cleanup() {
  podman rm -f bench-srv bench-cli >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log() { echo "==> $*" >&2; }

log "building udptunnel"
if [ -n "${UDPTUNNEL_BIN:-}" ]; then
  log "using prebuilt udptunnel: $UDPTUNNEL_BIN"
  cp "$UDPTUNNEL_BIN" "$WORK/udptunnel"
else
  ( cd "$REPO" && CGO_ENABLED=0 go build -o "$WORK/udptunnel" . )
fi

log "building wireguard-go $WG_VERSION"
mkdir -p "$WORK/wg"
cat >"$WORK/wg/go.mod" <<EOF
module wgbuild

go 1.25.0

require golang.zx2c4.com/wireguard $WG_VERSION
EOF
( cd "$WORK/wg" && GOFLAGS=-mod=mod CGO_ENABLED=0 \
    go build -o "$WORK/wireguard-go" golang.zx2c4.com/wireguard )

log "generating WireGuard keys"
podman run --rm -v "$WORK:/w" "$IMAGE" sh -c '
  apt-get -qq update >/dev/null 2>&1
  apt-get -qq install -y wireguard-tools >/dev/null 2>&1
  umask 077
  wg genkey > /w/srv.key; wg pubkey < /w/srv.key > /w/srv.pub
  wg genkey > /w/cli.key; wg pubkey < /w/cli.key > /w/cli.pub
  {
    echo "[Interface]"
    echo "PrivateKey = $(cat /w/srv.key)"
    echo "ListenPort = '"$PORT"'"
    echo "[Peer]"
    echo "PublicKey = $(cat /w/cli.pub)"
    echo "AllowedIPs = 10.0.0.2/32"
  } > /w/srv.conf
  {
    echo "[Interface]"
    echo "PrivateKey = $(cat /w/cli.key)"
    echo "[Peer]"
    echo "PublicKey = $(cat /w/srv.pub)"
    echo "Endpoint = '"$SRV_IP:$PORT"'"
    echo "AllowedIPs = 10.0.0.1/32"
    echo "PersistentKeepalive = 25"
  } > /w/cli.conf
  chmod 644 /w/*.conf
'

prepare() {
  podman rm -f bench-srv bench-cli >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  podman network create --subnet "$SUBNET" "$NET" >/dev/null
}

# start_udptunnel <srv-json> <cli-json>
start_udptunnel() {
  prepare
  local common='apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y iproute2 iputils-ping iperf3 >/dev/null 2>&1; exec /w/udptunnel /w/CONF'
  podman run -d --name bench-srv --network "$NET" --ip "$SRV_IP" \
    --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW -v "$WORK:/w:ro" "$IMAGE" \
    sh -c "${common/CONF/$1}" >/dev/null
  podman run -d --name bench-cli --network "$NET" --ip "$CLI_IP" \
    --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW -v "$WORK:/w:ro" "$IMAGE" \
    sh -c "${common/CONF/$2}" >/dev/null
}

# start_wireguard starts wireguard-go in both containers and configures it
# through its UAPI socket.
start_wireguard() {
  prepare
  local srv='apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y iproute2 iputils-ping iperf3 python3 >/dev/null 2>&1
mkdir -p /var/run/wireguard
export WG_PROCESS_FOREGROUND=1
LOG_LEVEL=error /w/wireguard-go -f wg0 &
sleep 1
python3 /w/wguapi.py wg0 /w/srv.conf
ip addr add 10.0.0.1/24 dev wg0
ip link set wg0 mtu '"$MTU"' up
exec sleep infinity'
  local cli='apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y iproute2 iputils-ping iperf3 python3 >/dev/null 2>&1
mkdir -p /var/run/wireguard
export WG_PROCESS_FOREGROUND=1
LOG_LEVEL=error /w/wireguard-go -f wg0 &
sleep 1
python3 /w/wguapi.py wg0 /w/cli.conf
ip addr add 10.0.0.2/24 dev wg0
ip link set wg0 mtu '"$MTU"' up
exec sleep infinity'
  podman run -d --name bench-srv --network "$NET" --ip "$SRV_IP" \
    --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW -v "$WORK:/w:ro" "$IMAGE" \
    sh -c "$srv" >/dev/null
  podman run -d --name bench-cli --network "$NET" --ip "$CLI_IP" \
    --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW -v "$WORK:/w:ro" "$IMAGE" \
    sh -c "$cli" >/dev/null
}

# start_raw starts the two containers with no tunnel at all: plain bridge
# traffic between $CLI_IP and $SRV_IP, with the ethernet MTU set to $MTU so
# the packet size (and TCP MSS) matches the tunnel legs. This is the ceiling
# the tunnels are measured against.
start_raw() {
  prepare
  local common='apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y iproute2 iputils-ping iperf3 >/dev/null 2>&1
dev=$(ip route show default | sed -n '\''s/.*dev \([A-Za-z0-9_]*\).*/\1/p'\'' | head -1)
if [ -n "$dev" ]; then ip link set dev "$dev" mtu '"$MTU"' up; fi
exec sleep infinity'
  podman run -d --name bench-srv --network "$NET" --ip "$SRV_IP" \
    --cap-add NET_ADMIN --cap-add NET_RAW -v "$WORK:/w:ro" "$IMAGE" \
    sh -c "$common" >/dev/null
  podman run -d --name bench-cli --network "$NET" --ip "$CLI_IP" \
    --cap-add NET_ADMIN --cap-add NET_RAW -v "$WORK:/w:ro" "$IMAGE" \
    sh -c "$common" >/dev/null
}

wait_raw() {
  log "waiting for raw bridge reachability"
  for _ in $(seq 1 180); do
    # Require iperf3/ip on BOTH ends, not just ping: the containers install
    # packages on boot, and ping can succeed (if present in the base image,
    # and the bridge is up before either apt finishes) while apt is still
    # running on one or both ends, which would race the first iperf3 trial
    # (observed as exit 127 starting the server/client). Unlike the tunnel
    # legs, the raw leg has no post-apt exec gate to synchronize on.
    if podman exec bench-cli sh -c 'command -v iperf3 >/dev/null && command -v ip >/dev/null' 2>/dev/null &&
       podman exec bench-srv sh -c 'command -v iperf3 >/dev/null && command -v ip >/dev/null' 2>/dev/null &&
       podman exec bench-cli ping -c1 -W1 "$SRV_IP" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "raw bridge never came up" >&2
  exit 1
}

wait_tunnel() {
  log "waiting for the tunnel to come up"
  for _ in $(seq 1 180); do
    if podman exec bench-cli sh -c 'ip -4 addr show | grep -q "inet 10.0.0."' 2>/dev/null; then
      if podman exec bench-cli ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 1
  done
  echo "tunnel did not come up; server log:" >&2
  podman logs bench-srv >&2 || true
  exit 1
}

# container_cpu_us <container>: cumulative cgroup CPU usage in microseconds
# (usage_usec = user + system) for the container's own cgroup, read inside
# the container. Deltas around a trial measure all CPU charged to that
# endpoint container (daemon plus iperf3), not host kernel work outside it.
container_cpu_us() {
  local v
  v=$(podman exec "$1" awk '/^usage_usec[[:space:]]/{print $2}' /sys/fs/cgroup/cpu.stat) || {
    echo "error: cannot read cgroup cpu.stat usage_usec from container $1; aborting trial" >&2
    exit 1
  }
  case "$v" in
    ''|*[!0-9]*)
      echo "error: missing/invalid cgroup usage_usec from container $1 (got '$v'); aborting trial" >&2
      exit 1
      ;;
  esac
  printf '%s\n' "$v"
}

# parse_iperf_json: read iperf3 -J output on stdin, print
# "<gbits_per_sec> <cli_cpu_pct> <srv_cpu_pct>" where the rate is
# end.sum_received.bits_per_second/1e9 (the same receiver figure the text
# output reported) and the CPU percentages are
# end.cpu_utilization_percent.host_total (client) and .remote_total
# (server), each a per-process percent of one core.
parse_iperf_json() {
  awk '
    /"sum_received":/ { inrecv = 1 }
    inrecv && /"bits_per_second"/ {
      v = $0; sub(/.*:/, "", v); gsub(/[^0-9.]/, "", v); bps = v + 0; seen_bps = 1; inrecv = 0
    }
    /"host_total":/ { v = $0; sub(/.*:/, "", v); gsub(/[^0-9.]/, "", v); host = v + 0; seen_host = 1 }
    /"remote_total":/ { v = $0; sub(/.*:/, "", v); gsub(/[^0-9.]/, "", v); remote = v + 0; seen_remote = 1 }
    END {
      if (!seen_bps || bps <= 0 || !seen_host || !seen_remote) {
        print "error: iperf3 JSON missing sum_received bits_per_second or cpu_utilization_percent; aborting trial" > "/dev/stderr"
        exit 2
      }
      printf "%.2f %.2f %.2f", bps / 1000000000, host, remote
    }
  '
}

# one_trial <implementation> <streams> <trial> <target>: one iperf3 run
# against the currently booted leg, emitting the full CSV row including
# per-trial CPU columns (see the header comment for definitions).
one_trial() {
  local impl=$1 p=$2 trial=$3 target=$4
  local cli_before srv_before cli_after srv_after wall0 wall1 json gbps cli_cpu srv_cpu rest
  podman exec bench-srv sh -c 'pkill iperf3 2>/dev/null || true' || true
  podman exec bench-cli sh -c 'pkill iperf3 2>/dev/null || true' || true
  podman exec bench-srv iperf3 -s -1 -D >/dev/null 2>&1
  sleep 1
  cli_before=$(container_cpu_us bench-cli)
  srv_before=$(container_cpu_us bench-srv)
  wall0=$(date +%s%N)
  json=$(podman exec bench-cli iperf3 -J -c "$target" -t "$DURATION" -P "$p" 2>/dev/null) || {
    echo "error: iperf3 client failed (impl=$impl streams=$p trial=$trial); aborting" >&2
    exit 1
  }
  wall1=$(date +%s%N)
  cli_after=$(container_cpu_us bench-cli)
  srv_after=$(container_cpu_us bench-srv)
  local parsed
  parsed=$(printf '%s' "$json" | parse_iperf_json) || {
    echo "error: cannot parse iperf3 JSON (impl=$impl streams=$p trial=$trial); aborting" >&2
    exit 1
  }
  read -r gbps cli_cpu srv_cpu rest <<<"$parsed"
  awk -v cb="$cli_before" -v ca="$cli_after" -v sb="$srv_before" -v sa="$srv_after" \
      -v w0="$wall0" -v w1="$wall1" -v impl="$impl" -v p="$p" -v trial="$trial" \
      -v gbps="$gbps" -v cc="$cli_cpu" -v sc="$srv_cpu" \
      'BEGIN {
        if (ca < cb || sa < sb) {
          print "error: negative container CPU delta (cgroup reset?); aborting trial" > "/dev/stderr"
          exit 1
        }
        printf "%s,%s,%s,%s,%s,%s,%.3f,%.3f,%.3f\n", impl, p, trial, gbps, cc, sc, (ca-cb)/1000000, (sa-sb)/1000000, (w1-w0)/1000000000
      }'
}

run_matrix() {
  local impl=$1 target=${2:-10.0.0.1}
  for p in 1 4; do
    for trial in $(seq 1 "$TRIALS"); do
      one_trial "$impl" "$p" "$trial" "$target"
    done
  done
}

# boot_leg <implementation>: fresh containers+network for one leg, then wait
# until it answers. Used by interleaved mode (one boot per trial).
boot_leg() {
  local impl=$1
  case "$impl" in
    raw) start_raw; wait_raw ;;
    udptunnel-gso) start_udptunnel srv.json cli.json; wait_tunnel ;;
    udptunnel-nogso) start_udptunnel srv-nogso.json cli-nogso.json; wait_tunnel ;;
    wireguard-go) start_wireguard; wait_tunnel ;;
    *) echo "unknown leg: $impl" >&2; exit 1 ;;
  esac
}

# run_interleaved: INTERLEAVE=1 mode. For each stream count, each trial round
# boots every leg fresh and runs one trial per leg, so legs are measured
# adjacently in time and host drift affects all of them alike. The starting
# leg rotates by (trial + streams) so no leg is systematically first/last.
# Rows sharing (streams,trial) form a paired round for delta/ratio analysis.
run_interleaved() {
  local -a legs=()
  if [ -z "${SKIP_RAW:-}" ]; then legs+=(raw); fi
  legs+=(udptunnel-gso udptunnel-nogso wireguard-go)
  local n=${#legs[@]}
  for p in 1 4; do
    for trial in $(seq 1 "$TRIALS"); do
      local offset=$(( (trial + p) % n ))
      local -a order=()
      local i
      for i in $(seq 0 $((n - 1))); do
        order+=("${legs[$(( (offset + i) % n ))]}")
      done
      for impl in "${order[@]}"; do
        log "interleaved streams=$p trial=$trial leg=$impl order: ${order[*]}"
        boot_leg "$impl"
        local target=10.0.0.1
        if [ "$impl" = raw ]; then target="$SRV_IP"; fi
        one_trial "$impl" "$p" "$trial" "$target"
      done
    done
  done
}

cat >"$WORK/srv.json" <<EOF
{"TunnelAddress":"10.0.0.1","TunnelNetwork":"10.0.0.0/24","Server":":$PORT","AllowedClients":["bench:bench"]}
EOF
cat >"$WORK/cli.json" <<EOF
{"Server":"$SRV_IP:$PORT","Secret":"bench:bench","NoServerRoute":true}
EOF
cat >"$WORK/srv-nogso.json" <<EOF
{"TunnelAddress":"10.0.0.1","TunnelNetwork":"10.0.0.0/24","Server":":$PORT","AllowedClients":["bench:bench"],"EnableGsoGro":false}
EOF
cat >"$WORK/cli-nogso.json" <<EOF
{"Server":"$SRV_IP:$PORT","Secret":"bench:bench","NoServerRoute":true,"EnableGsoGro":false}
EOF
cp "$REPO/scripts/bench/wguapi.py" "$WORK/wguapi.py"

echo "implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s"

if [ "${INTERLEAVE:-0}" = "1" ]; then
  log "interleaved mode: fresh boot per leg per trial, rotated start leg"
  run_interleaved
else
  if [ -z "${SKIP_RAW:-}" ]; then
    log "raw baseline (no tunnel, bridge MTU $MTU)"
    start_raw
    wait_raw
    run_matrix raw "$SRV_IP"
  fi

  log "udptunnel (GSO/GRO on)"
  start_udptunnel srv.json cli.json
  wait_tunnel
  run_matrix udptunnel-gso

  log "udptunnel (GSO/GRO off)"
  start_udptunnel srv-nogso.json cli-nogso.json
  wait_tunnel
  run_matrix udptunnel-nogso

  log "wireguard-go"
  start_wireguard
  wait_tunnel
  run_matrix wireguard-go
fi

log "done"
