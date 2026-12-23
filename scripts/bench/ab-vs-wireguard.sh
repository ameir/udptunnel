#!/usr/bin/env bash
# Interleaved three-leg benchmark: udptunnel base binary, udptunnel candidate
# binary, and userspace WireGuard (wireguard-go) in the identical topology.
#
# This is the harness for a datapath change that also needs the external
# reference point: base vs candidate answers "did the change help?", and the
# wireguard-go leg keeps both honest against the implementation the project is
# measured against in docs/BENCHMARKS.md. Every leg boots two fresh containers
# on the same bridge, with the same TUN MTU, IPs, and iperf3 parameters; only
# the tunnel implementation (or binary) differs.
#
# Legs are interleaved per trial and the starting leg rotates, so host drift
# and warm-up affect all three roughly equally. Legs sharing a (streams, trial)
# pair are adjacent in time and can be treated as paired samples.
#
# Usage:
#   scripts/bench/ab-vs-wireguard.sh BASE_BIN CANDIDATE_BIN [EXTRA_BIN]
#
# A third udptunnel binary may be passed to measure one half of a larger
# change alongside the baseline and the whole change (leg name "extra").
#
# Env: TRIALS (default 5), DURATION (default 5), IMAGE (default
#      udpt-bench:latest, built on demand from ubuntu:24.04 + iproute2,
#      iputils-ping, iperf3, python3, wireguard-tools), MTU (default 1420),
#      STREAMS (default "1 4"), WG_VERSION (default matches go.mod),
#      LEGS (default "base candidate wireguard"), CPUSET_SRV/CPUSET_CLI
#      (default unset; e.g. "4-5"/"6-7" to pin each endpoint's container to
#      dedicated cpus on a shared host, which needs a rootful podman because a
#      rootless one usually has no cpuset controller), PODMAN (default
#      "podman").
#
# Use rootless podman for measurements. Rootful podman's bridge installs
# iptables/nftables NAT and filter rules, and with br_netfilter loaded every
# bench packet crosses netfilter and conntrack: measured on the same host and
# binary, the GSO-off leg ran at 1.28 Gbit/s rootless against 0.99 Gbit/s
# rootful (~29% slower), and the GSO leg at 6.60 against 5.99 Gbit/s. Rootful
# (`PODMAN="sudo -n podman"`) is only needed when CPUSET_SRV/CPUSET_CLI pin
# containers, and then the absolute numbers are not comparable with
# docs/BENCHMARKS.md.
#
# Legs: base/candidate run the two udptunnel binaries with GSO/GRO on (the
# default); base-nogso/candidate-nogso run them with EnableGsoGro off, where
# each received datagram carries exactly one packet. The no-GSO legs are the
# ones that make a per-datagram (rather than per-64-packet) datapath change
# visible, because GRO coalescing otherwise hides it.
#
# Output is CSV on stdout, same columns as compare.sh/ab-interleaved.sh:
#   implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s
#
# Caveats are the same as compare.sh: two containers on one host over a
# virtual bridge (no WAN RTT or loss), and udptunnel does no crypto, so it is
# not an apples-to-apples cost comparison against WireGuard's authenticated
# encryption.
set -euo pipefail

BASE_BIN=${1:?usage: ab-vs-wireguard.sh BASE_BIN CANDIDATE_BIN [EXTRA_BIN]}
CAND_BIN=${2:?usage: ab-vs-wireguard.sh BASE_BIN CANDIDATE_BIN [EXTRA_BIN]}
EXTRA_BIN=${3:-}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-$(mktemp -d)}
mkdir -p "$WORK"
TRIALS=${TRIALS:-5}
DURATION=${DURATION:-5}
IMAGE=${IMAGE:-udpt-bench:latest}
MTU=${MTU:-1420}
STREAMS=${STREAMS:-1 4}
WG_VERSION=${WG_VERSION:-v0.0.0-20261024220952-b3bc704ef0ee}
NET=${NET:-abwg-net}
SUBNET=${SUBNET:-192.168.88.0/24}
SRV_IP=192.168.88.2
CLI_IP=192.168.88.3
PORT=18000
LEGS=${LEGS:-"base candidate wireguard"}
PODMAN=${PODMAN:-podman}

cleanup() {
  $PODMAN rm -f abwg-srv abwg-cli >/dev/null 2>&1 || true
  $PODMAN network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log() { echo "==> $*" >&2; }

if ! $PODMAN image exists "$IMAGE"; then
  log "building $IMAGE (ubuntu + iproute2/iputils-ping/iperf3/python3/wireguard-tools)"
  $PODMAN build -t "$IMAGE" - <<'EOF' >/dev/null
FROM docker.io/library/ubuntu:24.04
RUN apt-get -qq update && apt-get -qq install -y iproute2 iputils-ping iperf3 python3 wireguard-tools >/dev/null 2>&1 && rm -rf /var/lib/apt/lists/*
EOF
fi

# One-time setup: wireguard-go binary, keys and wg-quick style configs.
setup_wireguard() {
  cp "$REPO/scripts/bench/wguapi.py" "$WORK/wguapi.py"
  if [ ! -x "$WORK/wireguard-go" ]; then
    log "building wireguard-go $WG_VERSION"
    mkdir -p "$WORK/wg"
    cat >"$WORK/wg/go.mod" <<EOF
module wgbuild

go 1.25.0

require golang.zx2c4.com/wireguard $WG_VERSION
EOF
    ( cd "$WORK/wg" && GOFLAGS=-mod=mod CGO_ENABLED=0 \
        go build -o "$WORK/wireguard-go" golang.zx2c4.com/wireguard )
  fi
  if [ ! -f "$WORK/wg/srv.conf" ]; then
    log "generating WireGuard keys"
    $PODMAN run --rm -v "$WORK:/w" "$IMAGE" sh -c '
      umask 077
      wg genkey > /w/wg/srv.key; wg pubkey < /w/wg/srv.key > /w/wg/srv.pub
      wg genkey > /w/wg/cli.key; wg pubkey < /w/wg/cli.key > /w/wg/cli.pub
      {
        echo "[Interface]"
        echo "PrivateKey = $(cat /w/wg/srv.key)"
        echo "ListenPort = '"$PORT"'"
        echo "[Peer]"
        echo "PublicKey = $(cat /w/wg/cli.pub)"
        echo "AllowedIPs = 10.0.0.2/32"
      } > /w/wg/srv.conf
      {
        echo "[Interface]"
        echo "PrivateKey = $(cat /w/wg/cli.key)"
        echo "[Peer]"
        echo "PublicKey = $(cat /w/wg/srv.pub)"
        echo "Endpoint = '"$SRV_IP:$PORT"'"
        echo "AllowedIPs = 10.0.0.1/32"
        echo "PersistentKeepalive = 25"
      } > /w/wg/cli.conf
      chmod 644 /w/wg/*.conf
    ' >/dev/null
  fi
}

for gso in gso nogso; do
  flag=true
  [ "$gso" = nogso ] && flag=false
  printf '%s\n' '{"TunnelAddress":"10.0.0.1","TunnelNetwork":"10.0.0.0/24","Server":":'"$PORT"'","AllowedClients":["bench:bench"],"EnableGsoGro":'"$flag"',"MTU":'"$MTU"'}' >"$WORK/srv-$gso.json"
  printf '%s\n' '{"Server":"'"$SRV_IP:$PORT"'","Secret":"bench:bench","NoServerRoute":true,"EnableGsoGro":'"$flag"',"MTU":'"$MTU"'}' >"$WORK/cli-$gso.json"
done

prepare() {
  $PODMAN rm -f abwg-srv abwg-cli >/dev/null 2>&1 || true
  $PODMAN network rm "$NET" >/dev/null 2>&1 || true
  $PODMAN network create --subnet "$SUBNET" "$NET" >/dev/null
}

run_role() {
  local role=$1 cmd=$2
  local ip=$([ "$role" = srv ] && echo "$SRV_IP" || echo "$CLI_IP")
  local cpuset=$([ "$role" = srv ] && echo "${CPUSET_SRV:-}" || echo "${CPUSET_CLI:-}")
  local pin=()
  [ -n "$cpuset" ] && pin=(--cpuset-cpus "$cpuset")
  $PODMAN run -d --name "abwg-$role" --network "$NET" --ip "$ip" "${pin[@]}" \
    --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW \
    -v "$WORK:/w:ro" "$IMAGE" sh -c "$cmd" >/dev/null
}

wait_tunnel() {
  for _ in $(seq 1 60); do
    if $PODMAN exec abwg-cli sh -c 'ip -4 addr show | grep -q "inet 10.0.0."' 2>/dev/null &&
      $PODMAN exec abwg-cli ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "error: tunnel did not come up" >&2
  $PODMAN logs abwg-srv >&2 || true
  $PODMAN logs abwg-cli >&2 || true
  exit 1
}

say_environment() {
  log "host: $(uname -sr) $(nproc) cpus, $(awk '{print $1}' /proc/loadavg) load"
  log "cpusets: srv=${CPUSET_SRV:-none} cli=${CPUSET_CLI:-none}"
}

boot_udptunnel() {
  local bin=$1 gso=${2:-gso}
  prepare
  cp "$bin" "$WORK/udptunnel"
  run_role srv "exec /w/udptunnel /w/srv-$gso.json"
  run_role cli "exec /w/udptunnel /w/cli-$gso.json"
  wait_tunnel
}

boot_wireguard() {
  prepare
  run_role srv 'mkdir -p /var/run/wireguard; export WG_PROCESS_FOREGROUND=1
LOG_LEVEL=error /w/wireguard-go -f wg0 &
sleep 1
python3 /w/wguapi.py wg0 /w/wg/srv.conf >/dev/null
ip addr add 10.0.0.1/24 dev wg0
ip link set wg0 mtu '"$MTU"' up
exec sleep infinity'
  run_role cli 'mkdir -p /var/run/wireguard; export WG_PROCESS_FOREGROUND=1
LOG_LEVEL=error /w/wireguard-go -f wg0 &
sleep 1
python3 /w/wguapi.py wg0 /w/wg/cli.conf >/dev/null
ip addr add 10.0.0.2/24 dev wg0
ip link set wg0 mtu '"$MTU"' up
exec sleep infinity'
  wait_tunnel
}

boot() {
  case "$1" in
    base) boot_udptunnel "$BASE_BIN" gso ;;
    candidate) boot_udptunnel "$CAND_BIN" gso ;;
    extra) boot_udptunnel "${EXTRA_BIN:?extra leg needs EXTRA_BIN}" gso ;;
    base-nogso) boot_udptunnel "$BASE_BIN" nogso ;;
    candidate-nogso) boot_udptunnel "$CAND_BIN" nogso ;;
    extra-nogso) boot_udptunnel "${EXTRA_BIN:?extra leg needs EXTRA_BIN}" nogso ;;
    wireguard) boot_wireguard ;;
    *) echo "unknown leg $1" >&2; exit 1 ;;
  esac
}

# container_cpu_us <container>: cumulative cgroup usage_usec (user+system).
container_cpu_us() {
  local v
  v=$($PODMAN exec "$1" awk '/^usage_usec[[:space:]]/{print $2}' /sys/fs/cgroup/cpu.stat) || {
    echo "error: cannot read cgroup cpu.stat usage_usec from $1" >&2
    exit 1
  }
  case "$v" in
    ''|*[!0-9]*) echo "error: bad usage_usec from $1 (got '$v')" >&2; exit 1 ;;
  esac
  printf '%s\n' "$v"
}

# parse_iperf_json: iperf3 -J on stdin -> "<gbits> <cli_cpu_pct> <srv_cpu_pct>"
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
        print "error: iperf3 JSON missing sum_received bits_per_second or cpu_utilization_percent" > "/dev/stderr"
        exit 2
      }
      printf "%.2f %.2f %.2f", bps / 1000000000, host, remote
    }
  '
}

# one_trial <streams>: prints the CSV tail after implementation,streams,trial
one_trial() {
  local cli_before srv_before cli_after srv_after wall0 wall1 json gbps cli_cpu srv_cpu rest
  $PODMAN exec abwg-srv sh -c 'pkill iperf3 2>/dev/null||true' || true
  $PODMAN exec abwg-cli sh -c 'pkill iperf3 2>/dev/null||true' || true
  $PODMAN exec abwg-srv iperf3 -s -1 -D >/dev/null 2>&1
  sleep 0.5
  cli_before=$(container_cpu_us abwg-cli)
  srv_before=$(container_cpu_us abwg-srv)
  wall0=$(date +%s%N)
  json=$($PODMAN exec abwg-cli iperf3 -J -c 10.0.0.1 -t "$DURATION" -P "$1" 2>/dev/null) || {
    echo "error: iperf3 client failed" >&2
    exit 1
  }
  wall1=$(date +%s%N)
  cli_after=$(container_cpu_us abwg-cli)
  srv_after=$(container_cpu_us abwg-srv)
  local parsed
  parsed=$(printf '%s' "$json" | parse_iperf_json) || {
    echo "error: cannot parse iperf3 JSON" >&2
    exit 1
  }
  read -r gbps cli_cpu srv_cpu rest <<<"$parsed"
  awk -v cb="$cli_before" -v ca="$cli_after" -v sb="$srv_before" -v sa="$srv_after" \
    -v w0="$wall0" -v w1="$wall1" -v gbps="$gbps" -v cc="$cli_cpu" -v sc="$srv_cpu" \
    'BEGIN {
      if (ca < cb || sa < sb) {
        print "error: negative container CPU delta (cgroup reset?)" > "/dev/stderr"
        exit 1
      }
      printf "%s,%s,%s,%.3f,%.3f,%.3f", gbps, cc, sc, (ca-cb)/1000000, (sa-sb)/1000000, (w1-w0)/1000000000
    }'
}

say_environment
setup_wireguard

echo "implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s"
legs=($LEGS)
n=${#legs[@]}
for p in $STREAMS; do
  for t in $(seq 1 "$TRIALS"); do
    # Rotate the starting leg each trial so no leg is always first.
    for i in $(seq 0 $((n - 1))); do
      leg=${legs[$(((i + t - 1) % n))]}
      boot "$leg"
      r=$(one_trial "$p")
      echo "$leg,$p,$t,$r"
    done
  done
done
log done
