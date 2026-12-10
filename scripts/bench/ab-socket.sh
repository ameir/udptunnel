#!/usr/bin/env bash
# A/B one udptunnel datapath change in an otherwise identical setup.
#
# Given two prebuilt udptunnel binaries, run each through the same two-container
# topology (the same one scripts/bench/compare.sh uses) and print iperf3 results
# interleaved, so boot/build time and host drift affect both equally. This is
# how the SO_REUSEPORT removal was measured: build a binary with reuseport and
# one with net.ListenUDP, then compare.
#
# Usage:
#   scripts/bench/ab-socket.sh BASE_BIN CANDIDATE_BIN
#
# Environment: TRIALS (default 5), DURATION (default 5), NET (default ab-net),
# SUBNET (default 192.168.88.0/24), IMAGE (default ubuntu:24.04).
#
# Output is CSV on stdout:
#   implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s
# (CPU columns as in compare.sh: iperf3-reported per-process CPU percent of
# one core, container cgroup cpu.stat deltas, and measured wall time.)
set -euo pipefail

BASE_BIN=${1:?usage: ab-socket.sh BASE_BIN CANDIDATE_BIN}
CAND_BIN=${2:?usage: ab-socket.sh BASE_BIN CANDIDATE_BIN}
WORK=${WORK:-$(mktemp -d)}
mkdir -p "$WORK"
TRIALS=${TRIALS:-5}
DURATION=${DURATION:-5}
NET=${NET:-ab-net}
SUBNET=${SUBNET:-192.168.88.0/24}
IMAGE=${IMAGE:-docker.io/library/ubuntu:24.04}
SRV_IP=192.168.88.2
CLI_IP=192.168.88.3
PORT=18000

cleanup() {
  podman rm -f ab-srv ab-cli >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log() { echo "==> $*" >&2; }

start_one() {
  local bin=$1
  podman rm -f ab-srv ab-cli >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  podman network create --subnet "$SUBNET" "$NET" >/dev/null
  cp "$bin" "$WORK/udptunnel"
  local common='apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y iproute2 iputils-ping iperf3 >/dev/null 2>&1; exec /w/udptunnel /w/CONF'
  podman run -d --name ab-srv --network "$NET" --ip "$SRV_IP" \
    --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW -v "$WORK:/w:ro" "$IMAGE" \
    sh -c "${common/CONF/srv.json}" >/dev/null
  podman run -d --name ab-cli --network "$NET" --ip "$CLI_IP" \
    --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW -v "$WORK:/w:ro" "$IMAGE" \
    sh -c "${common/CONF/cli.json}" >/dev/null
  for _ in $(seq 1 60); do
    if podman exec ab-cli sh -c 'ip -4 addr show | grep -q "inet 10.0.0."' 2>/dev/null &&
       podman exec ab-cli ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "tunnel did not come up; server log:" >&2
  podman logs ab-srv >&2 || true
  exit 1
}

# container_cpu_us <container>: cumulative cgroup usage_usec (user+system)
# for the container's own cgroup. See compare.sh for definitions/limits.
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

# parse_iperf_json: iperf3 -J on stdin ->
# "<gbits> <cli_cpu_pct> <srv_cpu_pct>". See compare.sh.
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

one_trial() {
  local impl=$1 p=$2 trial=$3
  local cli_before srv_before cli_after srv_after wall0 wall1 json gbps cli_cpu srv_cpu rest
  podman exec ab-srv sh -c 'pkill iperf3 2>/dev/null || true' || true
  podman exec ab-cli sh -c 'pkill iperf3 2>/dev/null || true' || true
  podman exec ab-srv iperf3 -s -1 -D >/dev/null 2>&1
  sleep 1
  cli_before=$(container_cpu_us ab-cli)
  srv_before=$(container_cpu_us ab-srv)
  wall0=$(date +%s%N)
  json=$(podman exec ab-cli iperf3 -J -c 10.0.0.1 -t "$DURATION" -P "$p" 2>/dev/null) || {
    echo "error: iperf3 client failed (impl=$impl streams=$p trial=$trial); aborting" >&2
    exit 1
  }
  wall1=$(date +%s%N)
  cli_after=$(container_cpu_us ab-cli)
  srv_after=$(container_cpu_us ab-srv)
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
  local impl=$1
  for p in 1 4; do
    for trial in $(seq 1 "$TRIALS"); do
      one_trial "$impl" "$p" "$trial"
    done
  done
}

cat >"$WORK/srv.json" <<EOF
{"TunnelAddress":"10.0.0.1","TunnelNetwork":"10.0.0.0/24","Server":":$PORT","AllowedClients":["bench:bench"]}
EOF
cat >"$WORK/cli.json" <<EOF
{"Server":"$SRV_IP:$PORT","Secret":"bench:bench","NoServerRoute":true}
EOF

echo "implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s"

log "base binary"
start_one "$BASE_BIN"
run_matrix base

log "candidate binary"
start_one "$CAND_BIN"
run_matrix candidate

# Second interleaved round, to separate a real difference from boot drift.
log "base binary (second round)"
start_one "$BASE_BIN"
run_matrix base-r2

log "candidate binary (second round)"
start_one "$CAND_BIN"
run_matrix candidate-r2

log "done"
