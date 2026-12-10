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
# Output is CSV on stdout: implementation,streams,trial,gbits_per_sec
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

run_matrix() {
  local impl=$1 p trial gbps
  for p in 1 4; do
    for trial in $(seq 1 "$TRIALS"); do
      podman exec ab-srv sh -c 'pkill iperf3 2>/dev/null || true' || true
      podman exec ab-cli sh -c 'pkill iperf3 2>/dev/null || true' || true
      podman exec ab-srv iperf3 -s -1 -D >/dev/null 2>&1
      sleep 1
      gbps=$(podman exec ab-cli iperf3 -f g -c 10.0.0.1 -t "$DURATION" -P "$p" 2>/dev/null \
        | awk '/receiver/ {print $(NF-2)}' | tail -1)
      echo "$impl,$p,$trial,$gbps"
    done
  done
}

cat >"$WORK/srv.json" <<EOF
{"TunnelAddress":"10.0.0.1","TunnelNetwork":"10.0.0.0/24","Server":":$PORT","AllowedClients":["bench:bench"]}
EOF
cat >"$WORK/cli.json" <<EOF
{"Server":"$SRV_IP:$PORT","Secret":"bench:bench","NoServerRoute":true}
EOF

echo "implementation,streams,trial,gbits_per_sec"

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
