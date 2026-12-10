#!/usr/bin/env bash
# Profile udptunnel under saturating load and print the top CPU consumers.
#
# Boots the usual two-container tunnel with the daemon's built-in CPU
# profiling enabled (CPUProfile/CPUProfileSeconds config), drives iperf3
# through it for PROFILE_SECONDS, then pulls the .prof files out and prints
# `go tool pprof -top` for each end. The Go CPU profiler attributes kernel
# time spent in syscalls to the calling goroutine, so the split between
# syscall, copying, and Go logic shows up without needing perf or root on
# the host.
#
# Usage:
#   scripts/bench/profile.sh [UDPTUNNEL_BIN] [OUTDIR]
# Env: DURATION (iperf seconds, default 20), STREAMS (default 4),
#      PROFILE_SECONDS (default 25), IMAGE (default udpt-bench:latest;
#      built from docker.io/library/ubuntu:24.04 if missing)
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${1:-}
OUTDIR=${2:-$(mktemp -d)}
DURATION=${DURATION:-20}
STREAMS=${STREAMS:-4}
PROFILE_SECONDS=${PROFILE_SECONDS:-25}
IMAGE=${IMAGE:-udpt-bench:latest}
NET=${NET:-prof-net}
SUBNET=${SUBNET:-192.168.88.0/24}
SRV_IP=192.168.88.2
CLI_IP=192.168.88.3
PORT=18000
WORK=$(mktemp -d)
mkdir -p "$WORK" "$OUTDIR"

cleanup() {
  podman rm -f prof-srv prof-cli >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log() { echo "==> $*" >&2; }

if [ -n "$BIN" ]; then
  cp "$BIN" "$WORK/udptunnel"
else
  ( cd "$REPO" && CGO_ENABLED=0 go build -o "$WORK/udptunnel" . )
fi

if ! podman image exists "$IMAGE"; then
  log "building $IMAGE (ubuntu + iproute2/iperf3)"
  podman build -t "$IMAGE" - <<'EOF' >/dev/null
FROM docker.io/library/ubuntu:24.04
RUN apt-get -qq update && apt-get -qq install -y iproute2 iputils-ping iperf3 >/dev/null 2>&1 && rm -rf /var/lib/apt/lists/*
EOF
fi

# Distinct profile paths and a writable workdir (config lives in $WORK too).
cat >"$WORK/srv.json" <<EOF
{"TunnelAddress":"10.0.0.1","TunnelNetwork":"10.0.0.0/24","Server":":$PORT","AllowedClients":["bench:bench"],"CPUProfile":"/w/srv.prof","CPUProfileSeconds":$PROFILE_SECONDS}
EOF
cat >"$WORK/cli.json" <<EOF
{"Server":"$SRV_IP:$PORT","Secret":"bench:bench","NoServerRoute":true,"CPUProfile":"/w/cli.prof","CPUProfileSeconds":$PROFILE_SECONDS}
EOF

podman network rm "$NET" >/dev/null 2>&1 || true
podman network create --subnet "$SUBNET" "$NET" >/dev/null
for role in srv cli; do
  ip=$([ "$role" = srv ] && echo "$SRV_IP" || echo "$CLI_IP")
  podman run -d --name "prof-$role" --network "$NET" --ip "$ip" \
    --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW \
    -v "$WORK:/w" "$IMAGE" sh -c "exec /w/udptunnel /w/$role.json" >/dev/null
done

log "waiting for tunnel"
for _ in $(seq 1 60); do
  if podman exec prof-cli sh -c 'ip -4 addr show | grep -q "inet 10.0.0."' 2>/dev/null &&
     podman exec prof-cli ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

log "loading: iperf3 -P $STREAMS for ${DURATION}s (profiles run ${PROFILE_SECONDS}s)"
podman exec prof-srv iperf3 -s -1 -D >/dev/null 2>&1
sleep 1
podman exec prof-cli iperf3 -c 10.0.0.1 -t "$DURATION" -P "$STREAMS" 2>/dev/null \
  | grep -E 'receiver' | tail -1 >&2 || true

# Give the timers time to flush both profiles.
log "waiting for profiles to flush"
for _ in $(seq 1 40); do
  if [ -s "$WORK/srv.prof" ] && [ -s "$WORK/cli.prof" ]; then break; fi
  sleep 1
done

for end in srv cli; do
  if [ -s "$WORK/$end.prof" ]; then
    cp "$WORK/$end.prof" "$OUTDIR/$end.prof"
    log "--- pprof top: $end (${OUTDIR}/$end.prof) ---"
    go tool pprof -top -nodecount=25 "$OUTDIR/$end.prof" 2>&1 | tail -n +1 >&2
  else
    log "WARNING: no profile for $end"
  fi
done
echo "profiles in $OUTDIR" >&2
