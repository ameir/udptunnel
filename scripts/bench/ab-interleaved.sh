#!/usr/bin/env bash
# Fast, per-trial-interleaved A/B for a udptunnel datapath change.
#
# Unlike ab-socket.sh (which runs all trials of one binary, then all of the
# other), this alternates base and candidate on every single trial and fits each
# implementation with its own fresh tunnel each time, so host drift affects both
# equally. It expects a prebuilt image with iproute2/iputils-ping/iperf3 already
# installed (see the comment in the header of the generated Dockerfile below),
# so each tunnel boot is a couple of seconds rather than an apt install.
#
# Usage: ab-interleaved.sh BASE_BIN CANDIDATE_BIN
# Env: TRIALS (default 10), DURATION (default 3), IMAGE (default udpt-bench:latest)
set -euo pipefail

BASE_BIN=${1:?usage: ab-interleaved.sh BASE_BIN CANDIDATE_BIN}
CAND_BIN=${2:?usage: ab-interleaved.sh BASE_BIN CANDIDATE_BIN}
WORK=${WORK:-$(mktemp -d)}
mkdir -p "$WORK"
TRIALS=${TRIALS:-10}
DURATION=${DURATION:-3}
IMAGE=${IMAGE:-udpt-bench:latest}
NET=${NET:-abx-net}
SUBNET=${SUBNET:-192.168.88.0/24}
SRV_IP=192.168.88.2
CLI_IP=192.168.88.3
PORT=18000

cleanup() {
  podman rm -f abx-srv abx-cli >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log() { echo "==> $*" >&2; }

cat >"$WORK/srv.json" <<EOF
{"TunnelAddress":"10.0.0.1","TunnelNetwork":"10.0.0.0/24","Server":":$PORT","AllowedClients":["b:b"]}
EOF
cat >"$WORK/cli.json" <<EOF
{"Server":"$SRV_IP:$PORT","Secret":"b:b","NoServerRoute":true}
EOF

podman network rm "$NET" >/dev/null 2>&1 || true
podman network create --subnet "$SUBNET" "$NET" >/dev/null

boot() {
  local bin=$1
  podman rm -f abx-srv abx-cli >/dev/null 2>&1 || true
  cp "$bin" "$WORK/udptunnel"
  for role in srv cli; do
    local ip=$([ "$role" = srv ] && echo "$SRV_IP" || echo "$CLI_IP")
    podman run -d --name "abx-$role" --network "$NET" --ip "$ip" \
      --device /dev/net/tun --cap-add NET_ADMIN --cap-add NET_RAW \
      -v "$WORK:/w:ro" "$IMAGE" sh -c "exec /w/udptunnel /w/$role.json" >/dev/null
  done
  for _ in $(seq 1 40); do
    if podman exec abx-cli sh -c 'ip -4 addr show | grep -q "inet 10.0.0."' 2>/dev/null &&
       podman exec abx-cli ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "tunnel did not come up" >&2; podman logs abx-srv >&2 || true; exit 1
}

# container_cpu_us <container>: cumulative cgroup usage_usec (user+system)
# for the container's own cgroup, read inside the container. See
# compare.sh for what the delta does and does not capture.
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
# "<gbits> <cli_cpu_pct> <srv_cpu_pct>" (sum_received rate; host_total and
# remote_total CPU percentages of one core). See compare.sh.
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

# one_trial <streams>: emits the CSV tail after implementation,streams,trial:
# gbits,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s
one_trial() {
  local cli_before srv_before cli_after srv_after wall0 wall1 json gbps cli_cpu srv_cpu rest
  podman exec abx-srv sh -c 'pkill iperf3 2>/dev/null||true' || true
  podman exec abx-cli sh -c 'pkill iperf3 2>/dev/null||true' || true
  podman exec abx-srv iperf3 -s -1 -D >/dev/null 2>&1
  sleep 0.5
  cli_before=$(container_cpu_us abx-cli)
  srv_before=$(container_cpu_us abx-srv)
  wall0=$(date +%s%N)
  json=$(podman exec abx-cli iperf3 -J -c 10.0.0.1 -t "$DURATION" -P "$1" 2>/dev/null) || {
    echo "error: iperf3 client failed; aborting trial" >&2
    exit 1
  }
  wall1=$(date +%s%N)
  cli_after=$(container_cpu_us abx-cli)
  srv_after=$(container_cpu_us abx-srv)
  local parsed
  parsed=$(printf '%s' "$json" | parse_iperf_json) || {
    echo "error: cannot parse iperf3 JSON; aborting trial" >&2
    exit 1
  }
  read -r gbps cli_cpu srv_cpu rest <<<"$parsed"
  awk -v cb="$cli_before" -v ca="$cli_after" -v sb="$srv_before" -v sa="$srv_after" \
      -v w0="$wall0" -v w1="$wall1" -v gbps="$gbps" -v cc="$cli_cpu" -v sc="$srv_cpu" \
      'BEGIN {
        if (ca < cb || sa < sb) {
          print "error: negative container CPU delta (cgroup reset?); aborting trial" > "/dev/stderr"
          exit 1
        }
        printf "%s,%s,%s,%.3f,%.3f,%.3f", gbps, cc, sc, (ca-cb)/1000000, (sa-sb)/1000000, (w1-w0)/1000000000
      }'
}

echo "implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s"
for p in 1 4; do
  for t in $(seq 1 "$TRIALS"); do
    # Alternate which binary goes first each trial to cancel any warm-up bias.
    if [ $((t % 2)) -eq 1 ]; then
      boot "$BASE_BIN";      b=$(one_trial "$p"); echo "base,$p,$t,$b"
      boot "$CAND_BIN";      c=$(one_trial "$p"); echo "candidate,$p,$t,$c"
    else
      boot "$CAND_BIN";      c=$(one_trial "$p"); echo "candidate,$p,$t,$c"
      boot "$BASE_BIN";      b=$(one_trial "$p"); echo "base,$p,$t,$b"
    fi
  done
done
log done
