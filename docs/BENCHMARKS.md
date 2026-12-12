# Benchmarks: udptunnel vs. WireGuard userspace

Reproducible throughput and CPU numbers for udptunnel and for a userspace
WireGuard implementation (`wireguard-go`), measured in the same topology
with the committed harness [`scripts/bench/compare.sh`](../scripts/bench/compare.sh).
udptunnel is **not** a WireGuard replacement: it does no encryption, and the
two do different work — read these as forwarding speed and CPU cost, not as a
security comparison.

## Results

Receiver throughput (iperf3 TCP) and total container CPU over 5 interleaved
trials per configuration. Ranges are min–max over the 5 trials.

| Streams | Implementation | Throughput median Gbit/s (range) | Container CPU cores (client + server) | Cores per Gbit/s |
| ------: | -------------- | -------------------------------: | ------------------------------------: | ---------------: |
| 1 | Raw network (no tunnel) | 21.02 (18.44–21.16) | 1.94 | 0.10 |
| 1 | udptunnel (GSO/GRO) | 4.72 (4.68–4.77) | 3.00 | 0.63 |
| 1 | udptunnel (no GSO/GRO) | 1.31 (1.30–1.32) | 3.39 | 2.58 |
| 1 | WireGuard-go userspace | 4.70 (4.63–4.72) | 5.64 | 1.20 |
| 4 | Raw network (no tunnel) | 69.67 (62.57–70.90) | 7.03 | 0.10 |
| 4 | udptunnel (GSO/GRO) | 4.68 (4.45–4.75) | 3.08 | 0.66 |
| 4 | udptunnel (no GSO/GRO) | 1.30 (1.29–1.31) | 3.35 | 2.60 |
| 4 | WireGuard-go userspace | 4.40 (4.37–4.41) | 5.52 | 1.26 |

In short: udptunnel with GSO/GRO on (the default) forwards at ~4.7 Gbit/s at
both stream counts using ~3.0 cores (~0.65 cores per Gbit/s). WireGuard-go
reaches similar throughput at one stream and slightly less at four, at about
twice the CPU per bit (~1.2 cores/Gbit/s) — it also encrypts and
authenticates every packet, which udptunnel does not do. Turning GSO/GRO off
drops udptunnel to ~1.3 Gbit/s at ~2.6 cores/Gbit/s: batching raises
throughput about 3.6x and cuts the CPU cost per bit roughly fourfold. The raw bridge
ceiling (no tunnel) is far above both tunnels, so neither is link-bound;
both are bound by userspace forwarding work.

The table above is a dedicated-host comparison for methodology
comparability. On consumer routers (such as GL.iNet travel routers and
DD-WRT/OpenWrt routers) absolute rates will be lower — weaker CPUs and
1500-byte-MTU paths — but the lightweight design (batching, zero
steady-state allocations, and no crypto) is intended for that class of
hardware. No router throughput was measured for this table.

### Optional jumbo-frame experiment (lab/LAN only, not the default)

On the same dedicated host, an interleaved paired A/B compared TUN MTU 1420
against jumbo frames (60 trials: 2 variants × raw/udptunnel-GSO/WireGuard-go
× P=1/P=4 × 5 paired rounds, fresh boots rotated, 5 s trials, CPU capture).
The jumbo topology was proven unfragmented before measuring: a 9000-MTU
bridge verified as `mtu 9000` on both container interfaces, do-not-fragment
pings at 8932 and 8972 bytes succeeding, and host fragmentation counters
unchanged through the run (`IpFragCreates` 153728, `IpFragOKs` 76864).
Udptunnel/raw used TUN/ethernet MTU 8960 (9000 − IP/UDP headroom);
WireGuard-go used 8940 — at 8960 its extra 32-byte header puts outer
datagrams at 9020 bytes over a 9000 bridge, which was verified to deliver
0 bytes to the receiver, so 8940 is its exact no-fragmentation maximum here.

| Streams | Implementation | MTU 1420 median | Jumbo median | Paired ratio (jumbo/1420, median of per-trial ratios) | Cores/Gbit/s 1420 → jumbo |
| ------: | -------------- | --------------: | -----------: | ------------------------: | ------------------------: |
| 1 | udptunnel (GSO/GRO) | 4.72 | 8.91 | 1.88× (1.87–1.94) | 0.63 → 0.34 |
| 4 | udptunnel (GSO/GRO) | 4.58 | 8.30 | 1.82× (1.74–1.85) | 0.67 → 0.35 |
| 1 | WireGuard-go userspace | 4.70 | 7.72 | 1.64× (1.64–1.65) | 1.20 → 0.74 |
| 4 | WireGuard-go userspace | 4.40 | 7.91 | 1.80× (1.78–1.83) | 1.24 → 0.76 |
| 1 | Raw network | 21.02 | 23.86 | 1.13× | 0.08 → 0.07 |
| 4 | Raw network | 69.92 | 86.74 | 1.22× | 0.10 → 0.08 |

Throughput in Gbit/s; ranges: udptunnel jumbo 8.86–8.98 (P=1) and
8.24–8.35 (P=4); the 1420 legs were measured as paired controls in this
same interleaved A/B run, not taken from the main table above.
Retransmits were zero at
P=1 for both tunnel legs; at P=4 udptunnel counted 331–425 (jumbo) vs
617–934 (1420) while WireGuard-go reported zero. A jumbo profile at
8.27 Gbit/s showed the same shape with larger copies: `Syscall6` flat
63.2% server / 73.5% client, `memmove` 13.8% / 8.1%, `tun.tcpGRO`
cumulative 16.9% (server), `tun.gsoSplit` 13.7% (client). **Verdict: PASS**
against the stated threshold (median paired ratio ≥1.15× with no round
below 1.05×, or ≥20% fewer cores/Gbit/s) — both tunnel legs exceeded both
criteria at both stream counts (ratios 1.64–1.88×, cores/Gbit/s down
39–48%). This is optional guidance for verified jumbo LAN/lab underlays
only: keep the 1420 default on 1500-MTU, WAN, and consumer-router paths
where jumbo packets are likely unsupported (see the MTU caveat in
[Method and environment](#method-and-environment) and the README `MTU`
field), and only raise TUN MTU to 8960 when the entire underlay path is
verified 9000 end-to-end (full-size DF ping succeeds, no fragmentation
counters moving).

## Method and environment

- **Topology:** two rootless Podman containers on one dedicated 8-thread
  bare-metal Linux host (Ubuntu 26.04, kernel `7.0.0-44-generic`), each with
  its own TUN device, UDP over a virtual bridge that never touches a
  physical NIC. Governor was `performance` during the runs (restored to
  `schedutil` afterwards); no CPU pinning, no container CPU limits.
- **Runs:** `compare.sh` in interleaved mode (`INTERLEAVE=1`) — every leg
  booted fresh per trial, starting leg rotated by trial/stream count, 5 trials
  of 5 s per configuration, iperf3 TCP at P=1 and P=4 through the tunnel
  (receiver rate), TUN MTU 1420 (raw leg ethernet MTU also 1420). Per-trial
  container CPU is captured from each endpoint's cgroup `cpu.stat` around the
  trial. Image
  `udpt-bench:latest` (from `ubuntu:24.04`, iperf3 3.16 in-container);
  Podman 5.7.0, Go 1.26.8 building both binaries with `CGO_ENABLED=0`;
  wireguard-go pinned at `v0.0.0-20261024220952-b3bc704ef0ee`
  (3 commits after v0.0.20250522), userspace only (no kernel WireGuard). Socket buffers:
  4 MiB requests granted (host maxima 16 MiB).
- **Revision:** measured on the go-reuseport-restored tree (single
  `reuseport.ListenPacket` socket, `github.com/libp2p/go-reuseport` v0.4.0,
  the `7dd32f8`-era tree) prior to the final per-datagram session-lookup
  hoist and `Filter` inlining. The datapath baseline this tree carried was
  the `8988d3b`-era datapath apart from comments at measurement time, so
  these numbers are a conservative pre-optimisation baseline.
- **CPU definitions:** container cores = (client + server cgroup
  `cpu.stat` usage seconds) / measured wall seconds per trial, medians
  shown. This counts user + system CPU charged to each container cgroup
  (tunnel daemon or wireguard-go plus iperf3) and is a **lower bound** on
  host CPU cost: host bridge/kernel work not charged to either container
  cgroup is missed. Cores per Gbit/s is computed per trial (container
  cores / receiver throughput for that trial); the column shows the median
  of those per-trial ratios. The CSV also carries iperf3's own reported
  per-process CPU percent per end (secondary; it excludes the tunnel
  forwarders).

Profile/allocations, in one line each: under saturating load the daemon
profile is syscall-dominated (`Syscall6` roughly two-thirds of samples,
memmove ~5–6%, TUN-library GRO/checksum ~13–15% cumulative, udptunnel's own
flat logic ~1–2%); datapath microbenchmarks report 0 B/op and
0 allocs/op in steady state (the control-path auth parser is the one
deliberate 16 B/1-alloc exception).

## What this does and does not tell you

**Does tell you:**

* The relative speed and CPU cost of two userspace datapaths on identical
  hardware and topology, including the effect of GSO/GRO batching.
* That neither tunnel is link-bound at these rates: both are bound by
  userspace forwarding work per packet (syscalls and copies for udptunnel,
  plus per-packet crypto for WireGuard).

**Does not tell you:**

* Real-world WAN throughput (this bridge has ~0 RTT and no loss; a real
  link is limited by bandwidth-delay product, loss, and TCP windows).
* Anything about security. udptunnel sends **unencrypted** UDP; WireGuard
  authenticates and encrypts every packet. udptunnel is faster and cheaper
  per bit in part because it does not do that work. Use udptunnel only
  under another secure protocol (such as SSH), never as a WireGuard
  substitute.
* Kernel WireGuard performance (not measured; the kernel path is usually
  faster than both userspace paths here).

## Reproducing

```sh
# Interleaved headline run (fresh boot per leg per trial, rotated start,
# CPU capture): 5 trials, 5 s each, streams=1 and 4, raw baseline included.
# The udpt-bench:latest image (ubuntu + iproute2/iperf3) is built on demand by
# profile.sh below; omit IMAGE to use plain ubuntu:24.04 and install packages
# in-container on every boot instead.
INTERLEAVE=1 TRIALS=5 DURATION=5 IMAGE=udpt-bench:latest scripts/bench/compare.sh

# CPU profile under saturating load (pprof -top for both ends).
scripts/bench/profile.sh

# Allocations / per-function cost (no containers needed).
go test -run '^$' -bench . -benchtime=2s -count=3 -benchmem ./...
```

Output is CSV on stdout (the first four columns are the throughput
record; the rest are per-trial CPU):

```
implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s
udptunnel-gso,1,1,4.72,15.1,43.1,5.7,10.5,5.4
...
```

The host must allow rootless containers to create TUN devices
(`--device /dev/net/tun --cap-add NET_ADMIN`); the harness passes both. If
container creation or TUN setup is blocked in your environment, the harness
fails loudly rather than reporting numbers.

## Caveats

* Measured inside rootless Podman containers on one host over a virtual
  bridge — userspace-vs-userspace in containers, not bare metal endpoints
  and not a WAN.
* udptunnel does no crypto and is a forwarding ceiling, not a security
  comparison with WireGuard; neither tunnel is link-bound at these rates.
* Container CPU is a lower bound (see definitions above); absolute Gbit/s
  can drift between whole-matrix runs, so treat the ratios within this
  table as the result.
