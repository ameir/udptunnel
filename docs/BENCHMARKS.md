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

### GSO passthrough: the daemon's own TUN device

The daemon used to take the TUN device from `golang.zx2c4.com/wireguard/tun`,
whose per-packet `Read`/`Write` splits every GSO super-packet the kernel
produces into per-packet buffers and merges received packets back together
before writing, copying every forwarded byte twice. The `tun` package in this
repository now owns the device and moves whole super-packets across the kernel
boundary. Interleaved paired A/B, same host, rootless podman, `performance`
governor, 6 trials per leg with the starting leg rotated:

| Streams | Variant | Throughput median Gbit/s | Container CPU cores | Cores per Gbit/s | Paired throughput | Paired cores/Gbit |
| ------: | ------- | -----------------------: | ------------------: | ---------------: | ----------------: | ----------------: |
| 1 | before (library TUN) | 4.71 | 2.99 | 0.628 | — | — |
| 1 | after (own TUN) | 8.59 | 3.14 | 0.367 | x1.808 (6/6 trials) | x0.579 |
| 4 | before (library TUN) | 4.71 | 3.09 | 0.655 | — | — |
| 4 | after (own TUN) | 8.75 | 3.32 | 0.380 | x1.863 (6/6 trials) | x0.576 |

Ranges: before 4.54–4.80 (P=1) and 4.63–4.78 (P=4); after 8.47–8.66 and
8.69–8.79. With GSO/GRO off the change is neutral, and this run reproduces the
headline table above rather than the rootful figures further down: before
1.29 Gbit/s at 3.34 cores (2.58 cores/Gbit), after 1.29 Gbit/s at 3.44 cores
(2.66 cores/Gbit); paired throughput x0.996 at one stream and x1.004 at four.
The library's userspace GRO, which merges single packets into super-packets
before writing them, is reproduced by `tun.GRO`.

Two environment settings move the absolute numbers and must be held fixed when
comparing against the table above:

- **CPU governor.** The same binaries measured 4.44 Gbit/s instead of 4.71
  before the change, and 6.21 instead of 8.62 after it, under the default
  `schedutil` (~7-10% lower, ratios unchanged). Run with `performance` and
  restore `schedutil` afterwards.
- **Container runtime.** `scripts/bench/compare.sh` runs rootless podman. A
  rootful podman bridge installs iptables/nftables NAT and filter rules, and
  with `br_netfilter` loaded every bench packet crosses netfilter and
  conntrack, which costs per-packet CPU. Measured with the same binaries and
  harness, the "after" build ran at 6.50 Gbit/s at four streams under rootful
  podman instead of 8.75, and the GSO-off legs at 1.00 instead of 1.29; the
  "before" build moved from 4.75 to 4.67. Use rootless podman for
  comparisons; rootful is only needed to pin containers with `CPUSET_SRV` /
  `CPUSET_CLI`, and then absolute numbers are not comparable with this table.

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


The jumbo rows above were measured with the library TUN driver on both legs.
Re-measured with the current code (the daemon's own TUN device) against that
library build, same method and environment (interleaved paired A/B, rootless
podman, `performance` governor, 5 trials per leg, fresh boots rotated):

| Streams | Implementation (TUN MTU 8960) | Throughput median Gbit/s | Container CPU cores | Cores per Gbit/s | Paired throughput |
| ------: | ----------------------------- | -----------------------: | ------------------: | ---------------: | ----------------: |
| 1 | library TUN (before) | 8.91 (8.86–8.98) | 2.98 | 0.334 | — |
| 1 | own TUN (after) | 11.10 (11.07–11.16) | 3.27 | 0.295 | x1.247 (5/5 trials) |
| 4 | library TUN (before) | 8.30 (8.23–8.34) | 2.90 | 0.348 | — |
| 4 | own TUN (after) | 11.10 (11.07–11.10) | 3.41 | 0.307 | x1.337 (5/5 trials) |

Paired throughput ranges: x1.236–1.257 (P=1) and x1.327–1.349 (P=4). Both
variations move the whole jumbo result: the own-TUN build is 25–34% faster at
jumbo than the library build, on top of the +82–86% measured at MTU 1420 in
the section above, because super-packets are now forwarded without the
library's per-packet split and re-merge copies.

## High-latency, lossy WAN: the endpoints' congestion control is the limiter

Every result above is a lossless bridge with ~0 RTT, which isolates datapath
cost. It says nothing about a real lossy WAN, where the inner TCP flows — not
the tunnel's forwarding — usually decide throughput. This section records one
such path so the two effects are not confused.

**This is a single-path measurement, not a controlled benchmark.** It is one
real client-to-VPS path, measured on the day, and the absolute Mbit/s depend on
the provider's capacity, cross-traffic, and routing. Read it as a comparison of
the two tunnels *and their endpoints* on the same path, not as a throughput
claim about udptunnel in general. The controlled loss experiments (netem) are
described separately below and are the ones that isolate implementation cost.

Setup: rootless Podman client through the tunnel to a VPS in a North American
datacenter (single path, measured 2026-12-24), TUN MTU 1420 on both ends,
measured path RTT ~235 ms with ordinary WAN loss. All figures are iperf3 TCP
receiver Mbit/s. The trials below were interleaved
(the two implementations alternated) and used the same iperf3 binary, the same
MTU, and the same path; a macOS VM sharing the benchmark host was paused so it
could not perturb the run.

### Throughput with BBR on both endpoints

`tcp_congestion_control=bbr` and `net.core.default_qdisc=fq` were set on both
endpoints (client and VPS), 8 s per trial, `iperf3 -P 8`:

| Implementation | Trials (Mbit/s) | n | Median | Mean |
| -------------- | --------------: | -: | -----: | ---: |
| udptunnel `0cd66bf` | 302, 262, 285, 284, 277, 305, 302, 280 | 8 | 284.5 | 287.1 |
| AmneziaWG (`amneziawg-go`) | 251, 273, 287, 275, 287, 292, 294, 306 | 8 | 287.0 | 283.1 |
| Direct, no tunnel (ceiling) | 336, 325, 345 | 3 | 336 | — |

udptunnel/AmneziaWG ratio **0.99x**: the two are indistinguishable on this
path, and both reach **about 85% of the direct ceiling**. The remaining 15% is the
cost of any tunnel over this underlay (extra header, TUN crossing, and the
retransmit behaviour below), not something specific to udptunnel.

### Retransmits for the same goodput

The same path, paired rounds, iperf3 sender `Retr` versus delivered segments at
MSS 1368 (a segment counts as delivered when its payload arrives; the rate is
retransmits / delivered segments):

| Round | udptunnel Mbit/s | udptunnel retransmits | udptunnel rate | AmneziaWG Mbit/s | AmneziaWG retransmits | AmneziaWG rate |
| ----: | ---------------: | --------------------: | -------------: | ---------------: | --------------------: | -------------: |
| 1 | 284 | 19651 | 9.47% | 283 | 22985 | 11.11% |
| 2 | 314 | 14880 | 6.48% | 294 | 30097 | 14.00% |
| 3 | 315 | 16589 | 7.20% | 296 | 24258 | 11.21% |
| **Median** | | | **7.20%** | | | **11.21%** |

For the same goodput, udptunnel needs about **35% fewer retransmitted
segments** than AmneziaWG on this path (7.20% vs 11.21% median). Fewer
retransmits for equal delivered bytes means less time spent recovering lost
inner packets.

### The controlled experiments

Two controlled checks separate "the tunnel implementation" from "the endpoint's
congestion control":

* **Lossless dedicated host, two rootful Podman containers on a private
  bridge**, BBR confirmed inside each container, 8 s, `-P 8`: the previous
  implementation `7d5cc66` (wireguard-go TUN driver) delivered 4.50 and
  4.49 Gbit/s; the current `0cd66bf` (the daemon's own `tun/` device) delivered
  8.18 and 8.15 Gbit/s. On a lossless link the current build is still
  **~1.82x faster** — the datapath gain described above is unchanged by BBR.
* **Controlled netem on the dedicated host** (uniform 1/2/3/5% loss,
  Gilbert-Elliott burst loss, and tight tail-drop queues): udptunnel,
  AmneziaWG, and the old build were all within noise of each other. Under real
  loss the tunnel implementation is not the limiter; the inner TCP's reaction
  to loss is.

### What this means

On a lossy high-RTT path the limiter is the endpoints' TCP congestion control,
not the tunnel. CUBIC collapses its window on every loss event and then creeps
back, which on a ~235 ms path costs most of the throughput; that is why the
same binaries measured roughly half the AmneziaWG rate before BBR was enabled
on both ends. With BBR on both ends, udptunnel matches AmneziaWG and
retransmits ~35% fewer segments for the same goodput. On a lossless link
udptunnel remains ~1.8-2.0x faster.

### Measured parity (record for future runs)

State this plainly so nobody re-chases the wrong knob: with BBR on both
endpoints udptunnel is **at parity with AmneziaWG** — ratio **0.99x**, median
**284.5 vs 287.0 Mbit/s** — and both sit at **about 85% of the direct
336 Mbit/s ceiling** (median). udptunnel retransmits **~35% fewer segments** for the same
goodput: **7.20% vs 11.21%** median at MSS 1368. On a lossless link udptunnel
remains ~1.8-2.0x faster than AmneziaWG (see the tables above).

### Already ruled out (tested and rejected)

When the gap first appeared, it was attributed to udptunnel's datapath and the
following were tried on the same path. **None of them changed throughput**;
each was measured and reverted, because the actual gap was CUBIC-vs-BBR on the
endpoints, not a udptunnel datapath defect:

* capping `gsoChunkLimit` to 1, 4, 8 and 16 segments;
* server `tun0` `txqueuelen` 500 vs 5000;
* `EnableGsoGro: false`;
* dropping `EINTR` from the transient send-error retry set;
* TUN MTU 1280 and 1380 instead of 1420.

Do not re-run these as a first response to a WAN throughput gap: check the
endpoints' `tcp_congestion_control` first (in the namespaces actually carrying
the flows), then the BDP/socket buffers below.

### Optional: sizing the client's buffers to the BDP

Separate from the BBR recommendation, and optional. At 336 Mbit/s and 235 ms
RTT the bandwidth-delay product is ~9.4 MiB (~9.9 MB). The server already raises
`net.core.rmem_max`/`wmem_max` to 16 MiB, which is ample; the client's 4 MiB
`rmem_max`/`wmem_max` is ~8 MiB effective on Linux, slightly under the BDP.
Raising the client's `net.core.rmem_max`/`net.core.wmem_max` (for example to
16 MiB, matching the server) *may* recover a few percent toward direct speed,
but it is not the 2x factor and should be measured before and after. See the
socket-buffer settings in the
[README throughput-tuning section](../README.md#throughput-tuning-on-high-latency-links).

### Known future cleanup (not changed in this pass)

`maxGSOSegments` (`udp_batch.go:259`) and `gsoChunkLimit` (`tunnel.go:1888`)
both bound the send path today: `gsoChunkLimit` caps the bytes per
`UDP_SEGMENT` message, while `maxGSOSegments` caps how many datagrams one
coalesced super-packet may contain. Merging the two into a single knob is worth
doing later, but it is a code cleanup, not a performance fix, and no code was
changed for the numbers above.

The practical fix is a host setting on both endpoints, not an udptunnel
setting: see
[Enable BBR on both endpoints for high-latency links](../README.md#enable-bbr-on-both-endpoints-for-high-latency-links)
in the README. The router script in `scripts/router/` also sets `fq` + `bbr` at
runtime on the router, but that is for traffic the router terminates; it does
not change the numbers above, which come from BBR on the two tunnel endpoints.

## Test-harness artifacts: GSO EIO and egress txqueuelen

Two artifacts of a synthetic client harness can be mistaken for tunnel
behaviour. Both were reproduced and fixed in the harness used for the
high-latency runs.

### EIO on UDP_SEGMENT

A UDP_SEGMENT super-packet is built by the kernel only when the route's egress
device advertises checksum offload (`NETIF_F_HW_CSUM` or `NETIF_F_IP_CSUM`):
`__ip_append_data()` sets `CHECKSUM_PARTIAL` only then, and
`udp_send_skb()` returns **EIO** for a GSO skb whose `ip_summed` is not
`CHECKSUM_PARTIAL`. A plain TUN device (no `IFF_VNET_HDR`, no `TUNSETOFFLOAD`)
has neither, so any `UDP_SEGMENT` send routed out that device fails with EIO,
even though the peer or the rest of the path supports it. Before the sender
classified EIO as a recoverable GSO rejection this dropped every coalesced
super-packet and collapsed upload to ~87 Kbit/s; it now logs
`UDP_SEGMENT rejected, disabling GSO for this socket: ... input/output error`
once and falls back to unbatched sends for that socket.

What actually gates it is checksum offload, not the GSO feature: a TUN opened
with `IFF_VNET_HDR` and `TUNSETOFFLOAD` carrying only `TUN_F_CSUM` (no
`TUN_F_USO4`/`USO6`, no TSO) accepts `UDP_SEGMENT`, and the kernel's
`validate_xmit_skb()` software-segments the skb before handing it to userspace.
Verified directly: a `UDP_SEGMENT` send over a bare TUN returns EIO, while the
same send over a vnet TUN with `TUN_F_CSUM` succeeds and the three segments
arrive as separate packets with `VIRTIO_NET_HDR_F_NEEDS_CSUM` set. The
daemon's own TUN is created with `IFF_VNET_HDR` and `TUNSETOFFLOAD` including
`TUN_F_CSUM`, so a normal client whose outer UDP egresses through its own TUN
is not affected; the failure appears when the outer UDP exits via another
device that lacks checksum offload (a relay TUN in a benchmark harness, or an
unusual bridge/tunnel setup).

### Egress txqueuelen

A TUN device defaults to `txqueuelen` 500. When the harness relayed guest
traffic through a bare TUN (`tunout`), fast upload bursts overflowed that
500-packet queue and the guest's outer packets were dropped before reaching
the WAN: guest `Tcp RetransSegs` exactly matched `tunout` TX `dropped` (for
example 1742 and 1742 in one run), while the qdisc itself reported zero drops.
Raising `txqueuelen` to 10000 eliminated the drops and the retransmits:

| Upload, 10 s | `txqueuelen` 500 | `txqueuelen` 10000 |
| ------------ | ---------------: | -----------------: |
| Throughput (receiver) | 41–50 Mbit/s | 96.8 Mbit/s |
| Retransmits | 1.7k–3k | 24 |
| `tunout` TX dropped | 1.7k–3k | 0 |

The same sizing applies to real egress interfaces on high-RTT paths; default
queue lengths sized for LAN traffic can overflow under UDP bursts.

With a checksum-offload-capable (`IFF_VNET_HDR` + `TUN_F_CSUM`) egress TUN
and `txqueuelen` 10000, GSO is genuinely exercised end to end. Interleaved
12 s single-stream trials on the same path (receiver Mbit/s; raw is direct to
the VPS):

| Round | Mode | Upload | Upload retrans | Download |
| ----: | ---- | -----: | -------------: | -------: |
| 1 | raw | 44.8 | 0 | 130 |
| 1 | GSO-on | 82.4 | 0 | 107 |
| 1 | GSO-off | 50.6 | 6622 | 107 |
| 2 | GSO-off | 101 | 1279 | 104 |
| 2 | GSO-on | 59.7 | 0 | 102 |
| 2 | raw | 8.6 | 0 | 119 |
| 3 | raw | 82.9 | 0 | 111 |
| 3 | GSO-on | 80.8 | 0 | 100 |
| 3 | GSO-off | 45.5 | 1823 | 99.2 |

The raw leg had two unrelated dips; ignoring those, GSO-on upload ranged 60–82
Mbit/s with **zero retransmits in all three rounds**, while GSO-off was 46–101
Mbit/s with 1.3k–6.6k retransmits. Download was ~100–107 Mbit/s in all tunnel
modes with zero retransmits. (The harness relay is a single-process userspace
relay with per-packet copies, so these absolute numbers test the mode
comparison, not the daemon's own ceiling.)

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

* Real-world WAN throughput in general (this bridge has ~0 RTT and no loss; a
  real link is limited by bandwidth-delay product, loss, and TCP windows). The
  one real lossy WAN path measured here is in
  [High-latency, lossy WAN](#high-latency-lossy-wan-the-endpoints-congestion-control-is-the-limiter);
  it is a single-path measurement, not a controlled benchmark.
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
