# Benchmarks: udptunnel vs. WireGuard userspace

This document gives reproducible throughput numbers for udptunnel and for a
userspace WireGuard implementation (`wireguard-go`), measured in the same
topology on the same machine. It is meant to answer "how does the forwarding
path compare?" honestly — not to claim a winner. udptunnel is **not** a
WireGuard replacement: it does no encryption, and the two do different work.
See [What this does and does not tell you](#what-this-does-and-does-not-tell-you).

Everything here comes from the committed harness
[`scripts/bench/compare.sh`](../scripts/bench/compare.sh), so you can rerun it
and get the same order of magnitude. The harness builds both binaries from
source, brings up the two tunnel endpoints in containers, and runs `iperf3`
across the tunnel.

## TL;DR

On the machine described below, forwarding iperf3 TCP across the tunnel,
udptunnel with GSO/GRO on (the default) is faster than userspace WireGuard at
both one and four streams, in the same topology. Turning udptunnel's GSO/GRO
off more than halves its throughput, which matches the README's tuning advice.
The no-tunnel bridge ceiling in the same setup is far above both (about
19 Gbit/s single-stream, 58 Gbit/s at four streams), so both tunnels are bound
by userspace forwarding, not by the link. These are loopback-in-containers
numbers, not WAN numbers; treat the ratios, not the absolute Gbit/s, as the
result.

| Implementation     | Streams | Median | Range        | vs. wireguard-go (median) |
| ------------------ | ------: | -----: | ------------ | ------------------------: |
| `raw` (no tunnel)  |       1 | 19.10  | 17.00 – 19.80 |                       —   |
| `raw` (no tunnel)  |       4 | 57.60  | 56.60 – 57.90 |                       —   |
| `udptunnel` (GSO)  |       1 | 3.69   | 3.19 – 3.82  |                     +31%  |
| `udptunnel` (GSO)  |       4 | 3.96   | 3.94 – 4.15  |                     +40%  |
| `udptunnel` (noGSO)|       1 | 1.69   | 1.66 – 1.79  |                     −40%  |
| `udptunnel` (noGSO)|       4 | 1.66   | 1.58 – 1.67  |                     −41%  |
| `wireguard-go`     |       1 | 2.81   | 2.53 – 2.98  |                       —   |
| `wireguard-go`     |       4 | 2.82   | 2.81 – 2.93  |                       —   |

All values are Gbit/s at the iperf3 receiver, 3 trials of 5 s each. The raw
bridge numbers are the ceiling of this topology (tunnels reach roughly a fifth
of it single-stream and a fifteenth at four streams). Turning GSO on versus off
is a 2.2–2.4× difference for udptunnel; that ratio is the most reliable number
here because it comes from the same implementation and topology. The absolute
values drift between runs of the whole matrix (earlier runs of this same harness
gave, for example, udptunnel GSO 3.49–3.85 and wireguard-go 2.50–2.65 at one
stream), so read them as "a few Gbit/s in this loopback setup", not as a precise
figure. Both tunnels are consistently well below the raw ceiling, which is the
point of including it: the bridge is not the bottleneck.

> **These numbers are not a security or feature comparison.** udptunnel is
> faster partly because it does **no encryption**; WireGuard authenticates and
> encrypts every packet. udptunnel must only be used under another secure
> protocol such as SSH. See [What this does and does not tell
> you](#what-this-does-and-does-not-tell-you).

## Methodology

### Topology

```
        host (one physical machine)
        ┌───────────────────────────────────────────────┐
        │  podman bridge 192.168.88.0/24                 │
        │                                                │
        │  container "srv"            container "cli"    │
        │  192.168.88.2               192.168.88.3       │
        │  tun0 10.0.0.1/24            tun0 10.0.0.2/24  │
        │  └──────────── tunnel ───────────┘             │
        │        (UDP over the bridge)                   │
        └───────────────────────────────────────────────┘
```

The two endpoints are separate containers, each with its own network
namespace and its own TUN device, exactly as two hosts behind a router would
be. The UDP underlay crosses a virtual bridge, so it never touches a physical
NIC; this isolates the tunnel datapath from host networking.

### What is compared

| Run                     | Implementation                                    | Crypto |
| ----------------------- | ------------------------------------------------- | ------ |
| `raw`                   | no tunnel: bridge traffic, ethernet MTU = tunnel MTU | —    |
| `udptunnel-gso`         | this repo, GSO/GRO on (the default)               | none   |
| `udptunnel-nogso`       | this repo, `DisableGsoGro: true`                  | none   |
| `wireguard-go`          | `golang.zx2c4.com/wireguard`, the userspace impl. | Noise  |

Only the tunnel binary and its config differ between runs. The container
image (`ubuntu:24.04`), the bridge subnet, the TUN MTU (`1420`), the tunnel
addresses (`10.0.0.1`/`10.0.0.2`) and the `iperf3` parameters are identical.

### SO_REUSEPORT decision

The server binds with `net.ListenUDP`, not `SO_REUSEPORT`. `SO_REUSEPORT`
would let a second instance bind the same port silently and split traffic
between the two, whereas a single-socket daemon wants a loud "address already
in use" so it never runs two owners of one port. To confirm dropping it costs
nothing, a base binary with `reuseport.ListenPacket` and a candidate with
`net.ListenUDP` were compared with `scripts/bench/ab-interleaved.sh`, which
alternates the two binaries on every trial against a prebuilt image so host
drift cancels out (8 trials per stream each):

| Streams | reuseport median | net.ListenUDP median | paired mean delta |
| ------: | ---------------: | -------------------: | ----------------: |
|       1 | 3.76 Gbit/s      | 3.76 Gbit/s          | −0.21 Gbit/s      |
|       4 | 3.79 Gbit/s      | 3.83 Gbit/s          | +0.17 Gbit/s      |

The medians are identical at one stream and the paired deltas are small and of
opposite sign, i.e. within noise. `SO_REUSEPORT` is a bind-time flag with no
effect on the steady-state datapath, so this is the expected result. The
ownership guarantee is worth more than an unmeasurable throughput difference.

### WireGuard version

The harness builds `wireguard-go` from the same module version udptunnel
already depends on for its TUN device, pinned in `scripts/bench/compare.sh`:

```
golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee   (wireguard-go v0.0.20250522)
```

The kernel WireGuard module was **not** used. The comparison is userspace to
userspace on purpose: udptunnel forwards in userspace, so the fair peer is a
userspace WireGuard, not the in-kernel one. A kernel-WireGuard comparison would
mostly measure the kernel's crypto and GRO, not this tunnel.

### Packet sizes and parameters

* Transport: TCP through the tunnel (`iperf3`).
* Streams: `P=1` and `P=4`, to separate single-flow window effects from
  aggregate forwarding cost.
* Duration: 5 seconds per trial (3 trials per configuration at the time of
  writing; set `TRIALS` / `DURATION` to change it).
* TUN MTU: 1420 on both ends for every run.
* No CPU pinning. The containers share the host's 8 vCPUs, so the scheduler
  moves work between cores; that adds run-to-run noise to the absolute numbers.

### Measurement

For each trial the server runs `iperf3 -s -1` and the client runs
`iperf3 -c 10.0.0.1 -t 5 -P <streams>`. The reported value is iperf3's
**receiver** bitrate, i.e. what actually arrives at the far side of the tunnel
after any loss.

## Results

Raw output is CSV (`implementation,streams,trial,gbits_per_sec`). Medians and
ranges over 3 trials:

| Implementation      | Streams | Median | Min   | Max   |
| ------------------- | ------: | -----: | ----: | ----: |
| `raw`               |       1 | 19.10  | 17.00 | 19.80 |
| `raw`               |       4 | 57.60  | 56.60 | 57.90 |
| `udptunnel-gso`     |       1 | 3.69   | 3.19  | 3.82  |
| `udptunnel-gso`     |       4 | 3.96   | 3.94  | 4.15  |
| `udptunnel-nogso`   |       1 | 1.69   | 1.66  | 1.79  |
| `udptunnel-nogso`   |       4 | 1.66   | 1.58  | 1.67  |
| `wireguard-go`      |       1 | 2.81   | 2.53  | 2.98  |
| `wireguard-go`      |       4 | 2.82   | 2.81  | 2.93  |

All values in Gbit/s at the iperf3 receiver.

### Environment and setup used for these numbers

| Item            | Value                                                        |
| --------------- | ------------------------------------------------------------ |
| Host OS         | Ubuntu 26.04.1 LTS                                           |
| Kernel          | `Linux 7.0.0-44-generic x86_64`                              |
| CPU             | AMD EPYC 7K62 48-Core (8 vCPUs visible to the containers)   |
| Go toolchain    | `go1.27.0 linux/amd64`                                       |
| Container tool  | `podman 6.2.1` (rootless)                                    |
| Image           | `docker.io/library/ubuntu:24.04`                             |
| udptunnel rev   | `8988d3b` datapath code (branch `ameir/release-readiness`)  |
| wireguard-go    | `v0.0.0-20261024220952-b3bc704ef0ee` (v0.0.20250522)         |
| TUN MTU         | 1420                                                         |
| Socket buffers  | 4 MiB request granted (`net.core.{r,w}mem_max` = 4 MiB)      |
| iperf3          | `-t 5 -P {1,4}`, receiver rate, 3 trials                     |
| CPU pinning     | none                                                         |

### Raw baseline

The `raw` leg runs the same two containers with **no tunnel**: plain bridge
traffic between the container IPs, with the ethernet MTU set to 1420 so the
packet size and TCP MSS match the tunnel legs (`MTU` env var in
`compare.sh`, `SKIP_RAW=1` to skip it).

| Streams | raw median | udptunnel GSO | wireguard-go |
| ------: | ---------: | ------------: | -----------: |
|       1 | 19.10 Gbit/s | 3.69 (19% of raw) | 2.81 (15%) |
|       4 | 57.60 Gbit/s | 3.96 (7% of raw)  | 2.82 (5%)  |

The bridge ceiling is an order of magnitude above both tunnels, in both
directions of the comparison. Neither tunnel is link-bound in this topology;
both are bound by userspace forwarding work per packet (syscalls, copies, and
— for WireGuard — crypto). That is also why the tunnel numbers, not the raw
number, are the ones that move when GSO or packet size changes.

### Allocations

Measured with `go test -benchmem` (one op is one batch of 64 packets for the
batch benchmarks, one packet otherwise; medians of 3 runs at 2 s):

| Benchmark | ns/op (median) | B/op | allocs/op | per packet |
| --------- | -------------: | ---: | --------: | ---------- |
| `AcceptInboundData` | 42.3 | 0 | 0 | 42 ns |
| `Filter` (64B and 1420B) | 2.5 | 0 | 0 | 2.5 ns |
| `ReceiverPackets/Single` | 6.6 | 0 | 0 | 6.6 ns |
| `ReceiverPackets/GROSplit4` | 110.8 | 0 | 0 | ~28 ns |
| `Coalesce/GSO/1420` (batch of 64) | 2,610 | 0 | 0 | ~41 ns |
| `Coalesce/NoGSO/1420` (batch of 64) | 956 | 0 | 0 | ~15 ns |
| `WriteBatch/GSO/1420` (batch of 64) | 39,072 | 0 | 0 | ~610 ns |
| `WriteBatch/NoGSO/1420` (batch of 64) | 150,889 | 0 | 0 | ~2,360 ns |
| `WriteBatch/GSO/64` (batch of 64) | 22,430 | 0 | 0 | ~350 ns |
| `ParseAuthMessage` (control path) | 70–80 | 16 | 1 | — (per message) |

The datapath is allocation-free in steady state: every hot-path benchmark
reports **0 B/op, 0 allocs/op**. Buffers, message slices, the GSO arena, and
the receiver arena are all reused across iterations; the only allocations a
`-memprofile` of these benchmarks attributes to the datapath are one-time
setup (auth construction, packet fixtures). The single deliberate allocation
outside setup is `parseAuthMessage`'s one secret-string copy (16 B, 1 alloc),
which is the map key consumed immediately on the control path — not the
datapath — and is what replaced the previous whole-payload `string()` +
`strings.Split` (N+1 allocations). Reproduce with:

```sh
go test -run '^$' -bench . -benchtime=2s -count=3 -benchmem ./...
go test -run '^$' -bench 'BenchmarkWriteBatch/GSO/1420' -benchtime=2s \
  -memprofile=/tmp/mem.prof ./... && go tool pprof -top -sample_index=alloc_objects /tmp/mem.prof
```

### Profiling findings

`scripts/bench/profile.sh` boots the tunnel with the daemon's built-in
`CPUProfile` enabled, saturates it with iperf3 (4 streams, 20 s of load in a
25 s profile), and prints `go tool pprof -top` for each end. At the measured
3.86 Gbit/s run:

**Server (receive-heavy), 22.4 s of samples:**

| Function | flat | cumulative |
| -------- | ---: | ---------: |
| `Syscall6` (kernel syscalls) | 65.6% | — |
| `memmove` (copies) | 10.4% | — |
| `tun.tcpGRO` (device GRO + checksum) | — | 14.3% |
| `(*udpBatchReceiver).packets` | 0.8% | 9.4% |
| `(*tunnel).acceptInbound` | 0.5% | 2.2% |
| `forwardInbound` (total) | — | 75.3% |

**Client (send-heavy), 13.6 s of samples:**

| Function | flat | cumulative |
| -------- | ---: | ---------: |
| `Syscall6` (kernel syscalls) | 72.2% | — |
| `memmove` (copies) | 7.9% | — |
| `tun.gsoSplit` (TUN read splitting) | — | 10.6% |
| `(*udpBatchSender).WriteBatch` (total) | — | 45.6% |
| `(*udpBatchSender).coalesce` | — | 6.6% |
| `(*gsoCoalescer).pack` | 0.3% | 5.9% |

Reading: roughly two-thirds to three-quarters of CPU is kernel syscall time
(TUN reads/writes and UDP `sendmmsg`/`recvmmsg`), about a tenth is copying
(the GSO pack on send and the GRO arena split on receive — both inherent to
batching with virtio headroom), and the WireGuard TUN library's GRO merging
and checksum work is roughly a tenth more. udptunnel's own Go logic
(`acceptInbound`, `coalesce`, filtering, parsing) is a few percent. No
clear, simple hot-path fix emerged: the remaining costs are the syscall
count batching already minimizes and the copies batching inherently needs,
and the obvious micro-alternatives (raw `unix.Sendmmsg` instead of `x/net`'s
packer, disabling TUN GRO) trade a small pack cost for more syscalls or more
complexity, which the profile says is the wrong direction. Consistent with
the owner constraint (simple architecture, no new per-packet work without
measured benefit), **no hot-path change was made from this profile**;
`mallocgc` is ~0.4%, corroborating the zero-allocation benchmarks.

### Datapath regression check (control-path hardening)

The auth rate limiter, allocation-light auth parser, and `net.ListenUDP`
change touch only the control path and the socket bind, but were verified
against the datapath anyway with `scripts/bench/ab-interleaved.sh`
(pre-`8988d3b` binary as base, current binary as candidate, alternating per
trial, 16 paired trials per stream count across two rounds):

| Streams | v1 median | v2 median | paired mean (v2−v1) |
| ------: | --------: | --------: | ------------------: |
|       1 | 3.71 | 3.82 | +0.10 Gbit/s |
|       4 | 3.99 | 3.85 | −0.12 Gbit/s |

The deltas are small, of opposite sign, and within run-to-run noise: no
measurable datapath regression from the control-path hardening or the socket
change, as expected since neither lies on the forwarding path.

## What this does and does not tell you

**Does tell you:**

* The relative cost of two userspace datapaths on identical hardware.
* That udptunnel's GSO/GRO batching materially changes its throughput (the
  on/off ratio is the robust part of this data).
* That neither tunnel is link-bound at these rates: both are bound by
  userspace forwarding work per packet — syscalls and copies for udptunnel,
  plus per-packet crypto for WireGuard.

**Does not tell you:**

* Real-world WAN throughput. A bridge inside one machine has ~0 RTT and no
  loss; a real link is limited by the bandwidth-delay product, loss, and the
  endpoints' TCP windows. See the README's throughput-tuning section.
* Anything about security. udptunnel sends **unencrypted** UDP; WireGuard
  authenticates and encrypts every packet. udptunnel is faster in part because
  it does not do that work. Use udptunnel only under another secure protocol
  (such as SSH), never as a WireGuard substitute.
* Kernel WireGuard performance. If you want that comparison, install the
  `wireguard` kernel module and swap the endpoint bring-up in the harness; the
  kernel path is usually faster than both userspace paths here.

## Reproducing

From a checkout, with `podman`, a Go toolchain, and internet access from the
containers:

```sh
# Default: 3 trials, 5s each, streams=1 and 4. Includes the raw baseline
# (SKIP_RAW=1 to skip it, MTU=1420 to change the matched MTU).
scripts/bench/compare.sh

# More trials, longer runs.
TRIALS=5 DURATION=10 scripts/bench/compare.sh

# Different bridge subnet or image.
SUBNET=192.168.99.0/24 IMAGE=docker.io/library/debian:stable scripts/bench/compare.sh

# Allocations and per-function cost (no containers needed).
go test -run '^$' -bench . -benchtime=2s -count=3 -benchmem ./...

# CPU profile under saturating load (prints pprof -top for both ends).
scripts/bench/profile.sh

# A/B one datapath change, alternating binaries per trial.
scripts/bench/ab-interleaved.sh BASE_BIN CANDIDATE_BIN
```

Output is CSV on stdout:

```
implementation,streams,trial,gbits_per_sec
udptunnel-gso,1,1,3.45
...
```

The host must allow rootless containers to create TUN devices
(`--device /dev/net/tun --cap-add NET_ADMIN`); the harness passes both. If
container creation or TUN setup is blocked in your environment, the harness
fails loudly rather than reporting numbers.

## Caveats specific to this run

* Measured inside rootless Podman containers, not on bare metal or across a
  real network.
* The host's `net.core.rmem_max`/`wmem_max` were 4 MiB, which is exactly what
  both tunnels request, so their 4 MiB socket-buffer request took effect
  without the sysctl tuning the README describes for production.
* `udptunnel` and `wireguard-go` were built with the same Go toolchain
  (see the results header) and `CGO_ENABLED=0`.
* iperf3 reports the receiver rate; sender-side rates were consistently within
  a few percent and are omitted.
