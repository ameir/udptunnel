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
18 Gbit/s single-stream, 42 Gbit/s at four streams), so both tunnels are bound
by userspace forwarding, not by the link. These are loopback-in-containers
numbers, not WAN numbers; treat the ratios, not the absolute Gbit/s, as the
result.

| Implementation     | Streams | Median | Range        | vs. wireguard-go (median) |
| ------------------ | ------: | -----: | ------------ | ------------------------: |
| `raw` (no tunnel)  |       1 | 18.10  | 16.70 – 20.20 |                       —   |
| `raw` (no tunnel)  |       4 | 42.40  | 33.70 – 55.00 |                       —   |
| `udptunnel` (GSO)  |       1 | 3.90   | 3.61 – 4.11  |                     +53%  |
| `udptunnel` (GSO)  |       4 | 3.94   | 3.38 – 4.10  |                     +40%  |
| `udptunnel` (noGSO)|       1 | 1.62   | 1.58 – 1.70  |                     −36%  |
| `udptunnel` (noGSO)|       4 | 1.70   | 1.49 – 1.75  |                     −40%  |
| `wireguard-go`     |       1 | 2.55   | 2.44 – 3.09  |                       —   |
| `wireguard-go`     |       4 | 2.82   | 2.27 – 2.96  |                       —   |

All values are Gbit/s at the iperf3 receiver, 5 interleaved trial rounds of
5 s each (every leg booted fresh per trial, starting leg rotated; see
[Interleaved paired analysis](#interleaved-paired-analysis)). The raw bridge
numbers are the ceiling of this topology (tunnels reach roughly a fifth of it
single-stream and under a tenth at four streams). Turning GSO on versus off is
a 2.4× difference for udptunnel in the paired rounds; that ratio is the most
reliable number here because it comes from the same implementation and
topology. The absolute values drift between runs of the whole matrix (earlier
runs of this same harness gave, for example, udptunnel GSO 3.49–3.85 and
wireguard-go 2.50–2.65 at one stream), so read them as "a few Gbit/s in this
loopback setup", not as a precise figure. Both tunnels are consistently well
below the raw ceiling, which is the point of including it: the bridge is not
the bottleneck.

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
image (for the numbers below, `udpt-bench:latest`, built from
`ubuntu:24.04`; see the environment table), the bridge subnet, the TUN MTU
(`1420`), the tunnel addresses (`10.0.0.1`/`10.0.0.2`) and the `iperf3`
parameters are identical.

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
* Duration: 5 seconds per trial, 5 trial rounds per configuration for the
  numbers below (the sequential default is 3 trials; set `TRIALS` /
  `DURATION` to change it).
* TUN MTU: 1420 on both ends for every run.
* No CPU pinning and no `--cpus`/cgroup CPU limit in any bench script. The
  containers share the host's 8 vCPUs on one shared virtualized host, so the
  scheduler (and any co-tenants) moves work between cores; that adds
  run-to-run noise to the absolute numbers.
* Interleaving: the headline run used `INTERLEAVE=1 TRIALS=5`. For each
  stream count, each trial round boots every leg fresh (new containers and
  network) and runs one trial per leg, with the starting leg rotated by
  trial and stream count, following the `ab-interleaved.sh` pattern. Legs
  sharing a `(streams, trial)` pair were measured adjacently in time, so
  host drift cancels in paired deltas/ratios. The older sequential mode
  (all trials of one leg, then the next) remains the default and confounds
  leg with drift over time. The profile and allocation runs are single
  saturating load / microbenchmarks and are not interleaved; there is no
  leg comparison for drift to confound in them.

### Measurement

For each trial the server runs `iperf3 -s -1` and the client runs
`iperf3 -c 10.0.0.1 -t 5 -P <streams>`. The reported value is iperf3's
**receiver** bitrate, i.e. what actually arrives at the far side of the tunnel
after any loss.

## Results

Raw output is CSV (`implementation,streams,trial,gbits_per_sec`), in
interleaved mode with `trial` = round number. Medians and ranges over
5 rounds:

| Implementation      | Streams | Median | Min   | Max   |
| ------------------- | ------: | -----: | ----: | ----: |
| `raw`               |       1 | 18.10  | 16.70 | 20.20 |
| `raw`               |       4 | 42.40  | 33.70 | 55.00 |
| `udptunnel-gso`     |       1 | 3.90   | 3.61  | 4.11  |
| `udptunnel-gso`     |       4 | 3.94   | 3.38  | 4.10  |
| `udptunnel-nogso`   |       1 | 1.62   | 1.58  | 1.70  |
| `udptunnel-nogso`   |       4 | 1.70   | 1.49  | 1.75  |
| `wireguard-go`      |       1 | 2.55   | 2.44  | 3.09  |
| `wireguard-go`      |       4 | 2.82   | 2.27  | 2.96  |

All values in Gbit/s at the iperf3 receiver.

### Interleaved paired analysis

Per-trial receiver rates (Gbit/s), rounds in measurement order per stream
count (legs within a round were booted and measured adjacently, starting leg
rotated):

| Streams | Trial | raw   | udptunnel-gso | udptunnel-nogso | wireguard-go |
| ------: | ----: | ----: | ------------: | --------------: | -----------: |
|       1 |     1 | 19.40 |          3.90 |            1.62 |         3.09 |
|       1 |     2 | 16.70 |          3.61 |            1.69 |         2.71 |
|       1 |     3 | 18.10 |          3.75 |            1.58 |         2.51 |
|       1 |     4 | 20.20 |          4.11 |            1.70 |         2.55 |
|       1 |     5 | 17.10 |          3.98 |            1.62 |         2.44 |
|       4 |     1 | 52.10 |          3.94 |            1.75 |         2.96 |
|       4 |     2 | 55.00 |          4.10 |            1.70 |         2.65 |
|       4 |     3 | 33.70 |          3.38 |            1.51 |         2.84 |
|       4 |     4 | 39.80 |          4.05 |            1.70 |         2.82 |
|       4 |     5 | 42.40 |          3.78 |            1.49 |         2.27 |

Paired within each round (same streams+trial):

| Comparison | Streams | Paired Δ (Gbit/s), mean [range] | Paired ratio, median [range] |
| ---------- | ------: | ------------------------------: | ---------------------------: |
| GSO − wireguard-go | 1 | +1.21 [+0.81, +1.56] | 1.49× [1.26, 1.63] |
| GSO − wireguard-go | 4 | +1.14 [+0.54, +1.51] | 1.44× [1.19, 1.67] |
| GSO − no-GSO | 1 | +2.23 [+1.92, +2.41] | 2.41× [2.14, 2.46] |
| GSO − no-GSO | 4 | +2.22 [+1.87, +2.40] | 2.38× [2.24, 2.54] |
| no-GSO − wireguard-go | 1 | −1.02 [−1.47, −0.82] | 0.63× [0.52, 0.67] |
| no-GSO − wireguard-go | 4 | −1.08 [−1.33, −0.78] | 0.60× [0.53, 0.66] |

Plainly: the differences exceed the interleaved noise. udptunnel-GSO beat
wireguard-go in all 10 paired rounds (every delta positive, smallest ratio
1.19×), no-GSO lost to wireguard-go in all 10, and the GSO/no-GSO ratio was
2.1–2.5× in every round. No paired comparison crosses zero or 1.0×. Host
drift is visible in the raw P=4 leg (33.7–55.0 Gbit/s) and in the coincident
dip of all legs in some rounds, which is exactly why the paired numbers, not
the raw medians across separate blocks of time, are the headline result.

### Environment and setup used for these numbers

| Item            | Value                                                        |
| --------------- | ------------------------------------------------------------ |
| Host OS         | Ubuntu 26.04.1 LTS                                           |
| Kernel          | `Linux 7.0.0-44-generic x86_64`                              |
| CPU             | AMD EPYC 7K62 48-Core (8 vCPUs visible to the containers)   |
| Tenancy         | Two rootless containers on one shared virtualized host (8 vCPUs of the 48-core part); no CPU pinning and no `--cpus`/cgroup CPU limit in the bench scripts |
| Host RAM        | 15 GiB total (`free -h`; `MemTotal` 16370324 kB) — documentation-time snapshot, see below |
| Go toolchain    | `go1.27.0 linux/amd64`                                       |
| Container tool  | `podman 6.2.1` (rootless)                                    |
| Image           | `udpt-bench:latest` (locally built from `docker.io/library/ubuntu:24.04` with iproute2/iputils-ping/iperf3 3.16 preinstalled, the `profile.sh` pattern; boot scripts still apt-install the same packages) |
| udptunnel rev   | `ad8910b` measured tree (branch `ameir/release-readiness`); datapath Go code is unchanged since `8988d3b` apart from comments — every later commit up to the measured tree is docs/scripts/CI/benchmark tests only (verified with `git diff 8988d3b..ad8910b -- '*.go'` outside test files: comments only), and the commit adding this document's numbers touches only this file |
| wireguard-go    | `v0.0.0-20261024220952-b3bc704ef0ee` (v0.0.20250522)         |
| TUN MTU         | 1420                                                         |
| Bridge (outer) MTU | Raw leg sets the ethernet MTU to 1420; tunnel legs leave the bridge at its default 1500 (TUN MTU 1420 on tunnel legs) |
| Socket buffers  | 4 MiB request granted (`net.core.{r,w}mem_max` = 4 MiB)      |
| TCP sysctls (host) | `net.ipv4.tcp_rmem` = `4096 131072 33554432`, `net.ipv4.tcp_wmem` = `4096 16384 4194304`, `net.core.default_qdisc` = `fq_codel` (documentation-time snapshot, see below) |
| iperf3          | `-t 5 -P {1,4}`, receiver rate, 5 interleaved rounds         |
| iperf3 version (executed) | `iperf 3.16 (cJSON 1.7.15)`, verified in-container (`podman run --rm udpt-bench:latest iperf3 --version`) |
| CPU pinning     | none                                                         |

Two labelling notes. First, the fresh run did **not** capture steal, load
average, or cpu-frequency governor state. A **review-time snapshot** of this
host (taken after the run, during review) showed a load average of
4.58–6.61 on 8 vCPUs and no cpufreq governor sysfs exposed by the VM
("governor: not exposed by hypervisor"); cumulative steal recomputed from
`/proc/stat` (steal field, cumulative since boot) at documentation time is
0.00%. When rechecked at documentation time,
`/sys/devices/system/cpu/cpufreq/policy0/scaling_governor` was likewise
absent. Neither snapshot is a measurement from during the run,
and the split of any run-to-run variance among steal, co-tenant load, and
governor/thermal state cannot be recovered after the fact. Second, the RAM
and TCP-sysctl values in the table above were read on this host at
documentation time (after the run), not during it.

Future runs should record a host snapshot at run time, including the
iperf3 version actually executed inside the container (boot scripts in
non-prebuilt modes apt-install iperf3, so it can drift from the image's):

```sh
uname -a && grep PRETTY_NAME /etc/os-release
lscpu | grep -E 'Model name|CPU\(s\)|Hypervisor|Virtualization'
free -h
cat /proc/loadavg
awk '/^cpu /{total=0; for(i=2;i<=NF;i++) total+=$i; printf "steal %.2f%%\n", 100*$9/total}' /proc/stat
cat /sys/devices/system/cpu/cpufreq/policy0/scaling_governor 2>&1 || echo "governor: not exposed by hypervisor"
sysctl net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.default_qdisc
podman run --rm "$IMAGE" iperf3 --version
```

### Why absolute numbers differ from historical runs

Datapath code cannot explain a slowdown between runs: `udp_batch.go` and
`udp_gso.go` are identical from `36352cd` to HEAD (empty `git diff`), the
`tunnel.go` hunks in that range touch no forwarding function (imports and
the reuseport removal, the socket bind, and auth/session bookkeeping), and
since `8988d3b` the datapath is byte-identical apart from a comment.

The paired evidence agrees. The interleaved v1-vs-v2 A/B (see the regression
check below) measured the two code versions adjacently with differences
within noise (+0.10 Gbit/s at P=1, −0.12 Gbit/s at P=4). The fresh GSO medians
(3.90 / 3.94 Gbit/s at P=1/P=4) are not slower than the prior run's
(3.69 / 3.96), and wireguard-go is similar (2.81→2.55 at P=1, 2.82→2.82 at
P=4). What moved is the code-free raw leg (P=4 median 57.60 → 42.40 Gbit/s,
fresh range 33.7–55.0 Gbit/s) — host/run-condition variance on a shared
container topology with no pinning and no CPU limits, not a tunnel-code
change. The exact split between co-tenant load, steal, governor/thermal
state, and kernel drift on the historical days is unproven and cannot be
recovered without rerunning the same harness on the original hardware;
comparisons should therefore be read as ratios within a topology/run, as
the paired analysis above does.

### Raw baseline

The `raw` leg runs the same two containers with **no tunnel**: plain bridge
traffic between the container IPs, with the ethernet MTU set to 1420 so the
packet size and TCP MSS match the tunnel legs (`MTU` env var in
`compare.sh`, `SKIP_RAW=1` to skip it).

| Streams | raw median | udptunnel GSO | wireguard-go |
| ------: | ---------: | ------------: | -----------: |
|       1 | 18.10 Gbit/s | 3.90 (22% of raw) | 2.55 (14%) |
|       4 | 42.40 Gbit/s | 3.94 (9% of raw)  | 2.82 (7%)  |

The bridge ceiling is an order of magnitude above both tunnels, in both
directions of the comparison. Neither tunnel is link-bound in this topology;
both are bound by userspace forwarding work per packet (syscalls, copies, and
— for WireGuard — crypto). That is also why the tunnel numbers, not the raw
number, are the ones that move when GSO or packet size changes.

### Allocations

Measured with `go test -benchmem` (one op is one batch of 64 packets for the
batch benchmarks, one packet otherwise; medians of 3 runs at 2 s, 179 s total,
PASS). This is a microbenchmark spot-check, not an interleaved leg comparison:

| Benchmark | ns/op (median) | B/op | allocs/op | per packet |
| --------- | -------------: | ---: | --------: | ---------- |
| `AcceptInboundData` | 42.5 | 0 | 0 | 42 ns |
| `AcceptInboundForgedSource` | 45.3 | 0 | 0 | 45 ns |
| `AcceptInboundUnregistered` | 37.3 | 0 | 0 | 37 ns |
| `Filter` (64B and 1420B) | 2.6 / 2.5 | 0 | 0 | ~2.5 ns |
| `ReceiverPackets/Single` | 6.9 | 0 | 0 | 6.9 ns |
| `ReceiverPackets/GROSplit4` | 114.8 | 0 | 0 | ~29 ns |
| `Coalesce/GSO/1420` (batch of 64) | 2,632 | 0 | 0 | ~41 ns |
| `Coalesce/NoGSO/1420` (batch of 64) | 947 | 0 | 0 | ~15 ns |
| `WriteBatch/GSO/1420` (batch of 64) | 37,492 | 0 | 0 | ~586 ns |
| `WriteBatch/NoGSO/1420` (batch of 64) | 149,380 | 0 | 0 | ~2,334 ns |
| `WriteBatch/GSO/64` (batch of 64) | 21,615 | 0 | 0 | ~338 ns |
| `ParseAuthMessage` (control path) | 72–79 | 16 | 1 | — (per message) |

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

`scripts/bench/profile.sh` boots udptunnel with the daemon's built-in
`CPUProfile` enabled, saturates it with iperf3 (4 streams, 20 s of load in a
25 s profile, TUN MTU 1420 / GSO on), and prints `go tool pprof -top` for
each end. It profiles udptunnel only — the harness has no WireGuard
CPU-profile support, so WireGuard's crypto share was **not** measured in
this pass. At the measured 3.53 Gbit/s run:

**Server (receive-heavy), 21.68 s of samples:**

| Function | flat | cumulative |
| -------- | ---: | ---------: |
| `Syscall6` (kernel syscalls) | 64.6% | — |
| `memmove` (copies) | 11.0% | — |
| `memclrNoHeapPointers` | 3.3% | — |
| `tun.tcpGRO` (device GRO + checksum) | — | 14.9% |
| `(*udpBatchReceiver).packets` | 1.1% | 10.3% |
| `(*tunnel).acceptInbound` | 0.3% | 1.7% |
| `forwardInbound` (total) | — | 75.3% |

**Client (send-heavy), 13.52 s of samples:**

| Function | flat | cumulative |
| -------- | ---: | ---------: |
| `Syscall6` (kernel syscalls) | 69.5% | — |
| `memmove` (copies) | 9.3% | — |
| `tun.gsoSplit` (TUN read splitting) | — | 12.5% |
| `(*udpBatchSender).WriteBatch` (total) | — | 46.4% |
| `(*udpBatchSender).coalesce` | 0.3% | 8.4% |
| `(*gsoCoalescer).pack` | 1.0% | 7.9% |

Reading: roughly two-thirds to three-quarters of CPU is kernel syscall time
(TUN reads/writes and UDP `sendmmsg`/`recvmmsg`), about a tenth is copying
(the GSO pack on send and the GRO arena split on receive — both inherent to
batching with virtio headroom), and the WireGuard TUN library's GRO merging
and checksum work is roughly a tenth to an eighth more (`tcpGRO`/`gsoSplit`
cumulative, checksums included). udptunnel's own Go logic is ~2% flat at
each end (`packets` 1.1% + `acceptInbound` 0.3% server-side; `pack` 1.0% +
`coalesce` 0.3% client-side; the larger cumulative figures for its entry
points are the syscalls/copies/TUN-library work underneath them).
`mallocgc` cumulative is 0.09% server / 0.07% client, corroborating the
zero-allocation benchmarks.

**Improvements verdict: none warranted in udptunnel's own code, and no
code was changed.** The profile again shows the hot path is kernel/TUN-
library bound, not bound by udptunnel logic: there is no simple, hot-path-
safe fix in udptunnel's own functions to make. The remaining costs are the
syscall count batching already minimizes and the copies batching inherently
needs, and the obvious micro-alternatives (raw `unix.Sendmmsg` instead of
`x/net`'s packer, disabling TUN GRO) trade a small pack cost for more
syscalls or more complexity — the wrong direction per this profile, and
exactly what the owner constraint ("simple architecture; no optimization
without measured benefit") rules out. Any future candidate would need an
interleaved A/B win beyond noise before landing; nothing here clears the
bar for even proposing one.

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
# Default (sequential): 3 trials, 5s each, streams=1 and 4. Includes the
# raw baseline (SKIP_RAW=1 to skip it, MTU=1420 to change the matched MTU).
scripts/bench/compare.sh

# Recommended for headline numbers: interleaved rounds (fresh boot per leg
# per trial, starting leg rotated, legs paired by trial round). This is how
# the numbers above were measured (with IMAGE=udpt-bench:latest, a local
# ubuntu:24.04-derived image with iproute2/iperf3 preinstalled, to keep the
# 40 boots fast; the default ubuntu:24.04 image also works).
INTERLEAVE=1 TRIALS=5 DURATION=5 IMAGE=udpt-bench:latest scripts/bench/compare.sh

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
* WireGuard was profiled for throughput only: `profile.sh` profiles
  udptunnel (its built-in `CPUProfile`), so no WireGuard crypto-time split
  is claimed.
* Two earlier interleaved attempts this pass aborted at P=4 trial 2 on the
  raw leg (exit 127: the server's `iperf3` was not yet installed when the
  trial started — a readiness race in `wait_raw`, which only pinged). The
  harness now waits for `iperf3`/`ip` on both raw-leg containers, the
  partial CSVs were discarded unused, and the tables above are from the
  subsequent clean, complete 40-trial run.
