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
17.6 Gbit/s single-stream, 55.8 Gbit/s at four streams), so both tunnels are
bound by userspace forwarding, not by the link. These are loopback-in-containers
numbers, not WAN numbers; treat the ratios, not the absolute Gbit/s, as the
result. Per-trial CPU usage is now captured alongside throughput (see
[CPU per run](#cpu-per-run)): udptunnel-GSO used about 0.55 container cores
per Gbit/s at both stream counts, roughly half wireguard-go's ~1.2.

| Implementation     | Streams | Median | Range        | vs. wireguard-go (median) |
| ------------------ | ------: | -----: | ------------ | ------------------------: |
| `raw` (no tunnel)  |       1 | 17.55  | 13.00 – 17.78 |                       —   |
| `raw` (no tunnel)  |       4 | 55.80  | 48.39 – 57.56 |                       —   |
| `udptunnel` (GSO)  |       1 | 3.70   | 2.52 – 3.87  |                     +60%  |
| `udptunnel` (GSO)  |       4 | 4.00   | 3.87 – 4.36  |                     +51%  |
| `udptunnel` (noGSO)|       1 | 1.67   | 1.25 – 1.77  |                     −28%  |
| `udptunnel` (noGSO)|       4 | 1.67   | 1.64 – 1.80  |                     −37%  |
| `wireguard-go`     |       1 | 2.31   | 1.28 – 2.95  |                       —   |
| `wireguard-go`     |       4 | 2.65   | 2.49 – 2.92  |                       —   |

All values are Gbit/s at the iperf3 receiver, 5 interleaved trial rounds of
5 s each (every leg booted fresh per trial, starting leg rotated; see
[Interleaved paired analysis](#interleaved-paired-analysis)). The raw bridge
numbers are the ceiling of this topology (tunnels reach roughly a fifth of it
single-stream and under a tenth at four streams). Turning GSO on versus off is
a 2.2–2.4× difference for udptunnel in the paired rounds; that ratio is the most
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

The UDP socket binds with `reuseport.ListenPacket` (`SO_REUSEPORT`,
`github.com/libp2p/go-reuseport` v0.4.0) as a single socket, as upstream
udptunnel did — restored per owner decision after an interim period using
`net.ListenUDP`. The accepted trade-off: `SO_REUSEPORT` lets a second
same-euid instance bind the same port silently and split traffic between the
two, instead of failing loudly with "address already in use". To confirm the
listen mechanism itself costs nothing either way, a base binary with
`reuseport.ListenPacket` and a candidate with `net.ListenUDP` were compared
with `scripts/bench/ab-interleaved.sh`, which alternates the two binaries on
every trial against a prebuilt image so host drift cancels out (8 trials per
stream each):

| Streams | reuseport median | net.ListenUDP median | paired mean delta |
| ------: | ---------------: | -------------------: | ----------------: |
|       1 | 3.76 Gbit/s      | 3.76 Gbit/s          | −0.21 Gbit/s      |
|       4 | 3.79 Gbit/s      | 3.83 Gbit/s          | +0.17 Gbit/s      |

The medians are identical at one stream and the paired deltas are small and of
opposite sign, i.e. within noise. `SO_REUSEPORT` is a bind-time flag with no
effect on the steady-state datapath, so this is the expected result either
way. A separate multi-socket concurrent-receiver prototype (N sockets, tested
on the dedicated host below) was also within noise and was not adopted; the
restored design is the original single `reuseport.ListenPacket` socket.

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
`iperf3 -c 10.0.0.1 -t 5 -P <streams>` with JSON output (`-J`). The reported
throughput is iperf3's **receiver** bitrate (`sum_received`, i.e. what
actually arrives at the far side of the tunnel after any loss). The harness
also records, per trial, iperf3's reported CPU (client and server process)
and each endpoint container's cgroup CPU-time delta over the trial; see
[CPU per run](#cpu-per-run) for definitions and limits.

## Results

Raw output is CSV
(`implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s`;
the first four columns are the historical throughput record), in interleaved
mode with `trial` = round number. Medians and ranges over 5 rounds:

| Implementation      | Streams | Median | Min   | Max   |
| ------------------- | ------: | -----: | ----: | ----: |
| `raw`               |       1 | 17.55  | 13.00 | 17.78 |
| `raw`               |       4 | 55.80  | 48.39 | 57.56 |
| `udptunnel-gso`     |       1 | 3.70   | 2.52  | 3.87  |
| `udptunnel-gso`     |       4 | 4.00   | 3.87  | 4.36  |
| `udptunnel-nogso`   |       1 | 1.67   | 1.25  | 1.77  |
| `udptunnel-nogso`   |       4 | 1.67   | 1.64  | 1.80  |
| `wireguard-go`      |       1 | 2.31   | 1.28  | 2.95  |
| `wireguard-go`      |       4 | 2.65   | 2.49  | 2.92  |

All values in Gbit/s at the iperf3 receiver.

### Interleaved paired analysis

Per-trial receiver rates (Gbit/s), rounds in measurement order per stream
count (legs within a round were booted and measured adjacently, starting leg
rotated):

| Streams | Trial | raw   | udptunnel-gso | udptunnel-nogso | wireguard-go |
| ------: | ----: | ----: | ------------: | --------------: | -----------: |
|       1 |     1 | 13.00 |          2.52 |            1.25 |         1.28 |
|       1 |     2 | 17.53 |          3.20 |            1.67 |         1.79 |
|       1 |     3 | 17.78 |          3.70 |            1.66 |         2.58 |
|       1 |     4 | 17.55 |          3.80 |            1.67 |         2.31 |
|       1 |     5 | 17.59 |          3.87 |            1.77 |         2.95 |
|       4 |     1 | 48.39 |          3.89 |            1.67 |         2.65 |
|       4 |     2 | 49.22 |          3.87 |            1.64 |         2.49 |
|       4 |     3 | 55.80 |          4.36 |            1.80 |         2.56 |
|       4 |     4 | 57.56 |          4.00 |            1.66 |         2.92 |
|       4 |     5 | 56.08 |          4.21 |            1.69 |         2.78 |

Paired within each round (same streams+trial):

| Comparison | Streams | Paired Δ (Gbit/s), mean [range] | Paired ratio, median [range] |
| ---------- | ------: | ------------------------------: | ---------------------------: |
| GSO − wireguard-go | 1 | +1.24 [+0.92, +1.49] | 1.65× [1.31, 1.97] |
| GSO − wireguard-go | 4 | +1.39 [+1.08, +1.80] | 1.51× [1.37, 1.70] |
| GSO − no-GSO | 1 | +1.81 [+1.27, +2.13] | 2.19× [1.92, 2.28] |
| GSO − no-GSO | 4 | +2.37 [+2.22, +2.56] | 2.41× [2.33, 2.49] |
| no-GSO − wireguard-go | 1 | −0.58 [−1.18, −0.03] | 0.72× [0.60, 0.98] |
| no-GSO − wireguard-go | 4 | −0.99 [−1.26, −0.76] | 0.63× [0.57, 0.70] |

Plainly: the differences exceed the interleaved noise. udptunnel-GSO beat
wireguard-go in all 10 paired rounds (every delta positive, smallest ratio
1.31×), no-GSO lost to wireguard-go in all 10 (at P=1 round 1 by only
0.03 Gbit/s, because that round was depressed for every leg), and the
GSO/no-GSO ratio was 1.9–2.5× in every round. No paired comparison crosses
zero or 1.0×. Host drift is visible in the P=1 round-1 dip across all legs
and in the raw legs' ranges, which is exactly why the paired numbers, not
the raw medians across separate blocks of time, are the headline result.

### CPU per run

Three different CPU quantities exist in this document; keep them separate:

1. **iperf3-reported CPU** (`cli_iperf_cpu_pct`, `srv_iperf_cpu_pct`): iperf3's
   own process CPU for the client (`host_total`) and the server
   (`remote_total`), as a percent of one core (100% = one core; multi-stream
   clients exceed 100%). This covers only the iperf3 processes themselves —
   not the tunnel daemon or wireguard-go in the same containers.
2. **Container CPU** (`cli_container_cpu_s`, `srv_container_cpu_s`): the
   cgroup `cpu.stat` `usage_usec` delta (user + system CPU seconds for
   everything charged to each endpoint container, tunnel daemon included)
   around the trial, divided by the measured wall time of the client
   invocation (`trial_wall_s`) to give **cores used**. Share of host =
   cores / 8 vCPUs. CPU per Gbit/s = total container cores (client + server)
   / receiver Gbit/s, computed per trial (medians below). Limits: kernel
   time is counted where the kernel charges it to the cgroup's processes;
   host-side bridge/veth and softirq work not charged to either container
   cgroup is missed, so container cores are a lower bound on total host CPU
   cost. The CPU bracket reads (`podman exec` of `cpu.stat`) happen just
   before and just after the client invocation, so their own small
   container-side cost falls inside the delta window (and the after-reads
   fall just outside `trial_wall_s`); the effect is negligible against a
   ~5 s trial — two short reads per end. The wall window includes
   connection setup/teardown around the 5 s iperf3 duration.
3. **Profile split** (below, [Profiling findings](#profiling-findings)):
   the relative function-time share *inside udptunnel*, from an earlier
   profile run. It answers "where does udptunnel's own time go", not "how
   much CPU does a run use", and does not cover wireguard-go.

Per-leg medians [ranges] from the fresh run (container cores are
client + server unless split out; per-Gbit/s is the per-trial ratio's median):

| Implementation | Streams | iperf3 client % | iperf3 server % | Container cores (cli + srv) | % of 8-vCPU host (total) | Cores per Gbit/s |
| -------------- | ------: | --------------: | --------------: | --------------------------: | -----------------------: | ---------------: |
| `raw` | 1 | 74.5 [62.1–88.7] | 41.7 [28.9–47.7] | cli 1.28, srv 1.29; total 2.46 [2.31–3.22] | 30.8 [28.9–40.2] | 0.15 [0.14–0.18] |
| `raw` | 4 | 245.7 [225.1–265.3] | 113.9 [105.0–127.5] | cli 3.00, srv 1.93; total 5.06 [4.44–5.25] | 63.3 [55.5–65.6] | 0.09 [0.09–0.10] |
| `udptunnel-gso` | 1 | 16.1 [12.3–18.6] | 24.9 [15.3–28.3] | 0.80 + 1.27 = 2.08 [1.35–2.20] | 26.1 [16.9–27.5] | 0.56 [0.54–0.57] |
| `udptunnel-gso` | 4 | 17.0 [15.9–17.8] | 30.8 [30.1–32.5] | 0.86 + 1.40 = 2.26 [2.21–2.32] | 28.2 [27.6–29.0] | 0.55 [0.53–0.59] |
| `udptunnel-nogso` | 1 | 8.3 [6.9–9.1] | 14.6 [7.1–17.2] | 1.18 + 0.89 = 2.07 [1.12–2.36] | 25.9 [14.0–29.6] | 1.22 [0.89–1.42] |
| `udptunnel-nogso` | 4 | 8.0 [8.0–8.8] | 19.2 [18.0–20.9] | 1.27 + 1.08 = 2.35 [2.17–2.42] | 29.4 [27.1–30.3] | 1.42 [1.22–1.48] |
| `wireguard-go` | 1 | 10.9 [6.3–12.9] | 8.5 [4.9–9.5] | 1.27 + 1.43 = 2.71 [1.45–3.25] | 33.9 [18.1–40.6] | 1.17 [1.10–1.18] |
| `wireguard-go` | 4 | 12.9 [12.0–14.4] | 12.3 [12.1–12.7] | 1.59 + 1.78 = 3.37 [3.19–3.47] | 42.1 [39.9–43.4] | 1.27 [1.19–1.28] |

Reading: at the tunnel legs' rates (~4 Gbit/s and below) the forwarders,
not iperf3, consume the CPU — iperf3's own share is only ~8–31% of one core
per end, while the containers total ~2.1–3.4 cores. udptunnel-GSO delivered
its throughput at ~0.55 cores/Gbit/s at both stream counts; wireguard-go
needed ~1.2 cores/Gbit/s (it also encrypts every packet, which udptunnel
does not do — see the caveats), and udptunnel without GSO/GRO needed
~1.2–1.4 cores/Gbit/s at roughly half the throughput, i.e. GSO/GRO roughly
halves both the time and the CPU cost per bit. The raw leg shows the
bridge/kernel path's own cost (~0.09–0.15 cores/Gbit/s at 17–56 Gbit/s) and
confirms neither tunnel is link-bound: both saturate ~2–3.4 of the 8 vCPUs
in userspace forwarding while the bridge has headroom to spare.

Per-trial total container cores (client + server), for each run:

| Streams | Trial | raw | udptunnel-gso | udptunnel-nogso | wireguard-go |
| ------: | ----: | ----: | ------------: | --------------: | -----------: |
|       1 |     1 | 2.31 |          1.35 |            1.12 |         1.45 |
|       1 |     2 | 2.64 |          1.77 |            2.07 |         2.09 |
|       1 |     3 | 2.46 |          2.08 |            2.02 |         3.04 |
|       1 |     4 | 2.44 |          2.12 |            2.36 |         2.71 |
|       1 |     5 | 3.22 |          2.20 |            2.11 |         3.25 |
|       4 |     1 | 4.44 |          2.29 |            2.39 |         3.37 |
|       4 |     2 | 5.06 |          2.25 |            2.42 |         3.19 |
|       4 |     3 | 4.78 |          2.32 |            2.20 |         3.29 |
|       4 |     4 | 5.13 |          2.21 |            2.35 |         3.47 |
|       4 |     5 | 5.25 |          2.26 |            2.17 |         3.41 |

### Dedicated-host run (bare metal, performance governor)

The same interleaved harness (5 rounds × 5 s, fresh boot per leg per trial,
rotated start, TUN MTU 1420, CPU capture as above) was rerun on a dedicated
bare-metal host, `ov01-iad`, with the CPU governor set to `performance` for
the runs (restored to `schedutil` afterwards and verified). The host also
runs a single-node k0s control plane, which was not stopped, restarted,
reconfigured, or deployed to: the benchmarks used host-direct rootless
Podman on their own bridge, bypassing kube-router, exactly as on the shared
host. Rootless Podman worked including TUN device creation inside the
containers, so no rootful fallback was needed. The topology caveats are
unchanged: two containers on one host over a virtual bridge is still not a
WAN measurement, wireguard-go is still userspace-vs-userspace, and
udptunnel still does no crypto (a forwarding ceiling, not a security
comparison).

| Item | Dedicated host |
| ---- | -------------- |
| Host / tenancy | `ov01-iad`, bare metal (`systemd-detect-virt`: none); dedicated, with a single-node k0s v1.37.2 control plane present but bypassed (host-direct Podman bridge) |
| OS / kernel | Ubuntu 26.04.1 LTS, `Linux 7.0.0-44-generic x86_64` (same kernel version as the shared host) |
| CPU | Intel Xeon D-2123IT @ 2.20 GHz, 4 cores / 8 threads, 1 socket |
| RAM / disk | 31 GiB RAM; 3.6T root disk |
| Governor | `performance` on all 8 policies during the runs (previously `schedutil`, restored to `schedutil` afterwards and verified on all policies) |
| Load / steal snapshots | load average 0.32 before, 1.10 just before the matrix, 2.02 after (bench decay); cumulative steal 0.00% before, during, and after |
| Socket buffers | `net.core.{r,w}mem_max` = 16 MiB (already set; the 4 MiB requests granted); `tcp_rmem` = `4096 131072 33554432`, `tcp_wmem` = `4096 16384 4194304`, `default_qdisc` = `fq_codel` |
| Tools | Podman 5.7.0 (rootless, apt-installed for this run), Go 1.26.8 (apt `golang-go`), iperf3 3.16 in-container |
| Image / revisions | `udpt-bench:latest` built on the host from `ubuntu:24.04`; udptunnel tree identical to the shared-host CPU run (datapath Go unchanged), wireguard-go pinned as above |

Dedicated throughput (receiver Gbit/s, medians and ranges over 5 rounds):

| Implementation | Streams | Median | Min | Max |
| -------------- | ------: | -----: | ----: | ----: |
| `raw` | 1 | 20.92 | 20.79 | 21.21 |
| `raw` | 4 | 70.39 | 63.92 | 71.53 |
| `udptunnel-gso` | 1 | 4.77 | 4.68 | 4.82 |
| `udptunnel-gso` | 4 | 4.62 | 4.54 | 4.70 |
| `udptunnel-nogso` | 1 | 1.31 | 1.31 | 1.32 |
| `udptunnel-nogso` | 4 | 1.31 | 1.30 | 1.33 |
| `wireguard-go` | 1 | 4.70 | 4.69 | 4.74 |
| `wireguard-go` | 4 | 4.40 | 4.38 | 4.41 |

Paired within rounds: GSO − wireguard-go median ratio 1.01× [1.00–1.03] at
P=1 (median delta +0.03 Gbit/s, one round wireguard-go ahead by 0.01) and
1.05× [1.03–1.07] at P=4 (+0.24 Gbit/s); GSO/no-GSO median ratios 3.64× at
P=1 and 3.53× at P=4. The dedicated ranges are far tighter than the shared
host's (tunnel legs within ~1–3%), as expected without co-tenants.

Dedicated CPU per run (medians [ranges], same definitions as
[CPU per run](#cpu-per-run) above):

| Implementation | Streams | iperf3 client % | iperf3 server % | Container cores (cli + srv) | % of 8-vCPU host (total) | Cores per Gbit/s |
| -------------- | ------: | --------------: | --------------: | --------------------------: | -----------------------: | ---------------: |
| `raw` | 1 | 100.3 [100.2–100.4] | 81.7 [81.2–83.3] | cli 1.04, srv 0.77; total 1.86 [1.80–2.08] | 23.2 [22.6–26.0] | 0.09 [0.09–0.10] |
| `raw` | 4 | 379.6 [315.4–392.5] | 337.7 [296.5–348.1] | cli 3.82, srv 3.15; total 6.97 [6.40–7.10] | 87.1 [80.0–88.8] | 0.10 [0.10–0.10] |
| `udptunnel-gso` | 1 | 15.4 [15.2–15.9] | 43.3 [42.9–43.4] | cli 1.05, srv 1.93; total 2.98 [2.93–3.00] | 37.2 [36.6–37.5] | 0.63 [0.61–0.64] |
| `udptunnel-gso` | 4 | 12.9 [12.8–13.3] | 45.9 [45.5–46.2] | cli 1.11, srv 1.95; total 3.06 [3.04–3.08] | 38.2 [38.0–38.5] | 0.66 [0.65–0.68] |
| `udptunnel-nogso` | 1 | 4.4 [4.4–4.5] | 40.7 [39.9–42.1] | cli 1.74, srv 1.61; total 3.36 [3.31–3.41] | 42.0 [41.3–42.7] | 2.57 [2.52–2.59] |
| `udptunnel-nogso` | 4 | 4.4 [4.3–4.4] | 40.8 [39.3–42.2] | cli 1.75, srv 1.62; total 3.37 [3.34–3.42] | 42.2 [41.8–42.7] | 2.57 [2.55–2.57] |
| `wireguard-go` | 1 | 16.6 [16.6–17.1] | 21.0 [20.6–21.1] | cli 2.62, srv 3.04; total 5.66 [5.62–5.68] | 70.8 [70.2–71.1] | 1.20 [1.20–1.21] |
| `wireguard-go` | 4 | 15.7 [15.6–15.8] | 21.0 [20.9–21.1] | cli 2.52, srv 3.01; total 5.53 [5.23–5.60] | 69.1 [65.4–69.9] | 1.26 [1.19–1.27] |

A dedicated-host profile run (`profile.sh`, 4 streams, 4.59 Gbit/s receiver)
showed the same shape as the shared-host profile: `Syscall6` flat 68.2%
server / 69.9% client, `memmove` 6.4% / 4.9%, `tun.tcpGRO` cumulative 14.9%
(server) and `tun.gsoSplit` cumulative 12.8% (client), with udptunnel's own
flat time again ~1–2% per end (`acceptInbound` 0.4% flat server-side,
`pack` 0.4% flat client-side). The kernel/TUN-library-bound conclusion is
unchanged on this hardware.

Shared vs dedicated, honestly: GSO throughput rose modestly (3.70→4.77 at
P=1, 4.00→4.62 at P=4) and wireguard-go rose much more (2.31→4.70, 2.65→4.40),
so the P=1 throughput gap between them essentially closed on this host
(paired median ratio 1.01× vs 1.65× on the shared host) while GSO still
used roughly half wireguard-go's container cores per Gbit/s (0.63–0.66 vs
1.20–1.26). The no-GSO leg went *down* (1.67→1.31 at both stream counts)
despite the faster, quieter host, widening the GSO/no-GSO ratio to ~3.5–3.6×;
and raw rose at both counts (17.55→20.92, 55.80→70.39). The exact attribution
— per-core clock/IPC of the Xeon vs the EPYC vCPUs, the performance governor,
crypto acceleration, and the absence of co-tenants/steal — cannot be split
from these runs alone; the kernel version is the same on both hosts, and the
datapath code is identical, so the differences are host/run-condition effects
read as within-topology ratios, not code effects. Neither tunnel is
link-bound here either (raw P=4 used ~87% of the 8 threads for the bridge
alone; both tunnels saturate their userspace forwarders at ~4–5 Gbit/s).

#### SO_REUSEPORT multi-socket receive experiment (not adopted)

On this host only, a prototype tested whether concurrent UDP receiving
scales the server: N=4 `SO_REUSEPORT` sockets bound to the same port, each
with its own `forwardInbound` receiver goroutine (its own batch-receiver
buffers), the first socket retained as the sender/reply socket, and the
client kept single-socket so session affinity is preserved. Session/auth
lookups are mutex-guarded, the protocol filter is stateless, and TUN writes
serialize inside the wireguard library (`NativeTun.Write` holds its
`writeOpMu` around the GRO table), so no new locking was needed on those
paths; `go test -race ./...` passed on the prototype copy. The prototype
was built and measured only in the dedicated host's tree copy; its patch is
retained outside this tree (`/tmp/opencode/bench-dedicated/reuseport-proto.patch`
locally and `~/reuseport-proto.patch` on the dedicated host) and was not
committed or adopted.

Method: interleaved paired A/B on this host (performance governor, fresh
boots alternating base/prototype per trial, TUN MTU 1420, CPU capture on),
5 paired rounds at each of P=1 and P=4. Results: at P=1 base median
4.73 [4.68–4.78] vs prototype 4.77 [4.70–4.80] Gbit/s (paired deltas
+0.08, +0.05, −0.08, +0.05, +0.06; mean paired ratio 1.007); at P=4 base
4.59 [4.50–4.69] vs prototype 4.60 [4.57–4.74] (deltas −0.07, +0.09, +0.07,
−0.03, +0.15; mean ratio 1.009). Container CPU was essentially identical
(~3.0 total cores at P=1 and ~3.08 at P=4 for both variants,
~0.63–0.68 cores/Gbit/s). Conclusion: multi-socket concurrent receiving is
within interleaved noise here — with batched `recvmmsg`, UDP receive
syscalls are not the server bottleneck (consistent with the earlier
shared-host A/B that found no cost to dropping `SO_REUSEPORT`), so the
multi-socket prototype was not adopted and no flagged multi-socket option
was added. Per owner decision, the shipped foundation remains a **single**
`SO_REUSEPORT` socket via `reuseport.ListenPacket` (restored as above; the
prototype's extra sockets are the part not adopted). The next
identified bottlenecks are the serialized TUN write/GRO path in
`NativeTun.Write` and the single `forwardOutbound` goroutine; parallelizing
receive further from here would only make sense as future work together
with parallel TUN readers/writers, which this experiment does not attempt.

#### Dedicated round 2 (restored go-reuseport tree)

A second dedicated-host round was run from a fresh copy of the tree at
`7dd32f8` (code restore `92d84ab`: single-socket `reuseport.ListenPacket`
via `github.com/libp2p/go-reuseport` v0.4.0, as originally upstream; the
round-1 prototype copy was discarded and `ReusePortSockets` verified absent
from the fresh tree). Datapath logic is unchanged from round 1; only the
listen mechanism differs (plain socket in round 1, `SO_REUSEPORT` single
socket now). Same host and method as round 1: bare-metal `ov01-iad`, k0s
present but bypassed and untouched (node Ready before and after), rootless
Podman 5.7.0 and Go 1.26.8 (left installed from round 1), `udpt-bench:latest`
from `ubuntu:24.04` with in-container iperf3 3.16, governor `performance`
on all policies during the runs (previously `schedutil`, restored and
verified afterwards), socket-buffer maxima 16 MiB, load average 0.05 before
and 0.04 just before the matrix (2.02 decayed reading after), cumulative
steal 0.00% before/during/after, 40/40 trials completed.

Round 2 throughput (receiver Gbit/s, medians [ranges], 5 interleaved rounds):

| Implementation | Streams | Median | Range |
| -------------- | ------: | -----: | ----: |
| `raw` | 1 | 21.02 | 18.44–21.16 |
| `raw` | 4 | 69.67 | 62.57–70.90 |
| `udptunnel-gso` | 1 | 4.72 | 4.68–4.77 |
| `udptunnel-gso` | 4 | 4.68 | 4.45–4.75 |
| `udptunnel-nogso` | 1 | 1.31 | 1.30–1.32 |
| `udptunnel-nogso` | 4 | 1.30 | 1.29–1.31 |
| `wireguard-go` | 1 | 4.70 | 4.63–4.72 |
| `wireguard-go` | 4 | 4.40 | 4.37–4.41 |

Paired within rounds: GSO − wireguard-go median ratio 1.01× [0.99–1.02] at
P=1 (median delta +0.06 Gbit/s, range −0.04 to +0.09 — two rounds
wireguard-go ahead, rounds 3 and 5 at −0.01 and −0.04 Gbit/s) and
1.07× [1.02–1.08] at P=4 (+0.29 Gbit/s);
GSO/no-GSO median ratios 3.60× at P=1 and 3.57× at P=4.

Round 2 CPU per run (medians [ranges], same definitions as above):

| Implementation | Streams | iperf3 client % | iperf3 server % | Container cores (cli + srv) | % of 8-thread host (total) | Cores per Gbit/s |
| -------------- | ------: | --------------: | --------------: | --------------------------: | -------------------------: | ---------------: |
| `raw` | 1 | 100.2 [87.7–100.4] | 82.1 [71.1–83.0] | cli 1.12, srv 0.82; total 1.94 [1.87–2.11] | 24.2 [23.3–26.4] | 0.10 [0.09–0.10] |
| `raw` | 4 | 376.6 [338.7–391.5] | 338.3 [302.2–345.4] | cli 3.74, srv 3.25; total 7.03 [6.25–7.23] | 87.9 [78.2–90.3] | 0.10 [0.10–0.10] |
| `udptunnel-gso` | 1 | 15.1 [15.0–15.6] | 43.1 [42.8–43.5] | cli 1.05, srv 1.94; total 3.00 [2.96–3.03] | 37.5 [37.0–37.9] | 0.63 [0.63–0.64] |
| `udptunnel-gso` | 4 | 13.1 [12.4–13.3] | 45.9 [45.6–46.1] | cli 1.13, srv 1.95; total 3.08 [3.05–3.10] | 38.5 [38.1–38.7] | 0.66 [0.64–0.70] |
| `udptunnel-nogso` | 1 | 4.5 [4.3–4.5] | 41.1 [39.7–41.8] | cli 1.76, srv 1.64; total 3.39 [3.34–3.44] | 42.4 [41.8–43.0] | 2.58 [2.57–2.63] |
| `udptunnel-nogso` | 4 | 4.3 [4.3–4.4] | 40.8 [40.2–41.5] | cli 1.74, srv 1.62; total 3.35 [3.34–3.38] | 41.9 [41.8–42.2] | 2.60 [2.55–2.61] |
| `wireguard-go` | 1 | 16.7 [16.5–17.0] | 20.9 [20.7–20.9] | cli 2.61, srv 3.03; total 5.64 [5.62–5.67] | 70.5 [70.2–70.8] | 1.20 [1.20–1.21] |
| `wireguard-go` | 4 | 15.7 [15.6–15.7] | 21.0 [20.9–21.2] | cli 2.51, srv 3.01; total 5.52 [5.45–5.56] | 69.0 [68.2–69.5] | 1.26 [1.25–1.26] |

Round 2 vs round 1: every leg median moved by at most 1.3% (P=1: raw
20.92→21.02, GSO 4.77→4.72, noGSO 1.31→1.31, wireguard-go 4.70→4.70;
P=4: raw 70.39→69.67, GSO 4.62→4.68, noGSO 1.31→1.30, wireguard-go
4.40→4.40) and cores/Gbit/s were essentially unchanged (three small moves:
raw P=1 0.09→0.10, noGSO P=1 2.57→2.58, noGSO P=4 2.57→2.60) — within
interleaved noise, as expected for a bind-time-only change to the listen
mechanism with identical datapath logic. A round-2 profile at 4.69 Gbit/s
again showed `Syscall6` flat 67.0% server / 69.6% client, `memmove`
6.4% / 5.5%, `tun.tcpGRO` cumulative 15.0% (server) and `tun.gsoSplit`
cumulative 13.4% (client), udptunnel's own flat time ~1–2% per end — the
same kernel/TUN-library-bound shape as round 1.

### Environment and setup used for the shared-host numbers above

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
| udptunnel rev   | Harness `a79e51d` (bench scripts only) on top of `15170c0` (branch `ameir/release-readiness`); datapath Go code is unchanged since `8988d3b` apart from comments (verified with `git diff`, outside test files: comments only), so the Go tree measured is `15170c0`'s, and the commit adding this document's CPU numbers touches only this file |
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
`tunnel.go` hunks in that range touch no forwarding function (imports, the
socket-bind changes — reuseport removal and its later owner-decision
restore — and auth/session bookkeeping), and
since `8988d3b` the datapath is byte-identical apart from a comment.

The paired evidence agrees. The interleaved v1-vs-v2 A/B (see the regression
check below) measured the two code versions adjacently with differences
within noise (+0.10 Gbit/s at P=1, −0.12 Gbit/s at P=4). Across matrix runs
the GSO medians have stayed in a narrow band (3.69–3.90 Gbit/s at P=1,
3.94–4.00 at P=4; this run 3.70 / 4.00) and wireguard-go likewise
(2.31–2.81 at P=1, 2.65–2.82 at P=4). What moves most is the code-free raw leg
(P=4 medians 57.60, then 42.40 with range 33.7–55.0, then 55.80 in this run)
— host/run-condition variance on a shared container topology with no pinning
and no CPU limits, not a tunnel-code change. The exact split between
co-tenant load, steal, governor/thermal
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
|       1 | 17.55 Gbit/s | 3.70 (21% of raw) | 2.31 (13%) |
|       4 | 55.80 Gbit/s | 4.00 (7% of raw)  | 2.65 (5%)  |

The bridge ceiling is an order of magnitude above both tunnels, in both
directions of the comparison. Neither tunnel is link-bound in this topology;
both are bound by userspace forwarding work per packet (syscalls, copies, and
— for WireGuard — crypto). That is also why the tunnel numbers, not the raw
number, are the ones that move when GSO or packet size changes.

### Allocations

Measured with `go test -benchmem` in the earlier benchmark pass (datapath Go
code unchanged since; one op is one batch of 64 packets for the batch
benchmarks, one packet otherwise; medians of 3 runs at 2 s, 179 s total,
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
this pass. This is the **earlier profile run** (on the `ad8910b` tree, at
3.53 Gbit/s), not rerun for the CPU run above; it stands because the
datapath Go code is unchanged since (`8988d3b` apart from comments), and
per-run CPU utilization is now reported separately in
[CPU per run](#cpu-per-run).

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

The auth rate limiter, allocation-light auth parser, and socket-bind change
made in that pass touch only the control path and the socket bind, but were verified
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
implementation,streams,trial,gbits_per_sec,cli_iperf_cpu_pct,srv_iperf_cpu_pct,cli_container_cpu_s,srv_container_cpu_s,trial_wall_s
udptunnel-gso,1,1,3.45,16.0,25.0,4.3,6.7,5.2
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
* Container CPU (cgroup `usage_usec` deltas) counts user + system time
  charged to each container's own cgroup; host kernel work not charged to
  either container (e.g. bridge forwarding between them) is not captured,
  so container cores per Gbit/s are a lower bound on host cost. iperf3's
  reported CPU covers only the iperf3 processes, not the tunnel forwarders
  in the same containers.
* In the earlier benchmark pass, two interleaved attempts aborted at P=4
  trial 2 on the raw leg (exit 127: the server's `iperf3` was not yet
  installed when the trial started — a readiness race in `wait_raw`, which
  only pinged). The harness now waits for `iperf3`/`ip` on both raw-leg
  containers and those partial CSVs were discarded unused. The CPU run
  above completed cleanly (40/40 trials; a preceding 2 s single-round
  harness test was discarded as a test).
