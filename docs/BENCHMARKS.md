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

On the machine described below, forwarding a single iperf3 TCP stream across
the tunnel, udptunnel is faster than userspace WireGuard, and turning
udptunnel's GSO/GRO off roughly halves its throughput (as the README's tuning
section already says). These are loopback-in-containers numbers, not WAN
numbers; treat the ratios, not the absolute Gbit/s, as the result.

On the machine described below, forwarding iperf3 TCP across the tunnel,
udptunnel with GSO/GRO on (the default) is faster than userspace WireGuard at
both one and four streams, in the same topology. Turning udptunnel's GSO/GRO
off more than halves its throughput, which matches the README's tuning advice.
These are loopback-in-containers numbers, not WAN numbers; treat the ratios, not
the absolute Gbit/s, as the result.

| Implementation     | Streams | Median | Range        | vs. wireguard-go (median) |
| ------------------ | ------: | -----: | ------------ | ------------------------: |
| `udptunnel` (GSO)  |       1 | 3.49   | 3.26 – 4.10  |                     +34%  |
| `udptunnel` (GSO)  |       4 | 3.79   | 3.66 – 3.99  |                     +52%  |
| `udptunnel` (noGSO)|       1 | 1.72   | 1.71 – 1.77  |                     −34%  |
| `udptunnel` (noGSO)|       4 | 1.73   | 1.64 – 1.80  |                     −31%  |
| `wireguard-go`     |       1 | 2.61   | 2.55 – 2.74  |                       —   |
| `wireguard-go`     |       4 | 2.50   | 2.28 – 2.70  |                       —   |

All values are Gbit/s at the iperf3 receiver, 3 trials of 5 s each. Turning GSO
on versus off is a 2.0–2.2× difference for udptunnel; that ratio is the most
reliable number here because it comes from the same implementation and topology.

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
| `udptunnel-gso`         | this repo, GSO/GRO on (the default)               | none   |
| `udptunnel-nogso`       | this repo, `DisableGsoGro: true`                  | none   |
| `wireguard-go`          | `golang.zx2c4.com/wireguard`, the userspace impl. | Noise  |

Only the tunnel binary and its config differ between runs. The container
image (`ubuntu:24.04`), the bridge subnet, the TUN MTU (`1420`), the tunnel
addresses (`10.0.0.1`/`10.0.0.2`) and the `iperf3` parameters are identical.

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

### Environment

Raw output is CSV (`implementation,streams,trial,gbits_per_sec`). Medians and
ranges over 3 trials:

| Implementation      | Streams | Median | Min  | Max  |
| ------------------- | ------: | -----: | ---: | ---: |
| `udptunnel-gso`     |       1 | 3.49   | 3.26 | 4.10 |
| `udptunnel-gso`     |       4 | 3.79   | 3.66 | 3.99 |
| `udptunnel-nogso`   |       1 | 1.72   | 1.71 | 1.77 |
| `udptunnel-nogso`   |       4 | 1.73   | 1.64 | 1.80 |
| `wireguard-go`      |       1 | 2.61   | 2.55 | 2.74 |
| `wireguard-go`      |       4 | 2.50   | 2.28 | 2.70 |

All values in Gbit/s at the iperf3 receiver.

### Setup used for these numbers

| Item            | Value                                                        |
| --------------- | ------------------------------------------------------------ |
| Host OS         | Ubuntu 26.04.1 LTS                                           |
| Kernel          | `Linux 7.0.0-44-generic x86_64`                              |
| CPU             | AMD EPYC 7K62 48-Core (8 vCPUs visible to the containers)   |
| Go toolchain    | `go1.27.0 linux/amd64`                                       |
| Container tool  | `podman 6.2.1` (rootless)                                    |
| Image           | `docker.io/library/ubuntu:24.04`                             |
| udptunnel rev   | `de65b30` (branch `ameir/release-readiness`)                 |
| wireguard-go    | `v0.0.0-20261024220952-b3bc704ef0ee` (v0.0.20250522)         |
| TUN MTU         | 1420                                                         |
| Socket buffers  | 4 MiB request granted (`net.core.{r,w}mem_max` = 4 MiB)      |
| iperf3          | `-t 5 -P {1,4}`, receiver rate, 3 trials                     |
| CPU pinning     | none                                                         |

## What this does and does not tell you

**Does tell you:**

* The relative cost of two userspace datapaths on identical hardware.
* That udptunnel's GSO/GRO batching materially changes its throughput (the
  on/off ratio is the robust part of this data).
* That neither is bottlenecked by crypto at these rates when crypto is absent
  (udptunnel) or done once per packet in userspace (WireGuard).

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
# Default: 3 trials, 5s each, streams=1 and 4.
scripts/bench/compare.sh

# More trials, longer runs.
TRIALS=5 DURATION=10 scripts/bench/compare.sh

# Different bridge subnet or image.
SUBNET=192.168.99.0/24 IMAGE=docker.io/library/debian:stable scripts/bench/compare.sh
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
