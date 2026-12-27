# UDP virtual private tunnel daemon #

## Introduction ##

This repository contains a simple implementation of a point-to-point virtual
private network by opening a TUN device and transferring raw traffic over UDP.
This VPN was designed to create a tunnel between two hosts:
1. A client host operating behind an obtrusive NAT which drops TCP connections
frequently, but happens to pass UDP traffic reliably.
2. A server host that is internet-accessible.

TUN traffic is sent ad-verbatim between the two endpoints via unencrypted
UDP packets. Thus, this should only be used if a more secure protocol
(like SSH; see [github.com/dsnet/sshtunnel](https://github.com/dsnet/sshtunnel))
is running on top of this VPN. Users of udptunnel should also setup firewall
rules as a secondary measure to restrict malicious traffic.

This only supports Linux.

udptunnel is designed to be lightweight and suitable for consumer-grade
routers — for example GL.iNet travel routers and DD-WRT/OpenWrt routers — as
well as ordinary Linux hosts. It ships as a single static binary, forwards
TUN traffic over UDP only with no encryption overhead, makes no steady-state
allocations in the forwarding loop itself (the socket receive path builds one
`net.UDPAddr` per received datagram, measured at a few percent of CPU only at
small-packet rates), and on the dedicated-host comparison in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) uses roughly half the CPU per bit
of userspace WireGuard. That host comparison is a measure of relative
efficiency, not a throughput expectation for a router; absolute rates there
depend on the router's CPU and its 1500-byte path.

## Prerequisites ##

* **Linux** on both endpoints, with the `tun` kernel module or a built-in
  `/dev/net/tun` device that supports `IFF_VNET_HDR` and TCP segmentation
  offloads (any Linux since 2.6.34). The daemon creates a TUN interface and configures it,
  so check `ls /dev/net/tun` first. On a router, ensure the `tun` module and
  `/dev/net/tun` are available in its firmware — GL.iNet, OpenWrt, and DD-WRT
  variants differ, so do not assume every stock image ships them.
* **Root or `CAP_NET_ADMIN`.** Creating a TUN device and adding addresses and
  routes needs it. The daemon does not drop privileges after setup (see
  [Security model and limitations](#security-model-and-limitations)).
* **`iproute2`** (`ip`) on `$PATH`. The daemon runs `ip link`, `ip addr`, and
  `ip route` to configure the interface and the server route. It is not part of
  the daemon; install the `iproute2` package. On a router, ensure `ip` is
  available in the firmware (or installable); variants differ.
* **A Go toolchain (1.25 or newer)** only if you build from source. Released
  binaries are static and need no Go at runtime.
* **`iperf3`** (optional) only if you want to measure throughput; see
  [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Build ##

Build with the Go toolchain directly:

```
go install github.com/ameir/udptunnel@latest
```

The `go install` command above resolves through the module path, so it works
from tag `0.0.2` onward; only tags up to `0.0.1` belong to the old
`github.com/dsnet/udptunnel` module and cannot be installed that way. Pinning
an older tag means building from a clone instead, as below.

Or build release binaries for Linux amd64, armv7hf (hard-float), and arm64
from a checkout:

```
./build.sh
```

The build script writes static binaries to `dist/` as `udptunnel-amd64`,
`udptunnel-armv7hf`, and `udptunnel-arm64`, and creates `dist/sha256sum.txt`.
For a local development build that is not installed to `$GOPATH/bin`:

```
go build -o udptunnel .
```

or, to install it as `udptunnel` on `$PATH`:

```
go install .
```

The TUN device and its GSO handling live in
[`github.com/ameir/udptunnel/tun`](tun), a self-contained package that another
project can import on its own: it opens a Linux TUN device with
`IFF_VNET_HDR`, reads and writes whole GSO super-packets with the virtio-net
header, and converts between that layout and the "one complete IP packet per
segment" layout used on the wire. It depends only on `golang.org/x/sys/unix`.

## Usage ##
Create a server configuration file:

```javascript
{
	"TunnelAddress": "10.0.0.1",
	"TunnelNetwork": "10.0.0.0/24",
	"Server": ":8000",
	"AllowedClients": ["alice:hunter2", "bob:correct-horse"]
}
```

The `Server` address with an empty host indicates that the daemon is operating
in server mode. The server binds the specified UDP port, authenticates clients
against `AllowedClients`, and assigns each one an address from `TunnelNetwork`.

Every secret is in `user:pass` form. The part before the colon is the client
name, which the server reports when the client connects and in its periodic
connected-clients list; the part after it is the password. Exactly one colon is
allowed, and both halves must be non-empty printable ASCII without spaces or
`|`. Only the name is ever logged, never the password.

Create a client configuration file:

```javascript
{
	"Server": "server.example.com:8000",
	"Secret": "alice:hunter2",
	"HeartbeatInterval": 30
}
```

The host `server.example.com` is assumed to resolve to some address where the
client can reach the server. It may be given as a hostname or as an IPv4
literal; a literal needs no name lookup. The address is resolved once at startup
and is not re-resolved, so it must be stable for as long as the client runs. A
hostname that resolves to several addresses uses the first one, and a reply from
any other address is dropped, so point the client at a single stable endpoint.

The client authenticates by presenting its `Secret`, and the server replies
with an address from the pool, which the client applies to its tunnel device. A
client does not choose its own address; `TunnelAddress` is used only in server
mode and is ignored (with a warning) in a client configuration.

Assignments are stable: the server remembers which address belongs to which
secret for as long as it runs, so a client that reconnects (or whose public
UDP address changes) keeps the same tunnel address. Assignments are not
persisted, so after a server restart a client that still holds an address
states it in the challenge reply, and the server reuses that address when
it is still available; otherwise it reallocates, and a running client adopts
a changed assignment when its next heartbeat is answered, so a server
restart does not require restarting the clients.

A secret identifies one device, because a tunnel address can only route to
one peer. Give each device its own entry in `AllowedClients` rather than sharing
one between machines. If a secret is presented from two public addresses at
once, the server cannot tell that apart from a single device that moved
networks, so the newest address takes over and the previous session is dropped
immediately. Sharing a secret therefore does not give both machines
connectivity; they will displace each other, and the move is logged.

The server enforces the binding between a client's public UDP address, its
secret, and its assigned tunnel address. Inbound packets are accepted only
when the packet's source address matches the address assigned to the session
they arrived on, so a client cannot send traffic as another client's address.

Because a secret is the only credential, anyone who learns one can authenticate
as that client and redirect its traffic. Secrets are not a substitute for
authenticating the tunnel; see the note on cleartext secrets below.

Start the daemon on both the client and server (assuming `$GOPATH/bin` is in your `$PATH`):

```
root@server.example.com $ udptunnel /path/to/config.json
root@client.example.com $ udptunnel /path/to/config.json
```

Run without arguments to print usage, and `udptunnel -version` to print the
version and git revision. A `build.sh` release binary reports the stamped
tag and commit; a plain `go build` falls back to the module pseudo-version
and VCS revision in the binary's build info (`unknown` only when built
without any module metadata). The same identity appears in the
`loaded config` startup log.

Try accessing the other endpoint (example is for client to server):

```
user@client.example.com $ ping 10.0.0.1
PING 10.0.0.1 (10.0.0.1) 56(84) bytes of data.
64 bytes from 10.0.0.1: icmp_req=1 ttl=64 time=56.7 ms
64 bytes from 10.0.0.1: icmp_req=2 ttl=64 time=58.7 ms
64 bytes from 10.0.0.1: icmp_req=3 ttl=64 time=50.1 ms
64 bytes from 10.0.0.1: icmp_req=4 ttl=64 time=51.6 ms


user@client.example.com $ nmap 10.0.0.1
Host is up (0.063s latency).
PORT   STATE SERVICE
22/tcp open  ssh


user@client.example.com $ ssh 10.0.0.1
Password: ...
```

The above example shows the client trying to communicate with the server,
which is addressable at `10.0.0.1`. The example commands can be done from the
server by dialing the client at `10.0.0.2`, instead.

### Routing ###

The daemon only assigns the tunnel address, which installs a route for the
tunnel subnet. It does not touch the default route, so by default only
`TunnelNetwork` is reachable through the tunnel. Routing everything through it
is left to the operator.

To send all traffic through the tunnel, replace the default route with the TUN
device. The device is named `udpt0` (then `udpt1`, ...) unless `TunnelDevice`
is set, so look it up first:

```
root@client.example.com $ ip route show default
default via 192.168.1.1 dev eth0 proto dhcp metric 100
root@client.example.com $ ip route replace default dev udpt0
```

A point-to-point TUN device needs no gateway: the next hop is the device
itself.

**The client's outer UDP packets must not follow that default route into the
tunnel, or the tunnel loops.** To prevent that, the client pins the server's
public address to the path in effect at startup, before it can be replaced:

```
root@client.example.com $ ip route show 203.0.113.5/32
203.0.113.5 via 192.168.1.1 dev eth0
```

This is automatic. The client asks the kernel how it would reach the resolved
address (`ip route get`), which is the path the packets actually take: it
honours policy routing (`ip rule` and non-main tables) and more-specific routes.
Reading the default route instead would report the main table's gateway even
when a rule sends this traffic elsewhere.

The pin itself goes into the main table. That is where the lookup falls back
when a policy rule's table has no match, so the server stays off the tunnel even
if a WAN failover drops the policy route. A main route whose gateway main cannot
reach is rejected by the kernel, so this fails loudly rather than blackholing.

If that path already runs through the tunnel device, pinning it would create
the loop it is meant to prevent, so the pin fails and the client refuses to
start — as it does for any pinning failure. Set `NoServerRoute` in the client
configuration to disable the pin and manage the host route yourself.

Only a host route the client created is removed on shutdown, so a route an
operator (or a startup script) installed survives a client restart. A route the
client did create does not outlive the process. If the client is killed with
`SIGKILL`, its route may remain; remove it by hand:

```
root@client.example.com $ ip route del 203.0.113.5/32
```

To undo the default route change and return to the original one:

```
root@client.example.com $ ip route replace default via 192.168.1.1 dev eth0
```

## Configuration ##

The configuration file is JSON. Supported fields are (unknown or misspelled
field names are ignored rather than rejected, so check the daemon's
`loaded config` startup log if a setting seems to have no effect):

* `LogFile`: Optional path for daemon logs. Logs go to stderr when omitted.
* `TunnelDevice`: Optional TUN device name. When omitted, the kernel-numbered
  default `udpt%d` is used, which creates `udpt0`, `udpt1`, ... as needed.
* `TunnelAddress`: The private IPv4 address of the server's tunnel device.
  Required in server mode and must be a host address inside `TunnelNetwork`,
  not the network or broadcast address. In client mode it is optional and may
  be an IPv4 CIDR such as `"10.10.10.2/24"`; the client offers that address as
  its preferred address in the auth challenge, which Android's VpnService mode
  uses to match the address already configured on the VPN interface.
* `AndroidTunSocket`: Optional Android-only client field. When set, the client
  receives an existing TUN file descriptor over the named abstract Unix socket
  instead of opening `/dev/net/tun`, and skips all `ip` commands. Used by the
  Flutter VpnService frontend; leave unset on routers and Linux hosts.
* `TunnelNetwork`: The IPv4 subnet (CIDR) the server allocates client addresses
  from, such as `"10.0.0.0/24"`. The server address must be inside it, and the
  prefix must be between `/8` and `/30` so there is room for the network
  address, the broadcast address, the server, and at least one client. Required
  in server mode, ignored in client mode.
* `AllowedClients`: The secrets a client may present, each in `user:pass` form.
  Required in server mode, ignored in client mode. Entries must be unique; a
  duplicate or malformed entry is a fatal startup error. The name before the
  colon is what the server logs when that client connects.
* `Secret`: What this client presents to authenticate, in `user:pass` form.
  Required in client mode, ignored in server mode.
* `NoServerRoute`: Optional client boolean, default `false`. The client pins
  the server's public address to the path it currently uses (`ip route get`),
  so that replacing the default route with the tunnel does not loop the outer
  UDP packets back into it. If the pin cannot be installed the client refuses
  to start. Set this to `true` to skip that and manage the host route yourself.
* `Server`: Required UDP address. Use `":PORT"` for server mode and
  `"HOST:PORT"` for client mode.
* `HeartbeatInterval`: Optional client heartbeat interval in seconds. The
  default is `30` (an explicit `0` also selects the default). In client mode
  it must be at most `60`, because the server expires a client it has not
  heard from within 90 seconds. In server mode this field is ignored
  entirely, so an out-of-range value in a shared config does not block
  server startup.
* `MTU`: Optional TUN device MTU. The default is `1420` (omit the field, or
  leave it `0`). Values above `1472` are accepted with a warning because they
  fragment on a 1500-byte path; values above `65507` and negative values are
  refused, the former because such a packet cannot fit in one UDP datagram.
  On a verified 9000-byte end-to-end underlay only (lab/LAN), raising it to
  `8960` can roughly double throughput at about half the CPU per bit — see
  `docs/BENCHMARKS.md`. Keep the `1420` default on 1500-MTU, WAN, and
  consumer-router paths, where jumbo packets are likely unsupported and
  would fragment or be dropped.
* `EnableGsoGro`: Optional boolean, enabled by default (omitting it enables
  it; only an explicit `false` disables it). Set it to `false` only if you
  need to disable GSO/GRO offload on the **outer UDP socket** for kernel or
  environment compatibility. The TUN device's own offload path is always
  enabled.
* `CPUProfile`, `CPUProfileSeconds`: Optional diagnostics. `CPUProfile` is a
  path to write a pprof CPU profile to. `CPUProfileSeconds` only takes effect
  together with `CPUProfile`: when positive, it stops the profile
  automatically after that many seconds so it is flushed even if the process
  is killed. Leave both unset in normal operation.

Secrets are sent in cleartext over the same unencrypted UDP channel as
tunnel traffic, so they identify clients to the server but do not protect
against an observer or an on-path attacker. The `user:pass` form makes the log
readable and keeps the name separate from the password, but it is not an
authentication protocol: keep using a secure protocol such as SSH on top.

Only IPv4 tunnel traffic is forwarded. TCP, UDP, and ICMP packets are allowed;
other protocols and IPv6 packets are dropped, and so is any datagram too short
to contain a complete IPv4 header.

## Throughput tuning on high-latency links ##

On a high-latency link, throughput is usually limited by the bandwidth-delay
product rather than by the tunnel's batching. For a 140 ms round-trip time:

| Target throughput | Window needed |
| ----------------- | ------------- |
| 100 Mbps          | 1.75 MB       |
| 500 Mbps          | 8.75 MB       |
| 1 Gbps            | 17.5 MB       |

If the quoted latency is one-way rather than round-trip, double these numbers.
A single TCP flow cannot exceed its congestion window divided by the RTT, and
the tunnel's UDP socket buffers must hold roughly that much in-flight data
without dropping it.

The endpoint mix matters. A commercial VPS normally has ample CPU, memory, and
kernel offload support; a travel router such as a GL.iNet Beryl has a small CPU
and 128-256 MB of RAM, so its forwarding rate is often the real ceiling. At
100 Mbps the 140 ms BDP is only 1.75 MB, comfortably inside the daemon's 4 MiB
socket buffers. Check router CPU before raising buffers anywhere.

Measure before tuning:

```
user@client.example.com $ iperf3 -c 10.0.0.1 -P 4 -t 30
root@client.example.com $ ss -u -a -m
root@client.example.com $ netstat -su
```

The last two show the UDP socket's memory use and limits, and the kernel's
receive/send buffer error counters. The daemon also logs a `dropped ...` summary
every 30 seconds for packets it rejected.

* **Use more than one flow.** `iperf3 -P 4` (or 8), parallel downloads, or
  several SSH sessions combine their windows. If `-P 1` is slow but `-P 4` is
  fast, the constraint is one flow's window, not the tunnel. On a small router,
  though, extra flows do not raise a CPU-bound aggregate and can worsen latency;
  check CPU first. The settings below widen the buffers on the tunnel hosts;
  widening a single TCP flow's window also requires tuning the endpoints that
  originate the traffic (see the note after the settings).

* **Raise the tunnel hosts' UDP buffer limits above 4 MiB.** The daemon
  requests 4 MiB in each direction at startup. Linux doubles that after adding
  its own bookkeeping, so the effective buffer is ~8 MiB, but a plain
  `setsockopt` is capped by `net.core.rmem_max` and `net.core.wmem_max`, which
  many systems leave near 212 KB — in that case the request is clamped and the
  effective buffer is far smaller. The cap applies to the requested value, so
  it only needs to sit above 4 MiB; raising it past that changes nothing until
  the daemon's request itself changes. Set both to 8 MB on *both* endpoints:
  that clears the request with a little margin without inflating the ceiling
  for every other socket on the host. Check `ss -u -a -m` to see what the
  daemon actually got. The daemon only logs a warning if the request fails, so
  check startup logs.

* **Keep GSO/GRO on unless it breaks.** `EnableGsoGro` defaults to `true`
  and coalesces up to 64 datagrams per send. On a 1500-byte path this is not a
  marginal tweak: measured through the tunnel on the reference setup in
  [docs/BENCHMARKS.md](docs/BENCHMARKS.md), turning it off drops throughput
  from ~4.7 Gbit/s to ~1.3 Gbit/s, about 3.6x slower at both 1 and 4
  streams, because the syscall count rather than the byte count dominates the
  datapath. OpenWrt kernels may lack UDP_SEGMENT or UDP_GRO; the daemon logs
  `UDP_GRO unavailable` if receive offload cannot be enabled, and logs
  `UDP_SEGMENT rejected, disabling GSO for this socket` when a coalesced send
  is rejected and it falls back to ordinary datagrams, so an unsupported
  kernel degrades safely and visibly. A common rejection is `EIO` on a route
  whose egress device lacks checksum offload (see
  [EIO on UDP_SEGMENT](#eio-on-udp_segment) in `docs/BENCHMARKS.md`). Only set
  `EnableGsoGro` to `false` if you hit a kernel or middlebox that rejects the offloads
  while the automatic fallback is not working. Keep the default 1420-byte MTU:
  1472 is the largest value that fits a 1500-byte path, and the gain from it is
  within noise because packet count is not the bottleneck here.

* **Treat loss as expensive.** There is no retransmission on the UDP datapath,
  so each lost packet costs the inner TCP a full RTT and a window reduction.
  If `RcvbufErrors`/`SndbufErrors` or the daemon's drop summaries grow, fix the
  buffering or the loss before shortening the daemon's 50 ms send backoff or
  1-second read backoffs; those paths are off the steady-state fast path.

* **Watch CPU on the router.** One goroutine forwards each direction. A small
  dual-core MIPS router can saturate one core well before the VPS or the link
  does; check `top`/`htop` and `/proc/interrupts`. Prefer wired Ethernet for the
  router's WAN backhaul over Wi-Fi, which adds loss and jitter. If CPU is the
  ceiling, a faster device (such as a Beryl AX with an A53 CPU) or running the
  tunnel off-router is the only real fix. Sharding the datapath across RSS
  queues and sockets would be a code change, not a configuration option.

* **Keep router logs and DNS light.** Leaving `LogFile` unset avoids writing the
  periodic drop and client summaries to flash; if you set it, point it at tmpfs.
  Use the VPS's IP literal in `Server`: it is stable and avoids a DNS
  lookup at startup, which happens exactly once.

* **Heartbeats and NAT.** The default 30-second heartbeat (maximum 60) keeps
  NAT state open. If the client's public UDP mapping changes, traffic is dropped
  until the next heartbeat re-registers it; a shorter interval recovers faster
  at a small cost in control traffic.

### Enable BBR on both endpoints for high-latency links ###

On a lossy, high-RTT path the tunnel is rarely the limiter: the endpoints'
TCP congestion control is. With the default CUBIC, every packet loss collapses
the congestion window and throughput creeps back over the ~200+ ms RTT, which
can halve a flow's rate on a path that merely drops a few tenths of a percent.
BBR does not react to loss as a congestion signal, so it holds a much larger
window on the same path. Measured on a ~235 ms lossy WAN with BBR on both ends,
udptunnel matched AmneziaWG (0.99x) at about 85% of the direct path ceiling; see
[High-latency, lossy WAN](docs/BENCHMARKS.md#high-latency-lossy-wan-the-endpoints-congestion-control-is-the-limiter)
in `docs/BENCHMARKS.md`.

This is a **host setting, not an udptunnel setting**. Enable it on **both**
endpoints — client and server — because a single end-to-end TCP flow is only
as fast as the slower of the two ends' congestion control. It needs a kernel
that ships `tcp_bbr` (Linux >= 4.9); check with
`sysctl net.ipv4.tcp_available_congestion_control` before assuming it exists.

```sh
# Load the module at boot (safe to run even if it is built in).
echo tcp_bbr | sudo tee /etc/modules-load.d/99-udptunnel-bbr.conf

# fq + bbr for new flows; takes effect immediately on the next flow.
printf 'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' |
  sudo tee /etc/sysctl.d/99-udptunnel-bbr.conf >/dev/null
sudo sysctl --system

# Verify.
sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc
```

Setting `net.core.default_qdisc=fq` matters: BBR expects an fq (or fq_codel)
qdisc for pacing.

The router script in [`scripts/router/`](scripts/router/) applies this at
runtime on the router itself, next to its `modprobe tun`, so it needs no sysctl
files of its own. It sets the qdisc to `fq_codel` and the congestion control to
`bbr` in the same `sysctl -w` call: `fq_codel` is one of the pacing-capable
qdiscs BBR accepts, and it is the default on most of these router images
already, so the script does not have to load the separate `fq` module. It does
not persist the setting across a reboot, and it does not probe for BBR
support: it runs `modprobe tcp_bbr` (ignoring failure, since the module may be
built in), then `sysctl -w net.core.default_qdisc=fq_codel
net.ipv4.tcp_congestion_control=bbr || true`, and logs whatever values the
kernel ended up with. On a kernel without `tcp_bbr` both steps fail quietly and
the log shows a `cubic` line — the install still succeeds, and no forwarded
traffic is affected either way (see below).

BBR is a TCP setting, so it only affects TCP connections that **terminate on
the host you set it on** — it does nothing to packets the host merely forwards.
In the measurement above iperf3 ran on the two tunnel endpoints, so setting
BBR there covered the inner flows. If your topology is a router running
udptunnel with clients behind it, BBR has to go on the machine that actually
terminates the TCP connection (the laptop, phone, or server), not on the
router, and it is still worth setting on the VPS for anything that terminates
there. If the kernel has no BBR and no fq, leave both alone: udptunnel works
unchanged and you keep the default CUBIC behaviour.

### Clamp TCP MSS for forwarded LAN traffic ###

LAN clients on a 1500-byte MTU network advertise TCP MSS 1460, while the
tunnel device is 1420 (MSS 1380). Remote servers frequently drop the ICMP
"fragmentation needed" that PMTUD relies on, so full-size packets disappear
in the tunnel and websites stall intermittently while small requests work.
The [router script](scripts/router/udptunnel.sh) clamps the MSS on forwarded
SYN/SYN-ACK packets in both directions to `TUN_MTU - 40` (1380 for the
default 1420-byte tunnel). Only forwarded LAN traffic is affected: the
router's own connections already derive their MSS from the tunnel device.

**Verify inside the namespace or container, not just on the host.** Some
container runtimes give each container its own network namespace and do not
inherit the host's `net.ipv4.tcp_congestion_control`; a new netns can fall back
to `cubic` even though the host reads `bbr`. This matters for anyone benching
udptunnel in containers, and it is the most common reason "BBR is on" yet the
numbers look like CUBIC. Check the value that actually applies to the flows:

```sh
# Host:
sysctl net.ipv4.tcp_congestion_control

# Inside a container / netns (the one that matters):
podman exec <container> cat /proc/sys/net/ipv4/tcp_congestion_control
# or:  ip netns exec <ns> cat /proc/sys/net/ipv4/tcp_congestion_control
```

If it reads `cubic`, set it explicitly for that container, for example
`podman run --sysctl net.ipv4.tcp_congestion_control=bbr ...` (or the
equivalent for your runtime), and confirm with the `cat` above before
measuring.

### Copy/paste settings: VPS server and OpenWrt client ###

Apply as root. On the VPS, via `/etc/sysctl.d`:

```sh
sudo install -d /etc/sysctl.d
sudo tee /etc/sysctl.d/99-udptunnel.conf >/dev/null <<'EOF'
# udptunnel: let the 4 MiB SO_RCVBUF/SO_SNDBUF requests actually take effect.
# The cap only has to clear the request; the kernel doubles what it grants.
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576

# TCP sessions that terminate on the VPS (admin, iperf3, anything local)
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 131072 33554432
EOF
sudo sysctl --system

# Optional: BBR + fq, only if this kernel offers BBR
if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control; then
  printf 'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' |
    sudo tee -a /etc/sysctl.d/99-udptunnel.conf >/dev/null
  sudo sysctl --system
fi

# Verify and restart the daemon so it re-requests the buffers
sysctl net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem
sudo systemctl restart udptunnel   # if installed as a service
```

On a GL.iNet Beryl or other OpenWrt client, via `/etc/sysctl.conf`:

```sh
cat >> /etc/sysctl.conf <<'EOF'

# udptunnel: default cap (~212 KiB) silently clamps its 4 MiB request
net.core.rmem_max=8388608
net.core.wmem_max=8388608
net.core.rmem_default=262144
net.core.wmem_default=262144

# Only affects TCP that terminates ON the router, not forwarded tunnel flows
net.ipv4.tcp_window_scaling=1
net.ipv4.tcp_rmem=4096 131072 4194304
net.ipv4.tcp_wmem=4096 131072 4194304
EOF
sysctl -p /etc/sysctl.conf

sysctl net.core.rmem_max net.core.wmem_max
# Restart udptunnel here so it re-applies the buffer requests
```

With defaults near 212 KB the effective buffer is only about 416 KB after
kernel bookkeeping, which supports roughly 24 Mbps at 140 ms RTT. Raising
`rmem_max`/`wmem_max` above 4 MiB on both sides is what makes the daemon's
existing request effective. Since a single end-to-end TCP flow is only as
fast as the slower end's congestion control, BBR only pays off when it is set
on **both** endpoints
(see [Enable BBR on both endpoints for high-latency links](#enable-bbr-on-both-endpoints-for-high-latency-links)
above). Applying it on the VPS alone does not widen a flow that terminates
behind the client. Check the result
with `ss -u -a -m` while the tunnel is running and `netstat -su` for
`RcvbufErrors`.

## Security model and limitations ##

udptunnel is a **cleartext** point-to-point tunnel with a weak client
allow-list. Read this before exposing it.

* **No encryption or integrity.** TUN traffic is sent ad-verbatim over UDP.
  Anyone who can observe or alter the path can read or modify every packet.
  Run a secure protocol (SSH, TLS, WireGuard, IPsec, ...) *inside* the tunnel;
  do not treat udptunnel as a VPN in the WireGuard/OpenVPN sense.
* **Secrets are not authentication.** `AllowedClients`/`Secret` are sent in
  cleartext and matched as plain strings. They keep unrelated hosts from
  trivially writing into your tunnel device; they do not stop an observer or an
  on-path attacker, who can replay or rewrite them. The `user:pass` form exists
  so the server can log a client name without logging the password.
* **The challenge logic only deters spoofing and blind off-path injection.**
  The server proves the client's source address by requiring a stateless
  HMAC-SHA256 token (bound to the secret and source address, valid for 15
  seconds) before registering or evicting a session, unless that address
  already holds the session. Auth messages are rate-limited per source address
  with a token bucket, and a request for an unknown secret is dropped
  silently, so the server neither confirms allow-list membership nor acts as
  a reflector. It does not stop a man-in-the-middle. See `ISSUES.md` for the
  precise guarantees and their limits.
* **The server can route between its clients.** A client can reach another
  client's assigned address. The protocol filter only drops IPv6, non-TCP/UDP/
  ICMP datagrams, and truncated packets; it is not a firewall between clients.
  Add firewall rules on each host for defence in depth.
* **Root for the process lifetime.** The daemon creates the TUN device and runs
  `ip`, and never drops privileges (blocked upstream on privilege-separation
  support in Go). Run it as a dedicated, otherwise-unprivileged account that is
  granted only `CAP_NET_ADMIN`.

## Benchmarks ##

Throughput compared with userspace WireGuard, with full methodology and the
commands to reproduce it, is in [docs/BENCHMARKS.md](docs/BENCHMARKS.md). Short
version: on the documented setup udptunnel forwards a single iperf3 TCP
stream at similar throughput to `wireguard-go` (4.72 vs. 4.70 Gbit/s) and
slightly higher at four streams (4.68 vs. 4.40 Gbit/s), at roughly half the
container CPU per bit (0.63-0.66 vs. 1.20-1.26 cores/Gbit/s) — largely
because it does no crypto; it is not a substitute for WireGuard.

## Troubleshooting ##

* **`error creating tun device: operation not permitted`** — you are not root
  and lack `CAP_NET_ADMIN`, or `/dev/net/tun` is missing. Load the `tun` module
  (`modprobe tun`) and rerun as root.
* **`ip link error` / `ip addr error` / `ip route ...: executable file not
  found`** — `iproute2` is not installed or `ip` is not on `$PATH`.
* **The client never gets a tunnel address** — its `Secret` is not in the
  server's `AllowedClients`, or is malformed. The server drops an unknown
  secret silently (so a spoofer cannot probe the allow-list), so the client
  retries every couple of seconds instead of being told why. Check the server's
  `loaded config` line and `AllowedClients`, and the client's `Secret`.
* **`no response from server for ...`** — the client logs when a heartbeat
  gets no reply from the server (after about 2 seconds), including during
  initial auth retries. The message is throttled to once per heartbeat
  interval during a long outage, so a single line means the server is
  unreachable or dropping the client's requests; check server reachability and
  firewall rules.
* **`HeartbeatInterval must be at most 60 seconds` (client mode)** — the server
  expires a client after 90 seconds, so longer heartbeats are refused. Lower
  the value.
* **`MTU ... is larger than ...`** — the MTU exceeds 65507, the largest IP
  packet that fits in one UDP datagram. A negative `MTU` is refused too. Use
  the default 1420 unless you have a reason not to; a value above 1472 starts
  with a fragmentation warning instead.
* **`could not pin server route`** — the client could not install the `/32`
  host route to the server, so it refuses to start rather than run with its
  outer UDP packets liable to loop into the tunnel. Check that `ip` is
  present and that you have `CAP_NET_ADMIN`. If you pin the route yourself,
  set `NoServerRoute: true` to skip the built-in pin. See [Routing](#routing).
* **`UDP_GRO unavailable`** — receiving coalesced datagrams could not be
  enabled (an old kernel or one without UDP_GRO). GSO/GRO degrades to ordinary
  datagrams, so this is informational unless you also see rejected sends.
* **Two daemons on one port** — the UDP socket uses `SO_REUSEPORT`, so a
  second instance running as the same user can bind the same port silently
  and split traffic instead of failing with "address already in use". Check
  with `ss -ulpn` that only one process listens on the port.
* **`udptunnel -version` prints `unknown`** — the binary carries no version
  or git revision. `build.sh` stamps both; a plain `go build` fills them from
  module/VCS metadata when it is available.
* **Traffic works one way but not the other** — check that each side's
  `AllowedClients`/`Secret` match, that the server's UDP port is reachable, and
  that no host firewall drops the UDP underlay. `ping 10.0.0.1` from the client
  is the first thing to try.
* **All traffic through the tunnel loops** — you replaced the default route
  but disabled the server-route pin (`NoServerRoute: true`). Either let the
  client pin the route or add the host route yourself; see [Routing](#routing).
* **A stale `/32` route to the server after a crash** — the pin is removed on
  clean shutdown but not after `SIGKILL`; remove it with
  `ip route del <server>/32`.

## Contributing ##

* Run `gofmt -l .`, `go vet ./...`, and `go test -race ./...` before sending a
  change; all three must be clean.
* Add a test for every bug you fix. The datapath, config parsing, and hot-path
  allocation behaviour have direct tests; keep them passing.
* Keep commits focused and messages in the imperative mood.
* This project is Linux-only by design. Do not add platform abstractions for
  other operating systems without discussing the scope first.

## License ##

BSD 3-Clause. See [LICENSE.md](LICENSE.md).
