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

## Usage ##

Build the daemon:

```
go install github.com/dsnet/udptunnel@latest
```

Or build release binaries for Linux amd64, armv7, and arm64 from a checkout:

```
./build.sh
```

The build script writes binaries to `dist/` and creates `dist/sha256sum.txt`.

Create a server configuration file:

```javascript
{
	"TunnelAddress": "10.0.0.1",
	"TunnelNetwork": "10.0.0.0/24",
	"NetworkAddress": ":8000",
	"AllowedClients": ["alice-secret", "bob-secret"]
}
```

The `NetworkAddress` with an empty host indicates that the daemon is operating
in server mode. The server binds the specified UDP port, authenticates clients
against `AllowedClients`, and assigns each one an address from `TunnelNetwork`.

Create a client configuration file:

```javascript
{
	"NetworkAddress": "server.example.com:8000",
	"Secret": "alice-secret",
	"HeartbeatInterval": 30
}
```

The host `server.example.com` is assumed to resolve to some address where the
client can reach the server. It may be given as a hostname or as an IPv4
literal; a literal needs no name lookup. The address is resolved once at startup
and is not re-resolved, so it must be stable for as long as the client runs.

The client authenticates by presenting its `Secret`, and the server replies
with an address from the pool, which the client applies to its tunnel device. A
client does not choose its own address; `TunnelAddress` is used only in server
mode and is ignored in a client configuration.

Assignments are stable: the server remembers which address belongs to which
secret for as long as it runs, so a client that reconnects (or whose public
UDP address changes) keeps the same tunnel address. Assignments are not
persisted, so restarting the server re-allocates from the beginning of the pool.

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

Start the daemon on both the client and server (assuming `$GOPATH/bin` is in your `$PATH`):

```
root@server.example.com $ udptunnel /path/to/config.json
root@client.example.com $ udptunnel /path/to/config.json
```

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
device. The device name is chosen by the kernel unless `TunnelDevice` is set, so
look it up first:

```
root@client.example.com $ ip route show default
default via 192.168.1.1 dev eth0 proto dhcp metric 100
root@client.example.com $ ip route replace default dev tun0
```

A point-to-point TUN device needs no gateway: the next hop is the device
itself.

**The client's outer UDP packets must not follow that default route into the
tunnel, or the tunnel loops.** To prevent that, the client pins the server's
public address to the default route in effect at startup, before it can be
replaced:

```
root@client.example.com $ ip route show 203.0.113.5/32
203.0.113.5 via 192.168.1.1 dev eth0
```

This is automatic, using the address `server.example.com` resolves to and the
gateway and interface of the default route. It is skipped if the default route
already points at the tunnel device. Set `NoServerRoute` in the client
configuration to disable it and manage the host route yourself.

To undo the change and return to the original default route:

```
root@client.example.com $ ip route replace default via 192.168.1.1 dev eth0
```

## Configuration ##

The configuration file is JSON. Supported fields are:

* `LogFile`: Optional path for daemon logs. Logs go to stderr when omitted.
* `TunnelDevice`: Optional TUN device name. The kernel chooses a name when
  omitted.
* `TunnelAddress`: The private IPv4 address of the server's tunnel device.
  Required in server mode, ignored in client mode.
* `TunnelNetwork`: The IPv4 subnet (CIDR) the server allocates client addresses
  from, such as `"10.0.0.0/24"`. The server address must be inside it. Required
  in server mode, ignored in client mode.
* `AllowedClients`: The secrets a client may present. Required in server mode,
  ignored in client mode.
* `Secret`: What this client presents to authenticate. Required in client mode,
  ignored in server mode.
* `NoServerRoute`: Optional client boolean. The client pins the server's public
  address to its current default route so that replacing the default route with
  the tunnel does not loop the outer UDP packets back into it. Set this to
  `true` to skip that and manage the host route yourself.
* `NetworkAddress`: Required UDP address. Use `":PORT"` for server mode and
  `"HOST:PORT"` for client mode.
* `HeartbeatInterval`: Optional client heartbeat interval in seconds. The
  default is `30`.
* `DisableGsoGro`: Optional boolean. Leave it as `false` unless you need to
  disable TUN GSO/GRO offload for kernel or environment compatibility.

Secrets are sent in cleartext over the same unencrypted UDP channel as
tunnel traffic, so they identify clients to the server but do not protect
against an observer or an on-path attacker. They are intended to replace manual
per-client addressing, not to secure the tunnel; keep using a secure protocol
such as SSH on top.

Only IPv4 tunnel traffic is forwarded. TCP, UDP, and ICMP packets are allowed;
other protocols and IPv6 packets are dropped.
