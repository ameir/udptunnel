# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

* The default TUN device name is now `udpt%d` (`udpt0`, `udpt1`, ...) instead
  of the kernel's `tun%d`, keeping the daemon's interface distinct from other
  TUN devices on the host.

## [0.0.2] - 2026-12-24

Release-readiness pass: documentation, tests, a reproducible benchmark against
userspace WireGuard, and the user-visible changes listed below, including a
breaking configuration rename.

### Added

* Client authentication and server-side address assignment from a
  `TunnelNetwork` pool, with stable per-secret assignments.
* `user:pass` secrets; the server logs the client name and never the password.
* A pinned host route to the server so replacing the default route with the
  tunnel does not loop the outer UDP packets.
* GSO/GRO batching (`UDP_SEGMENT`/`UDP_GRO`) and a batched TUN for throughput.
* `build.sh` for static Linux amd64/armv7/arm64 release binaries.
* `docs/BENCHMARKS.md`: measured throughput comparison with `wireguard-go`
  (userspace), with methodology, environment, caveats, and reproduce commands.
* README and `docs/BENCHMARKS.md` note the intended consumer-router use
  (GL.iNet, DD-WRT/OpenWrt): lightweight design intent only, with no router
  benchmark numbers.
* `scripts/bench/compare.sh` (sequential and `INTERLEAVE=1` modes, per-trial
  CPU capture), `scripts/bench/profile.sh`, the `scripts/bench/ab-*.sh` A/B harnesses, and
  `scripts/bench/wguapi.py`: the harnesses behind those numbers.
* `scripts/bench/ab-vs-wireguard.sh`: three-leg interleaved benchmark of two
  udptunnel binaries against userspace WireGuard in the same topology, for
  datapath changes that need both an A/B and the external reference point.
* README sections for prerequisites, security model and limitations,
  troubleshooting, contributing, benchmarks, and license.
* `CONTRIBUTING.md`, `SECURITY.md`, this `CHANGELOG.md`, `misc/README.md`
  (SysV init script and a minimal systemd unit), and a GitHub Actions CI
  workflow (gofmt, vet, race tests, fuzz smoke, release-asset build, and
  cross-compile).
* Datapath tests that drive `forwardOutbound`/`forwardInbound` through an
  in-memory TUN device, config tests for `planConfig`, route/address helper
  tests against a fake `ip` executable, and fuzz targets for every
  internet-facing parser.
* `-version` flag: `udptunnel -version` prints the version and git revision.
* README guidance on enabling BBR plus `fq` on both endpoints for high-latency,
  lossy links, with the measured evidence in `docs/BENCHMARKS.md`: with BBR at
  both ends udptunnel matches AmneziaWG (0.99x) at 85% of the direct TCP
  ceiling and retransmits ~35% fewer segments for the same goodput, while
  keeping its ~1.8x lossless throughput advantage. The router script sets the
  same value at runtime for traffic the router itself terminates, next to its
  `modprobe tun`.
* The router script clamps forwarded TCP MSS to `TUN_MTU - 40` in both
  directions, so LAN clients on 1500-byte MTU links do not hit an MTU/PMTUD
  blackhole.
* Challenge tokens now carry a `p1:` version marker, and the auth reply to a
  challenge may carry an optional preferred IPv4 as a fifth field
  (`auth|<secret>|<nonce>|<token>|<preferredIPv4>`). A client that already
  holds a tunnel address states it there, so a restarted server reuses that
  address when it is still available, instead of reallocating from the start
  of the pool.

### Changed

* Configuration field `NetworkAddress` renamed to `Server`. Existing config
  files must be updated to the new key; the old key is ignored.
* Configuration field `DisableGsoGro` renamed to `EnableGsoGro` (positive
  form, enabled by default; omitting it still enables GSO/GRO). Migrate
  `DisableGsoGro: true` to `EnableGsoGro: false`; the old key is removed
  with no compatibility alias.
* Go module path changed from `github.com/dsnet/udptunnel` to
  `github.com/ameir/udptunnel`, so documented `go install` commands pull
  this fork. The `go` directive was lowered from `1.26.0` to `1.25.0`, the
  floor imposed by the pinned `golang.org/x/net` and `golang.org/x/sys`
  versions.
* The server route pin is now resolved with `ip route get <server>`, which
  follows the full routing rule set, instead of reading only the main
  table's default route.
* A client that cannot install the server-route pin now refuses to start
  instead of logging a warning and running unpinned (which would loop the
  outer packets into the tunnel once the default route is replaced). Set
  `NoServerRoute: true` to pin the route yourself and skip the built-in pin.
* The unauthenticated `auth|` control path now rate-limits each source
  address with a token bucket, and requests with an unknown secret are
  dropped silently instead of answered with `deny|`.
* The UDP socket binds with `reuseport.ListenPacket` (`SO_REUSEPORT`,
  `github.com/libp2p/go-reuseport` v0.4.0) as a single socket, as upstream
  did — restored per owner decision after an interim `net.ListenUDP`
  change. The accepted trade-off: a second same-euid instance on the same
  port can bind silently instead of failing at startup. (A multi-socket
  concurrent-receiver prototype was measured on a dedicated host, found
  within noise, and not adopted.)
* `build.sh` now uses the fixed `udptunnel-<arch>` release asset names
  (`udptunnel-amd64`, `udptunnel-armv7hf`, `udptunnel-arm64`) regardless of
  the checkout directory name, and stamps `main.version` from the exact git
  tag, `$VERSION`, or `devel`.
* Configuration validation moved out of `loadConfig` into a testable
  `planConfig`, so startup errors are exercised by unit tests.
* The server's inbound datapath resolves the authenticated session once per
  received GRO datagram instead of once per packet, and the protocol filter
  was restructured so the compiler inlines it again at the hot call sites. A
  dedicated-host interleaved A/B measured about 3-4% higher throughput
  (median paired ratio 1.044 at one stream, 1.032 at four) at slightly lower
  container CPU per bit. No configuration or wire-format change.
* `.gitignore` now covers `dist/`, local binaries, and test/profile artifacts.
* The TUN device is now owned by the daemon instead of going through
  `golang.zx2c4.com/wireguard/tun`'s per-packet `Read`/`Write`, so a
  GSO super-packet crosses the kernel boundary in one read or one write with
  its virtio header, and single packets are forwarded with no copy. Measured on
  the dedicated benchmark host (interleaved paired trials, rootless podman,
  `performance` governor): 4.71 -> 8.59 Gbit/s at one stream (+82% unpaired
  median delta) and 4.71 -> 8.75 Gbit/s at four (+86% unpaired median delta;
  paired ratios x1.808 and x1.863), at -42% CPU per bit in both cases; neutral with
  GSO/GRO off (1.29 Gbit/s before and after, 2.6-2.7 cores/Gbit). Requires a
  kernel with `IFF_VNET_HDR` and TSO
  offloads (any Linux since 2.6.34). No configuration or wire-format change.
  The device and its GSO conversion live in the importable package
  `github.com/ameir/udptunnel/tun`; `golang.zx2c4.com/wireguard` is no longer a
  dependency.
* A hand-rolled `recvmmsg` receive path that removed the two per-datagram
  allocations was written, benchmarked and reverted: it was neutral with
  GSO/GRO on and cost ~6% cores/Gbit with GSO/GRO off (24% more system CPU
  with identical syscall counts and sizes). See `ISSUES.md` item 24.

### Fixed

* The client now logs a throttled warning (`no response from server for
  heartbeat/auth request`) when a heartbeat or auth request gets no reply from
  the server within 2 seconds, instead of failing silently.
* A negative `MTU` is now rejected at startup instead of silently falling
  back to the default.
* Stale client sessions are expired and their routes and bindings released.
* The startup binary SHA-256 in the `loaded config` log is computed from
  `os.Executable` (so it also works when the daemon is started by a bare name
  from `$PATH`) and streamed rather than read whole.
* A client no longer deletes a pre-existing server host route on exit; it
  only removes the route pin it created itself.
* The client's `TunnelAddress`, which only applies in server mode, is now
  ignored with a warning instead of being validated in client mode; the
  server owns the address pool.
* A server no longer rejects startup over an out-of-range `HeartbeatInterval`,
  which only applies to the client.
* A race between client (re)registration, a same-address takeover, and stale
  session cleanup that could leave a live session whose secret was no longer
  bound to it. Session and binding updates are now done in one critical section,
  and a binding is released only when no live session still claims it. This also
  fixes intermittent failures in the takeover/cleanup tests under `-race`.

## [0.0.1]

Initial tagged release: point-to-point UDP tunnel between a client behind a
NAT and an internet-reachable server, with a TUN device and a port-based
protocol filter.

[0.0.2]: https://github.com/ameir/udptunnel/compare/0.0.1...0.0.2
