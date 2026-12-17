# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

Release-readiness pass on top of `0.0.2`: documentation, tests, a
reproducible benchmark against userspace WireGuard, and the user-visible
changes listed below, including a breaking configuration rename.

### Added

* `docs/BENCHMARKS.md`: measured throughput comparison with `wireguard-go`
  (userspace), with methodology, environment, caveats, and reproduce commands.
* README and `docs/BENCHMARKS.md` note the intended consumer-router use
  (GL.iNet, DD-WRT/OpenWrt): lightweight design intent only, with no router
  benchmark numbers.
* `scripts/bench/compare.sh` (sequential and `INTERLEAVE=1` modes, per-trial
  CPU capture), `scripts/bench/profile.sh`, the `scripts/bench/ab-*.sh` A/B harnesses, and
  `scripts/bench/wguapi.py`: the harnesses behind those numbers.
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

### Fixed

* The client now logs a throttled warning (`no response from server for
  heartbeat/auth request`) when a heartbeat or auth request gets no reply from
  the server within 2 seconds, instead of failing silently.
* A negative `MTU` is now rejected at startup instead of silently falling
  back to the default.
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

## [0.0.2] - 2026-12-04

### Added

* Client authentication and server-side address assignment from a
  `TunnelNetwork` pool, with stable per-secret assignments.
* `user:pass` secrets; the server logs the client name and never the password.
* A pinned host route to the server so replacing the default route with the
  tunnel does not loop the outer UDP packets.
* GSO/GRO batching (`UDP_SEGMENT`/`UDP_GRO`) and a batched TUN for throughput.
* `build.sh` for static Linux amd64/armv7/arm64 release binaries.

### Changed

* Stale client sessions are expired and their routes and bindings released.

## [0.0.1]

Initial tagged release: point-to-point UDP tunnel between a client behind a
NAT and an internet-reachable server, with a TUN device and a port-based
protocol filter.

[0.0.2]: https://github.com/ameir/udptunnel/compare/0.0.1...0.0.2
