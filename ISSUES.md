# Known Issues

Code review of the current tree (`main.go`, `tunnel.go`, `auth.go`, `route.go`,
`filter.go`, `udp_batch.go`, `udp_gso.go`, `README.md`, and tests). References
are by function or file name rather than line number, so they survive edits.
`gofmt`, `go vet ./...`, `go test -race ./...` (including
`-count=3 -shuffle=on`), and the hot-path allocation tests pass on this tree.
Items below are sorted in order of importance, with remaining open or
partially-fixed issues first, intentional design constraints next, and resolved
items marked `[FIXED]` last.

## Open and partially fixed (ordered by importance)

### 1. [PARTIALLY FIXED] Successful auth churn from valid secret holders is unthrottled

- **Fixed (log flooding & spoofed-source churn):** `logAuthEvent`
  (`tunnel.go`) throttles success-path logs to `authLogInterval`
  (5s, `tunnel.go`) and reports suppressed counts in `reportDrops`
  (`tunnel.go`). In addition, `handleAuthRequest` (`tunnel.go`)
  requires proof of receipt via `challenge|` before registering or evicting a
  session, so rotating spoofed source addresses can no longer trigger evictions
  or route rewrites.
- **Remaining:** An attacker who both knows a valid secret and controls real
  source addresses (able to answer challenges) can still evict the legitimate
  session and rewrite `tunnelIPtoClient` repeatedly without per-secret move rate
  limiting.

### 2. [PARTIALLY FIXED] The pinned server route can outlive `SIGKILL` or gateway changes

- **Fixed (clean & fatal exits):** `run` removes the pinned `/32` host route
  via `defer t.unpinServerRoute` (`tunnel.go`) on
  both `SIGINT`/`SIGTERM` shutdown and fatal client control errors (`fail`,
  `tunnel.go`). `README.md` documents the manual
  `ip route del` command for `SIGKILL`.
- **Fixed (ownership):** `pinServerRoute` records whether the host route existed
  before (`hasServerRoute`, `tunnel.go`) and returns `pinned=false` when
  it did, so a route an operator or startup script installed is not deleted on
  exit. Verified live: a pre-existing route survives the client's shutdown,
  while a route the client created is removed.
- **Remaining:** `SIGKILL` still bypasses cleanup, and DHCP/Wi-Fi gateway
  changes while running are not tracked.

### 3. [PARTIALLY FIXED] Assigned client prefix has no client-configured subnet check

- **Fixed (sanity bounds):** `parseAssignMessage` (`auth.go`) enforces
  `minPoolBits`..`maxPoolBits` (`/8`–`/30`) and rejects `0.0.0.0/8`, loopback,
  multicast, network, and broadcast addresses (`tunnel_config_test.go`).
- **Remaining:** Client configurations do not carry `TunnelNetwork`
  (`main.go`), so a client cannot verify that a valid
  unicast assignment from a compromised server falls inside an expected subnet.

### 4. [OPEN] Root privileges are never dropped after setup

The process keeps root privileges for its whole lifetime after creating the TUN
device and binding the UDP socket (`tunnel.go`, blocked on
`golang.org/issue/1435`). In client mode, `addTunnelAddress`
(`tunnel.go`) also runs `ip addr replace` asynchronously when `assign|`
arrives, so dropping root would require retaining `CAP_NET_ADMIN` or applying
addresses via netlink.

---

## By design / won't fix

### 5. [BY DESIGN] The client assumes one stable server `IP:port`

Changing the server IP without restarting the client is intentionally
unsupported (`README.md`). The client resolves `Server` once at
startup (`resolveServerAddr` + `pinServerRoute`, `tunnel.go`) into an
immutable `serverUDPAddr *net.UDPAddr` (`tunnel.go`), and
drops datagrams from any other `IP:port` (`fromServer`/`udpAddrEqual`,
`tunnel.go`). Dynamic re-resolution (`atomic.Value`
and `loadServerUDPAddr`) has been removed accordingly.

---

## Fixed (ordered by importance)

### 6. [FIXED] Auth requests take over sessions without proof of receipt

`handleAuthRequest` (`tunnel.go`) requires a stateless HMAC-SHA256
`challenge|<nonce>|<token>` exchange (`auth.go`) bound to
`(secret, raddr)` before registering or evicting a session unless `raddr`
already holds the active session for `secret` (`sessionMatches`,
`tunnel.go`). Client control replies (`challenge|`, `assign|`, `deny|`)
require matching the active per-attempt random 128-bit `authNonce`
(`tunnel.go`), blocking forged off-path `deny|`/`assign|` messages
(`tunnel_session_test.go`). Client configs also reject `|` in `Secret`
(`main.go`), and every secret must be in `user:pass` form
(`validateSecret`, `auth.go`), which also gives the logs a client name
that does not include the password.

### 7. [FIXED] The client ignores a changed assignment

The control goroutine tracks the applied `current` prefix and checks
`assignmentChanged(assigned, current, prefix)` (`tunnel.go`,
`tunnel_config_test.go`). When a restarted server assigns a
different address, the client removes the superseded address before adding the
new prefix with `applyAssignment` (`tunnel.go`), avoiding dependence on
`promote_secondaries`, and updates `localAddr` (`tunnel.go`, covered by
`TestLocalAddrPrefix` in `tunnel_test.go`).

### 8. [FIXED] Secret bindings are not ownership-checked

`evictSession` (`tunnel.go`) takes the claiming `secret` and refuses
to remove a session owned by a different secret
(`tunnel_session_test.go`). Combined with keeping the `session.mu` refresh
inside `activeClientsMu.Lock()` (item 9), `secretToAddr` bindings and
`activeClients` stay consistent under concurrent moves and cleanup
(`tunnel_session_test.go`).

A latent race remained and was fixed during the release-readiness pass:
`registerAuthenticatedClient` updated the auth binding before entering the
session-map critical section, and `cleanupStaleClients` deleted a session
before releasing its binding, so a concurrent takeover plus cleanup could
briefly (and, for the tests, observably) leave a live session whose secret
was no longer bound to it. Both now update the session map and the binding
under one critical section, and a binding is released only when no live
session still claims that secret. Under `go test -race -count=10` the
takeover and cleanup tests are stable across thousands of iterations.

### 9. [FIXED] Re-publish can resurrect a session removed by stale cleanup

`registerAuthenticatedClient` (`tunnel.go`) refreshes `session.mu`
while still holding `activeClientsMu.Lock()` (preserving the
`activeClientsMu -> session.mu` lock order used across the codebase) instead of
unlocking and re-publishing a potentially deleted session.

### 10. [FIXED] `HeartbeatInterval` is only partially validated

`heartbeatInterval` (`main.go`) defaults `nil`/`0` to
`30s` and rejects values above `maxHeartbeatSeconds` (`60`, `main.go`),
preventing both `time.Duration` overflow and `>= 90s` server eviction
(`tunnel_config_test.go`, `README.md`).

### 11. [FIXED] `pinServerRoute` loop guard misses auto-named tunnel devices

`run` stores the kernel-assigned interface name in `t.tunDev`
(`tunnel.go`) and `pinServerRoute` checks `t.tunnelDevice()`
(`tunnel.go`), so the loop guard works even when
`TunnelDevice` is left empty (`tunnel_config_test.go`).

### 12. [FIXED] `MTU` has no upper bound

`planConfig` (`main.go`) rejects a negative `MTU` and `MTU > maxTunnelMTU`
(`65507`, `udp_gso.go`, defined in `tunnel.go`); `loadConfig` (`main.go`)
warns above `maxFragmentationFreeMTU` (`1472`, defined in `tunnel.go`),
while `tunnel.run` clamps programmatic callers to `maxTunnelMTU`
(`tunnel.go`, `tunnel_session_test.go`, `README.md`).

### 13. [FIXED] `TunnelNetwork` bounds are not validated

`newServerAuth` (`auth.go`) requires prefixes in
`/8`–`/30` and rejects `serverIP` matching the subnet's network or broadcast
address (`tunnel_config_test.go`, `README.md`).

### 14. [FIXED] The pinned route was derived from the main table's default route

The old `parseDefaultRoute` read `ip route show default`, which sees only the
main table. It missed an `ip rule` pointing at another table and missed a
more-specific route to the server, so the gateway it reported could differ from
the one the packets actually use, and pinning that path broke connectivity.

`pinServerRoute` now resolves the destination itself with
`ip route get <server>`, which honours policy routing and more-specific routes
(`parseRouteGet`, `route.go`, `route_test.go`). Verified live against
a table-100 `ip rule`: `show default` reported `eth0` in the main table, while
`route get` reported the policy-selected path, which is what the client pins.
The pin deliberately stays in main, which is the fallback table a lookup uses
when the rule's table has no match, and the kernel refuses a main route whose
gateway main cannot reach (`README.md`).

### 15. [FIXED] Stale cleanup holds `activeClientsMu` across logging and auth release

`cleanupStaleClients` (`tunnel.go`) removes stale entries under
`activeClientsMu.Lock()`, unlocks, and then emits logs, updates
`tunnelIPtoClient`, and calls `t.auth.release` outside the lock.

### 16. [FIXED] Client-side source check does extra work per inbound datagram

`fromServer` (`tunnel.go`) reads the plain immutable `serverUDPAddr`
pointer (without `atomic.Value`) and delegates to the allocation-free
`udpAddrEqual` helper (`udp_gso.go`), verified at 0 allocations per
call (`tunnel_session_test.go`).

### 17. [FIXED] Per-packet/per-batch heap allocations in UDP batching and GSO

- `udpBatchSender` (`udp_batch.go`) reuses `bufs [][1][]byte` across
  `coalesce` and `writeUnbatched` instead of allocating `[][]byte{...}` per
  message, and only allocates `gsoCoalescer` when `gso == true`
  (`udp_batch_linux_test.go`).
- `udpBatchReceiver.packets` (`udp_batch.go`) reuses a `single [1][]byte`
  array for uncoalesced datagrams, and `newUDPBatchReceiver` (`udp_batch.go`)
  only allocates the GRO `arena` when `gro == true`
  (`udp_gro_test.go`).
- `appendUDPControl` (`udp_gso.go`) extends `dst` in place when capacity
  suffices instead of allocating `make([]byte, gsoControlSize)`.
- `forwardOutbound` (`tunnel.go`) compares `[4]byte`
  tunnel IPs directly and reads `t.serverUDPAddr` directly without atomic loads.

### 18. [FIXED] Retry backoff allocates

`forwardOutbound` (`tunnel.go`) and `forwardInbound`
(`tunnel.go`) reuse a single `time.Timer` per goroutine
instead of calling `time.After` on each retry.

### 19. [FIXED] The client accepts truncated IPv4 packets into the TUN device

`protocolFilter.Filter` (`filter.go`) drops packets shorter than
`ipv4HeaderLen` (`20` bytes) uniformly across `acceptInbound` and
`forwardOutbound` (the latter exercised in `tunnel_datapath_test.go`,
`TestForwardOutboundSendsToClient` /
`TestForwardOutboundDropsUnknownDestination`).

### 20. [FIXED] `TunnelAddress` is validated even in client mode, where it is ignored

`loadConfig` (`main.go`) validates `TunnelAddress` only when
`serverMode` is true (using `netip.ParseAddr` + `Is4()`, avoiding a panic on
IPv4-mapped IPv6 literals).

### 21. [FIXED] README configuration documentation is stale/incomplete

`README.md` documents all 13 `TunnelConfig` fields (adding `MTU`,
`CPUProfile`, and `CPUProfileSeconds`, plus `HeartbeatInterval` and
`TunnelNetwork` bounds) and clarifies that `EnableGsoGro` controls offload on
the outer UDP socket rather than the TUN device.

### 22. [FIXED] Minor / maintainability

- Replaced `updateServerUDPAddr`, `loadServerUDPAddr`, and `atomic.Value`
  indirection on `serverUDPAddr` with a plain `*net.UDPAddr` set once via
  `setServerAddr` (`tunnel.go`).
- Updated stale pre-resolution/DNS-change/re-application comments
  (`main.go`, `tunnel.go`).
- `forwardOutbound` uses its `pf *protocolFilter` parameter instead of
  duplicating the header checks (`tunnel.go`).
- `logConnectedClients` snapshots sessions under `RLock` and logs outside the
  lock (`tunnel.go`).
- `reportDrops` uses the `reportDrop` method instead of allocating a per-tick
  closure (`tunnel.go`).

### 23. [FIXED] Server inbound path did a session lookup per segment

`forwardInbound` now resolves the authenticated session and its assigned
address once per received GRO datagram and reuses them for every segment
through `acceptInboundResolved` (`tunnel.go`), instead of a map lookup per
segment; control, non-IPv4, and client-mode traffic keep the per-packet path.
The one-datagram staleness bound is stated in code, and
`TestAcceptInboundResolved` covers the resolved path
(`tunnel_session_test.go`). A dedicated-host interleaved A/B measured about
3-4% higher throughput at slightly lower container cores per Gbit/s.

## Release-readiness pass (baseline review follow-up)

Items raised by an independent read-only review of `36352cd`, and how they were
disposed of in this pass. See the commit log for the exact diffs.

### [FIXED] Documented install path pointed at a different module

`go.mod`, `README.md`, and `CHANGELOG.md` now use the fork's own module path,
`github.com/ameir/udptunnel`, matching the `origin` remote. `go install
github.com/ameir/udptunnel@latest` installs this code, not upstream dsnet
once a semver tag is cut on this tree: the existing `0.0.1`/`0.0.2` tags point
at the old module, so until then build from a clone (see `README.md`).

### [FIXED] Go package-doc example configs were invalid

`main.go` example configs used `alice-secret`; `validateSecret` (`auth.go`)
requires `user:pass` and would refuse to start. The examples now use
`alice:hunter2`.

### [FIXED] Unauthenticated `auth|` path was unbounded and allocation-heavy

- Per-source token bucket (`serverAuth.allow`) caps how many auth messages one
  source can make the server parse and answer (burst 10, refill 10 per 5s ≈ 2/s),
  so a flood costs a map lookup and a token test, not a parse and a reply. Idle
  buckets are swept so cycling source addresses cannot grow the map without
  bound.
- `parseAuthMessage` no longer copies the whole payload with `string()` and no
  longer uses `strings.Split`; it returns nonce/token as subslices and takes one
  secret copy, used as the map key. A test asserts ≤1 allocation per call.
- An unknown secret is now dropped **silently** instead of answered with
  `deny|`, which removes the allow-list-membership leak and the reflection. A
  challenge is only ever sent when a valid secret is presented, so reflection is
  gated behind knowing a secret. Fuzz targets cover the parser.

### [FIXED] `go.mod` required `go 1.26.0`

Lowered to `go 1.25.0`, the real floor imposed by the current `golang.org/x/net`
and `golang.org/x/sys` versions (the code itself needs only ~1.21 features). The
vulnerability-fixed `x/net` releases require `go 1.26`; the advisories are in
HTML/HTTP packages this daemon does not import, so staying on the older `x/net`
is a documented, low-risk choice rather than a silent one.

### [DECIDED] SO_REUSEPORT on the server port

Owner decision, superseding the earlier `net.ListenUDP` decision: the UDP
socket binds with `reuseport.ListenPacket` (`github.com/libp2p/go-reuseport`
v0.4.0), as upstream did, as a **single** socket. The accepted trade-off is
that a second same-euid instance on the same port can bind silently and
split traffic instead of failing with "address already in use". A/B
measurements (`scripts/bench/ab-*.sh`) showed no datapath cost either way,
and a multi-socket concurrent-receiver prototype (N `SO_REUSEPORT` sockets)
was measured on a dedicated host, found within interleaved noise, and not
adopted; the single go-reuseport socket above is the shipped design.

### [FIXED] `build.sh` naming and version stamping

`build.sh` hard-codes the `udptunnel` asset name (not `basename $PWD`) and
stamps `main.version` (from a git tag, `$VERSION`, or `devel`), so release
binaries report their identity.

### [FIXED] Added `-version`; rejected negative MTU; binary hash via os.Executable

`udptunnel -version` prints version and revision. A negative `MTU` is now
refused instead of silently coerced to the default. The startup binary hash uses
`os.Executable` (works for a bare `$PATH` name) and streams the file.

### [FIXED] Test gaps

Added fuzz targets for every internet-facing parser (`parseAuthMessage`,
`parseAssignMessage`, `parseRouteGet`, the IP accessors), fake-`ip` tests for
route/address helpers including created-vs-pre-existing ownership, `writeUnbatched`
delivery/offset tests, hostile-packet-content tests, and the auth rate-limit and
allocation tests. Datapath TUN↔UDP and config parsing are covered from the
previous pass.
