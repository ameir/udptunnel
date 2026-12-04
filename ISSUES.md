# Known Issues

Review of the current working tree (`main.go`, `tunnel.go`, `auth.go`,
`route.go`, `filter.go`, `udp_batch.go`, `udp_gso.go`, `README.md`, and tests).
`gofmt`, `go vet ./...`, `go test -count=3 -race ./...`, and the hot-path
allocation benchmarks/tests pass. Items below are sorted in order of importance,
with remaining open/partially-fixed issues first, intentional design
constraints next, and resolved items marked `[FIXED]` below.

## Open and partially fixed (ordered by importance)

### 1. [PARTIALLY FIXED] Successful auth churn from valid secret holders is unthrottled

- **Fixed (log flooding & spoofed-source churn):** `logAuthEvent`
  (`tunnel.go:1102-1106`) throttles success-path logs to `authLogInterval`
  (5s, `tunnel.go:1097`) and reports suppressed counts in `reportDrops`
  (`tunnel.go:1213-1215`). In addition, `handleAuthRequest` (`tunnel.go:969-1001`)
  requires proof of receipt via `challenge|` before registering or evicting a
  session, so rotating spoofed source addresses can no longer trigger evictions
  or route rewrites.
- **Remaining:** An attacker who both knows a valid secret and controls real
  source addresses (able to answer challenges) can still evict the legitimate
  session and rewrite `tunnelIPtoClient` repeatedly without per-secret move rate
  limiting.

### 2. [PARTIALLY FIXED] The pinned server route can outlive `SIGKILL` or gateway changes

- **Fixed (clean & fatal exits):** `run` removes the pinned `/32` host route
  via `defer t.unpinServerRoute` (`tunnel.go:380-390`, `tunnel.go:879-892`) on
  both `SIGINT`/`SIGTERM` shutdown and fatal client control errors (`fail`,
  `tunnel.go:219-229`, `437`, `463`). `README.md:182-186` documents the manual
  `ip route del` command for `SIGKILL`.
- **Fixed (ownership):** `pinServerRoute` records whether the host route existed
  before (`hasServerRoute`, `tunnel.go:866-877`) and returns `pinned=false` when
  it did, so a route an operator or startup script installed is not deleted on
  exit. Verified live: a pre-existing route survives the client's shutdown,
  while a route the client created is removed.
- **Remaining:** `SIGKILL` still bypasses cleanup, and DHCP/Wi-Fi gateway
  changes while running are not tracked.

### 3. [PARTIALLY FIXED] Assigned client prefix has no client-configured subnet check

- **Fixed (sanity bounds):** `parseAssignMessage` (`auth.go:353-381`) enforces
  `minPoolBits`..`maxPoolBits` (`/8`–`/30`) and rejects `0.0.0.0/8`, loopback,
  multicast, network, and broadcast addresses (`tunnel_config_test.go:132-171`).
- **Remaining:** Client configurations do not carry `TunnelNetwork`
  (`main.go:94-99`, `main.go:312-329`), so a client cannot verify that a valid
  unicast assignment from a compromised server falls inside an expected subnet.

### 4. [OPEN] Root privileges are never dropped after setup

The process keeps root privileges for its whole lifetime after creating the TUN
device and binding the UDP socket (`tunnel.go:347-349`, blocked on
`golang.org/issue/1435`). In client mode, `addTunnelAddress`
(`tunnel.go:754-760`) also runs `ip addr replace` asynchronously when `assign|`
arrives, so dropping root would require retaining `CAP_NET_ADMIN` or applying
addresses via netlink.

---

## By design / won't fix

### 5. [BY DESIGN] The client assumes one stable server `IP:port`

Changing the server IP without restarting the client is intentionally
unsupported (`README.md:61-66`). The client resolves `Server` once at
startup (`resolveServerAddr` + `pinServerRoute`, `tunnel.go:370-388`) into an
immutable `serverUDPAddr *net.UDPAddr` (`tunnel.go:114-117`, `1261-1267`), and
drops datagrams from any other `IP:port` (`fromServer`/`udpAddrEqual`,
`tunnel.go:805-807`, `tunnel.go:927-930`). Dynamic re-resolution (`atomic.Value`
and `loadServerUDPAddr`) has been removed accordingly.

---

## Fixed (ordered by importance)

### 6. [FIXED] Auth requests take over sessions without proof of receipt

`handleAuthRequest` (`tunnel.go:969-1001`) requires a stateless HMAC-SHA256
`challenge|<nonce>|<token>` exchange (`auth.go:271-309`) bound to
`(secret, raddr)` before registering or evicting a session unless `raddr`
already holds the active session for `secret` (`sessionMatches`,
`tunnel.go:1003-1012`). Client control replies (`challenge|`, `assign|`, `deny|`)
require matching the active per-attempt random 128-bit `authNonce`
(`tunnel.go:1146-1200`), blocking forged off-path `deny|`/`assign|` messages
(`tunnel_session_test.go:378-538`). Client configs also reject `|` in `Secret`
(`main.go:226-232`), and every secret must be in `user:pass` form
(`validateSecret`, `auth.go:88-124`), which also gives the logs a client name
that does not include the password.

### 7. [FIXED] The client ignores a changed assignment

The control goroutine tracks the applied `current` prefix and checks
`assignmentChanged(assigned, current, prefix)` (`tunnel.go:403`,
`tunnel.go:433-459`, `tunnel.go:733-735`). When a restarted server assigns a
different address, the client applies the new prefix, removes the superseded
address with `removeTunnelAddress` (`tunnel.go:763-772`), and updates
`localAddr` (`README.md:77-78`, `tunnel_config_test.go:173-202`).

### 8. [FIXED] Secret bindings are not ownership-checked

`evictSession` (`tunnel.go:1116-1144`) takes the claiming `secret` and refuses
to remove a session owned by a different secret
(`tunnel_session_test.go:74-93`). Combined with keeping the `session.mu` refresh
inside `activeClientsMu.Lock()` (item 9), `secretToAddr` bindings and
`activeClients` stay consistent under concurrent moves and cleanup
(`tunnel_session_test.go:148-232`).

### 9. [FIXED] Re-publish can resurrect a session removed by stale cleanup

`registerAuthenticatedClient` (`tunnel.go:1043-1067`) refreshes `session.mu`
while still holding `activeClientsMu.Lock()` (preserving the
`activeClientsMu -> session.mu` lock order used across the codebase) instead of
unlocking and re-publishing a potentially deleted session.

### 10. [FIXED] `HeartbeatInterval` is only partially validated

`heartbeatInterval` (`main.go:346-354`, `main.go:204-207`) defaults `nil`/`0` to
`30s` and rejects values above `maxHeartbeatSeconds` (`60`, `main.go:342`),
preventing both `time.Duration` overflow and `>= 90s` server eviction
(`tunnel_config_test.go:13-62`, `README.md:204-206`).

### 11. [FIXED] `pinServerRoute` loop guard misses auto-named tunnel devices

`run` stores the kernel-assigned interface name in `t.tunDev`
(`tunnel.go:287`) and `pinServerRoute` checks `t.tunnelDevice()`
(`tunnel.go:835`, `tunnel.go:869-874`), so the loop guard works even when
`TunnelDevice` is left empty (`tunnel_config_test.go:204-219`).

### 12. [FIXED] `MTU` has no upper bound

`loadConfig` rejects `MTU > maxTunnelMTU` (`65507`, `udp_gso.go:35`,
`tunnel.go:200`) and warns above `maxFragmentationFreeMTU` (`1472`)
(`main.go:234-239`), while `tunnel.run` clamps programmatic callers to
`maxTunnelMTU` (`tunnel.go:270-276`, `tunnel_session_test.go:271-283`,
`README.md:207-210`).

### 13. [FIXED] `TunnelNetwork` bounds are not validated

`newServerAuth` (`auth.go:67-73`, `auth.go:112-119`) requires prefixes in
`/8`–`/30` and rejects `serverIP` matching the subnet's network or broadcast
address (`tunnel_config_test.go:64-130`, `README.md:186-193`).

### 14. [FIXED] The pinned route was derived from the main table's default route

The old `parseDefaultRoute` read `ip route show default`, which sees only the
main table. It missed an `ip rule` pointing at another table and missed a
more-specific route to the server, so the gateway it reported could differ from
the one the packets actually use, and pinning that path broke connectivity.

`pinServerRoute` now resolves the destination itself with
`ip route get <server>`, which honours policy routing and more-specific routes
(`parseRouteGet`, `route.go:35-70`, `route_test.go:9-75`). Verified live against
a table-100 `ip rule`: `show default` reported `eth0` in the main table, while
`route get` reported the policy-selected path, which is what the client pins.
The pin deliberately stays in main, which is the fallback table a lookup uses
when the rule's table has no match, and the kernel refuses a main route whose
gateway main cannot reach (`README.md:155-186`).

### 15. [FIXED] Stale cleanup holds `activeClientsMu` across logging and auth release

`cleanupStaleClients` (`tunnel.go:1303-1341`) removes stale entries under
`activeClientsMu.Lock()`, unlocks, and then emits logs, updates
`tunnelIPtoClient`, and calls `t.auth.release` outside the lock.

### 16. [FIXED] Client-side source check does extra work per inbound datagram

`fromServer` (`tunnel.go:805-807`) reads the plain immutable `serverUDPAddr`
pointer (without `atomic.Value`) and delegates to the allocation-free
`udpAddrEqual` helper (`udp_gso.go:132-144`), verified at 0 allocations per
call (`tunnel_session_test.go:253-270`).

### 17. [FIXED] Per-packet/per-batch heap allocations in UDP batching and GSO

- `udpBatchSender` (`udp_batch.go:43-221`) reuses `bufs [][1][]byte` across
  `coalesce` and `writeUnbatched` instead of allocating `[][]byte{...}` per
  message, and only allocates `gsoCoalescer` when `gso == true`
  (`udp_batch_linux_test.go:368-393`).
- `udpBatchReceiver.packets` (`udp_batch.go:299-306`) reuses a `single [1][]byte`
  array for uncoalesced datagrams, and `newUDPBatchReceiver` (`udp_batch.go:246-257`)
  only allocates the GRO `arena` when `gro == true`
  (`udp_gro_test.go:156-194`).
- `appendUDPControl` (`udp_gso.go:101-118`) extends `dst` in place when capacity
  suffices instead of allocating `make([]byte, gsoControlSize)`.
- `forwardOutbound` (`tunnel.go:501-510`, `tunnel.go:603-619`) compares `[4]byte`
  tunnel IPs directly and reads `t.serverUDPAddr` directly without atomic loads.

### 18. [FIXED] Retry backoff allocates

`forwardOutbound` (`tunnel.go:524-537`, `569`, `585`) and `forwardInbound`
(`tunnel.go:646-659`, `710`, `720`) reuse a single `time.Timer` per goroutine
instead of calling `time.After` on each retry.

### 19. [FIXED] The client accepts truncated IPv4 packets into the TUN device

`protocolFilter.Filter` (`filter.go:52-68`) drops packets shorter than
`ipv4HeaderLen` (`20` bytes) uniformly across `acceptInbound` and
`forwardOutbound` (`tunnel_session_test.go:16-53`, `README.md:225-227`).

### 20. [FIXED] `TunnelAddress` is validated even in client mode, where it is ignored

`loadConfig` (`main.go:285-292`) validates `TunnelAddress` only when
`serverMode` is true (using `netip.ParseAddr` + `Is4()`, avoiding a panic on
IPv4-mapped IPv6 literals).

### 21. [FIXED] README configuration documentation is stale/incomplete

`README.md:180-218` documents all 13 `TunnelConfig` fields (adding `MTU`,
`CPUProfile`, and `CPUProfileSeconds`, plus `HeartbeatInterval` and
`TunnelNetwork` bounds) and clarifies that `DisableGsoGro` controls offload on
the outer UDP socket rather than the TUN device.

### 22. [FIXED] Minor / maintainability

- Replaced `updateServerUDPAddr`, `loadServerUDPAddr`, and `atomic.Value`
  indirection on `serverUDPAddr` with a plain `*net.UDPAddr` set once via
  `setServerAddr` (`tunnel.go:114-117`, `tunnel.go:1261-1267`).
- Updated stale pre-resolution/DNS-change/re-application comments
  (`main.go:208-209`, `tunnel.go:355-373`, `tunnel.go:743-746`).
- `forwardOutbound` uses its `pf *protocolFilter` parameter instead of
  duplicating the header checks (`tunnel.go:599-601`).
- `logConnectedClients` snapshots sessions under `RLock` and logs outside the
  lock (`tunnel.go:1351-1385`).
- `reportDrops` uses the `reportDrop` method instead of allocating a per-tick
  closure (`tunnel.go:1204-1232`).
