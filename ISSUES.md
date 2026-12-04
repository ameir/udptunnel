# Known Issues

Review of the current working tree (`main.go`, `tunnel.go`, `auth.go`,
`route.go`, `filter.go`, `udp_batch.go`, `udp_gso.go`, `README.md`, and tests).
`gofmt`, `go vet ./...`, `go test -count=3 -race ./...`, and the hot-path
allocation benchmarks/tests pass. Items below are sorted in order of importance,
with remaining open/partially-fixed issues first and resolved items marked
`[FIXED]` below.

## Open and partially fixed (ordered by importance)

### 1. [PARTIALLY FIXED] Successful auth churn from valid secret holders is unthrottled

- **Fixed (log flooding & spoofed-source churn):** `logAuthEvent`
  (`tunnel.go:1110-1114`) throttles success-path logs to `authLogInterval`
  (5s, `tunnel.go:1105`) and reports suppressed counts in `reportDrops`
  (`tunnel.go:1221-1223`). In addition, `handleAuthRequest` (`tunnel.go:977-1009`)
  now requires proof of receipt via `challenge|` before registering or evicting a
  session, so rotating spoofed source addresses can no longer trigger evictions
  or route rewrites.
- **Remaining:** An attacker who both knows a valid secret and controls real
  source addresses (able to answer challenges) can still evict the legitimate
  session and rewrite `tunnelIPtoClient` repeatedly without per-secret move rate
  limiting.

### 2. [PARTIALLY FIXED] The pinned server route can outlive `SIGKILL` or gateway changes

- **Fixed (clean & fatal exits):** `run` now removes the pinned `/32` host route
  via `defer t.unpinServerRoute` (`tunnel.go:382-392`, `tunnel.go:863-872`) on
  both `SIGINT`/`SIGTERM` shutdown and fatal client control errors (`fail`,
  `tunnel.go:219-229`, `441`, `467`). `README.md:166-171` documents the manual
  `ip route del` command for `SIGKILL`.
- **Remaining:** `SIGKILL` still bypasses cleanup, and DHCP/Wi-Fi gateway
  changes while running are not tracked.

### 3. [PARTIALLY FIXED] Assigned client prefix has no client-configured subnet check

- **Fixed (sanity bounds):** `parseAssignMessage` (`auth.go:353-381`) enforces
  `minPoolBits`..`maxPoolBits` (`/8`–`/30`) and rejects `0.0.0.0/8`, loopback,
  multicast, network, and broadcast addresses (`tunnel_config_test.go:132-171`).
- **Remaining:** Client configurations do not carry `TunnelNetwork`
  (`main.go:94-99`, `main.go:312-329`), so a client cannot verify that a valid
  unicast assignment from a compromised server falls inside an expected subnet.

### 4. [OPEN] The client assumes one stable server `IP:port`

The client resolves `NetworkAddress` once at startup and pins a host route for
that single IP (`resolveServerAddr` + `pinServerRoute`, `tunnel.go:374-392`).
The inbound path in client mode also accepts tunnel/control traffic only from
that exact `IP:port` (`fromServer`/`udpAddrEqual`, `tunnel.go:813-815`,
`tunnel.go:935-938`). A hostname with multiple A records, a multihomed or
load-balanced server, a changed DNS answer, or any reply that comes back from a
different source address will be dropped or routed around the pinned path.

The server does not make this assumption: it replies to the source address of
each auth request and tracks a separate public address per secret
(`tunnel.go:977-1027`, `tunnel.go:1098`). Single-address resolution at startup is
documented client behavior (`README.md:61-66`), so this is an intentional
design limitation unless dynamic server endpoints need to be supported.

### 5. [OPEN] Root privileges are never dropped after setup

The process keeps root privileges for its whole lifetime after creating the TUN
device and binding the UDP socket (`tunnel.go:347-349`, blocked on
`golang.org/issue/1435`). In client mode, `addTunnelAddress`
(`tunnel.go:762-768`) also runs `ip addr replace` asynchronously when `assign|`
arrives, so dropping root would require retaining `CAP_NET_ADMIN` or applying
addresses via netlink.

---

## Fixed (ordered by importance)

### 6. [FIXED] Auth requests take over sessions without proof of receipt

`handleAuthRequest` (`tunnel.go:977-1009`) requires a stateless HMAC-SHA256
`challenge|<nonce>|<token>` exchange (`auth.go:271-309`) bound to
`(secret, raddr)` before registering or evicting a session unless `raddr`
already holds the active session for `secret` (`sessionMatches`,
`tunnel.go:1011-1020`). Client control replies (`challenge|`, `assign|`, `deny|`)
require matching the active per-attempt random 128-bit `authNonce`
(`tunnel.go:1154-1208`), blocking forged off-path `deny|`/`assign|` messages
(`tunnel_session_test.go:378-538`). Client configs also reject `|` in `Secret`
(`main.go:229-231`).

### 7. [FIXED] The client ignores a changed assignment

The control goroutine tracks the applied `current` prefix and checks
`assignmentChanged(assigned, current, prefix)` (`tunnel.go:407`,
`tunnel.go:437-463`, `tunnel.go:741-743`). When a restarted server assigns a
different address, the client applies the new prefix, removes the superseded
address with `removeTunnelAddress` (`tunnel.go:771-780`), and updates
`localAddr` (`README.md:77-78`, `tunnel_config_test.go:173-202`).

### 8. [FIXED] Secret bindings are not ownership-checked

`evictSession` (`tunnel.go:1124-1152`) takes the claiming `secret` and refuses
to remove a session owned by a different secret
(`tunnel_session_test.go:74-93`). Combined with keeping the `session.mu` refresh
inside `activeClientsMu.Lock()` (item 9), `secretToAddr` bindings and
`activeClients` stay consistent under concurrent moves and cleanup
(`tunnel_session_test.go:148-232`).

### 9. [FIXED] Re-publish can resurrect a session removed by stale cleanup

`registerAuthenticatedClient` (`tunnel.go:1051-1075`) refreshes `session.mu`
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
(`tunnel.go:843`, `tunnel.go:877-882`), so the loop guard works even when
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

### 14. [FIXED] `parseDefaultRoute` always picks the first default route

`parseDefaultRoute` (`route.go:27-68`) parses route metrics and selects the
default route with the lowest metric (defaulting omitted metrics to `0`),
matching kernel routing (`route_test.go:31-47`, `README.md:160-161`).

### 15. [FIXED] Stale cleanup holds `activeClientsMu` across logging and auth release

`cleanupStaleClients` (`tunnel.go:1320-1358`) removes stale entries under
`activeClientsMu.Lock()`, unlocks, and then emits logs, updates
`tunnelIPtoClient`, and calls `t.auth.release` outside the lock.

### 16. [FIXED] Client-side source check does extra work per inbound datagram

`fromServer` (`tunnel.go:813-815`) delegates to the allocation-free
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
- `forwardOutbound` (`tunnel.go:503-513`, `tunnel.go:606-625`) compares `[4]byte`
  tunnel IPs directly and hoists `loadServerUDPAddr()` out of the per-packet loop.

### 18. [FIXED] Retry backoff allocates

`forwardOutbound` (`tunnel.go:529-542`, `574`, `590`) and `forwardInbound`
(`tunnel.go:654-667`, `718`, `728`) reuse a single `time.Timer` per goroutine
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

- Replaced `updateServerUDPAddr` with one-shot `setServerAddr`
  (`tunnel.go:1278-1284`).
- Updated stale pre-resolution/re-application comments (`main.go:208-209`,
  `tunnel.go:109-111`, `tunnel.go:367-368`, `tunnel.go:751-754`).
- `forwardOutbound` uses its `pf *protocolFilter` parameter instead of
  duplicating the header checks (`tunnel.go:601-603`).
- `logConnectedClients` snapshots sessions under `RLock` and logs outside the
  lock (`tunnel.go:1368-1402`).
- `reportDrops` uses the `reportDrop` method instead of allocating a per-tick
  closure (`tunnel.go:1212-1240`).
