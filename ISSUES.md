# Known Issues

Review of the current working tree (`main.go`, `tunnel.go`, `auth.go`,
`route.go`, `filter.go`, `README.md`, and tests). `gofmt`, `go vet ./...`, and
`go test -count=3 -race ./...` pass. Items below are sorted in order of
importance, with remaining open/partially-fixed issues first and resolved items
marked `[FIXED]` below.

## Open and partially fixed (ordered by importance)

### 1. [OPEN] Auth requests take over sessions without proof of receipt

`handleAuthRequest` authenticates and *immediately* rebinds the secret and
redirects the outbound route (`tunnel.go:919-939`, `tunnel.go:951-1026`), then
replies. There is no challenge/nonce and no confirmation that the requester can
receive the assignment. Anyone who learns a cleartext secret (they are sent
unencrypted, `main.go:36-46`) can redirect all server-to-client traffic to an
arbitrary UDP endpoint with one datagram; an off-path spoofed source can do the
same as a pure blackhole. Symmetrically, a forged `deny|` that passes the
client's `fromServer` check makes the client exit via `Fatalf`
(`tunnel.go:419-423`, `tunnel.go:1092-1097`). The "newest address wins" rule is
documented, but the lack of proof-of-receipt makes it triggerable without
actually participating in the protocol.

### 2. [PARTIALLY FIXED] Successful auth eviction/route-rewrite churn is unthrottled

- **Fixed (log flooding):** `logAuthEvent` (`tunnel.go:1037-1041`) now throttles
  success-path authentication logs to `authLogInterval` (5s, `tunnel.go:1032`)
  and reports suppressed counts in `reportDrops` (`tunnel.go:1115-1117`).
- **Remaining:** Session eviction and `tunnelIPtoClient` route rewrites
  (`tunnel.go:965-968`, `tunnel.go:1025`) are still unthrottled. An attacker who
  knows a valid secret can send high-rate `auth|` datagrams from rotating
  spoofed source addresses, evicting the legitimate session and rewriting the
  route on every packet.

### 3. [PARTIALLY FIXED] The pinned server route can outlive abnormal exits or gateway changes

- **Fixed (clean shutdown):** `run` now records whether `pinServerRoute`
  installed a `/32` host route and removes it via `defer t.unpinServerRoute` on
  `SIGINT`/`SIGTERM` shutdown (`tunnel.go:352-362`, `tunnel.go:807-816`).
  `README.md:166-171` documents the manual `ip route del` command for `SIGKILL`.
- **Remaining:** Fatal errors (`t.log.Fatalf`, e.g. on `deny|` or `ip addr`
  failures) call `os.Exit(1)` and bypass `defer`, `SIGKILL` still leaves the
  `/32` behind, and DHCP/Wi-Fi gateway changes while running are not tracked.

### 4. [PARTIALLY FIXED] Assigned client prefix is only length-checked

- **Fixed (prefix length):** `parseAssignMessage` (`auth.go:259-271`) now
  enforces `minPoolBits`..`maxPoolBits` (`/8`–`/30`), rejecting dangerous
  prefixes such as `/0`, `/31`, and `/32` before they reach `ip addr replace`.
- **Remaining:** Because client configurations do not carry `TunnelNetwork`
  (`main.go:94-99`, `main.go:306-323`), the client cannot verify that an
  assigned address belongs to an expected subnet, and `parseAssignMessage` does
  not reject network, broadcast, or unspecified host addresses (such as
  `10.0.0.0/24` or `0.0.0.0/8`).

### 5. [OPEN] The client assumes one stable server `IP:port`

The client resolves `NetworkAddress` once at startup and pins a host route for
that single IP (`resolveServerAddr` + `pinServerRoute`, `tunnel.go:344-362`).
The inbound path in client mode also accepts tunnel/control traffic only from
that exact `IP:port` (`fromServer`/`udpAddrEqual`, `tunnel.go:757-759`,
`tunnel.go:880-883`). A hostname with multiple A records, a multihomed or
load-balanced server, a changed DNS answer, or any reply that comes back from a
different source address will be dropped or routed around the pinned path.

The server does not make this assumption: it replies to the source address of
each auth request and tracks a separate public address per secret
(`tunnel.go:919-946`, `tunnel.go:1025`). Single-address resolution at startup is
documented client behavior (`README.md:61-66`), so this is an intentional
design limitation unless dynamic server endpoints need to be supported.

### 6. [OPEN] Root privileges are never dropped after setup

The process keeps root privileges for its whole lifetime after creating the TUN
device and binding the UDP socket (`tunnel.go:317-319`, blocked on
`golang.org/issue/1435`). In client mode, `addTunnelAddress`
(`tunnel.go:706-712`) also runs `ip addr replace` asynchronously when `assign|`
arrives, so dropping root would require retaining `CAP_NET_ADMIN` or applying
addresses via netlink.

---

## Fixed (ordered by importance)

### 7. [FIXED] The client ignores a changed assignment

The control goroutine now tracks the applied `current` prefix and checks
`assignmentChanged(assigned, current, prefix)` (`tunnel.go:377`,
`tunnel.go:401-418`, `tunnel.go:685-687`). When a restarted server assigns a
different address, the client applies the new prefix, removes the superseded
address with `removeTunnelAddress` (`tunnel.go:715-724`), and updates
`localAddr` (`README.md:77-78`, `tunnel_config_test.go:165-194`).

### 8. [FIXED] Secret bindings are not ownership-checked

`evictSession` (`tunnel.go:1051-1065`) now takes the claiming `secret` and
refuses to remove a session owned by a different secret
(`tunnel_session_test.go:74-93`). Combined with keeping the `session.mu`
refresh inside `activeClientsMu.Lock()` (item 9), `secretToAddr` bindings and
`activeClients` stay consistent under concurrent moves and cleanup
(`tunnel_session_test.go:148-235`).

### 9. [FIXED] Re-publish can resurrect a session removed by stale cleanup

`registerAuthenticatedClient` (`tunnel.go:970-994`) now refreshes `session.mu`
while still holding `activeClientsMu.Lock()` (preserving the
`activeClientsMu -> session.mu` lock order used across the codebase) and no
longer unlocks and re-publishes a potentially deleted session. Cleanup can no
longer delete a session out from under an in-flight registration.

### 10. [FIXED] `HeartbeatInterval` is only partially validated

`heartbeatInterval` (`main.go:337-345`, `main.go:203-206`) defaults `nil`/`0` to
`30s` and rejects values above `maxHeartbeatSeconds` (`60`, `main.go:331`),
preventing both `time.Duration` overflow and `>= 90s` server eviction
(`tunnel_config_test.go:13-62`, `README.md:204-206`).

### 11. [FIXED] `pinServerRoute` loop guard misses auto-named tunnel devices

`run` now stores the kernel-assigned interface name in `t.tunDev`
(`tunnel.go:257`) and `pinServerRoute` checks `t.tunnelDevice()`
(`tunnel.go:793`, `tunnel.go:821-826`), so the loop guard works even when
`TunnelDevice` is left empty (`tunnel_config_test.go:196-211`).

### 12. [FIXED] `MTU` has no upper bound

`loadConfig` rejects `MTU > maxTunnelMTU` (`65507`, `udp_gso.go:35`,
`tunnel.go:190`) and warns above `maxFragmentationFreeMTU` (`1472`)
(`main.go:230-235`), while `tunnel.run` clamps programmatic callers to
`maxTunnelMTU` (`tunnel.go:240-246`, `tunnel_session_test.go:221-233`,
`README.md:207-210`).

### 13. [FIXED] `TunnelNetwork` bounds are not validated

`newServerAuth` (`auth.go:67-73`, `auth.go:103-111`) now requires prefixes in
`/8`–`/30` and rejects `serverIP` matching the subnet's network or broadcast
address (`tunnel_config_test.go:64-130`, `README.md:186-193`).

### 14. [FIXED] `parseDefaultRoute` always picks the first default route

`parseDefaultRoute` (`route.go:27-68`) now parses route metrics and selects the
default route with the lowest metric (defaulting omitted metrics to `0`),
matching kernel routing (`route_test.go:31-47`, `README.md:160-161`).

### 15. [FIXED] Stale cleanup holds `activeClientsMu` across logging and auth release

`cleanupStaleClients` (`tunnel.go:1214-1252`) now removes stale entries under
`activeClientsMu.Lock()`, unlocks, and then emits logs, updates
`tunnelIPtoClient`, and calls `t.auth.release` outside the lock.

### 16. [FIXED] Client-side source check does extra work per inbound datagram

`fromServer` (`tunnel.go:757-759`) now delegates to the allocation-free
`udpAddrEqual` helper (`udp_gso.go:124-136`), verified at 0 allocations per
call (`tunnel_session_test.go:203-219`).

### 17. [FIXED] Retry backoff allocates

`forwardOutbound` (`tunnel.go:479-492`, `524`, `540`) and `forwardInbound`
(`tunnel.go:598-611`, `662`, `672`) now reuse a single `time.Timer` per
goroutine instead of calling `time.After` on each retry.

### 18. [FIXED] The client accepts truncated IPv4 packets into the TUN device

`protocolFilter.Filter` (`filter.go:52-59`) now drops packets shorter than
`ipv4HeaderLen` (`20` bytes) uniformly across `acceptInbound` and
`forwardOutbound` (`tunnel_session_test.go:16-53`, `README.md:225-227`).

### 19. [FIXED] `TunnelAddress` is validated even in client mode, where it is ignored

`loadConfig` (`main.go:281-288`) now validates `TunnelAddress` only when
`serverMode` is true (using `netip.ParseAddr` + `Is4()`, which also avoids a
panic on IPv4-mapped IPv6 literals).

### 20. [FIXED] README configuration documentation is stale/incomplete

`README.md:180-218` now documents all 13 `TunnelConfig` fields (adding `MTU`,
`CPUProfile`, and `CPUProfileSeconds`, plus `HeartbeatInterval` and
`TunnelNetwork` bounds) and clarifies that `DisableGsoGro` controls offload on
the outer UDP socket rather than the TUN device.

### 21. [FIXED] Minor / maintainability

- Replaced `updateServerUDPAddr` with one-shot `setServerAddr`
  (`tunnel.go:1167-1173`).
- Updated stale pre-resolution/re-application comments (`main.go:207-208`,
  `tunnel.go:109-111`, `tunnel.go:338-339`, `tunnel.go:702-705`).
- `forwardOutbound` now uses its `pf *protocolFilter` parameter instead of
  duplicating the header checks (`tunnel.go:551-553`).
- `logConnectedClients` snapshots sessions under `RLock` and logs outside the
  lock (`tunnel.go:1265-1290`).
- `reportDrops` uses the `reportDrop` method instead of allocating a per-tick
  closure (`tunnel.go:1101-1128`).
