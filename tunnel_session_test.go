// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProtocolFilterDropsTruncatedPackets(t *testing.T) {
	pf := newProtocolFilter()

	// A datagram whose version nibble is 4 but which is shorter than an IPv4
	// header cannot be attributed to a source address. The client branch used to
	// accept 10-19 byte packets into the TUN device while the server branch
	// dropped them; both must drop them.
	for _, n := range []int{1, 4, 10, 19} {
		pkt := make([]byte, n)
		pkt[0] = 0x45
		if n > 9 {
			pkt[9] = tcp
		}
		if !pf.Filter(pkt) {
			t.Errorf("Filter(%d-byte IPv4 packet) = false, want drop", n)
		}
	}

	// A complete header still passes, so the length check is not over-broad.
	if pf.Filter(ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1})) {
		t.Error("Filter(complete packet) = true, want accept")
	}
}

func TestAcceptInboundClientDropsTruncatedPacket(t *testing.T) {
	server := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 8000}
	tun := &tunnel{log: discardLogger{}}
	tun.setServerAddr(server)

	// 12 bytes: long enough for the version and protocol bytes, too short for a
	// source address.
	short := make([]byte, 12)
	short[0] = 0x45
	short[9] = udp
	if tun.acceptInbound(short, server, newProtocolFilter()) {
		t.Fatal("truncated packet was written to the tunnel device in client mode")
	}
}

func TestAcceptInboundClientRejectsOtherSources(t *testing.T) {
	server := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 8000}
	tun := &tunnel{log: discardLogger{}}
	tun.setServerAddr(server)

	pkt := ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2})
	if !tun.acceptInbound(pkt, server, newProtocolFilter()) {
		t.Fatal("packet from the configured server was dropped")
	}
	// Same address, different port: still not the server.
	other := &net.UDPAddr{IP: server.IP, Port: 8001}
	if tun.acceptInbound(pkt, other, newProtocolFilter()) {
		t.Fatal("packet from a different source port was accepted")
	}
	if got := tun.drops.notServer.Load(); got != 1 {
		t.Fatalf("notServer counter = %d, want 1", got)
	}
}

// TestAcceptInboundResolved covers the resolved-session fast path used by
// forwardInbound for server-mode IPv4 GRO datagrams: the session and its
// assigned address are resolved once per datagram and passed in, while
// drop counters still apply per packet.
func TestAcceptInboundResolved(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", addr)
	session := tun.lookupSession(addr)
	if session == nil {
		t.Fatal("registered client has no session")
	}
	assigned := session.assigned.Load()
	pf := newProtocolFilter()
	good := ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1})

	// (a) Valid packet with resolved session and matching assigned source
	// is accepted.
	if !tun.acceptInboundResolved(good, addr, pf, session, assigned, true) {
		t.Fatal("resolved-session packet with matching source was dropped")
	}
	// The protocol filter still applies on the resolved path: same source
	// but a non-TCP/UDP/ICMP protocol is dropped by Filter, without
	// touching the session drop counters.
	gre := append([]byte(nil), good...)
	gre[9] = 47 // GRE, not TCP/UDP/ICMP
	if tun.acceptInboundResolved(gre, addr, pf, session, assigned, true) {
		t.Fatal("resolved-session packet with filtered protocol was accepted")
	}
	if got := tun.drops.unregistered.Load(); got != 0 {
		t.Fatalf("unregistered counter = %d, want 0", got)
	}
	if got := tun.drops.badSource.Load(); got != 0 {
		t.Fatalf("badSource counter = %d, want 0", got)
	}

	// (b) Nil resolved session (source not registered for this datagram)
	// rejects every packet and counts each one as unregistered.
	for i := 0; i < 3; i++ {
		if tun.acceptInboundResolved(good, addr, pf, nil, 0, true) {
			t.Fatal("packet with nil resolved session was accepted")
		}
	}
	if got := tun.drops.unregistered.Load(); got != 3 {
		t.Fatalf("unregistered counter = %d, want 3", got)
	}

	// (c) Resolved session whose assigned address does not match the
	// packet's inner source is rejected per packet as badSource.
	bad := ipv4UDP([4]byte{10, 0, 0, 3}, [4]byte{10, 0, 0, 1})
	for i := 0; i < 2; i++ {
		if tun.acceptInboundResolved(bad, addr, pf, session, assigned, true) {
			t.Fatal("packet with mismatched assigned source was accepted")
		}
	}
	if got := tun.drops.badSource.Load(); got != 2 {
		t.Fatalf("badSource counter = %d, want 2", got)
	}
}

func TestEvictSessionRespectsOwnership(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret, bobSecret)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}

	// Bob takes over a public address that alice was using.
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", addr)
	tun.registerAuthenticatedClient(bobSecret, "10.0.0.3", addr)

	// A stale binding for alice must not evict the session bob now owns.
	tun.evictSession(addr.AddrPort(), aliceSecret)
	if _, ok := tun.activeClients[addr.AddrPort()]; !ok {
		t.Fatal("evictSession removed a session owned by a different secret")
	}

	// The owner can still evict it.
	tun.evictSession(addr.AddrPort(), bobSecret)
	if _, ok := tun.activeClients[addr.AddrPort()]; ok {
		t.Fatal("evictSession did not remove the owning session")
	}
}

func TestCleanupStaleClientsReleasesBindingAndRoute(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", addr)

	// Age the session past the timeout.
	tun.activeClients[addr.AddrPort()].mu.Lock()
	tun.activeClients[addr.AddrPort()].lastActive = time.Now().Add(-time.Hour)
	tun.activeClients[addr.AddrPort()].mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tun.cleanupStaleClients(ctx, 10*time.Millisecond)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		tun.activeClientsMu.RLock()
		n := len(tun.activeClients)
		tun.activeClientsMu.RUnlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("stale session was not removed")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done

	if _, ok := tun.tunnelIPtoClient.Load(ip4KeyFromString("10.0.0.2")); ok {
		t.Fatal("route to the stale client's tunnel IP survived cleanup")
	}
	// The binding must be gone, so the client's next auth is a fresh connection
	// rather than a move from a session that no longer exists.
	tun.auth.mu.Lock()
	_, bound := tun.auth.secretToAddr[aliceSecret]
	tun.auth.mu.Unlock()
	if bound {
		t.Fatal("auth binding survived stale cleanup")
	}
}

// TestRegistrationAndCleanupKeepBindingConsistent drives heartbeats against the
// stale-cleanup goroutine. The invariant is that a session visible in
// activeClients always has an auth binding pointing at it: a session with no
// binding cannot evict its own old address on a later move, and a binding with
// no session makes the next auth look like a move from nowhere.
func TestRegistrationAndCleanupKeepBindingConsistent(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret, bobSecret)
	addrs := []*net.UDPAddr{
		{IP: net.IPv4(192, 0, 2, 10), Port: 10000},
		{IP: net.IPv4(192, 0, 2, 20), Port: 20000},
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tun.cleanupStaleClients(ctx, time.Millisecond)
	}()

	for i := 0; i < 500; i++ {
		tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", addrs[i%2])
		tun.registerAuthenticatedClient(bobSecret, "10.0.0.3", addrs[(i+1)%2])
	}
	cancel()
	wg.Wait()
	assertBindingsMatchSessions(t, tun)
}

func TestTakeoverOfStaleAddressAgainstCleanupKeepsBindingAndSession(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret, bobSecret)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tun.cleanupStaleClients(ctx, time.Millisecond)
	}()

	for i := 0; i < 500; i++ {
		secret, tunIP := aliceSecret, "10.0.0.2"
		if i%2 == 1 {
			secret, tunIP = bobSecret, "10.0.0.3"
		}
		// Force the existing session (if any) to appear stale so cleanup runs
		// against concurrent takeovers of the same public address.
		tun.activeClientsMu.RLock()
		if s, ok := tun.activeClients[addr.AddrPort()]; ok {
			s.mu.Lock()
			s.lastActive = time.Now().Add(-time.Hour)
			s.mu.Unlock()
		}
		tun.activeClientsMu.RUnlock()

		tun.registerAuthenticatedClient(secret, tunIP, addr)
	}
	// Stop the cleanup goroutine and wait for it to return, then assert once
	// both it and the registration loop are quiescent. cleanupStaleClients only
	// releases a binding whose session is no longer live, so the invariant holds
	// at rest regardless of how the interleaving ended.
	cancel()
	wg.Wait()
	assertBindingsMatchSessions(t, tun)
}

// TestCleanupKeepsBindingMovedToNewerSession covers the case that made
// TestTakeoverOfStaleAddressAgainstCleanup flaky: cleanup decides a session is
// stale while, concurrently, a takeover has already moved the secret's binding
// to a newer live session. Releasing the binding unconditionally would delete a
// binding a live session still owns.
func TestCleanupKeepsBindingMovedToNewerSession(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	oldAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	newAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 20000}

	// Register at the old address, then move to the new one, which evicts the
	// old session immediately and repoints the secret's binding at newAddr.
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", oldAddr)
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", newAddr)

	// Cleanup processing the stale old entry must see that the binding is now
	// held by the live newer session and leave it alone.
	if !tun.bindingHeldBySession(aliceSecret, oldAddr.AddrPort()) {
		t.Fatal("bindingHeldBySession did not see the live newer session")
	}
	if tun.bindingHeldBySession(aliceSecret, newAddr.AddrPort()) {
		t.Fatal("bindingHeldBySession treated the exempt live key as held by another")
	}

	// Releasing the old key, as cleanup would, must not disturb the new binding.
	tun.auth.release(aliceSecret, oldAddr.AddrPort())
	tun.auth.mu.Lock()
	bound := tun.auth.secretToAddr[aliceSecret]
	tun.auth.mu.Unlock()
	if bound != newAddr.AddrPort() {
		t.Fatalf("binding = %v, want it kept at the live session %v", bound, newAddr.AddrPort())
	}
	if _, ok := tun.activeClients[newAddr.AddrPort()]; !ok {
		t.Fatal("live session at the new address is missing")
	}
}

func assertBindingsMatchSessions(t *testing.T, tun *tunnel) {
	t.Helper()
	tun.activeClientsMu.RLock()
	defer tun.activeClientsMu.RUnlock()
	tun.auth.mu.Lock()
	defer tun.auth.mu.Unlock()
	for key, session := range tun.activeClients {
		session.mu.Lock()
		secret := session.secret
		session.mu.Unlock()
		if bound, ok := tun.auth.secretToAddr[secret]; !ok || bound != key {
			t.Fatalf("session at %s (secret %q) has binding %v (present=%v), want %s", key, secret, bound, ok, key)
		}
	}
	for secret, bound := range tun.auth.secretToAddr {
		session, ok := tun.activeClients[bound]
		if !ok {
			t.Fatalf("binding for secret %q points to missing session %s", secret, bound)
		}
		session.mu.Lock()
		gotSecret := session.secret
		session.mu.Unlock()
		if gotSecret != secret {
			t.Fatalf("binding for secret %q points to session owned by %q", secret, gotSecret)
		}
	}
}

func TestServerAddrIsSetOnce(t *testing.T) {
	tun := &tunnel{log: discardLogger{}}
	if tun.serverUDPAddr != nil {
		t.Fatal("server address is set before startup")
	}
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 8000}
	tun.setServerAddr(addr)
	if got := tun.serverUDPAddr; got == nil || got.String() != addr.String() {
		t.Fatalf("serverUDPAddr = %v, want %v", got, addr)
	}

	// A server-mode tunnel has no single remote, so setting one is a no-op.
	srv := &tunnel{server: true, log: discardLogger{}}
	srv.setServerAddr(addr)
	if srv.serverUDPAddr != nil {
		t.Fatal("server mode recorded a remote server address")
	}
}

func TestFromServerIsAllocationFree(t *testing.T) {
	server := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 8000}
	tun := &tunnel{log: discardLogger{}}
	tun.setServerAddr(server)
	raddr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 8000}

	// The check runs once per inbound datagram, so it must not allocate.
	if allocs := testing.AllocsPerRun(100, func() { tun.fromServer(raddr) }); allocs != 0 {
		t.Fatalf("fromServer allocates %v times per call, want 0", allocs)
	}
	if !tun.fromServer(raddr) {
		t.Fatal("fromServer rejected the configured server")
	}
	if tun.fromServer(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 6), Port: 8000}) {
		t.Fatal("fromServer accepted a different address")
	}
}

func TestMaxTunnelMTUFitsOneDatagram(t *testing.T) {
	// A larger MTU produces packets that can never be sent, which stalls the
	// tunnel in a permanent retry loop.
	if maxTunnelMTU != maxGSOBatchBytes {
		t.Fatalf("maxTunnelMTU = %d, want %d", maxTunnelMTU, maxGSOBatchBytes)
	}
	if maxFragmentationFreeMTU > maxTunnelMTU {
		t.Fatalf("maxFragmentationFreeMTU = %d exceeds maxTunnelMTU = %d", maxFragmentationFreeMTU, maxTunnelMTU)
	}
	if defaultTunnelMTU > maxFragmentationFreeMTU {
		t.Fatalf("defaultTunnelMTU = %d exceeds maxFragmentationFreeMTU = %d", defaultTunnelMTU, maxFragmentationFreeMTU)
	}
}

func TestLogThrottleSuppressesRepeats(t *testing.T) {
	var l logThrottle
	const interval = time.Second
	now := time.Now()

	if !l.allow(now, interval) {
		t.Fatal("first event was suppressed")
	}
	for i := 0; i < 5; i++ {
		if l.allow(now.Add(time.Duration(i)*time.Millisecond), interval) {
			t.Fatal("repeat inside the interval was logged")
		}
	}
	if got := l.suppressed.Load(); got != 5 {
		t.Fatalf("suppressed = %d, want 5", got)
	}
	if !l.allow(now.Add(2*time.Second), interval) {
		t.Fatal("event after the interval was suppressed")
	}
	// A zero interval means no throttling at all.
	if !l.allow(now, 0) {
		t.Fatal("a zero interval suppressed an event")
	}
}

func TestLogAuthEventThrottlesAuthenticatedChurn(t *testing.T) {
	// A valid secret is enough to authenticate from any address, so the success
	// path must not emit a line per request.
	tun := newTestServerTunnel(t, aliceSecret)
	log := &countingLogger{}
	tun.log = log

	for i := 0; i < 20; i++ {
		addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, byte(i+1)), Port: 10000}
		tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", addr)
	}
	if n := log.count(); n > 2 {
		t.Fatalf("logged %d lines for 20 authentications, want at most 2", n)
	}
	if got := tun.churn.suppressed.Load(); got == 0 {
		t.Fatal("no events were suppressed, so nothing throttled the churn")
	}
}

// countingLogger records how many lines were logged.
type countingLogger struct {
	mu sync.Mutex
	n  int
}

func (c *countingLogger) Fatalf(string, ...interface{}) { panic("unexpected Fatalf") }

func (c *countingLogger) Printf(string, ...interface{}) {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
}

func (c *countingLogger) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func TestIP4KeyFromString(t *testing.T) {
	if got := ip4KeyFromString("10.0.0.2"); got != [4]byte{10, 0, 0, 2} {
		t.Fatalf("ip4KeyFromString = %v, want [10 0 0 2]", got)
	}
	if got := ip4KeyFromString("not-an-ip"); got != ([4]byte{}) {
		t.Fatalf("ip4KeyFromString(invalid) = %v, want the zero key", got)
	}
}

func TestSubnetBounds(t *testing.T) {
	for _, tt := range []struct {
		network string
		first   string
		last    string
	}{
		{network: "10.0.0.0/24", first: "10.0.0.0", last: "10.0.0.255"},
		{network: "10.9.9.0/30", first: "10.9.9.0", last: "10.9.9.3"},
		{network: "10.0.0.0/8", first: "10.0.0.0", last: "10.255.255.255"},
	} {
		first, last := subnetBounds(netip.MustParsePrefix(tt.network))
		if netip.AddrFrom4(first) != netip.MustParseAddr(tt.first) {
			t.Errorf("subnetBounds(%s) first = %v, want %s", tt.network, netip.AddrFrom4(first), tt.first)
		}
		if netip.AddrFrom4(last) != netip.MustParseAddr(tt.last) {
			t.Errorf("subnetBounds(%s) last = %v, want %s", tt.network, netip.AddrFrom4(last), tt.last)
		}
	}
}

func TestChallengeTokenValidation(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	addrA := netip.MustParseAddrPort("192.0.2.10:10000")
	addrB := netip.MustParseAddrPort("192.0.2.20:20000")
	now := time.Unix(1700000000, 0)

	tok := tun.auth.challengeToken(aliceSecret, addrA, now)
	if !tun.auth.verifyChallenge(aliceSecret, addrA, tok, now.Add(time.Second)) {
		t.Fatal("valid challenge token was rejected")
	}
	if tun.auth.verifyChallenge(bobSecret, addrA, tok, now) {
		t.Fatal("challenge token accepted for wrong secret")
	}
	if tun.auth.verifyChallenge(aliceSecret, addrB, tok, now) {
		t.Fatal("challenge token accepted for wrong peer address")
	}
	if tun.auth.verifyChallenge(aliceSecret, addrA, tok, now.Add(challengeTTL+2*time.Second)) {
		t.Fatal("expired challenge token was accepted")
	}
	if tun.auth.verifyChallenge(aliceSecret, addrA, "bad-token", now) {
		t.Fatal("malformed challenge token was accepted")
	}
}

func TestHandleAuthRequestRequiresProofOfReceipt(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	defer srvConn.Close()

	peerA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP peerA: %v", err)
	}
	defer peerA.Close()

	peerB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP peerB: %v", err)
	}
	defer peerB.Close()

	tun := newTestServerTunnel(t, aliceSecret)
	tun.ctx = context.Background()
	tun.replyTo = srvConn

	readReply := func(c *net.UDPConn) []byte {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 512)
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("ReadFromUDP: %v", err)
		}
		return buf[:n]
	}

	addrA := peerA.LocalAddr().(*net.UDPAddr)
	addrB := peerB.LocalAddr().(*net.UDPAddr)

	// 1. Initial auth from addrA gets a challenge without creating a session.
	tun.handleAuthRequest([]byte("auth|alice:pass|n1"), addrA)
	if len(tun.activeClients) != 0 {
		t.Fatalf("session created before challenge verification")
	}
	nonce, tokenA, ok := parseChallengeMessage(readReply(peerA))
	if !ok || nonce != "n1" {
		t.Fatalf("unexpected challenge reply: nonce=%q ok=%v", nonce, ok)
	}

	// 2. Answering the challenge establishes addrA's session and assigns an IP.
	tun.handleAuthRequest([]byte("auth|alice:pass|n1|"+tokenA), addrA)
	gotNonce, prefix, ok := parseAssignMessage(readReply(peerA))
	if !ok || gotNonce != "n1" || prefix.String() != "10.0.0.2/24" {
		t.Fatalf("unexpected assign reply: nonce=%q prefix=%v ok=%v", gotNonce, prefix, ok)
	}

	// 3. Steady-state heartbeat from addrA skips the challenge.
	tun.handleAuthRequest([]byte("auth|alice:pass|n2"), addrA)
	gotNonce, prefix, ok = parseAssignMessage(readReply(peerA))
	if !ok || gotNonce != "n2" || prefix.String() != "10.0.0.2/24" {
		t.Fatalf("heartbeat required extra challenge or returned wrong assign: nonce=%q prefix=%v ok=%v", gotNonce, prefix, ok)
	}

	// 4. Unchallenged auth from addrB (spoofed takeover) must not evict addrA,
	//    and replaying addrA's token from addrB must also be rejected.
	tun.handleAuthRequest([]byte("auth|alice:pass|n3"), addrB)
	nonceB, tokenB, ok := parseChallengeMessage(readReply(peerB))
	if !ok || nonceB != "n3" {
		t.Fatalf("unexpected challenge for addrB: nonce=%q ok=%v", nonceB, ok)
	}
	tun.handleAuthRequest([]byte("auth|alice:pass|n3|"+tokenA), addrB)
	if _, _, ok := parseChallengeMessage(readReply(peerB)); !ok {
		t.Fatal("replayed token from addrA was accepted for addrB")
	}
	if _, ok := tun.activeClients[addrA.AddrPort()]; !ok {
		t.Fatal("addrA was evicted without addrB proving receipt")
	}
	if got := loadClientAddrForTunnelIP(t, tun, "10.0.0.2"); got.AddrPort() != addrA.AddrPort() {
		t.Fatalf("tunnelIPtoClient redirected to %s before addrB proved receipt", got)
	}

	// 5. Once addrB answers its own challenge, addrB takes over and addrA is evicted.
	tun.handleAuthRequest([]byte("auth|alice:pass|n3|"+tokenB), addrB)
	gotNonce, _, ok = parseAssignMessage(readReply(peerB))
	if !ok || gotNonce != "n3" {
		t.Fatalf("addrB valid challenge response failed: nonce=%q ok=%v", gotNonce, ok)
	}
	if _, ok := tun.activeClients[addrA.AddrPort()]; ok {
		t.Fatal("addrA stayed active after addrB proved receipt")
	}
	if got := loadClientAddrForTunnelIP(t, tun, "10.0.0.2"); got.AddrPort() != addrB.AddrPort() {
		t.Fatalf("tunnelIPtoClient = %s, want %s", got, addrB)
	}

	// 6. An unknown secret is dropped silently: no reply at all, so the server
	//    does not confirm allow-list membership to a spoofer. The drop counter
	//    still records it.
	before := tun.drops.denied.Load()
	tun.handleAuthRequest([]byte("auth|mallory:pass|n4"), addrB)
	_ = peerB.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := peerB.ReadFromUDP(make([]byte, 512)); err == nil {
		t.Fatalf("unknown secret got a %d-byte reply, want silence (reflection/leak)", n)
	}
	if got := tun.drops.denied.Load(); got != before+1 {
		t.Fatalf("denied counter = %d, want %d", got, before+1)
	}
}

func TestClientRejectsForgedControlNonces(t *testing.T) {
	tun := &tunnel{
		log:         discardLogger{},
		assignCh:    make(chan netip.Prefix, 1),
		denyCh:      make(chan string, 1),
		challengeCh: make(chan authChallenge, 1),
	}
	tun.setAuthNonce("expected-nonce")

	tun.handleChallenge([]byte("challenge|wrong-nonce|tok"))
	tun.handleAssignment([]byte("assign|wrong-nonce|10.0.0.2/24"))
	tun.handleDenial([]byte("deny|wrong-nonce|forged"))

	select {
	case <-tun.challengeCh:
		t.Fatal("challenge with wrong nonce was accepted")
	case <-tun.assignCh:
		t.Fatal("assignment with wrong nonce was accepted")
	case <-tun.denyCh:
		t.Fatal("denial with wrong nonce was accepted")
	default:
	}
	if got := tun.drops.control.Load(); got != 3 {
		t.Fatalf("drops.control = %d, want 3", got)
	}

	tun.handleDenial([]byte("deny|expected-nonce|unknown secret"))
	select {
	case reason := <-tun.denyCh:
		if reason != "unknown secret" {
			t.Fatalf("denyCh = %q, want %q", reason, "unknown secret")
		}
	default:
		t.Fatal("denial with matching nonce was dropped")
	}
}

// TestAuthRateLimiterCapsPerSource verifies that one source can spend its burst
// and no more until tokens refill, and that a different source is unaffected.
func TestAuthRateLimiterCapsPerSource(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	src := netip.MustParseAddrPort("192.0.2.10:10000")
	other := netip.MustParseAddrPort("192.0.2.11:10000")
	now := time.Unix(1700000000, 0)

	for i := 0; i < authBurst; i++ {
		if !tun.auth.allow(src, now) {
			t.Fatalf("message %d within the burst was dropped", i)
		}
	}
	if tun.auth.allow(src, now) {
		t.Fatal("message past the burst was allowed")
	}
	// A different source has its own bucket.
	if !tun.auth.allow(other, now) {
		t.Fatal("second source was limited by the first source's bucket")
	}
	// After a full refill window the first source can send its burst again.
	later := now.Add(authRefillWindow)
	if !tun.auth.allow(src, later) {
		t.Fatal("source was still limited after a full refill window")
	}
}

// TestAuthRateLimiterSweepsIdleBuckets verifies idle buckets are forgotten, so
// cycling source addresses cannot grow the map without bound.
func TestAuthRateLimiterSweepsIdleBuckets(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	now := time.Unix(1700000000, 0)
	for i := 0; i < 100; i++ {
		tun.auth.allow(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), uint16(1000+i)), now)
	}
	if n := len(tun.auth.authLimit); n == 0 {
		t.Fatal("buckets were not recorded")
	}
	// A sweep well past the refill window should empty the map.
	tun.auth.allow(netip.MustParseAddrPort("192.0.2.99:1"), now.Add(2*authRefillWindow+authLimitSweep))
	if n := len(tun.auth.authLimit); n > 1 {
		t.Fatalf("idle buckets were not swept: %d remain", n)
	}
}

// TestAuthRateLimitDropsFloodBeforeReply checks the end-to-end effect: a source
// that floods auth| gets no replies once over budget, while the drop counter
// climbs.
func TestAuthRateLimitDropsFloodBeforeReply(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srvConn.Close()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP peer: %v", err)
	}
	defer peer.Close()

	tun := newTestServerTunnel(t, aliceSecret)
	tun.ctx = context.Background()
	tun.replyTo = srvConn
	addr := peer.LocalAddr().(*net.UDPAddr)

	// Send more than the burst as fast as possible. The limiter uses real time,
	// so within the same instant only authBurst replies can be produced.
	for i := 0; i < authBurst+20; i++ {
		tun.handleAuthRequest([]byte("auth|alice:pass|n"), addr)
	}
	// Drain everything the server queued on our socket.
	got := 0
	_ = peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	for {
		if _, _, err := peer.ReadFromUDP(make([]byte, 512)); err != nil {
			break
		}
		got++
	}
	if got > authBurst {
		t.Fatalf("got %d replies for a flood, want at most the burst %d", got, authBurst)
	}
	if tun.drops.control.Load() == 0 {
		t.Fatal("rate-limited requests were not counted")
	}
}

// TestParseAuthMessageAllocationFree asserts the inbound parser does not allocate
// beyond the single secret copy, which is the whole point of not using
// strings.Split on the raw datagram.
func TestParseAuthMessageAllocationFree(t *testing.T) {
	payload := []byte("auth|alice:hunter2|nonce123|token456|10.0.0.2")
	allocs := testing.AllocsPerRun(1000, func() {
		if _, _, _, _, ok := parseAuthMessage(payload); !ok {
			t.Fatal("failed to parse")
		}
	})
	// Exactly one allocation: the secret string used as a map key. Nonce,
	// token, and preferred are subslices or an inline [4]byte.
	if allocs > 1 {
		t.Fatalf("parseAuthMessage allocates %v times per call, want <= 1", allocs)
	}
}

// newAuthHandshakePeer binds a UDP socket for one client source address and
// returns it with its address.
func newAuthHandshakePeer(t *testing.T) (*net.UDPConn, *net.UDPAddr) {
	t.Helper()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { peer.Close() })
	return peer, peer.LocalAddr().(*net.UDPAddr)
}

// readAuthHandshakeReply reads one control-plane reply from c.
func readAuthHandshakeReply(t *testing.T, c *net.UDPConn) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 512)
	n, _, err := c.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return buf[:n]
}

// restartChallengeExchange drives one client's handshake against a fresh
// server: the client sends its initial auth (no token), gets a challenge,
// then answers with the challenge token and the given preferred IPv4 ("" for
// the old 4-field form). It returns the assigned prefix.
func restartChallengeExchange(t *testing.T, tun *tunnel, peer *net.UDPConn, addr *net.UDPAddr, secret, nonce, preferred string) netip.Prefix {
	t.Helper()
	tun.handleAuthRequest([]byte("auth|"+secret+"|"+nonce), addr)
	challengeNonce, token, ok := parseChallengeMessage(readAuthHandshakeReply(t, peer))
	if !ok || challengeNonce != nonce {
		t.Fatalf("unexpected challenge for %s: nonce=%q ok=%v", secret, challengeNonce, ok)
	}
	if !challengeTokenSupportsPreferred(token) {
		t.Fatalf("challenge token %q lacks the preferred-support marker", token)
	}
	answer := "auth|" + secret + "|" + nonce + "|" + token
	if preferred != "" {
		answer += "|" + preferred
	}
	tun.handleAuthRequest([]byte(answer), addr)
	_, prefix, ok := parseAssignMessage(readAuthHandshakeReply(t, peer))
	if !ok {
		t.Fatalf("no assign reply for %s", secret)
	}
	return prefix
}

// newAuthHandshakeTunnel creates a fresh test server tunnel whose replies go
// to a scratch socket, plus the client peer socket and its address.
func newAuthHandshakeTunnel(t *testing.T, secrets ...string) (*tunnel, *net.UDPConn, *net.UDPAddr) {
	t.Helper()
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { srvConn.Close() })
	tun := newTestServerTunnel(t, secrets...)
	tun.ctx = context.Background()
	tun.replyTo = srvConn
	peer, addr := newAuthHandshakePeer(t)
	return tun, peer, addr
}

// TestAuthChallengePreferredKeepsPreviousAddress simulates a server restart
// with no in-memory bindings: client B (previous address 10.0.0.3) and client
// A (previous address 10.0.0.2) each state their previous address in the
// challenge reply, even though B authenticates first.
func TestAuthChallengePreferredKeepsPreviousAddress(t *testing.T) {
	tun, peer, addr := newAuthHandshakeTunnel(t, aliceSecret, bobSecret)

	bPrefix := restartChallengeExchange(t, tun, peer, addr, bobSecret, "nB", "10.0.0.3")
	aPrefix := restartChallengeExchange(t, tun, peer, addr, aliceSecret, "nA", "10.0.0.2")
	if aPrefix.String() != "10.0.0.2/24" {
		t.Fatalf("client A kept %s, want 10.0.0.2/24", aPrefix)
	}
	if bPrefix.String() != "10.0.0.3/24" {
		t.Fatalf("client B kept %s, want 10.0.0.3/24", bPrefix)
	}
}

// TestAuthChallengeSamePreferredFirstWins checks that two clients stating the
// same preferred address cannot both get it: the first does, the second falls
// back to the lowest free address.
func TestAuthChallengeSamePreferredFirstWins(t *testing.T) {
	tun, peer, addr := newAuthHandshakeTunnel(t, aliceSecret, bobSecret)

	bPrefix := restartChallengeExchange(t, tun, peer, addr, bobSecret, "nB", "10.0.0.2")
	aPrefix := restartChallengeExchange(t, tun, peer, addr, aliceSecret, "nA", "10.0.0.2")
	if bPrefix.String() != "10.0.0.2/24" {
		t.Fatalf("first client kept %s, want 10.0.0.2/24", bPrefix)
	}
	if aPrefix.String() != "10.0.0.3/24" {
		t.Fatalf("second client got %s, want the lowest free 10.0.0.3/24", aPrefix)
	}
}

// TestAuthChallengeWithoutPreferredAssignsLowest checks the old 4-field
// challenge reply: the client gets the lowest free address.
func TestAuthChallengeWithoutPreferredAssignsLowest(t *testing.T) {
	tun, peer, addr := newAuthHandshakeTunnel(t, aliceSecret)

	prefix := restartChallengeExchange(t, tun, peer, addr, aliceSecret, "n1", "")
	if prefix.String() != "10.0.0.2/24" {
		t.Fatalf("assigned %s, want the lowest free 10.0.0.2/24", prefix)
	}
}

// TestAuthRequestWithUnverifiableTokenDoesNotClaimPreferred checks that a
// preferred IPv4 is ignored unless the challenge token verifies for the
// request's source address, so a spoofed answer cannot claim an address.
func TestAuthRequestWithUnverifiableTokenDoesNotClaimPreferred(t *testing.T) {
	tun, peerA, addrA := newAuthHandshakeTunnel(t, aliceSecret)

	// alice's first auth gets a challenge bound to addrA.
	tun.handleAuthRequest([]byte("auth|alice:pass|n1"), addrA)
	challengeNonce, token, ok := parseChallengeMessage(readAuthHandshakeReply(t, peerA))
	if !ok || challengeNonce != "n1" {
		t.Fatalf("unexpected challenge: nonce=%q ok=%v", challengeNonce, ok)
	}
	if len(tun.auth.secretToIP) != 0 {
		t.Fatal("secret was bound before proof of receipt")
	}

	// The same token from another source address must not verify, so the
	// preferred 10.0.0.2 must not be claimed.
	peerB, addrB := newAuthHandshakePeer(t)
	tun.handleAuthRequest([]byte("auth|alice:pass|n1|"+token+"|10.0.0.2"), addrB)
	challengeNonce, _, ok = parseChallengeMessage(readAuthHandshakeReply(t, peerB))
	if !ok || challengeNonce != "n1" {
		t.Fatalf("unverifiable token was not answered with a challenge: nonce=%q ok=%v", challengeNonce, ok)
	}
	if len(tun.auth.secretToIP) != 0 {
		t.Fatal("secret was bound despite an unverifiable challenge token")
	}
}

// TestChallengeTokenMarker covers the p1: marker: tokens minted by this server
// carry it, bare tokens still verify, and a tampered token does not.
func TestChallengeTokenMarker(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	addrA := netip.MustParseAddrPort("192.0.2.10:10000")
	now := time.Unix(1700000000, 0)

	tok := tun.auth.challengeToken(aliceSecret, addrA, now)
	if !challengeTokenSupportsPreferred(tok) {
		t.Fatal("challenge token does not announce preferred-address support")
	}
	if !tun.auth.verifyChallenge(aliceSecret, addrA, tok, now.Add(time.Second)) {
		t.Fatal("prefixed challenge token was rejected")
	}
	bare := tok[len(challengeTokenPrefix):]
	if challengeTokenSupportsPreferred(bare) {
		t.Fatal("bare challenge token reported as preferred-capable")
	}
	if !tun.auth.verifyChallenge(aliceSecret, addrA, bare, now.Add(time.Second)) {
		t.Fatal("bare challenge token was rejected")
	}
	bad := []byte(tok)
	bad[len(bad)-1] ^= 0xff
	if tun.auth.verifyChallenge(aliceSecret, addrA, string(bad), now.Add(time.Second)) {
		t.Fatal("tampered challenge token was accepted")
	}
}

func TestAuthRateLimiterHardCap(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	now := time.Unix(1700000000, 0)
	for i := 0; i < maxAuthBuckets; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		if !tun.auth.allow(netip.AddrPortFrom(ip, 1000), now) {
			t.Fatalf("bucket %d below cap was rejected", i)
		}
	}
	if len(tun.auth.authLimit) != maxAuthBuckets {
		t.Fatalf("authLimit len = %d, want %d", len(tun.auth.authLimit), maxAuthBuckets)
	}
	// New sources past the cap are rejected without growing the map.
	extra := netip.MustParseAddrPort("203.0.113.250:1000")
	if tun.auth.allow(extra, now) {
		t.Fatal("source past maxAuthBuckets was allowed")
	}
	if len(tun.auth.authLimit) != maxAuthBuckets {
		t.Fatalf("authLimit grew past cap: %d > %d", len(tun.auth.authLimit), maxAuthBuckets)
	}
	// After the refill window + sweep cooldown, expired entries are evicted.
	if !tun.auth.allow(extra, now.Add(authRefillWindow+authSweepCooldown+time.Second)) {
		t.Fatal("new source rejected after expired buckets became sweepable")
	}
}

func TestHeartbeatExemptFromSpoofedIPFlood(t *testing.T) {
	tun, peerA, addrA := newAuthHandshakeTunnel(t, aliceSecret)
	prefix := restartChallengeExchange(t, tun, peerA, addrA, aliceSecret, "n1", "")
	if prefix.String() != "10.0.0.2/24" {
		t.Fatalf("assigned %s, want 10.0.0.2/24", prefix)
	}
	// Exhaust addrA's IP-keyed auth.allow bucket with bogus auth| messages.
	for i := 0; i < authBurst+10; i++ {
		tun.handleAuthRequest([]byte("auth|bogus:pass|n"), addrA)
	}
	// Alice's legitimate heartbeat from addrA still succeeds via the session path.
	tun.handleAuthRequest([]byte("auth|"+aliceSecret+"|hb1"), addrA)
	nonce, gotPrefix, ok := parseAssignMessage(readAuthHandshakeReply(t, peerA))
	if !ok || nonce != "hb1" || gotPrefix != prefix {
		t.Fatalf("heartbeat starved by spoofed-IP flood: ok=%v nonce=%q prefix=%v", ok, nonce, gotPrefix)
	}
	// Repeated heartbeat floods for the same session are still bounded.
	for i := 0; i < sessionHeartbeatBurst+10; i++ {
		tun.handleAuthRequest([]byte("auth|"+aliceSecret+"|hb"), addrA)
	}
	got := 0
	_ = peerA.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	for {
		if _, _, err := peerA.ReadFromUDP(make([]byte, 512)); err != nil {
			break
		}
		got++
	}
	if got > sessionHeartbeatBurst {
		t.Fatalf("heartbeat flood received %d replies, want at most %d", got, sessionHeartbeatBurst)
	}
}

func TestParseAuthMessageAndSecretLengthCaps(t *testing.T) {
	longSecret := strings.Repeat("a", maxAuthSecretLen) + ":b"
	if _, err := validateSecret(longSecret); err == nil {
		t.Fatal("validateSecret accepted secret exceeding maxAuthSecretLen")
	}
	if _, _, _, _, ok := parseAuthMessage([]byte("auth|" + longSecret + "|n1")); ok {
		t.Fatal("parseAuthMessage accepted secret exceeding maxAuthSecretLen")
	}
	longNonce := strings.Repeat("n", maxAuthNonceLen+1)
	if _, _, _, _, ok := parseAuthMessage([]byte("auth|" + aliceSecret + "|" + longNonce)); ok {
		t.Fatal("parseAuthMessage accepted nonce exceeding maxAuthNonceLen")
	}
	if _, _, ok := parseChallengeMessage([]byte("challenge|" + longNonce + "|tok")); ok {
		t.Fatal("parseChallengeMessage accepted nonce exceeding maxAuthNonceLen")
	}
	longTok := strings.Repeat("t", maxAuthTokenLen+1)
	if _, _, _, _, ok := parseAuthMessage([]byte("auth|" + aliceSecret + "|n1|" + longTok)); ok {
		t.Fatal("parseAuthMessage accepted token exceeding maxAuthTokenLen")
	}

	// End-to-end: valid secret with oversized nonce gets no reflected reply.
	tun, peer, addr := newAuthHandshakeTunnel(t, aliceSecret)
	tun.handleAuthRequest([]byte("auth|"+aliceSecret+"|"+strings.Repeat("x", 60000)), addr)
	_ = peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, err := peer.ReadFromUDP(make([]byte, 1<<16)); err == nil {
		t.Fatalf("oversized nonce got a %d-byte reflected reply", n)
	}
}

// TestMatchAuthHeartbeatMalformedPayload pins the rules the heartbeat fast
// path relies on: exactly two fields, the session's own secret, and a
// bounded nonce free of field separators.
func TestMatchAuthHeartbeatMalformedPayload(t *testing.T) {
	const secret = "bench:bench"
	cases := []struct {
		name    string
		payload string
		want    bool
	}{
		{"heartbeat", "auth|" + secret + "|nonce", true},
		{"wrong secret", "auth|other:pass|nonce", false},
		{"secret prefix of a longer secret", "auth|" + secret + "x|nonce", false},
		{"three fields", "auth|" + secret + "|nonce|extra", false},
		{"empty nonce", "auth|" + secret + "|", false},
		{"no separator", "auth|" + secret + "nonce", false},
		{"nonce too long", "auth|" + secret + "|" + string(bytes.Repeat([]byte{'a'}, maxAuthNonceLen+1)), false},
		{"nonce at cap", "auth|" + secret + "|" + string(bytes.Repeat([]byte{'a'}, maxAuthNonceLen)), true},
		{"not an auth message", "challenge|" + secret + "|nonce", false},
		{"empty payload", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nonce, ok := matchAuthHeartbeat([]byte(tc.payload), secret)
			if ok != tc.want {
				t.Fatalf("matchAuthHeartbeat(%q) ok = %v, want %v", tc.payload, ok, tc.want)
			}
			if ok && len(nonce) == 0 {
				t.Fatal("accepted heartbeat returned an empty nonce")
			}
		})
	}
}

// TestAuthNonceWindow pins the bounded recent-nonce window: the last three
// nonces are accepted (so a reply to a just-rotated retry still lands), an
// older one is evicted, and an empty nonce clears the window.
func TestAuthNonceWindow(t *testing.T) {
	tun := &tunnel{log: discardLogger{}}
	for _, n := range []string{"n1", "n2", "n3"} {
		tun.setAuthNonce(n)
	}
	for _, n := range []string{"n1", "n2", "n3"} {
		if !tun.checkAuthNonce(n) {
			t.Fatalf("nonce %q rejected while in the window", n)
		}
	}
	tun.setAuthNonce("n4")
	if tun.checkAuthNonce("n1") {
		t.Fatal("evicted nonce n1 was accepted")
	}
	for _, n := range []string{"n2", "n3", "n4"} {
		if !tun.checkAuthNonce(n) {
			t.Fatalf("nonce %q rejected after rotation", n)
		}
	}
	tun.setAuthNonce("")
	if tun.checkAuthNonce("n4") {
		t.Fatal("nonce accepted after the window was cleared")
	}
}
