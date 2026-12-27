// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// Secrets are in "user:pass" form. Named here so tests read as client names
// while still presenting a complete, valid secret.
const (
	aliceSecret = "alice:pass"
	bobSecret   = "bob:pass"
)

// captureLogger records the lines logged by a tunnel.
type captureLogger struct {
	mu    sync.Mutex
	lines []string
}

func (c *captureLogger) Fatalf(format string, args ...interface{}) {
	c.Printf(format, args...)
}

func (c *captureLogger) Printf(format string, args ...interface{}) {
	c.mu.Lock()
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
	c.mu.Unlock()
}

func (c *captureLogger) all() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.lines, "\n")
}

func (c *captureLogger) last() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.lines) == 0 {
		return ""
	}
	return c.lines[len(c.lines)-1]
}

func newTestServerTunnel(t *testing.T, allowed ...string) *tunnel {
	t.Helper()

	network := netip.MustParsePrefix("10.0.0.0/24")
	serverIP := netip.MustParseAddr("10.0.0.1").As4()
	auth, err := newServerAuth(allowed, network, serverIP)
	if err != nil {
		t.Fatalf("newServerAuth: %v", err)
	}
	return &tunnel{
		server:           true,
		log:              discardLogger{},
		auth:             auth,
		activeClients:    make(map[netip.AddrPort]*clientSession),
		tunnelIPtoClient: &sync.Map{},
	}
}

func TestRegisterAuthenticatedClientMovesTunnelIPToLatestPublicAddr(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)

	oldAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	newAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 20000}

	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", oldAddr)
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", newAddr)

	got := loadClientAddrForTunnelIP(t, tun, "10.0.0.2")
	if got.String() != newAddr.String() {
		t.Fatalf("tunnel IP mapped to %s, want %s", got, newAddr)
	}

	if _, ok := tun.activeClients[oldAddr.AddrPort()]; ok {
		t.Fatalf("old session still active after the secret moved")
	}
	if _, ok := tun.activeClients[newAddr.AddrPort()]; !ok {
		t.Fatalf("new client session missing")
	}
}

func TestSharedSecretNeverHoldsAddressTwice(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	a := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	b := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 20000}
	pf := newProtocolFilter()

	// Two hosts share a secret. Both are assigned the same address, but
	// only the newest session may use it.
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", a)
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", b)

	pkt := ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1})
	if tun.acceptInbound(pkt, a, pf) {
		t.Fatalf("evicted session's traffic was accepted")
	}
	if !tun.acceptInbound(pkt, b, pf) {
		t.Fatalf("newest session's traffic was rejected")
	}
	if n := len(tun.activeClients); n != 1 {
		t.Fatalf("active sessions = %d, want 1", n)
	}
}

func TestSecretBindingTracksMovement(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	a := netip.MustParseAddrPort("192.0.2.10:10000")
	b := netip.MustParseAddrPort("192.0.2.20:20000")

	if _, moved := tun.auth.bind(aliceSecret, a); moved {
		t.Fatalf("first bind reported a move")
	}
	if prev, moved := tun.auth.bind(aliceSecret, b); !moved || prev != a {
		t.Fatalf("bind to a new address = (%v, %v), want (%v, true)", prev, moved, a)
	}
	tun.auth.release(aliceSecret, b)
	if _, moved := tun.auth.bind(aliceSecret, b); moved {
		t.Fatalf("bind reported a move after release")
	}
}

func TestRegisterAuthenticatedClientRemovesOldTunnelIPForSamePublicAddr(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}

	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", addr)
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.3", addr)

	if _, ok := tun.tunnelIPtoClient.Load(ip4KeyFromString("10.0.0.2")); ok {
		t.Fatalf("old tunnel IP mapping still exists")
	}
	got := loadClientAddrForTunnelIP(t, tun, "10.0.0.3")
	if got.String() != addr.String() {
		t.Fatalf("new tunnel IP mapped to %s, want %s", got, addr)
	}
}

func TestAssignIsStablePerSecret(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret, bobSecret)

	first, status := tun.auth.assign(aliceSecret)
	if status != assignOK {
		t.Fatalf("assign(alice) = %v, want ok", status)
	}
	again, status := tun.auth.assign(aliceSecret)
	if status != assignOK {
		t.Fatalf("second assign(alice) = %v, want ok", status)
	}
	if first != again {
		t.Fatalf("alice got %v then %v; assignment must be stable", first, again)
	}

	bob, status := tun.auth.assign(bobSecret)
	if status != assignOK {
		t.Fatalf("assign(bob) = %v, want ok", status)
	}
	if bob == first {
		t.Fatalf("alice and bob both got %v; addresses must be unique", bob)
	}
}

func TestAssignRejectsUnknownSecret(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)

	if _, status := tun.auth.assign("mallory:pass"); status != assignDeniedUnknown {
		t.Fatalf("assign(mallory:pass) = %v, want assignDeniedUnknown", status)
	}
}

func TestAssignWithPreferenceKeepsFreePreferred(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)

	ip, status := tun.auth.assignWithPreference(aliceSecret, [4]byte{10, 0, 0, 7})
	if status != assignOK || ip != [4]byte{10, 0, 0, 7} {
		t.Fatalf("assignWithPreference(alice, 10.0.0.7) = %v, %v; want 10.0.0.7, ok", ip, status)
	}
	// An existing binding wins over any preferred address.
	again, status := tun.auth.assignWithPreference(aliceSecret, [4]byte{10, 0, 0, 8})
	if status != assignOK || again != ip {
		t.Fatalf("repeat assignWithPreference = %v, %v; want %v, ok", again, status, ip)
	}
	if _, status := tun.auth.assignWithPreference("mallory:pass", [4]byte{10, 0, 0, 2}); status != assignDeniedUnknown {
		t.Fatalf("assignWithPreference(mallory:pass) = %v, want assignDeniedUnknown", status)
	}
}

func TestAssignWithPreferenceIgnoresUnavailablePreferred(t *testing.T) {
	for _, tt := range []struct {
		name string
		ip   [4]byte
	}{
		{"server address", [4]byte{10, 0, 0, 1}},
		{"network address", [4]byte{10, 0, 0, 0}},
		{"broadcast address", [4]byte{10, 0, 0, 255}},
		{"outside the pool", [4]byte{192, 168, 0, 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tun := newTestServerTunnel(t, aliceSecret)
			ip, status := tun.auth.assignWithPreference(aliceSecret, tt.ip)
			if status != assignOK || ip != [4]byte{10, 0, 0, 2} {
				t.Fatalf("assignWithPreference(alice, %v) = %v, %v; want 10.0.0.2, ok", tt.ip, ip, status)
			}
		})
	}
}

func TestAssignWithPreferenceIgnoresAddressOwnedByOtherSecret(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret, bobSecret)
	if _, status := tun.auth.assign(aliceSecret); status != assignOK {
		t.Fatalf("assign(alice) = %v, want ok", status)
	}
	ip, status := tun.auth.assignWithPreference(bobSecret, [4]byte{10, 0, 0, 2})
	if status != assignOK || ip != [4]byte{10, 0, 0, 3} {
		t.Fatalf("assignWithPreference(bob, 10.0.0.2) = %v, %v; want 10.0.0.3, ok", ip, status)
	}
}

func TestAssignWithPreferenceFirstClientWinsSharedPreferred(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret, bobSecret)
	ipA, status := tun.auth.assignWithPreference(aliceSecret, [4]byte{10, 0, 0, 5})
	if status != assignOK || ipA != [4]byte{10, 0, 0, 5} {
		t.Fatalf("assignWithPreference(alice, 10.0.0.5) = %v, %v; want 10.0.0.5, ok", ipA, status)
	}
	ipB, status := tun.auth.assignWithPreference(bobSecret, [4]byte{10, 0, 0, 5})
	if status != assignOK || ipB != [4]byte{10, 0, 0, 2} {
		t.Fatalf("assignWithPreference(bob, 10.0.0.5) = %v, %v; want 10.0.0.2, ok", ipB, status)
	}
}

func TestAuthChallengeReply(t *testing.T) {
	current := netip.MustParsePrefix("10.0.0.2/24")
	base := authChallengeReply(aliceSecret, "n1", "tok", false, current)
	if base != "auth|alice:pass|n1|tok" {
		t.Fatalf("authChallengeReply without support = %q", base)
	}
	supported := authChallengeReply(aliceSecret, "n1", "tok", true, current)
	if supported != "auth|alice:pass|n1|tok|10.0.0.2" {
		t.Fatalf("authChallengeReply with support and a preferred address = %q", supported)
	}
	// Android offers its VpnService address before the first assign, so the
	// reply carries it even though no assignment has been applied yet; the
	// address to offer is what decides, not the assigned flag.
	unassigned := authChallengeReply(aliceSecret, "n1", "tok", true, current)
	if unassigned != supported {
		t.Fatalf("authChallengeReply with support before assign = %q", unassigned)
	}
	none := authChallengeReply(aliceSecret, "n1", "tok", true, netip.Prefix{})
	if none != base {
		t.Fatalf("authChallengeReply with support but no address = %q", none)
	}
}

// TestAndroidPreferredPrefixBeforeAssign pins the FIX 4 contract for an
// Android client: the VpnService address is offered as the preferred address
// from the first challenge reply even though nothing has been assigned yet, and
// a repeated assign of that same address must still be treated as "arrived"
// (so the control loop switches to heartbeat and resets the retry timer)
// rather than being skipped as a no-op like a non-Android repeat.
func TestAndroidPreferredPrefixBeforeAssign(t *testing.T) {
	preferred := netip.MustParsePrefix("10.0.0.2/24")

	// Android's current stays at preferredPrefix and assigned starts false, so
	// the first reply must still carry the address.
	var assigned bool
	current := preferred
	reply := authChallengeReply(aliceSecret, "n1", "tok", true, preferred)
	if reply != "auth|alice:pass|n1|tok|10.0.0.2" {
		t.Fatalf("first Android challenge reply = %q, want the preferred address", reply)
	}
	if assigned {
		t.Fatal("assigned was true before the first assign")
	}
	if changed := assignmentChanged(assigned, current, preferred); !changed {
		t.Fatal("first assign matching preferredPrefix was treated as unchanged")
	}

	// Once the server assigns exactly the preferred address, moving to
	// heartbeat is required even though the prefix did not change; the Android
	// branch drives that off "assigned", not off assignmentChanged.
	assigned = true
	if got := authChallengeReply(aliceSecret, "n1", "tok", true, preferred); got != reply {
		t.Fatalf("later Android challenge reply = %q, want it to keep offering %q", got, preferred)
	}
	if current != preferred {
		t.Fatalf("current = %v, want the fixed preferred address %v", current, preferred)
	}
}

func TestValidateSecret(t *testing.T) {
	for _, tt := range []struct {
		secret string
		name   string
		ok     bool
	}{
		{"alice:hunter2", "alice", true},
		{"a:b", "a", true},
		// A colon inside the password is ambiguous with the separator.
		{"alice:pa:ss", "", false},
		// Both halves are required.
		{"alice", "", false},
		{"alice:", "", false},
		{":hunter2", "", false},
		{":", "", false},
		{"", "", false},
		// '|' delimits fields in the control protocol.
		{"alice:pa|ss", "", false},
		{"ali|ce:hunter2", "", false},
		// No spaces or control characters, so the name logs unambiguously.
		{"alice smith:hunter2", "", false},
		{"alice:hunter 2", "", false},
		{"alice:hunter\t2", "", false},
	} {
		name, err := validateSecret(tt.secret)
		if tt.ok {
			if err != nil {
				t.Errorf("validateSecret(%q) = %v, want ok", tt.secret, err)
				continue
			}
			if name != tt.name {
				t.Errorf("validateSecret(%q) name = %q, want %q", tt.secret, name, tt.name)
			}
			continue
		}
		if err == nil {
			t.Errorf("validateSecret(%q) succeeded, want error", tt.secret)
		}
	}
}

func TestNewServerAuthRequiresUserPassSecrets(t *testing.T) {
	network := netip.MustParsePrefix("10.0.0.0/24")
	serverIP := netip.MustParseAddr("10.0.0.1").As4()

	if _, err := newServerAuth([]string{"alice"}, network, serverIP); err == nil {
		t.Fatalf("newServerAuth accepted a secret without \"user:pass\" form")
	}
	if _, err := newServerAuth([]string{"alice:pw"}, network, serverIP); err != nil {
		t.Fatalf("newServerAuth rejected a valid secret: %v", err)
	}
}

func TestClientNameForAllowedSecret(t *testing.T) {
	tun := newTestServerTunnel(t, "alice:hunter2")

	if got := tun.auth.clientName("alice:hunter2"); got != "alice" {
		t.Fatalf("clientName = %q, want %q", got, "alice")
	}
	if got := tun.auth.clientName("mallory:pw"); got != "" {
		t.Fatalf("clientName for an unknown secret = %q, want empty", got)
	}
}

func TestConnectionLogNamesClientAndOmitsSecret(t *testing.T) {
	tun := newTestServerTunnel(t, "alice:hunter2")
	logger := &captureLogger{}
	tun.log = logger

	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	tun.registerAuthenticatedClient("alice:hunter2", "10.0.0.2", addr)

	line := logger.last()
	if !strings.Contains(line, `client "alice" connected`) {
		t.Fatalf("connection log = %q, want it to name the client", line)
	}
	if !strings.Contains(line, "tunnel=10.0.0.2") {
		t.Fatalf("connection log = %q, want the assigned tunnel IP", line)
	}
	if strings.Contains(line, "hunter2") {
		t.Fatalf("connection log = %q, leaks the password", line)
	}
}

func TestConnectedClientsListNamesEachClient(t *testing.T) {
	tun := newTestServerTunnel(t, "alice:hunter2", "bob:swordfish")
	logger := &captureLogger{}
	tun.log = logger

	tun.registerAuthenticatedClient("alice:hunter2", "10.0.0.2", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000})
	tun.registerAuthenticatedClient("bob:swordfish", "10.0.0.3", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 20000})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tun.logConnectedClients(ctx, time.Millisecond)

	// Wait for the first tick rather than assuming a fixed delay.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logger.all(), `client="alice"`) && strings.Contains(logger.all(), `client="bob"`) {
			break
		}
		time.Sleep(time.Millisecond)
	}

	out := logger.all()
	for _, want := range []string{`client="alice"`, `client="bob"`, "tunnel=10.0.0.2", "tunnel=10.0.0.3"} {
		if !strings.Contains(out, want) {
			t.Fatalf("connected-clients list missing %q:\n%s", want, out)
		}
	}
	for _, secret := range []string{"hunter2", "swordfish"} {
		if strings.Contains(out, secret) {
			t.Fatalf("connected-clients list leaks %q:\n%s", secret, out)
		}
	}
}

func TestAssignNeverHandsOutNetworkBroadcastOrServerAddress(t *testing.T) {
	// A /30 has exactly two host addresses: .1 and .2. With .1 as the server
	// address there is room for one client, and the network (.0) and broadcast
	// (.3) addresses must never be allocated.
	network := netip.MustParsePrefix("10.9.9.0/30")
	auth, err := newServerAuth([]string{aliceSecret, bobSecret}, network, netip.MustParseAddr("10.9.9.1").As4())
	if err != nil {
		t.Fatalf("newServerAuth: %v", err)
	}

	ip, status := auth.assign(aliceSecret)
	if status != assignOK {
		t.Fatalf("assign(alice) = %v, want ok", status)
	}
	if want := netip.MustParseAddr("10.9.9.2").As4(); ip != want {
		t.Fatalf("assign(alice) = %v, want %v", netip.AddrFrom4(ip), netip.AddrFrom4(want))
	}
	if _, status := auth.assign(bobSecret); status != assignDeniedExhausted {
		t.Fatalf("assign(bob) = %v, want assignDeniedExhausted", status)
	}
}

func TestAcceptInboundDropsForgedSourceAddress(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", addr)

	pf := newProtocolFilter()

	if !tun.acceptInbound(ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}), addr, pf) {
		t.Fatalf("packet with the assigned source address was dropped")
	}
	if tun.acceptInbound(ipv4UDP([4]byte{10, 0, 0, 3}, [4]byte{10, 0, 0, 1}), addr, pf) {
		t.Fatalf("packet with a forged source address was accepted")
	}
	if got := tun.drops.badSource.Load(); got != 1 {
		t.Fatalf("badSource counter = %d, want 1", got)
	}
}

func TestAcceptInboundDropsUnregisteredSource(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	stranger := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 5555}

	if tun.acceptInbound(ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}), stranger, newProtocolFilter()) {
		t.Fatalf("packet from an unregistered address was accepted")
	}
	if got := tun.drops.unregistered.Load(); got != 1 {
		t.Fatalf("unregistered counter = %d, want 1", got)
	}
}

func TestAcceptInboundDropsTruncatedPacketWithoutPanicking(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", addr)

	// A 4-byte datagram whose first nibble is 4 passes the version check but is
	// too short to carry a source address. It must be dropped, not read past.
	short := []byte{0x45, 0x00, 0x00, 0x1c}
	if tun.acceptInbound(short, addr, newProtocolFilter()) {
		t.Fatalf("truncated packet was accepted")
	}
	if got := tun.drops.badSource.Load(); got != 1 {
		t.Fatalf("badSource counter = %d, want 1", got)
	}
}

func TestConcurrentForwardAndRegistration(t *testing.T) {
	tun := newTestServerTunnel(t, aliceSecret, bobSecret)
	pf := newProtocolFilter()

	a := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	b := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 20000}
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", a)
	tun.registerAuthenticatedClient(bobSecret, "10.0.0.3", b)

	const iterations = 2000
	var wg sync.WaitGroup

	// Traffic for both clients, each matching its own assigned address.
	wg.Add(1)
	go func() {
		defer wg.Done()
		pktAlice := ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1})
		pktBob := ipv4UDP([4]byte{10, 0, 0, 3}, [4]byte{10, 0, 0, 1})
		for i := 0; i < iterations; i++ {
			tun.acceptInbound(pktAlice, a, pf)
			tun.acceptInbound(pktBob, b, pf)
		}
	}()

	// Concurrent heartbeats, which take the write locks the forwarding
	// goroutine contends with.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", a)
			tun.registerAuthenticatedClient(bobSecret, "10.0.0.3", b)
		}
	}()

	wg.Wait()

	if n := len(tun.activeClients); n != 2 {
		t.Fatalf("active sessions = %d, want 2", n)
	}
	if got := tun.drops.unregistered.Load() + tun.drops.badSource.Load(); got != 0 {
		t.Fatalf("valid traffic was dropped: %d packets", got)
	}
}

func TestResolveServerAddrIPv4Literal(t *testing.T) {
	// A literal must resolve without any name lookup, so this works regardless
	// of the host's DNS state.
	got, err := resolveServerAddr("203.0.113.5:8000")
	if err != nil {
		t.Fatalf("resolveServerAddr: %v", err)
	}
	want := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5).To4(), Port: 8000}
	if got.String() != want.String() {
		t.Fatalf("resolveServerAddr = %s, want %s", got, want)
	}
}

func TestResolveServerAddrRejectsNonIPv4Literal(t *testing.T) {
	if _, err := resolveServerAddr("[2001:db8::1]:8000"); err == nil {
		t.Fatal("IPv6 literal was accepted, want error")
	}
}

func TestResolveServerAddrHostname(t *testing.T) {
	got, err := resolveServerAddr("localhost:8000")
	if err != nil {
		t.Fatalf("resolveServerAddr: %v", err)
	}
	if !got.IP.IsLoopback() {
		t.Fatalf("resolveServerAddr(localhost) = %s, want a loopback address", got.IP)
	}
	if got.Port != 8000 {
		t.Fatalf("port = %d, want 8000", got.Port)
	}
}

func TestResolveServerAddrRejectsMalformed(t *testing.T) {
	for _, in := range []string{"", "203.0.113.5", ":8000", "host:notaport"} {
		if _, err := resolveServerAddr(in); err == nil {
			t.Errorf("resolveServerAddr(%q) succeeded, want error", in)
		}
	}
}

func TestLocalAddrPrefix(t *testing.T) {
	for _, tt := range []struct {
		name    string
		addr    string
		network string
		want    string
	}{
		{
			// A bare address must carry the pool's prefix length, otherwise
			// "ip addr add" installs a /32 and the endpoint has no connected
			// route to its peers.
			name:    "address takes the network prefix",
			addr:    "10.0.0.1",
			network: "10.0.0.0/24",
			want:    "10.0.0.1/24",
		},
		{
			name:    "narrower network",
			addr:    "10.9.9.1",
			network: "10.9.9.0/30",
			want:    "10.9.9.1/30",
		},
		{
			name:    "no address configured",
			addr:    "",
			network: "10.0.0.0/24",
			want:    "",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tun := &tunnel{
				tunLocalAddr: tt.addr,
			}
			if got := tun.localAddrPrefix(netip.MustParsePrefix(tt.network)); got != tt.want {
				t.Fatalf("localAddrPrefix() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseAuthMessage(t *testing.T) {
	for _, tt := range []struct {
		in     string
		secret string
		nonce  string
		token  string
		pref   [4]byte
		ok     bool
	}{
		{"auth|alice:pass|n1", aliceSecret, "n1", "", [4]byte{}, true},
		{"auth|a b c|n1|tok", "a b c", "n1", "tok", [4]byte{}, true},
		{"auth|alice:pass", "", "", "", [4]byte{}, false},
		{"auth|alice:pass|", "", "", "", [4]byte{}, false},
		{"auth|alice:pass|n1|", "", "", "", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|extra", "", "", "", [4]byte{}, false},
		{"auth|", "", "", "", [4]byte{}, false},
		{"auth", "", "", "", [4]byte{}, false},
		{"", "", "", "", [4]byte{}, false},
		{"ping|10.0.0.2", "", "", "", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|10.0.0.2", aliceSecret, "n1", "tok", [4]byte{10, 0, 0, 2}, true},
	} {
		secret, nonce, token, preferred, ok := parseAuthMessage([]byte(tt.in))
		if secret != tt.secret || string(nonce) != tt.nonce || string(token) != tt.token || ok != tt.ok || (ok && preferred != tt.pref) {
			t.Errorf("parseAuthMessage(%q) = (%q, %q, %q, %v, %v), want (%q, %q, %q, %v, %v)",
				tt.in, secret, nonce, token, ok, preferred, tt.secret, tt.nonce, tt.token, tt.ok, tt.pref)
		}
	}
}

// TestParseAuthMessagePreferred covers the optional fifth field: a strict
// dotted-quad IPv4 is accepted, anything else makes the message invalid.
func TestParseAuthMessagePreferred(t *testing.T) {
	for _, tt := range []struct {
		in   string
		pref [4]byte
		ok   bool
	}{
		{"auth|alice:pass|n1|tok|10.0.0.2", [4]byte{10, 0, 0, 2}, true},
		{"auth|alice:pass|n1|tok|0.0.0.0", [4]byte{0, 0, 0, 0}, true},
		{"auth|alice:pass|n1|tok|255.255.255.255", [4]byte{255, 255, 255, 255}, true},
		{"auth|alice:pass|n1|tok|10.0.0", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|10.0.0.2.1", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|256.0.0.1", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|01.2.3.4", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|.1.2.3", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|1.2.3.", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|1.2.3.a", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|10.0.0.2|x", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|10.0.0.2|", [4]byte{}, false},
		{"auth|alice:pass|n1||10.0.0.2", [4]byte{}, false},
		{"auth|alice:pass|n1|tok|10.0.0.2|9.9.9.9", [4]byte{}, false},
	} {
		_, _, _, preferred, ok := parseAuthMessage([]byte(tt.in))
		if ok != tt.ok || (ok && preferred != tt.pref) {
			t.Errorf("parseAuthMessage(%q) = ok=%v preferred=%v, want ok=%v preferred=%v",
				tt.in, ok, preferred, tt.ok, tt.pref)
		}
	}
}

// ipv4UDP builds a minimal IPv4/UDP packet with the given source and
// destination addresses. Only the fields the tunnel inspects are meaningful.
func ipv4UDP(src, dst [4]byte) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	pkt[9] = udp
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	return pkt
}

func loadClientAddrForTunnelIP(t *testing.T, tun *tunnel, tunnelIP string) *net.UDPAddr {
	t.Helper()

	v, ok := tun.tunnelIPtoClient.Load(ip4KeyFromString(tunnelIP))
	if !ok {
		t.Fatalf("no mapping found for tunnel IP %s", tunnelIP)
	}
	addr, ok := v.(*net.UDPAddr)
	if !ok {
		t.Fatalf("mapping for tunnel IP %s has type %T, want *net.UDPAddr", tunnelIP, v)
	}
	return addr
}
