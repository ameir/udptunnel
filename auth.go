package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Control messages are non-IP datagrams carried on the same UDP socket as
// tunneled traffic, so they can never be mistaken for, or injected as, tunnel
// payload. A client authenticates by presenting its secret and a random nonce;
// when the source address is not already verified for that secret, the server
// returns a short-lived challenge bound to the secret and source address before
// registering or evicting any session.
//
//	client -> server: "auth|<secret>|<nonce>"
//	server -> client: "challenge|<nonce>|<token>"
//	client -> server: "auth|<secret>|<nonce>|<token>"
//	server -> client: "assign|<nonce>|<address>/<prefix>"
//	server -> client: "deny|<nonce>|<reason>"   (legacy: understood by the client,
//	                                             never sent by this server)
//
// The address is deliberately absent from the client message. The server owns
// the address pool, so it is the only party that decides an address, and it
// remembers the decision for as long as it runs. A client cannot influence its
// address by asking for one.
const (
	authPrefix      = "auth|"
	challengePrefix = "challenge|"
	assignPrefix    = "assign|"
	// denyPrefix is still understood by the client for compatibility with an
	// older server, but the current server never sends it: an unknown secret is
	// dropped silently so a spoofer cannot probe the allow-list or use the
	// server as a reflector.
	denyPrefix = "deny|"

	challengeTTL = 15 * time.Second
)

// hasPrefix reports whether p begins with prefix. It avoids the allocation that
// strings.HasPrefix(string(p), prefix) would make, and is cheap enough to use
// when classifying a datagram.
func hasPrefix(p []byte, prefix string) bool {
	if len(p) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if p[i] != prefix[i] {
			return false
		}
	}
	return true
}

// assignStatus reports the outcome of an address request.
type assignStatus int

const (
	assignOK              assignStatus = iota
	assignDeniedUnknown                // secret is not in the allow-list
	assignDeniedExhausted              // the pool has no free address
)

func (s assignStatus) String() string {
	switch s {
	case assignOK:
		return "ok"
	case assignDeniedUnknown:
		return "unknown secret"
	case assignDeniedExhausted:
		return "address pool exhausted"
	default:
		return "denied"
	}
}

const (
	// minPoolBits and maxPoolBits bound TunnelNetwork. A prefix shorter than /8
	// is not a tunnel subnet, and a /31 or /32 has no host address to give a
	// client.
	minPoolBits = 8
	maxPoolBits = 30
)

// validateSecret checks that a secret is in "user:pass" form and returns the
// client name (the part before the colon). The name is what the server reports
// when a client connects, so the password itself never has to be logged.
//
// Both halves must be non-empty printable ASCII with no spaces. The password
// may not contain another ':', so the form is unambiguous, and neither half may
// contain '|', which separates fields in the control protocol.
func validateSecret(secret string) (name string, err error) {
	sep := strings.IndexByte(secret, ':')
	if sep < 0 {
		return "", fmt.Errorf("must be in \"user:pass\" form")
	}
	name, pass := secret[:sep], secret[sep+1:]
	if name == "" {
		return "", fmt.Errorf("must have a non-empty user name before \":\"")
	}
	if pass == "" {
		return "", fmt.Errorf("must have a non-empty password after \":\"")
	}
	if strings.IndexByte(pass, ':') >= 0 {
		return "", fmt.Errorf("must contain exactly one \":\" separator")
	}
	for _, field := range []struct {
		label string
		value string
	}{
		{"user name", name},
		{"password", pass},
	} {
		for i := 0; i < len(field.value); i++ {
			if c := field.value[i]; c < 0x21 || c > 0x7e || c == '|' {
				return "", fmt.Errorf("%s must be printable ASCII without spaces or %q", field.label, '|')
			}
		}
	}
	return name, nil
}

// serverAuth holds the server's allow-list and the addresses it has handed out.
// Assignments are kept for the lifetime of the process, so a client that
// reconnects with the same secret keeps its address.
type serverAuth struct {
	mu sync.Mutex
	// allowed maps each permitted secret to the client name it carries.
	allowed    map[string]string
	secretToIP map[string][4]byte
	ipToSecret map[[4]byte]string
	// secretToAddr records which public UDP address currently holds each
	// secret. A secret identifies one device, so a new address for an
	// existing secret means the device moved; the previous session is
	// evicted so a single address is never held by two sessions at once.
	secretToAddr map[string]netip.AddrPort
	challengeKey [32]byte
	network      netip.Prefix
	serverIP     [4]byte
	first        [4]byte
	last         [4]byte

	// authLimit is a per-source token bucket for the unauthenticated auth|
	// path. It bounds how often one source address can make the server parse
	// and answer an auth message, which caps CPU/alloc cost and reflected
	// reply volume from a spoofed or abusive peer. Guarded by mu.
	authLimit map[netip.Addr]authBucket
	lastSweep time.Time
}

func newServerAuth(allowed []string, network netip.Prefix, serverIP [4]byte) (*serverAuth, error) {
	if !network.IsValid() || !network.Addr().Is4() {
		return nil, fmt.Errorf("a valid IPv4 tunnel network is required")
	}
	network = network.Masked()
	// The pool must hold a network address, a broadcast address, the server's own
	// address, and at least one client. A /31 or /32 has no usable host address
	// at all, which otherwise surfaces as a misleading "address pool exhausted"
	// for every client that connects.
	if bits := network.Bits(); bits < minPoolBits || bits > maxPoolBits {
		return nil, fmt.Errorf("tunnel network %s must be between /%d and /%d so it can hold a server address and at least one client", network, minPoolBits, maxPoolBits)
	}
	if !network.Contains(netip.AddrFrom4(serverIP)) {
		return nil, fmt.Errorf("server address %s is outside the tunnel network %s", netip.AddrFrom4(serverIP), network)
	}
	if first, last := subnetBounds(network); serverIP == first || serverIP == last {
		return nil, fmt.Errorf("server address %s is the network or broadcast address of %s", netip.AddrFrom4(serverIP), network)
	}
	a := &serverAuth{
		allowed:      make(map[string]string, len(allowed)),
		secretToIP:   make(map[string][4]byte),
		ipToSecret:   make(map[[4]byte]string),
		secretToAddr: make(map[string]netip.AddrPort),
		authLimit:    make(map[netip.Addr]authBucket),
		network:      network,
		serverIP:     serverIP,
	}
	if _, err := rand.Read(a.challengeKey[:]); err != nil {
		return nil, fmt.Errorf("generating challenge key: %v", err)
	}
	for _, secret := range allowed {
		name, err := validateSecret(secret)
		if err != nil {
			return nil, fmt.Errorf("allowed client secret %q: %v", secret, err)
		}
		if _, dup := a.allowed[secret]; dup {
			return nil, fmt.Errorf("allowed client secret for %q is listed more than once", name)
		}
		a.allowed[secret] = name
	}
	if len(a.allowed) == 0 {
		return nil, fmt.Errorf("at least one allowed client secret is required")
	}
	a.first, a.last = subnetBounds(network)
	return a, nil
}

// authBucket is one source address's token bucket for the auth| path. Tokens
// refill continuously at authBurst/authRefillWindow per second, capped at
// authBurst, so a well-behaved client (a few heartbeats a second at most) is
// never limited but a flood is dropped.
type authBucket struct {
	tokens float64
	last   time.Time
}

const (
	// authBurst is the most auth messages one source may send in an instant.
	// A client heartbeats every 30s by default (60s max), so even a burst of
	// retries fits well under this.
	authBurst = 10
	// authRefillWindow is the time over which authBurst tokens are restored.
	// A sustained source can therefore average authBurst/authRefillWindow
	// messages per second (2/s here).
	authRefillWindow = 5 * time.Second
	// authLimitSweep is how often idle buckets are forgotten, so an attacker
	// cycling source addresses cannot grow the map without bound.
	authLimitSweep = time.Minute
)

// allow reports whether addr may send another auth message now, refilling and
// consuming one token. It is the per-source rate limit for the unauthenticated
// control path. Callers pass the current time so tests are deterministic.
func (a *serverAuth) allow(addr netip.AddrPort, now time.Time) bool {
	src := addr.Addr().Unmap()
	if !src.IsValid() {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.lastSweep.IsZero() || now.Sub(a.lastSweep) >= authLimitSweep {
		a.sweepLocked(now)
		a.lastSweep = now
	}

	b := a.authLimit[src]
	if b.last.IsZero() {
		b.tokens = authBurst
	} else {
		rate := float64(authBurst) / authRefillWindow.Seconds()
		b.tokens += now.Sub(b.last).Seconds() * rate
		if b.tokens > authBurst {
			b.tokens = authBurst
		}
	}
	b.last = now
	if b.tokens < 1 {
		a.authLimit[src] = b
		return false
	}
	b.tokens--
	a.authLimit[src] = b
	return true
}

// sweepLocked drops buckets that have refilled completely, since they are
// indistinguishable from a never-seen source. It must be called with mu held.
func (a *serverAuth) sweepLocked(now time.Time) {
	for src, b := range a.authLimit {
		rate := float64(authBurst) / authRefillWindow.Seconds()
		if b.tokens+now.Sub(b.last).Seconds()*rate >= authBurst {
			delete(a.authLimit, src)
		}
	}
}

// assign returns the address for secret, allocating the lowest free one if the
// secret has none yet. A repeat request always returns the same address,
// which is what keeps a client's address stable across reconnects.
//
// The pool is only freed when the server restarts, so every allowed secret
// holds a distinct address for the lifetime of the process.
func (a *serverAuth) assign(secret string) ([4]byte, assignStatus) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if _, allowed := a.allowed[secret]; !allowed {
		return [4]byte{}, assignDeniedUnknown
	}
	if existing, ok := a.secretToIP[secret]; ok {
		return existing, assignOK
	}
	free, ok := a.freeLocked()
	if !ok {
		return [4]byte{}, assignDeniedExhausted
	}
	a.secretToIP[secret] = free
	a.ipToSecret[free] = secret
	return free, assignOK
}

// prefix formats an assigned address with the pool's prefix length, which is
// what the client needs for "ip addr add".
func (a *serverAuth) prefix(ip [4]byte) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4(ip), a.network.Bits())
}

// clientName returns the name part of the "user:pass" secret. It is empty when
// the secret is not in the allow-list, which callers use to avoid logging a
// name for a credential that was never accepted.
func (a *serverAuth) clientName(secret string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.allowed[secret]
}

// bind records that secret is currently reachable at addr and reports the address
// it was reachable at before. A secret identifies one device, so a second
// concurrent address is indistinguishable from the same device roaming (a laptop
// moving from Wi-Fi to a mobile network looks identical), and the newest address
// wins. The caller evicts the previous session so the secret's address is
// never held by two sessions at once.
//
// previous is valid only when moved is true.
func (a *serverAuth) bind(secret string, addr netip.AddrPort) (previous netip.AddrPort, moved bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	previous, ok := a.secretToAddr[secret]
	a.secretToAddr[secret] = addr
	return previous, ok && previous != addr
}

// release forgets secret's current address, so the next request is treated as a
// fresh connection rather than a move. It is used when a session ages out.
func (a *serverAuth) release(secret string, addr netip.AddrPort) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.secretToAddr[secret] == addr {
		delete(a.secretToAddr, secret)
	}
}

func (a *serverAuth) availableLocked(ip [4]byte) bool {
	if ip == ([4]byte{}) {
		return false
	}
	if !a.network.Contains(netip.AddrFrom4(ip)) {
		return false
	}
	if ip == a.first || ip == a.last {
		// Network and broadcast addresses are not usable host addresses.
		return false
	}
	if ip == a.serverIP {
		return false
	}
	if _, used := a.ipToSecret[ip]; used {
		return false
	}
	return true
}

func (a *serverAuth) freeLocked() ([4]byte, bool) {
	start := binary.BigEndian.Uint32(a.first[:])
	end := binary.BigEndian.Uint32(a.last[:])
	for v := start + 1; v < end; v++ {
		var ip [4]byte
		binary.BigEndian.PutUint32(ip[:], v)
		if a.availableLocked(ip) {
			return ip, true
		}
	}
	return [4]byte{}, false
}

// subnetBounds returns the network and broadcast addresses of an IPv4 prefix.
func subnetBounds(p netip.Prefix) (first, last [4]byte) {
	addr := p.Masked().Addr().As4()
	first = addr
	hostBits := 32 - p.Bits()
	if hostBits <= 0 {
		return first, addr
	}
	v := binary.BigEndian.Uint32(addr[:]) | ((uint32(1) << uint(hostBits)) - 1)
	binary.BigEndian.PutUint32(last[:], v)
	return first, last
}

// newAuthNonce returns a random hex-encoded nonce for one auth exchange.
func newAuthNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return hex.EncodeToString(b[:])
}

// challengeToken mints a stateless proof-of-receipt token bound to secret, addr,
// and an expiration timestamp.
func (a *serverAuth) challengeToken(secret string, addr netip.AddrPort, now time.Time) string {
	exp := now.Add(challengeTTL).Unix()
	mac := a.challengeMAC(secret, addr, exp)
	return strconv.FormatInt(exp, 16) + "-" + hex.EncodeToString(mac)
}

// verifyChallenge reports whether token is an unexpired proof-of-receipt token
// issued for secret and addr.
func (a *serverAuth) verifyChallenge(secret string, addr netip.AddrPort, token string, now time.Time) bool {
	expStr, macHex, ok := strings.Cut(token, "-")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 16, 64)
	if err != nil {
		return false
	}
	nowSec := now.Unix()
	if nowSec > exp || exp > nowSec+int64(challengeTTL/time.Second)+1 {
		return false
	}
	got, err := hex.DecodeString(macHex)
	if err != nil {
		return false
	}
	return hmac.Equal(got, a.challengeMAC(secret, addr, exp))
}

func (a *serverAuth) challengeMAC(secret string, addr netip.AddrPort, exp int64) []byte {
	m := hmac.New(sha256.New, a.challengeKey[:])
	m.Write([]byte("challenge|"))
	m.Write([]byte(secret))
	m.Write([]byte{'|'})
	m.Write([]byte(addr.String()))
	m.Write([]byte{'|'})
	var buf [20]byte
	m.Write(strconv.AppendInt(buf[:0], exp, 10))
	return m.Sum(nil)
}

// parseAuthMessage extracts the secret, client nonce, and optional challenge
// token from "auth|<secret>|<nonce>" or "auth|<secret>|<nonce>|<token>".
//
// It runs on the unauthenticated inbound path, before any session exists, so the
// secret and token are returned as subslices of the datagram rather than copied:
// no strings.Split and no string() conversion of the payload. A single manual
// scan is used because a secret (user:pass) may contain ':' but never '|', and
// the nonce and token are '|'-free. The caller must not retain the returned
// slices beyond the datagram; the accepted path copies the secret when it stores
// it in a session.
func parseAuthMessage(payload []byte) (secret string, nonce, token []byte, ok bool) {
	if !hasPrefix(payload, authPrefix) {
		return "", nil, nil, false
	}
	rest := payload[len(authPrefix):]

	// Field 1: secret, up to the first '|'.
	i := indexByte(rest, '|')
	if i <= 0 {
		return "", nil, nil, false
	}
	secret = string(rest[:i]) // one copy, consumed as a map key on this path
	rest = rest[i+1:]

	// Field 2: nonce, up to the next '|' or end of datagram.
	if len(rest) == 0 {
		return "", nil, nil, false
	}
	i = indexByte(rest, '|')
	if i < 0 {
		// Two fields: auth|<secret>|<nonce>.
		return secret, rest, nil, true
	}
	if i == 0 {
		return "", nil, nil, false
	}
	nonce = rest[:i]
	rest = rest[i+1:]

	// Field 3: token, which may not contain another '|'.
	if len(rest) == 0 || indexByte(rest, '|') >= 0 {
		return "", nil, nil, false
	}
	return secret, nonce, rest, true
}

// indexByte returns the index of the first c in b, or -1. It is the byte analog
// of strings.IndexByte so the parser does not need to convert or copy b.
func indexByte(b []byte, c byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] == c {
			return i
		}
	}
	return -1
}

// parseChallengeMessage extracts the nonce and token from
// "challenge|<nonce>|<token>".
func parseChallengeMessage(payload []byte) (nonce, token string, ok bool) {
	if !hasPrefix(payload, challengePrefix) {
		return "", "", false
	}
	nonce, token, ok = strings.Cut(string(payload[len(challengePrefix):]), "|")
	if !ok || nonce == "" || token == "" || strings.ContainsRune(token, '|') {
		return "", "", false
	}
	return nonce, token, true
}

// parseAssignMessage extracts the nonce and address prefix from
// "assign|<nonce>|<address>/<prefix>".
//
// The prefix is validated rather than trusted: a buggy or compromised server
// could otherwise hand the client a /0, a broadcast/network address, or a
// non-unicast address, which "ip addr replace" would apply to the tunnel device.
func parseAssignMessage(payload []byte) (string, netip.Prefix, bool) {
	if !hasPrefix(payload, assignPrefix) {
		return "", netip.Prefix{}, false
	}
	nonce, rest, ok := strings.Cut(string(payload[len(assignPrefix):]), "|")
	if !ok || nonce == "" {
		return "", netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(rest)
	if err != nil || !p.Addr().Is4() {
		return "", netip.Prefix{}, false
	}
	if bits := p.Bits(); bits < minPoolBits || bits > maxPoolBits {
		return "", netip.Prefix{}, false
	}
	addr := p.Addr()
	if addr.IsLoopback() || addr.IsMulticast() {
		return "", netip.Prefix{}, false
	}
	ip4 := addr.As4()
	if ip4[0] == 0 {
		return "", netip.Prefix{}, false
	}
	first, last := subnetBounds(p)
	if ip4 == first || ip4 == last {
		return "", netip.Prefix{}, false
	}
	return nonce, p, true
}

// parseDenyMessage extracts the nonce and reason from "deny|<nonce>|<reason>".
func parseDenyMessage(payload []byte) (nonce, reason string, ok bool) {
	if !hasPrefix(payload, denyPrefix) {
		return "", "", false
	}
	nonce, reason, ok = strings.Cut(string(payload[len(denyPrefix):]), "|")
	if !ok || nonce == "" {
		return "", "", false
	}
	return nonce, reason, true
}
