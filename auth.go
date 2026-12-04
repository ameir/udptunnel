package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

// Control messages are non-IP datagrams carried on the same UDP socket as
// tunneled traffic, so they can never be mistaken for, or injected as, tunnel
// payload. A client authenticates by presenting its secret; the server
// answers with the address it has assigned to that secret.
//
//	client -> server: "auth|<secret>"
//	server -> client: "assign|<address>/<prefix>"
//	server -> client: "deny|<reason>"
//
// The address is deliberately absent from the client message. The server owns
// the address pool, so it is the only party that decides an address, and it
// remembers the decision for as long as it runs. A client cannot influence its
// address by asking for one.
const (
	authPrefix   = "auth|"
	assignPrefix = "assign|"
	denyPrefix   = "deny|"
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

// serverAuth holds the server's allow-list and the addresses it has handed out.
// Assignments are kept for the lifetime of the process, so a client that
// reconnects with the same secret keeps its address.
type serverAuth struct {
	mu         sync.Mutex
	allowed    map[string]struct{}
	secretToIP map[string][4]byte
	ipToSecret map[[4]byte]string
	// secretToAddr records which public UDP address currently holds each
	// secret. A secret identifies one device, so a new address for an
	// existing secret means the device moved; the previous session is
	// evicted so a single address is never held by two sessions at once.
	secretToAddr map[string]netip.AddrPort
	network      netip.Prefix
	serverIP     [4]byte
	first        [4]byte
	last         [4]byte
}

func newServerAuth(allowed []string, network netip.Prefix, serverIP [4]byte) (*serverAuth, error) {
	if !network.IsValid() || !network.Addr().Is4() {
		return nil, fmt.Errorf("a valid IPv4 tunnel network is required")
	}
	network = network.Masked()
	if !network.Contains(netip.AddrFrom4(serverIP)) {
		return nil, fmt.Errorf("server address %s is outside the tunnel network %s", netip.AddrFrom4(serverIP), network)
	}
	a := &serverAuth{
		allowed:      make(map[string]struct{}, len(allowed)),
		secretToIP:   make(map[string][4]byte),
		ipToSecret:   make(map[[4]byte]string),
		secretToAddr: make(map[string]netip.AddrPort),
		network:      network,
		serverIP:     serverIP,
	}
	for _, secret := range allowed {
		if secret == "" {
			return nil, fmt.Errorf("allowed client secret must not be empty")
		}
		if strings.ContainsRune(secret, '|') {
			return nil, fmt.Errorf("allowed client secret %q must not contain %q", secret, '|')
		}
		if _, dup := a.allowed[secret]; dup {
			return nil, fmt.Errorf("allowed client secret %q is listed more than once", secret)
		}
		a.allowed[secret] = struct{}{}
	}
	if len(a.allowed) == 0 {
		return nil, fmt.Errorf("at least one allowed client secret is required")
	}
	a.first, a.last = subnetBounds(network)
	return a, nil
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

// parseAuthMessage extracts the secret from "auth|<secret>".
func parseAuthMessage(payload []byte) (secret string, ok bool) {
	if !hasPrefix(payload, authPrefix) {
		return "", false
	}
	secret = string(payload[len(authPrefix):])
	return secret, secret != ""
}

// parseAssignMessage extracts the address prefix from "assign|<address>/<prefix>".
func parseAssignMessage(payload []byte) (netip.Prefix, bool) {
	if !hasPrefix(payload, assignPrefix) {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(string(payload[len(assignPrefix):]))
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, false
	}
	return p, true
}

// parseDenyMessage extracts the reason from "deny|<reason>".
func parseDenyMessage(payload []byte) string {
	return string(payload[len(denyPrefix):])
}
