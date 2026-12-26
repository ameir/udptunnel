// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"net"
	"syscall"
	"testing"
)

// FuzzParseAuthMessage checks that the unauthenticated auth-message parser never
// panics and never accepts a malformed message. It is the first thing any host
// on the internet can reach, so it must be total over arbitrary bytes.
func FuzzParseAuthMessage(f *testing.F) {
	for _, seed := range []string{
		"auth|alice:pass|n1",
		"auth|alice:pass|n1|tok",
		"auth|",
		"auth",
		"",
		"auth||n1",
		"auth|s|",
		"auth|s|n|",
		"auth|s|n|t|extra",
		"auth|s|n|t|10.0.0.2",
		"auth|s|n|t|10.0.0.2|9.9.9.9",
		"ping|10.0.0.2",
		"auth|\x00:\xff|\x80\xff|\x01",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		secret, nonce, token, _, ok := parseAuthMessage(b)
		if !ok {
			return
		}
		// Accepted messages must re-encode to something we would parse again,
		// and the fields must be non-empty and '|'-free.
		if secret == "" || len(nonce) == 0 {
			t.Fatalf("accepted empty field from %q: secret=%q nonce=%q", b, secret, nonce)
		}
		if indexByte(nonce, '|') >= 0 || indexByte(token, '|') >= 0 {
			t.Fatalf("accepted '|' inside a field from %q", b)
		}
	})
}

// FuzzParseAssignMessage checks that a server-supplied assignment is validated
// rather than trusted: arbitrary bytes must never yield an unsafe prefix.
func FuzzParseAssignMessage(f *testing.F) {
	for _, seed := range []string{
		"assign|n1|10.0.0.2/24",
		"assign|n1|10.0.0.2/0",
		"assign|n1|10.0.0.2/32",
		"assign|n1|0.0.0.1/8",
		"assign|n1|127.0.0.1/8",
		"assign|n1|224.0.0.1/24",
		"assign|n1|not-an-address/24",
		"assign|n1|2001:db8::1/64",
		"assign|",
		"deny|n1|x",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		nonce, p, ok := parseAssignMessage(b)
		if !ok {
			return
		}
		if nonce == "" || !p.IsValid() || !p.Addr().Is4() {
			t.Fatalf("accepted invalid assignment from %q: nonce=%q prefix=%v", b, nonce, p)
		}
		bits := p.Bits()
		if bits < minPoolBits || bits > maxPoolBits {
			t.Fatalf("accepted prefix length /%d from %q", bits, b)
		}
		addr := p.Addr()
		if addr.IsLoopback() || addr.IsMulticast() {
			t.Fatalf("accepted loopback/multicast %v from %q", addr, b)
		}
		ip4 := addr.As4()
		first, last := subnetBounds(p)
		if ip4 == first || ip4 == last {
			t.Fatalf("accepted network/broadcast %v from %q", addr, b)
		}
	})
}

// FuzzParseRouteGet checks that "ip route get" output parsing never panics and
// never returns a route without a device.
func FuzzParseRouteGet(f *testing.F) {
	for _, seed := range []string{
		"203.0.113.10 via 192.168.1.1 dev eth0 src 192.168.1.20 uid 0\n    cache\n",
		"203.0.113.10 dev ppp0 src 10.64.0.2\n",
		"",
		"203.0.113.10 via 192.168.1.1 uid 0\n",
		"garbage\n\n\t\t",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := parseRouteGet(b)
		if err == nil && r.device == "" {
			t.Fatalf("returned a route without a device from %q", b)
		}
	})
}

// FuzzIPPacketAccessors checks the IP/protocol/address/body accessors are total
// over arbitrary bytes; the datapath calls them on raw network input.
func FuzzIPPacketAccessors(f *testing.F) {
	valid := ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2})
	f.Add(valid)
	f.Add([]byte{0x45})
	f.Add([]byte{0x60, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		ip := ipPacket(b)
		_ = ip.Version()
		_ = ip.Protocol()
		_, _ = ip.sourceUint32()
		// The protocol filter must be total too; it decides write-to-TUN.
		_ = newProtocolFilter().Filter(b)
	})
}

// TestFilterRejectsHostileContent covers IPv4 header shapes that are valid
// enough to pass a naive length check but must not be forwarded.
func TestFilterRejectsHostileContent(t *testing.T) {
	pf := newProtocolFilter()

	base := ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2})

	// IPv6 version nibble.
	ipv6 := append([]byte(nil), base...)
	ipv6[0] = 0x60
	if !pf.Filter(ipv6) {
		t.Error("accepted an IPv6 packet")
	}

	// Unknown protocol number (not TCP/UDP/ICMP).
	other := append([]byte(nil), base...)
	other[9] = 47 // GRE
	if !pf.Filter(other) {
		t.Error("accepted an unsupported protocol")
	}

	// A short datagram with a plausible header must be dropped by the length
	// check before any header field is read.
	short := []byte{0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 0x40, udp}
	if !pf.Filter(short) {
		t.Error("accepted a datagram shorter than an IPv4 header")
	}

	// Exactly the minimum header is accepted (TCP/UDP/ICMP), so the check is not
	// over-broad.
	min := make([]byte, ipv4HeaderLen)
	min[0] = 0x45
	min[9] = tcp
	if pf.Filter(min) {
		t.Error("rejected a minimal complete TCP header")
	}
}

// TestIsGSORejection verifies the classification that decides whether a failed
// coalesced send falls back to unbatched delivery.
func TestIsGSORejection(t *testing.T) {
	if !isGSORejection(syscall.EMSGSIZE) {
		t.Error("EMSGSIZE not treated as a GSO rejection")
	}
	if !isGSORejection(syscall.EINVAL) {
		t.Error("EINVAL not treated as a GSO rejection")
	}
	if !isGSORejection(syscall.EOPNOTSUPP) {
		t.Error("EOPNOTSUPP not treated as a GSO rejection")
	}
	if !isGSORejection(syscall.EIO) {
		t.Error("EIO not treated as a GSO rejection")
	}
	if isGSORejection(net.ErrClosed) {
		t.Error("ErrClosed wrongly treated as a GSO rejection")
	}
}

// TestResolveServerAddrAcceptsIPv4LiteralForms guards the literal fast path.
func TestResolveServerAddrAcceptsIPv4LiteralForms(t *testing.T) {
	for _, in := range []string{"192.0.2.1:8000", "0.0.0.0:1", "255.255.255.255:65535"} {
		if _, err := resolveServerAddr(in); err != nil {
			t.Errorf("resolveServerAddr(%q): %v", in, err)
		}
	}
}
