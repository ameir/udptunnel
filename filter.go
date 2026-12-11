// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import "encoding/binary"

const (
	icmp = 1
	tcp  = 6
	udp  = 17

	// ipv4HeaderLen is the minimum length of an IPv4 header, and the offset at
	// which the source address can be read.
	ipv4HeaderLen = 20
)

type ipPacket []byte

func (ip ipPacket) Version() int {
	if len(ip) > 0 {
		return int(ip[0] >> 4)
	}
	return 0
}

func (ip ipPacket) Protocol() int {
	if len(ip) < 10 {
		return 0
	}
	return int(ip[9])
}

// sourceUint32 returns the IPv4 source address as a network-order uint32, which
// is the form per-session addresses are stored in for comparison. It reports
// false for a packet too short to contain one, which callers treat as a packet
// they cannot attribute and must therefore drop.
func (ip ipPacket) sourceUint32() (uint32, bool) {
	if len(ip) < ipv4HeaderLen {
		return 0, false
	}
	return binary.BigEndian.Uint32(ip[12:16]), true
}

type protocolFilter struct{}

func newProtocolFilter() *protocolFilter {
	return &protocolFilter{}
}

func (pf *protocolFilter) Filter(b []byte) (drop bool) {
	// A datagram shorter than an IPv4 header cannot be attributed to a source
	// address or forwarded, so it is dropped here rather than written to the
	// device. The kernel would reject it too, but the length is already known and
	// the check must not depend on which side of the tunnel the packet arrived.
	// Written as one combined test (short or non-IPv4 also drop) so the
	// function stays small enough for the compiler to inline at the hot
	// call site; the truth table is unchanged.
	if len(b) < ipv4HeaderLen || b[0]>>4 != 4 { // No support for tunneling IPv6
		return true
	}
	p := b[9]
	return p != tcp && p != udp && p != icmp // Always allow ping
}
