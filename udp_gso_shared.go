// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"net"
)

const (
	// maxGSOSegments caps how many datagrams one super-packet may contain. The
	// kernel also enforces the 64 KiB UDP payload ceiling, which maxGSOBatchBytes
	// tracks for ordinary MTUs.
	maxGSOSegments = 64

	// maxGSOBatchBytes bounds one super-packet: the IPv4 payload ceiling
	// (65535 - 20 IP - 8 UDP). Staying below it means the kernel never has to
	// reject a coalesced send for size.
	maxGSOBatchBytes = 1<<16 - 1 - 20 - 8

	// maxUDPGSOSegments is the kernel's own limit on segments per UDP_SEGMENT
	// message (UDP_MAX_SEGMENTS): sendmmsg rejects more with EINVAL. A
	// super-packet built from a TUN read can exceed it at small MTUs, so the
	// send path chunks by this as well as by maxGSOBatchBytes.
	maxUDPGSOSegments = 128
)

// udpAddrEqual compares two UDP addresses without allocating. net.IP.Equal
// allocates for a 16-byte form; the common case here is a 4-byte IPv4 address.
func udpAddrEqual(a, b *net.UDPAddr) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil || a.Port != b.Port || a.Zone != b.Zone {
		return false
	}
	ai, bi := a.IP.To4(), b.IP.To4()
	if ai == nil || bi == nil {
		return a.IP.Equal(b.IP)
	}
	return ai[0] == bi[0] && ai[1] == bi[1] && ai[2] == bi[2] && ai[3] == bi[3]
}

// gsoCoalescer owns the arena used to build super-packets, so a steady stream of
