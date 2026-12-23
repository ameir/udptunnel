//go:build !linux

// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import "net"

// The outer-socket GSO/GRO helpers only exist on Linux; on other platforms the
// tunnel compiles but segmentation is unavailable, so callers take the
// one-datagram-per-packet paths and never see a GSO control message.
//
// The wire format is unchanged. A UDP_SEGMENT super-packet is the plain
// concatenation of the datagrams it replaces; the kernel splits it back into
// MTU-sized datagrams before they hit the network, so peers, routers, and
// firewalls see exactly what they would have seen unbatched.

const gsoControlSize = 0

// enableUDPGRO is a no-op off Linux: UDP_GRO does not exist there, so there is
// nothing to enable and nothing to report as unavailable (the receive path
// simply sees uncoalesced datagrams).
func enableUDPGRO(conn *net.UDPConn) error { return nil }

// gsoSizeFromOOB always reports an uncoalesced datagram off Linux.
func gsoSizeFromOOB(oob []byte) int { return 0 }

// udpSegmentSize always reports an uncoalesced datagram off Linux.
func udpSegmentSize(oob []byte) int { return 0 }

// gsoUnsupportedErr is always false off Linux: segmentation is never attempted.
func gsoUnsupportedErr(err error) bool { return false }

// isGSORejection is always false off Linux: segmentation is never attempted.
func isGSORejection(err error) bool { return false }

// gsoCoalescer is a placeholder off Linux: the sender never coalesces, so the
// arena is unused.
type gsoCoalescer struct{}

func newGSOCoalescer() *gsoCoalescer                           { return &gsoCoalescer{} }
func (g *gsoCoalescer) reset()                                 {}
func (g *gsoCoalescer) appendControl(seg int) []byte           { return nil }
func (g *gsoCoalescer) pack([]udpPacket, int) ([]byte, []byte) { return nil, nil }
