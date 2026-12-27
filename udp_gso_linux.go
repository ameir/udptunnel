//go:build linux

// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"encoding/binary"
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

// This file implements the outer-socket GSO/GRO path: UDP_SEGMENT on send and
// UDP_GRO on receive. Together they collapse a batch of equally sized datagrams
// into a single syscall in each direction, which is the difference between a
// per-packet forwarding cost and a batched one.
//
// The wire format is unchanged. A UDP_SEGMENT super-packet is the plain
// concatenation of the datagrams it replaces; the kernel splits it back into
// MTU-sized datagrams before they hit the network, so peers, routers, and
// firewalls see exactly what they would have seen unbatched.

// gsoControlSize is the control-message space for one 16-bit segment size. It is
// a variable because CmsgSpace is a function of the platform's ABI alignment.
var gsoControlSize = unix.CmsgSpace(2)

// enableUDPGRO asks the kernel to coalesce consecutive equal-size datagrams
// sharing the outer 5-tuple on receive (regardless of whether the peer used
// UDP_SEGMENT). Receivers must validate each inner segment before merging.
func enableUDPGRO(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1)
	}); err != nil {
		return err
	}
	return serr
}

// gsoSizeFromOOB returns the segment size reported by a UDP_GRO control message,
// or 0 when the datagram was not coalesced and is therefore exactly one IP
// packet.
func gsoSizeFromOOB(oob []byte) int {
	return udpControlSize(oob, unix.UDP_GRO)
}

// udpSegmentSize returns the segment size in a UDP_SEGMENT control message, i.e.
// what a coalesced send is composed of. It exists for tests.
func udpSegmentSize(oob []byte) int {
	return udpControlSize(oob, unix.UDP_SEGMENT)
}

// udpControlSize scans oob for a SOL_UDP control message of the given type
// carrying a 16-bit size.
func udpControlSize(oob []byte, typ int32) int {
	for len(oob) >= unix.SizeofCmsghdr {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == typ && len(data) >= 2 {
			return int(binary.NativeEndian.Uint16(data[:2]))
		}
		oob = rest
	}
	return 0
}

// appendGSOSize appends a UDP_SEGMENT control message describing segments of
// gsoSize bytes to dst.
func appendGSOSize(dst []byte, gsoSize int) []byte {
	return appendUDPControl(dst, unix.UDP_SEGMENT, gsoSize)
}

// appendGROSize appends a UDP_GRO control message. Only the kernel produces
// these, on receive; it exists so tests can exercise gsoSizeFromOOB.
func appendGROSize(dst []byte, gsoSize int) []byte {
	return appendUDPControl(dst, unix.UDP_GRO, gsoSize)
}

// appendUDPControl appends one SOL_UDP control message carrying a 16-bit size.
func appendUDPControl(dst []byte, typ int32, size int) []byte {
	start := len(dst)
	need := start + gsoControlSize
	if cap(dst) >= need {
		dst = dst[:need]
	} else {
		grown := make([]byte, need, max(need, cap(dst)*2))
		copy(grown, dst)
		dst = grown
	}
	clear(dst[start:need])
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&dst[start]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = typ
	hdr.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(dst[start+unix.CmsgLen(0):], uint16(size))
	return dst
}

// gsoUnsupportedErr reports whether err means the kernel does not implement
// UDP segmentation at all (as opposed to rejecting one particular datagram).
func gsoUnsupportedErr(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOPROTOOPT)
}

// isGSORejection reports whether err means the kernel refused the coalesced
// datagram rather than that the connection itself failed. Such errors are
// recoverable: fall back to one datagram per message.
//
// EIO is Linux's answer from udp_send_skb when a UDP_SEGMENT send can't be
// built as a checksum-partial skb: __ip_append_data only sets CHECKSUM_PARTIAL
// when the route's egress device advertises NETIF_F_HW_CSUM or NETIF_F_IP_CSUM
// (ip_output.c), and udp_send_skb rejects a GSO skb whose ip_summed is not
// CHECKSUM_PARTIAL with -EIO. Note it is the *checksum* feature, not
// NETIF_F_GSO_UDP_L4, that gates this: a TUN with IFF_VNET_HDR and
// TUN_F_CSUM accepts UDP_SEGMENT without advertising any GSO feature, because
// the kernel software-segments an unsupported GSO skb in validate_xmit_skb.
// A plain TUN (no IFF_VNET_HDR / no TUN_F_CSUM) cannot provide
// CHECKSUM_PARTIAL, so a UDP_SEGMENT send routed out that device fails with
// EIO. It is reported per route, so it must fall back like the global
// "unsupported" errors; callers only treat it as a rejection when the failing
// message actually carried a UDP_SEGMENT control message.
func isGSORejection(err error) bool {
	return errors.Is(err, unix.EMSGSIZE) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EIO) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOPROTOOPT)
}

// gsoCoalescer owns the arena used to build super-packets, so a steady stream of
// traffic does not allocate. Payloads and control messages for one WriteBatch
// are appended into two flat buffers; each message gets a sub-slice.
//
// Returned slices stay valid until the next reset: if an append outgrows the
// arena, the slice handed out earlier keeps pointing at the old (still live)
// backing array.
type gsoCoalescer struct {
	data    []byte
	control []byte
}

func newGSOCoalescer() *gsoCoalescer {
	return &gsoCoalescer{
		data:    make([]byte, 0, maxGSOBatchBytes),
		control: make([]byte, 0, maxGSOSegments*gsoControlSize),
	}
}

func (g *gsoCoalescer) reset() {
	g.data = g.data[:0]
	g.control = g.control[:0]
}

// appendControl appends a UDP_SEGMENT control message for seg-byte segments to
// the control arena and returns it, for a super-packet that was built
// elsewhere and needs no data copy.
func (g *gsoCoalescer) appendControl(seg int) []byte {
	start := len(g.control)
	g.control = appendGSOSize(g.control, seg)
	return g.control[start:]
}

// pack concatenates packets into one super-packet and attaches a UDP_SEGMENT
// control message describing seg-byte segments.
func (g *gsoCoalescer) pack(packets []udpPacket, seg int) (data, control []byte) {
	dataStart := len(g.data)
	for _, p := range packets {
		g.data = append(g.data, p.data...)
	}
	controlStart := len(g.control)
	g.control = appendGSOSize(g.control, seg)
	return g.data[dataStart:], g.control[controlStart:]
}
