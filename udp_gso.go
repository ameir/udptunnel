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

const (
	// maxGSOSegments caps how many datagrams one super-packet may contain. The
	// kernel also enforces the 64 KiB UDP payload ceiling, which maxGSOBatchBytes
	// tracks for ordinary MTUs.
	maxGSOSegments = 64

	// maxGSOBatchBytes bounds one super-packet: the IPv4 payload ceiling
	// (65535 - 20 IP - 8 UDP). Staying below it means the kernel never has to
	// reject a coalesced send for size.
	maxGSOBatchBytes = 1<<16 - 1 - 20 - 8
)

// gsoControlSize is the control-message space for one 16-bit segment size. It is
// a variable because CmsgSpace is a function of the platform's ABI alignment.
var gsoControlSize = unix.CmsgSpace(2)

// enableUDPGRO asks the kernel to coalesce same-flow datagrams on receive. Only
// datagrams that the peer sent with UDP_SEGMENT are eligible, so this is a no-op
// in practice until the other endpoint also uses GSO.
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

// isGSORejection reports whether err means the kernel refused the coalesced
// datagram rather than that the connection itself failed. Such errors are
// recoverable: fall back to one datagram per message.
func isGSORejection(err error) bool {
	return errors.Is(err, unix.EMSGSIZE) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOPROTOOPT)
}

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
