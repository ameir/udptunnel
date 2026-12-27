// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

// Package tun owns a Linux TUN device that speaks the virtio-net header
// directly, so a GSO super-packet crosses the kernel boundary in a single read
// or write instead of being split into per-packet buffers and merged again.
//
// A device created with IFF_VNET_HDR prefixes every packet with a 10-byte
// virtio_net_hdr (Header). On a read, a super-packet arrives as one IP header
// followed by the concatenated payloads of every segment; on a write the same
// layout goes back to the kernel, which segments it. Builder converts such a
// super-packet to the plain "one complete IP packet per segment" layout used on
// the wire, CompactSuperPacket converts a coalesced datagram of that layout
// back into a super-packet, and GRO merges runs of single packets so a peer
// that does not segment still reaches the device once per run.
//
// The package depends only on golang.org/x/sys/unix, and only on Linux.
package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"os"
)

// ipv4HeaderLen is the minimum length of an IPv4 header, and the offset at
// which the source address can be read.
const ipv4HeaderLen = 20

// Transport protocol numbers this package rewrites headers for.
const (
	tcp = 6
	udp = 17
)

// PacketReader is what a forwarding loop reads packets and super-packets from.
type PacketReader interface {
	// ReadPacket returns the next packet or GSO super-packet. data aliases the
	// device's read buffer and is valid only until the next ReadPacket.
	ReadPacket() (Header, []byte, error)
}

// PacketWriter is what it writes them to: a Device, or a stand-in in tests.
type PacketWriter interface {
	// WritePacket writes buf, whose first HeaderLen bytes are scratch space for
	// the header it encodes, as one packet or super-packet.
	WritePacket(Header, []byte) error
}

// This file owns the TUN device directly instead of going through a
// per-packet device API, because that API is where two full copies of every
// forwarded byte come from: a library that hands the daemon one packet per
// buffer has to split each GSO super-packet the kernel produced (a copy) and
// then merge received packets back together before writing them (another
// copy). With IFF_VNET_HDR the kernel lets us move whole super-packets in one
// read and one write, described by the 10-byte virtio_net_hdr that precedes
// the packet in the buffer.
//
// The tunnel's own packet layout is unchanged: a super-packet on the wire is
// still a run of complete IP packets of equal size (the last possibly
// shorter), so an older peer interoperates. Only the kernel boundary changes.

// HeaderLen is the size of struct virtio_net_hdr with no optional fields, which
// is what the device is configured for and what precedes every packet read from
// or written to it.
const HeaderLen = 10

// MaxPacket is the largest packet (or super-packet) the kernel hands us in one
// read: a 16-bit IP total length plus the virtio header.
const MaxPacket = 65535

// virtio_net_hdr flag and GSO type values from <linux/virtio_net.h>, defined
// locally so the header conversion code builds on any OS.
const (
	FlagNeedsCsum = 0x1
	GSONone       = 0x0
	GSOTCPv4      = 0x1
	GSOUDPv4      = 0x5
	// GSOECN is OR'd into GSOType by Linux when a TCP GSO super-packet carries
	// the CWR flag on its first segment.
	GSOECN = 0x80
)

// Header is struct virtio_net_hdr from <linux/virtio_net.h>: the 10 bytes the
// kernel puts in front of every packet on a device created with IFF_VNET_HDR.
type Header struct {
	Flags      uint8  // FlagNeedsCsum when the checksum is left to the kernel
	GSOType    uint8  // GSONone, GSOTCPv4 or GSOUDPv4, optionally |= GSOECN
	HdrLen     uint16 // header bytes in front of each segment's payload
	GSOSize    uint16 // payload bytes per segment
	CsumStart  uint16 // offset of the transport header
	CsumOffset uint16 // offset of the checksum field inside the transport header
}

// encode writes h into the first HeaderLen bytes of b.
func (h Header) encode(b []byte) {
	// flags and gsoType are single bytes of the struct, so they are stored
	// directly rather than packed into a 16-bit word, which would swap them on
	// a big-endian host.
	b[0] = h.Flags
	b[1] = h.GSOType
	binary.NativeEndian.PutUint16(b[2:], h.HdrLen)
	binary.NativeEndian.PutUint16(b[4:], h.GSOSize)
	binary.NativeEndian.PutUint16(b[6:], h.CsumStart)
	binary.NativeEndian.PutUint16(b[8:], h.CsumOffset)
}

// decode reads h from the first HeaderLen bytes of b.
func (h *Header) decode(b []byte) error {
	if len(b) < HeaderLen {
		return fmt.Errorf("virtio header is %d bytes, want %d", len(b), HeaderLen)
	}
	h.Flags = b[0]
	h.GSOType = b[1]
	h.HdrLen = binary.NativeEndian.Uint16(b[2:])
	h.GSOSize = binary.NativeEndian.Uint16(b[4:])
	h.CsumStart = binary.NativeEndian.Uint16(b[6:])
	h.CsumOffset = binary.NativeEndian.Uint16(b[8:])
	return nil
}

// Device is a handle to the TUN device. On Linux it wraps the open device file;
// on other platforms it is only a name holder returned by the failing Open.
type Device struct {
	// file, readBuf and uso are used by the Linux implementation only.
	file    *os.File
	name    string
	readBuf []byte
	// uso reports whether the kernel accepted the UDP segmentation offload.
	// Without it a UDP_L4 GSO super-packet cannot be written to the device.
	uso bool
	// plain is set for a TUN fd that Android's VpnService created without
	// IFF_VNET_HDR. Packets are raw IP with no virtio header and no GSO.
	plain bool
}

// ErrUnsupportedGSO reports that the device cannot take a super-packet of this
// GSO type, so the caller should write its packets one at a time instead.
var ErrUnsupportedGSO = errors.New("tun device does not support this GSO type")

// ReadPacket reads one packet or GSO super-packet: a virtio header followed by
// the IP data. For a super-packet the data is one IP header and the
// concatenated payloads of every segment.
func (d *Device) ReadPacket() (Header, []byte, error) {
	if d.file == nil {
		return Header{}, nil, errors.New("tun: no device; TUN devices are only supported on Linux")
	}
	if d.plain {
		n, err := d.file.Read(d.readBuf[HeaderLen:])
		if err != nil {
			return Header{}, nil, err
		}
		return Header{}, d.readBuf[HeaderLen : HeaderLen+n], nil
	}
	n, err := d.file.Read(d.readBuf)
	if err != nil {
		return Header{}, nil, err
	}
	if n < HeaderLen {
		return Header{}, nil, fmt.Errorf("tun read of %d bytes is shorter than the virtio header", n)
	}
	var hdr Header
	if err := hdr.decode(d.readBuf[:HeaderLen]); err != nil {
		return Header{}, nil, err
	}
	return hdr, d.readBuf[HeaderLen:n], nil
}

// WritePacket writes buf as one packet or super-packet, encoding hdr into its
// first HeaderLen bytes.
func (d *Device) WritePacket(hdr Header, buf []byte) error {
	if hdr.GSOType == GSOUDPv4 && !d.uso {
		return ErrUnsupportedGSO
	}
	if d.file == nil {
		return errors.New("tun: no device; TUN devices are only supported on Linux")
	}
	if len(buf) < HeaderLen {
		return fmt.Errorf("tun write buffer of %d bytes is shorter than the virtio header", len(buf))
	}
	if d.plain {
		if hdr.GSOType != GSONone {
			return ErrUnsupportedGSO
		}
		_, err := d.file.Write(buf[HeaderLen:])
		return err
	}
	hdr.encode(buf)
	_, err := d.file.Write(buf)
	return err
}

// isLittleEndian reports the host byte order once at startup so checksumSum
// can load native words without per-word byte swaps and swap only once when
// folding.
var isLittleEndian = func() bool {
	b := [2]byte{1, 0}
	return binary.NativeEndian.Uint16(b[:]) == 1
}()

// checksumSum adds b, as big-endian 16-bit words, to a one's-complement
// accumulator. One's-complement addition is byte-order independent (RFC 1071),
// so the inner loop sums 64-bit native-endian words along one carry chain
// (unrolled 128 bytes per iteration) and swaps the folded 16-bit result once
// on little-endian hosts.
func checksumSum(b []byte, sum uint64) uint64 {
	var s, c uint64
	for len(b) >= 128 {
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[8:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[16:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[24:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[32:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[40:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[48:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[56:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[64:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[72:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[80:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[88:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[96:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[104:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[112:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[120:]), c)
		b = b[128:]
	}
	for len(b) >= 32 {
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[8:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[16:]), c)
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b[24:]), c)
		b = b[32:]
	}
	for len(b) >= 8 {
		s, c = bits.Add64(s, binary.NativeEndian.Uint64(b), c)
		b = b[8:]
	}
	s, c = bits.Add64(s, c, 0)
	s += c
	// Fold once before the tail: s can be as large as 2^64-1, and the tail
	// additions below would wrap modulo 2^64 and lose a carry.
	if s > 0xffffffff {
		s = (s & 0xffffffff) + (s >> 32)
	}
	if len(b) >= 4 {
		s += uint64(binary.NativeEndian.Uint32(b))
		b = b[4:]
	}
	if len(b) >= 2 {
		s += uint64(binary.NativeEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		if isLittleEndian {
			s += uint64(b[0])
		} else {
			s += uint64(b[0]) << 8
		}
	}
	folded := checksumFold(s)
	if isLittleEndian {
		folded = bits.ReverseBytes16(folded)
	}
	return sum + uint64(folded)
}

// checksumFold folds a one's-complement accumulator into 16 bits.
func checksumFold(sum uint64) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// pseudoHeaderSum returns the accumulator for the transport pseudo header of
// an IPv4 packet: source and destination addresses, protocol, and transport
// length.
func pseudoHeaderSum(protocol uint8, src, dst []byte, length int) uint64 {
	sum := checksumSum(src, 0)
	sum = checksumSum(dst, sum)
	sum += uint64(protocol)
	sum += uint64(uint16(length))
	return sum
}

// CompleteChecksum fills in the transport checksum of a single packet that the
// kernel handed over with VIRTIO_NET_HDR_F_NEEDS_CSUM set, i.e. with the
// checksum field holding only the pseudo-header contribution. It reports
// whether the packet was well formed enough to fix up.
func CompleteChecksum(pkt []byte, hdr Header) bool {
	iphLen := int(hdr.CsumStart)
	at := iphLen + int(hdr.CsumOffset)
	if iphLen < ipv4HeaderLen || at+2 > len(pkt) || len(pkt) > MaxPacket {
		return false
	}
	if pkt[0]>>4 != 4 || ipv4Fragment(pkt) {
		return false
	}
	if iphLen != int(pkt[0]&0x0f)*4 {
		return false
	}
	if int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
		return false
	}
	protocol := pkt[9]
	transLen := len(pkt) - iphLen
	switch protocol {
	case tcp:
		if hdr.CsumOffset != 16 || transLen < 20 {
			return false
		}
	case udp:
		if hdr.CsumOffset != 6 || transLen < 8 {
			return false
		}
	default:
		return false
	}
	pkt[at], pkt[at+1] = 0, 0
	sum := pseudoHeaderSum(protocol, pkt[12:16], pkt[16:20], transLen)
	csum := ^checksumFold(checksumSum(pkt[iphLen:], sum))
	if csum == 0 && protocol == udp {
		// A zero UDP checksum means "no checksum", so the all-ones form is used.
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[at:], csum)
	return true
}
