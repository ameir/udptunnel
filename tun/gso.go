// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package tun

import (
	"encoding/binary"
)

// Builder assembles the wire form of GSO super-packets read from the TUN
// device. The kernel hands a super-packet over as one IP header followed by
// the concatenated payloads of every segment; the tunnel's wire format is a
// run of complete IP packets, so each segment gets its own header copy, an
// advanced TCP sequence number, and its own transport checksum. The buffer
// is reused, so a steady stream of super-packets allocates nothing.
type Builder struct {
	buf []byte
}

// Wire appends the complete IP packets for one GSO super-packet to the
// builder's buffer and returns them with the segment size to send them with
// (for a UDP_SEGMENT control message). The returned slice is valid until the
// next call. It reports false for a super-packet it cannot represent (not IPv4
// TCP or UDP, a fragment, or a malformed header), which the caller drops.
func (g *Builder) Wire(data []byte, hdr Header) ([]byte, int, bool) {
	iphLen := int(hdr.CsumStart)
	hdrLen := int(hdr.HdrLen)
	gsoSize := int(hdr.GSOSize)
	csumOffset := int(hdr.CsumOffset)
	if gsoSize <= 0 || iphLen < ipv4HeaderLen || hdrLen <= iphLen || hdrLen > len(data) || gsoSize > MaxPacket {
		return nil, 0, false
	}
	if hdrLen+gsoSize > MaxPacket {
		return nil, 0, false
	}
	protocol := data[9]
	if data[0]>>4 != 4 || ipv4Fragment(data) {
		return nil, 0, false
	}
	if iphLen != int(data[0]&0x0f)*4 {
		return nil, 0, false
	}
	if protocol != tcp && protocol != udp {
		return nil, 0, false
	}
	if protocol == tcp {
		if hdr.GSOType&^GSOECN != GSOTCPv4 || csumOffset != 16 {
			return nil, 0, false
		}
	} else {
		if hdr.GSOType != GSOUDPv4 || csumOffset != 6 {
			return nil, 0, false
		}
	}
	// The transport header length must match the protocol header (8 bytes for
	// UDP; data offset * 4 >= 20 for TCP), which also guarantees iphLen and
	// thLen are multiples of 4 (even) and inside data for the precomputed
	// header sums and even-aligned payload checksum below.
	thLen := hdrLen - iphLen
	if protocol == tcp {
		if thLen < 20 || thLen != int(data[iphLen+12]>>4)*4 || iphLen+csumOffset+2 > hdrLen {
			return nil, 0, false
		}
	} else {
		if thLen != 8 || iphLen+csumOffset+2 > hdrLen {
			return nil, 0, false
		}
	}
	segSize := hdrLen + gsoSize

	// Total payload decides how many segments there are; the last one may be
	// shorter than the others.
	payloadLen := len(data) - hdrLen
	if payloadLen <= 0 {
		return nil, 0, false
	}
	segments := (payloadLen + gsoSize - 1) / gsoSize
	// The built wire form is a run of separate IP packets, so its total may
	// exceed one packet's 16-bit length: the send path splits it into
	// datagrams of at most maxGSOBatchBytes bytes each.
	total := (segments-1)*segSize + hdrLen + (payloadLen - (segments-1)*gsoSize)

	g.buf = growSlice(g.buf[:0], total)
	base := data[:hdrLen]
	id0 := binary.BigEndian.Uint16(base[4:])
	var seq0 uint32
	if protocol == tcp {
		seq0 = binary.BigEndian.Uint32(base[iphLen+4:])
	}

	// Precompute segment-invariant checksum parts once outside the loop:
	// - IPv4 header sum excluding tot_len (2..4), id (4..6), and checksum (10..12).
	var ipBaseSum uint64
	for j := 0; j < iphLen; j += 2 {
		if j == 2 || j == 4 || j == 10 {
			continue
		}
		ipBaseSum += uint64(binary.BigEndian.Uint16(base[j:]))
	}
	// - Transport pseudo-header sum (full segment length reused for segments 0..segments-2).
	pseudoBase := checksumSum(base[12:16], 0)
	pseudoBase = checksumSum(base[16:20], pseudoBase)
	pseudoBase += uint64(protocol)
	fullPseudo := pseudoBase + uint64(uint16(segSize-iphLen))
	// - Transport header sum excluding the fields that vary per segment
	//   (TCP: seq at +4..+8, dataOff/flags at +12..+14, csum at +16..+18;
	//    UDP: len at +4..+6, csum at +6..+8).
	//   Because iphLen and hdrLen are always even, checksumming the source
	//   payload directly avoids both re-reading the destination buffer after
	//   copy() and re-checksumming the transport header on every segment.
	var thBaseSum uint64
	if protocol == tcp {
		for j := 0; j < thLen; j += 2 {
			if j == 4 || j == 6 || j == 12 || j == csumOffset {
				continue
			}
			thBaseSum += uint64(binary.BigEndian.Uint16(base[iphLen+j:]))
		}
	} else {
		for j := 0; j < thLen; j += 2 {
			if j == 4 || j == csumOffset {
				continue
			}
			thBaseSum += uint64(binary.BigEndian.Uint16(base[iphLen+j:]))
		}
	}

	for i := 0; i < segments; i++ {
		off := i * gsoSize
		payEnd := off + gsoSize
		if payEnd > payloadLen {
			payEnd = payloadLen
		}
		segPayLen := payEnd - off
		segLen := hdrLen + segPayLen
		seg := g.buf[i*segSize:]
		if hdrLen == 40 {
			copy(seg[:40], base[:40])
		} else {
			copy(seg[:hdrLen], base)
		}

		// Per-segment IPv4 header: id, total length, incremental header checksum.
		ipID := id0 + uint16(i)
		ipTot := uint16(segLen)
		binary.BigEndian.PutUint16(seg[4:], ipID)
		binary.BigEndian.PutUint16(seg[2:], ipTot)
		binary.BigEndian.PutUint16(seg[10:], ^checksumFold(ipBaseSum+uint64(ipID)+uint64(ipTot)))

		pay := data[hdrLen+off : hdrLen+payEnd]
		copy(seg[hdrLen:segLen], pay)

		pSum := fullPseudo
		if segLen != segSize {
			pSum = pseudoBase + uint64(uint16(segLen-iphLen))
		}
		var thSum uint64
		switch protocol {
		case tcp:
			segSeq := seq0 + uint32(off)
			binary.BigEndian.PutUint32(seg[iphLen+4:], segSeq)
			if i > 0 {
				// CWR belongs on the first segment only (RFC 3168 / Linux tcp_gso_segment).
				seg[iphLen+13] &^= tcpFlagCWR
			}
			if i != segments-1 {
				// FIN and PSH belong on the last segment only.
				seg[iphLen+13] &^= tcpFlagFIN | tcpFlagPSH
			}
			thSum = thBaseSum + uint64(segSeq>>16) + uint64(segSeq&0xffff) + uint64(binary.BigEndian.Uint16(seg[iphLen+12:]))
		case udp:
			uLen := uint16(segLen - iphLen)
			binary.BigEndian.PutUint16(seg[iphLen+4:], uLen)
			thSum = thBaseSum + uint64(uLen)
		}

		// Complete transport checksum over pseudo header, transport header, and
		// source payload (never re-reading seg right after writing it).
		csum := ^checksumFold(checksumSum(pay, pSum+thSum))
		if csum == 0 && protocol == udp {
			csum = 0xffff
		}
		binary.BigEndian.PutUint16(seg[iphLen+csumOffset:], csum)
	}
	return g.buf[:total], segSize, true
}

// TCP flags a run merger cares about.
const (
	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagPSH = 0x08
	tcpFlagACK = 0x10
	tcpFlagCWR = 0x80
)

// ipv4Fragment reports whether pkt is an IPv4 fragment (MF set or a non-zero
// fragment offset). A fragment carries at most the transport header of the
// datagram it belongs to, so it must never be merged into a run or turned into
// a GSO super-packet.
func ipv4Fragment(pkt []byte) bool {
	return len(pkt) >= 8 && binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0
}

// groFlow identifies the packets an inbound run may merge: one TCP flow.
type groFlow struct {
	src, dst     [4]byte
	sport, dport uint16
}

// groCandidate reports whether pkt is an IPv4 TCP packet simple enough to merge
// into a super-packet, returning its flow, TCP sequence number, flags and
// header length.
func groCandidate(pkt []byte) (flow groFlow, seq uint32, flags uint8, hdrLen, flagsAt int, ok bool) {
	if len(pkt) < ipv4HeaderLen || pkt[0]>>4 != 4 || pkt[9] != tcp || ipv4Fragment(pkt) {
		return flow, 0, 0, 0, 0, false
	}
	if int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
		return flow, 0, 0, 0, 0, false
	}
	iphLen := int(pkt[0]&0x0f) * 4
	if iphLen < ipv4HeaderLen || len(pkt) < iphLen+20 {
		return flow, 0, 0, 0, 0, false
	}
	tcphLen := int(pkt[iphLen+12]>>4) * 4
	if tcphLen < 20 || len(pkt) < iphLen+tcphLen {
		return flow, 0, 0, 0, 0, false
	}
	copy(flow.src[:], pkt[12:16])
	copy(flow.dst[:], pkt[16:20])
	flow.sport = binary.BigEndian.Uint16(pkt[iphLen:])
	flow.dport = binary.BigEndian.Uint16(pkt[iphLen+2:])
	seq = binary.BigEndian.Uint32(pkt[iphLen+4:])
	flags = pkt[iphLen+13]
	return flow, seq, flags, iphLen + tcphLen, iphLen + 13, true
}

// GRO merges consecutive same-flow TCP packets that arrived as individual
// datagrams into one GSO super-packet, so a sender that does not segment still
// reaches the TUN device once per run of packets instead of once per packet. A
// run of a single packet is written straight from its receive buffer, with no
// copy. The zero value is ready to use; Add packets, then Flush before reusing
// the receive buffers they alias.
type GRO struct {
	scratch  []byte // headroom followed by the run's packets
	n        int    // bytes of packets accumulated in scratch
	seg      int    // size of every packet in the run
	headroom int    // bytes reserved in front of the packets for the virtio header
	flow     groFlow
	hdrLen   int // IPv4 header length + TCP header length
	flagsAt  int // offset of the TCP flags byte inside the header
	nextSeq  uint32
	closed   bool   // a PSH packet ended the run; nothing may join it
	fired    int    // packets in the run
	first    []byte // first packet's buffer (headroom included), used until a second joins
	firstN   int    // first packet's payload length
	// header is a copy of the first packet's IP and TCP headers, kept so a
	// joining packet can be checked for matching headers (options, ToS, TTL,
	// window) before it is merged.
	header []byte
}

// sameHeaders reports whether pkt's IPv4 and TCP headers match the run's, apart
// from the fields that legitimately differ between segments: the IPv4 id and
// header checksum, the IP total length, the TCP sequence number, the TCP
// checksum, and the PSH flag. The ACK number must match so a newer piggybacked
// ACK is never silently discarded (matching Linux tcp_gro_receive). Merging a
// packet with different TCP options or window would silently discard its
// header, and a differing option length would splice option bytes into the
// payload, so those must match.
func (g *GRO) sameHeaders(pkt []byte) bool {
	if len(g.header) != g.hdrLen {
		return false
	}
	iphLen := g.flagsAt - 13 // the flags byte sits 13 bytes into the TCP header
	for i := 0; i < g.hdrLen; i++ {
		switch {
		case i >= 4 && i < 6, i >= 10 && i < 12:
			continue // IPv4 id, IPv4 header checksum
		case i >= 2 && i < 4:
			continue // IPv4 total length (covered by the size comparison)
		case i >= iphLen+4 && i < iphLen+8, i >= iphLen+16 && i < iphLen+18:
			continue // TCP sequence number, TCP checksum
		case i == g.flagsAt:
			// PSH differs legitimately: it is set on the packet that ends the
			// run and cleared on the ones before it.
			if pkt[i]&^uint8(tcpFlagPSH) != g.header[i]&^uint8(tcpFlagPSH) {
				return false
			}
			continue
		}
		if pkt[i] != g.header[i] {
			return false
		}
	}
	return true
}

// Add offers a single received packet, buf[headroom:headroom+n], to the run. It
// reports whether the packet was taken, either starting a run or extending one;
// a packet it rejects must be written on its own after Flush. Only IPv4 TCP
// packets with the same flow, size, sequence continuity and headers as the run
// are merged.
func (g *GRO) Add(buf []byte, headroom, n int) bool {
	pkt := buf[headroom : headroom+n]
	flow, seq, flags, hdrLen, flagsAt, ok := groCandidate(pkt)
	if !ok || n <= hdrLen {
		// A packet with no payload cannot join a run: it has nothing to merge
		// and the super-packet form requires payload per segment.
		return false
	}
	// Only plain ACK packets belong in a run, plus PSH on the packet that ends
	// it: anything else carries connection state that must go out on its own.
	if flags&^uint8(tcpFlagPSH) != tcpFlagACK {
		return false
	}
	if g.fired == 0 {
		if flags&tcpFlagPSH != 0 {
			// A one-packet burst: write it directly, no run to start.
			return false
		}
		g.flow, g.hdrLen, g.flagsAt, g.seg, g.headroom = flow, hdrLen, flagsAt, n, headroom
		g.nextSeq = seq + uint32(n-hdrLen)
		g.first, g.firstN = buf, n
		g.header = append(g.header[:0], pkt[:hdrLen]...)
		g.fired = 1
		return true
	}
	// A shorter packet may only end the run, and only with PSH set: nothing can
	// follow a segment smaller than the run's segment size.
	final := n == g.seg
	if !final && (n > g.seg || n-hdrLen <= 0 || flags&tcpFlagPSH == 0) {
		return false
	}
	if g.closed || headroom != g.headroom || hdrLen != g.hdrLen || flow != g.flow || seq != g.nextSeq || !g.sameHeaders(pkt) {
		return false
	}
	cur := g.n
	if g.fired == 1 {
		cur = g.firstN
	}
	if cur+n > MaxPacket {
		return false
	}
	if g.fired == 1 {
		// The second packet proves this is a run: move the first one into the
		// scratch buffer so the run is laid out contiguously. The second packet
		// may be the shorter one that ends the run, so size for the actual
		// pair rather than assuming equal sizes.
		need := headroom + g.firstN + n
		if cap(g.scratch) < need {
			g.scratch = make([]byte, need)
		} else {
			g.scratch = g.scratch[:need]
		}
		copy(g.scratch[headroom:], g.first[headroom:headroom+g.firstN])
		g.n = g.firstN
	} else {
		g.scratch = growSlice(g.scratch, headroom+g.n+n)
	}
	g.fired++
	copy(g.scratch[headroom+g.n:], pkt)
	g.n += n
	g.nextSeq = seq + uint32(n-hdrLen)
	if flags&tcpFlagPSH != 0 {
		// CompactSuperPacket restores FIN/PSH from the final segment onto the
		// merged header, so do not pre-set PSH on segment 0 (which would fail
		// non-final segment flag validation and corrupt any split fallback).
		g.closed = true
	}
	return true
}

// Len reports the number of packets currently held in the run.
func (g *GRO) Len() int {
	return g.fired
}

// Flush writes the packets held in the run to the device and resets it: one
// packet is written straight from its receive buffer, a longer run as a single
// GSO super-packet in one call.
func (g *GRO) Flush(dev PacketWriter) error {
	fired := g.fired
	if fired == 0 {
		return nil
	}
	var err error
	if fired == 1 {
		err = dev.WritePacket(Header{}, g.first[:g.headroom+g.firstN])
	} else if hdr, total, ok := CompactSuperPacket(g.scratch, g.headroom, g.n, g.seg); ok {
		err = dev.WritePacket(hdr, g.scratch[:total])
	} else {
		// groCandidate accepted every packet of the run, so this cannot happen
		// for a well-formed run; write the packets out individually if it does.
		_, err = writeSplitDatagram(dev, g.scratch, g.headroom, g.n, g.seg, nil)
	}
	g.fired, g.n, g.closed = 0, 0, false
	g.first = nil
	return err
}

// growSlice returns b grown to at least n bytes without zeroing the bytes it
// adds: every caller overwrites what it uses.
func growSlice(b []byte, n int) []byte {
	if cap(b) >= n {
		return b[:n]
	}
	grown := make([]byte, n, max(n, cap(b)*2))
	copy(grown, b)
	return grown
}

// CompactSuperPacket rewrites a coalesced receive datagram, n bytes holding consecutive
// IP packets of segSize bytes each, into the GSO super-packet form the TUN
// device takes: one header followed by the concatenated payloads. It works in
// place, moving each payload down over the header bytes before it, and returns
// the virtio header to write the result with and its length. It validates every
// segment before mutating buf, and reports false (leaving buf unchanged) when
// the datagram is not a single-flow TCP or UDP over IPv4 super-packet, which
// the caller handles packet by packet.
//
// The payload starts at buf[headroom:]; the HeaderLen bytes before it
// are the header's place, so the returned length counts from buf[0].
func CompactSuperPacket(buf []byte, headroom, n, segSize int) (Header, int, bool) {
	if segSize <= 0 || n <= segSize || len(buf) < headroom+n {
		return Header{}, 0, false
	}
	if n < ipv4HeaderLen {
		return Header{}, 0, false
	}
	pkt := buf[headroom : headroom+n]
	if pkt[0]>>4 != 4 || ipv4Fragment(pkt) {
		return Header{}, 0, false
	}
	iphLen := int(pkt[0]&0x0f) * 4
	if iphLen < ipv4HeaderLen || iphLen >= segSize {
		return Header{}, 0, false
	}
	if int(binary.BigEndian.Uint16(pkt[2:4])) != segSize {
		return Header{}, 0, false
	}
	proto := pkt[9]
	var (
		thLen      int
		csumOffset int
		gsoType    uint8
		baseFlags  byte
		nextSeq    uint32
	)
	switch proto {
	case tcp:
		if segSize < iphLen+20 {
			return Header{}, 0, false
		}
		thLen = int(pkt[iphLen+12]>>4) * 4
		if thLen < 20 || iphLen+thLen >= segSize {
			return Header{}, 0, false
		}
		flags0 := pkt[iphLen+13]
		// A segmentation super-packet is bulk data: connection setup/teardown
		// segments must go through individually, and FIN/PSH belong only on the
		// final segment (n > segSize, so segment 0 is never the final segment).
		if flags0&(tcpFlagSYN|tcpFlagRST|tcpFlagFIN|tcpFlagPSH) != 0 {
			return Header{}, 0, false
		}
		baseFlags = flags0 &^ tcpFlagCWR
		gsoType = GSOTCPv4
		if flags0&tcpFlagCWR != 0 {
			gsoType |= GSOECN
		}
		csumOffset = 16
		nextSeq = binary.BigEndian.Uint32(pkt[iphLen+4:]) + uint32(segSize-(iphLen+thLen))
	case udp:
		thLen = 8
		if iphLen+thLen >= segSize {
			return Header{}, 0, false
		}
		if int(binary.BigEndian.Uint16(pkt[iphLen+4:iphLen+6])) != segSize-iphLen {
			return Header{}, 0, false
		}
		csumOffset = 6
		gsoType = GSOUDPv4
	default:
		return Header{}, 0, false
	}
	hdrLen := iphLen + thLen

	// Validate every subsequent segment BEFORE mutating buf in place.
	// Linux UDP_GRO coalesces by outer 5-tuple and length only, so unrelated
	// inner flows, protocols, fragments, options, retransmits, or forged
	// segments can land in the same datagram. If any check fails we return
	// false with buf untouched so the caller checks and writes each segment.
	//
	// Compute segment count, last segment length, and compacted total in O(1)
	// up front so out-of-range datagrams are rejected before the loop.
	segPay := segSize - hdrLen
	nSeg := (n + segSize - 1) / segSize
	lastOff := (nSeg - 1) * segSize
	lastLen := n - lastOff
	if lastLen <= hdrLen {
		return Header{}, 0, false
	}
	total := segSize + (nSeg-2)*segPay + (lastLen - hdrLen)
	if total > MaxPacket {
		return Header{}, 0, false
	}

	var lastFlags byte
	if proto == tcp && iphLen == ipv4HeaderLen && hdrLen == 40 {
		// Inlined fast path for plain 20-byte IPv4 + 20-byte TCP headers:
		// avoids per-segment helper calls and option loops.
		verToS := binary.NativeEndian.Uint16(pkt[0:2])
		segSizeNE := binary.NativeEndian.Uint16(pkt[2:4])
		fragTTLProto := binary.NativeEndian.Uint32(pkt[6:10])
		addrs := binary.NativeEndian.Uint64(pkt[12:20])
		ports := binary.NativeEndian.Uint32(pkt[20:24])
		ack := binary.NativeEndian.Uint32(pkt[28:32])
		doff := pkt[32]
		win := binary.NativeEndian.Uint16(pkt[34:36])
		urg := binary.NativeEndian.Uint16(pkt[38:40])
		for off := segSize; off < lastOff; off += segSize {
			seg := pkt[off : off+segSize]
			if binary.NativeEndian.Uint16(seg[2:4]) != segSizeNE ||
				binary.NativeEndian.Uint16(seg[0:2]) != verToS ||
				binary.NativeEndian.Uint32(seg[6:10]) != fragTTLProto ||
				binary.NativeEndian.Uint64(seg[12:20]) != addrs ||
				binary.NativeEndian.Uint32(seg[20:24]) != ports ||
				binary.BigEndian.Uint32(seg[24:28]) != nextSeq ||
				binary.NativeEndian.Uint32(seg[28:32]) != ack ||
				seg[32] != doff ||
				seg[33] != baseFlags ||
				binary.NativeEndian.Uint16(seg[34:36]) != win ||
				binary.NativeEndian.Uint16(seg[38:40]) != urg {
				return Header{}, 0, false
			}
			nextSeq += uint32(segPay)
		}
		seg := pkt[lastOff:n]
		flags := seg[33]
		if int(binary.BigEndian.Uint16(seg[2:4])) != lastLen ||
			binary.NativeEndian.Uint16(seg[0:2]) != verToS ||
			binary.NativeEndian.Uint32(seg[6:10]) != fragTTLProto ||
			binary.NativeEndian.Uint64(seg[12:20]) != addrs ||
			binary.NativeEndian.Uint32(seg[20:24]) != ports ||
			binary.BigEndian.Uint32(seg[24:28]) != nextSeq ||
			binary.NativeEndian.Uint32(seg[28:32]) != ack ||
			seg[32] != doff ||
			flags&(tcpFlagSYN|tcpFlagRST|tcpFlagCWR) != 0 ||
			flags&^uint8(tcpFlagFIN|tcpFlagPSH) != baseFlags ||
			binary.NativeEndian.Uint16(seg[34:36]) != win ||
			binary.NativeEndian.Uint16(seg[38:40]) != urg {
			return Header{}, 0, false
		}
		lastFlags = flags & (tcpFlagFIN | tcpFlagPSH)
	} else if proto == udp && iphLen == ipv4HeaderLen && hdrLen == 28 {
		verToS := binary.NativeEndian.Uint16(pkt[0:2])
		segSizeNE := binary.NativeEndian.Uint16(pkt[2:4])
		fragTTLProto := binary.NativeEndian.Uint32(pkt[6:10])
		addrs := binary.NativeEndian.Uint64(pkt[12:20])
		ports := binary.NativeEndian.Uint32(pkt[20:24])
		udpLenNE := binary.NativeEndian.Uint16(pkt[24:26])
		for off := segSize; off < lastOff; off += segSize {
			seg := pkt[off : off+segSize]
			if binary.NativeEndian.Uint16(seg[2:4]) != segSizeNE ||
				binary.NativeEndian.Uint16(seg[0:2]) != verToS ||
				binary.NativeEndian.Uint32(seg[6:10]) != fragTTLProto ||
				binary.NativeEndian.Uint64(seg[12:20]) != addrs ||
				binary.NativeEndian.Uint32(seg[20:24]) != ports ||
				binary.NativeEndian.Uint16(seg[24:26]) != udpLenNE {
				return Header{}, 0, false
			}
		}
		seg := pkt[lastOff:n]
		if int(binary.BigEndian.Uint16(seg[2:4])) != lastLen ||
			binary.NativeEndian.Uint16(seg[0:2]) != verToS ||
			binary.NativeEndian.Uint32(seg[6:10]) != fragTTLProto ||
			binary.NativeEndian.Uint64(seg[12:20]) != addrs ||
			binary.NativeEndian.Uint32(seg[20:24]) != ports ||
			int(binary.BigEndian.Uint16(seg[24:26])) != lastLen-ipv4HeaderLen {
			return Header{}, 0, false
		}
	} else {
		for off := segSize; off < n; off += segSize {
			end := off + segSize
			if end > n {
				end = n
			}
			segLen := end - off
			isLast := end == n
			seg := pkt[off:end]
			if int(binary.BigEndian.Uint16(seg[2:4])) != segLen {
				return Header{}, 0, false
			}
			if !sameSegmentIPv4Header(pkt, seg, iphLen) {
				return Header{}, 0, false
			}
			if proto == tcp {
				if binary.BigEndian.Uint32(seg[iphLen+4:]) != nextSeq {
					return Header{}, 0, false
				}
				flags := seg[iphLen+13]
				if flags&(tcpFlagSYN|tcpFlagRST|tcpFlagCWR) != 0 {
					return Header{}, 0, false
				}
				if isLast {
					if flags&^uint8(tcpFlagFIN|tcpFlagPSH) != baseFlags {
						return Header{}, 0, false
					}
					lastFlags = flags & (tcpFlagFIN | tcpFlagPSH)
				} else if flags != baseFlags {
					return Header{}, 0, false
				}
				if !sameSegmentTCPHeader(pkt, seg, iphLen, hdrLen) {
					return Header{}, 0, false
				}
				nextSeq += uint32(segLen - hdrLen)
			} else {
				if binary.NativeEndian.Uint32(seg[iphLen:iphLen+4]) != binary.NativeEndian.Uint32(pkt[iphLen:iphLen+4]) {
					return Header{}, 0, false
				}
				if int(binary.BigEndian.Uint16(seg[iphLen+4:iphLen+6])) != segLen-iphLen {
					return Header{}, 0, false
				}
			}
		}
	}

	// All segments are validated and fit in MaxPacket: compact in place.
	// Keep the first header, then move every segment's payload down over the
	// header bytes that preceded it. The first segment is already in place.
	dst := segSize
	for off := segSize; off < n; off += segSize {
		end := off + segSize
		if end > n {
			end = n
		}
		pay := pkt[off+hdrLen : end]
		copy(pkt[dst:], pay)
		dst += len(pay)
	}

	hdr := pkt[:total]
	if lastFlags != 0 {
		hdr[iphLen+13] |= lastFlags
	}
	// Refresh the IPv4 header for the whole super-packet.
	binary.BigEndian.PutUint16(hdr[2:], uint16(total))
	hdr[10], hdr[11] = 0, 0
	binary.BigEndian.PutUint16(hdr[10:], ^checksumFold(checksumSum(hdr[:iphLen], 0)))
	if proto == udp {
		binary.BigEndian.PutUint16(hdr[iphLen+4:], uint16(total-iphLen))
	}
	// The kernel completes the transport checksum for a GSO super-packet, so
	// the field carries only the pseudo-header contribution.
	hdr[iphLen+csumOffset], hdr[iphLen+csumOffset+1] = 0, 0
	sum := pseudoHeaderSum(proto, hdr[12:16], hdr[16:20], total-iphLen)
	binary.BigEndian.PutUint16(hdr[iphLen+csumOffset:], checksumFold(sum))

	return Header{
		Flags:      FlagNeedsCsum,
		GSOType:    gsoType,
		HdrLen:     uint16(hdrLen),
		GSOSize:    uint16(segSize - hdrLen),
		CsumStart:  uint16(iphLen),
		CsumOffset: uint16(csumOffset),
	}, headroom + total, true
}

// sameSegmentIPv4Header reports whether seg's IPv4 header matches first's in
// every field except total length (2..4), id (4..6), and header checksum
// (10..12). This covers version/IHL, ToS, fragment flags/offset, TTL, protocol,
// src, dst, and any IPv4 options.
func sameSegmentIPv4Header(first, seg []byte, iphLen int) bool {
	if first[0] != seg[0] || first[1] != seg[1] {
		return false
	}
	if first[6] != seg[6] || first[7] != seg[7] || first[8] != seg[8] || first[9] != seg[9] {
		return false
	}
	if binary.NativeEndian.Uint64(first[12:20]) != binary.NativeEndian.Uint64(seg[12:20]) {
		return false
	}
	for i := ipv4HeaderLen; i < iphLen; i++ {
		if first[i] != seg[i] {
			return false
		}
	}
	return true
}

// sameSegmentTCPHeader reports whether seg's TCP header matches first's in
// every field except seq (4..8), flags (13), and checksum (16..18). Callers
// validate seq and flags separately.
func sameSegmentTCPHeader(first, seg []byte, iphLen, hdrLen int) bool {
	if binary.NativeEndian.Uint32(first[iphLen:iphLen+4]) != binary.NativeEndian.Uint32(seg[iphLen:iphLen+4]) {
		return false
	}
	if binary.NativeEndian.Uint32(first[iphLen+8:iphLen+12]) != binary.NativeEndian.Uint32(seg[iphLen+8:iphLen+12]) {
		return false
	}
	if first[iphLen+12] != seg[iphLen+12] {
		return false
	}
	if first[iphLen+14] != seg[iphLen+14] || first[iphLen+15] != seg[iphLen+15] {
		return false
	}
	if first[iphLen+18] != seg[iphLen+18] || first[iphLen+19] != seg[iphLen+19] {
		return false
	}
	for i := iphLen + 20; i < hdrLen; i++ {
		if first[i] != seg[i] {
			return false
		}
	}
	return true
}

// writeSplitDatagram writes the packets of a coalesced datagram one by one,
// for a datagram CompactSuperPacket cannot turn into a super-packet. Each packet needs
// its own virtio header in front, so it is copied into scratch, which is
// returned (grown as needed) for reuse.
func writeSplitDatagram(dev PacketWriter, buf []byte, headroom, n, segSize int, scratch []byte) ([]byte, error) {
	for off := 0; off < n; off += segSize {
		end := off + segSize
		if end > n {
			end = n
		}
		seg := buf[headroom+off : headroom+end]
		if len(scratch) < HeaderLen+len(seg) {
			scratch = make([]byte, HeaderLen+len(seg))
		}
		dst := scratch[:HeaderLen+len(seg)]
		copy(dst[HeaderLen:], seg)
		if err := dev.WritePacket(Header{}, dst); err != nil {
			return scratch, err
		}
	}
	return scratch, nil
}
