// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package tun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// testSuperPacket builds a TCP GSO super-packet exactly as the TUN device
// hands one over: a single IPv4+TCP header followed by the concatenated
// payloads of nSeg segments of segPay bytes each.
func testSuperPacket(segPay, nSeg int) (Header, []byte) {
	const iphLen, tcphLen = 20, 20
	hdrLen := iphLen + tcphLen
	total := hdrLen + segPay*nSeg
	data := make([]byte, total)

	// IPv4 header.
	data[0] = 0x45
	binary.BigEndian.PutUint16(data[2:], uint16(total))
	data[8] = 64  // ttl
	data[9] = tcp // protocol
	copy(data[12:16], []byte{10, 0, 0, 1})
	copy(data[16:20], []byte{10, 0, 0, 2})
	// TCP header: 20 bytes, data offset 5, ACK set, a fixed sequence number.
	binary.BigEndian.PutUint16(data[iphLen:], 1234)
	binary.BigEndian.PutUint16(data[iphLen+2:], 80)
	binary.BigEndian.PutUint32(data[iphLen+4:], 0x1000)
	data[iphLen+12] = 5 << 4
	data[iphLen+13] = 0x10 // ACK
	// A recognizable payload: every byte is its offset in the payload.
	for i := 0; i < segPay*nSeg; i++ {
		data[hdrLen+i] = byte(i)
	}
	return Header{
		Flags:      FlagNeedsCsum,
		GSOType:    GSOTCPv4,
		HdrLen:     uint16(hdrLen),
		GSOSize:    uint16(segPay),
		CsumStart:  uint16(iphLen),
		CsumOffset: 16,
	}, data
}

// validChecksum reports whether the transport checksum of pkt is correct.
func validChecksum(pkt []byte, iphLen int) bool {
	protocol := pkt[9]
	sum := pseudoHeaderSum(protocol, pkt[12:16], pkt[16:20], len(pkt)-iphLen)
	sum = checksumSum(pkt[iphLen:], sum)
	return checksumFold(sum) == 0xffff
}

// compactedDatagram runs Builder over a super-packet and lays the resulting
// wire packets out the way a coalesced receive datagram arrives: n consecutive
// IP packets behind HeaderLen bytes of headroom.
func compactedDatagram(t *testing.T, segPay, nSeg int) (Header, []byte, []byte, int) {
	t.Helper()
	hdr, sup := testSuperPacket(segPay, nSeg)
	var b Builder
	wire, segSize, ok := b.Wire(sup, hdr)
	if !ok {
		t.Fatal("Builder rejected a well-formed super-packet")
	}
	buf := make([]byte, HeaderLen+len(wire))
	copy(buf[HeaderLen:], wire)
	return hdr, sup, buf, segSize
}

// TestGSOBuildProducesCompleteSegments checks the outbound half: a GSO
// super-packet read from the TUN device becomes complete IP packets, one per
// segment, so the tunnel's wire format is unchanged.
func TestGSOBuildProducesCompleteSegments(t *testing.T) {
	const segPay, nSeg = 1000, 4
	hdr, sup := testSuperPacket(segPay, nSeg)
	var b Builder
	wire, segSize, ok := b.Wire(sup, hdr)
	if !ok {
		t.Fatal("Builder rejected a well-formed super-packet")
	}
	const hdrLen = 40
	if segSize != hdrLen+segPay {
		t.Fatalf("segment size = %d, want %d", segSize, hdrLen+segPay)
	}
	if len(wire) != nSeg*segSize {
		t.Fatalf("wire length = %d, want %d", len(wire), nSeg*segSize)
	}
	seq0 := binary.BigEndian.Uint32(sup[20+4:])
	id0 := binary.BigEndian.Uint16(sup[4:])
	for i := 0; i < nSeg; i++ {
		seg := wire[i*segSize : (i+1)*segSize]
		if seg[0] != 0x45 || seg[9] != tcp {
			t.Fatalf("segment %d is not an IPv4 TCP packet", i)
		}
		if got := int(binary.BigEndian.Uint16(seg[2:])); got != len(seg) {
			t.Fatalf("segment %d total length = %d, want %d", i, got, len(seg))
		}
		if got := binary.BigEndian.Uint16(seg[4:]); got != id0+uint16(i) {
			t.Fatalf("segment %d IPv4 id = %d, want %d", i, got, id0+uint16(i))
		}
		// The IPv4 header checksum must verify over the header as sent.
		gotSum := binary.BigEndian.Uint16(seg[10:])
		seg[10], seg[11] = 0, 0
		if want := ^checksumFold(checksumSum(seg[:20], 0)); gotSum != want {
			t.Fatalf("segment %d IPv4 header checksum = %#x, want %#x", i, gotSum, want)
		}
		if !validChecksum(seg, 20) {
			t.Fatalf("segment %d transport checksum does not verify", i)
		}
		if got, want := binary.BigEndian.Uint32(seg[24:]), seq0+uint32(i*segPay); got != want {
			t.Fatalf("segment %d TCP sequence = %#x, want %#x", i, got, want)
		}
		if got := seg[33] & (tcpFlagFIN | tcpFlagPSH); i == nSeg-1 {
			// The last segment keeps whatever the original header had.
			want := sup[33] & (tcpFlagFIN | tcpFlagPSH)
			if got != want {
				t.Fatalf("last segment flags = %#x, want %#x", got, want)
			}
		} else if got != 0 {
			t.Fatalf("segment %d kept FIN/PSH (%#x)", i, got)
		}
		for j := 0; j < segPay; j++ {
			if seg[hdrLen+j] != byte(i*segPay+j) {
				t.Fatalf("segment %d payload byte %d = %d, want %d", i, j, seg[hdrLen+j], byte(i*segPay+j))
			}
		}
	}
}

// TestCompactGSORoundTrip checks the inbound half: laying the wire packets out
// as a coalesced receive datagram and compacting it yields the original
// super-packet back, with the header fields the TUN device needs.
func TestCompactGSORoundTrip(t *testing.T) {
	const segPay, nSeg = 1000, 4
	_, sup, buf, segSize := compactedDatagram(t, segPay, nSeg)

	hdr, n, ok := CompactSuperPacket(buf, HeaderLen, len(buf)-HeaderLen, segSize)
	if !ok {
		t.Fatal("CompactSuperPacket rejected a well-formed coalesced datagram")
	}
	const hdrLen = 40
	wantLen := HeaderLen + hdrLen + segPay*nSeg
	if n != wantLen {
		t.Fatalf("compacted length = %d, want %d", n, wantLen)
	}
	if hdr.Flags != FlagNeedsCsum || hdr.GSOType != GSOTCPv4 {
		t.Fatalf("virtio header = %+v, want NEEDS_CSUM TCPV4", hdr)
	}
	if hdr.HdrLen != hdrLen || hdr.GSOSize != segPay || hdr.CsumStart != 20 || hdr.CsumOffset != 16 {
		t.Fatalf("virtio header lengths = %+v", hdr)
	}

	got := buf[HeaderLen:n]
	orig := sup[:hdrLen+segPay*nSeg]
	if len(got) != len(orig) {
		t.Fatalf("compacted payload = %d bytes, want %d", len(got), len(orig))
	}
	// The header's total length covers the whole super-packet, and its IPv4
	// checksum is valid for that length.
	if total := int(binary.BigEndian.Uint16(got[2:])); total != hdrLen+segPay*nSeg {
		t.Fatalf("compacted IPv4 total length = %d, want %d", total, hdrLen+segPay*nSeg)
	}
	if sum := checksumFold(checksumSum(got[:20], 0)); sum != 0xffff {
		t.Fatalf("compacted IPv4 header checksum does not verify (%#x)", sum)
	}
	// The transport checksum field carries only the pseudo-header sum, which
	// the kernel completes.
	want := checksumFold(pseudoHeaderSum(tcp, got[12:16], got[16:20], len(got)-20))
	if sum := binary.BigEndian.Uint16(got[20+16:]); sum != want {
		t.Fatalf("compacted transport checksum = %#x, want the pseudo-header sum %#x", sum, want)
	}
	// Everything after the header is the original concatenated payload.
	for i := hdrLen; i < len(orig); i++ {
		if got[i] != orig[i] {
			t.Fatalf("payload byte %d = %d, want %d", i-hdrLen, got[i], orig[i])
		}
	}
}

// TestCompactGSOSingleSegmentLastShorter covers the common case of a
// super-packet whose final segment is smaller than the others.
func TestCompactGSOSingleSegmentLastShorter(t *testing.T) {
	const segPay, nSeg = 1000, 3
	hdr, sup := testSuperPacket(segPay, nSeg)
	// Cut the last segment's payload to 137 bytes.
	cut := len(sup) - (segPay - 137)
	sup = sup[:cut]
	hdr.GSOSize = segPay
	var b Builder
	wire, segSize, ok := b.Wire(sup, hdr)
	if !ok {
		t.Fatalf("Builder rejected a short final segment")
	}
	wantLen := 2*segSize + 40 + 137
	if len(wire) != wantLen {
		t.Fatalf("wire length = %d, want %d", len(wire), wantLen)
	}
	buf := make([]byte, HeaderLen+len(wire))
	copy(buf[HeaderLen:], wire)
	out, n, ok := CompactSuperPacket(buf, HeaderLen, len(wire), segSize)
	if !ok {
		t.Fatal("CompactSuperPacket rejected a short final segment")
	}
	if want := HeaderLen + 40 + 2*segPay + 137; n != want {
		t.Fatalf("compacted length = %d, want %d", n, want)
	}
	if out.GSOSize != segPay {
		t.Fatalf("gsoSize = %d, want %d", out.GSOSize, segPay)
	}
}

// TestCompactGSOSinglePacketPassthrough verifies a datagram that was not
// coalesced is reported as not compactable, so the caller writes it as one
// packet.
func TestCompactGSOSinglePacketPassthrough(t *testing.T) {
	_, sup := testSuperPacket(1000, 1)
	buf := make([]byte, HeaderLen+len(sup))
	copy(buf[HeaderLen:], sup)
	if _, _, ok := CompactSuperPacket(buf, HeaderLen, len(sup), len(sup)); ok {
		t.Fatal("CompactSuperPacket accepted a datagram holding a single packet")
	}
}

// TestCompactGSODropsNonTCP verifies a coalesced datagram carrying a protocol
// the TUN device cannot take as a GSO super-packet is reported as not
// compactable, so the caller writes its packets one at a time.
func TestCompactGSODropsNonTCP(t *testing.T) {
	hdr, sup := testSuperPacket(1000, 2)
	sup[9] = 1 // ICMP, not a protocol GSO covers
	var b Builder
	if _, _, ok := b.Wire(sup, hdr); ok {
		t.Fatal("Builder accepted an ICMP super-packet")
	}
	buf := make([]byte, HeaderLen+len(sup))
	copy(buf[HeaderLen:], sup)
	if _, _, ok := CompactSuperPacket(buf, HeaderLen, len(sup), 1040); ok {
		t.Fatal("CompactSuperPacket accepted an ICMP coalesced datagram")
	}
}

// TestCompleteChecksumFixesPartial checks the outbound single-packet path: a
// packet the kernel handed over with a partial checksum is completed in place.
func TestCompleteChecksumFixesPartial(t *testing.T) {
	_, sup := testSuperPacket(1000, 1)
	pkt := append([]byte(nil), sup...)
	// What the kernel leaves behind with NEEDS_CSUM: the pseudo-header sum only.
	sum := checksumFold(pseudoHeaderSum(tcp, pkt[12:16], pkt[16:20], len(pkt)-20))
	binary.BigEndian.PutUint16(pkt[20+16:], sum)
	if validChecksum(pkt, 20) {
		t.Fatal("test packet already had a complete checksum")
	}
	hdr := Header{Flags: FlagNeedsCsum, GSOType: GSONone, CsumStart: 20, CsumOffset: 16}
	if !CompleteChecksum(pkt, hdr) {
		t.Fatal("completeChecksum rejected a well-formed packet")
	}
	if !validChecksum(pkt, 20) {
		t.Fatal("completeChecksum did not produce a valid checksum")
	}
}

// TestGSOBuildAndCompactAreAllocationFree pins the property that matters for
// throughput: neither the outbound builder nor the inbound compaction
// allocates once its buffers exist.
func TestGSOBuildAndCompactAreAllocationFree(t *testing.T) {
	const segPay, nSeg = 1000, 4
	hdr, sup := testSuperPacket(segPay, nSeg)
	var b Builder
	wire, segSize, ok := b.Wire(sup, hdr)
	if !ok {
		t.Fatal("Builder failed")
	}
	buf := make([]byte, HeaderLen+len(wire))
	copy(buf[HeaderLen:], wire)

	if allocs := testing.AllocsPerRun(100, func() {
		if _, _, ok := b.Wire(sup, hdr); !ok {
			t.Fatal("Builder failed")
		}
	}); allocs != 0 {
		t.Fatalf("Builder allocates %v times per call, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		copy(buf[HeaderLen:], wire)
		if _, _, ok := CompactSuperPacket(buf, HeaderLen, len(wire), segSize); !ok {
			t.Fatal("CompactSuperPacket failed")
		}
	}); allocs != 0 {
		t.Fatalf("CompactSuperPacket allocates %v times per call, want 0", allocs)
	}
}

// testWireTCPPacket builds one complete IPv4 TCP packet with payLen bytes of
// payload, the given sequence number and TCP flags.
func testWireTCPPacket(seq uint32, payLen int, flags byte) []byte {
	hdr, sup := testSuperPacket(payLen, 1)
	binary.BigEndian.PutUint32(sup[24:], seq)
	sup[33] = flags
	var b Builder
	wire, _, ok := b.Wire(sup, hdr)
	if !ok {
		panic("testWireTCPPacket: Builder failed")
	}
	return wire
}

// TestInboundGROMergesRun verifies consecutive packets of one TCP flow that
// arrived as separate datagrams are written to the device as one GSO
// super-packet, and that a run of one packet is written unchanged.
func TestInboundGROMergesRun(t *testing.T) {
	dev := &fakeWriter{}
	const headroom = HeaderLen

	var gro GRO
	feed := func(pkt []byte) bool {
		buf := make([]byte, headroom+len(pkt))
		copy(buf[headroom:], pkt)
		return gro.Add(buf, headroom, len(pkt))
	}
	p1 := testWireTCPPacket(1000, 1000, tcpFlagACK)
	p2 := testWireTCPPacket(2000, 1000, tcpFlagACK)
	p3 := testWireTCPPacket(3000, 1000, tcpFlagPSH|tcpFlagACK)
	for i, p := range [][]byte{p1, p2, p3} {
		if !feed(p) {
			t.Fatalf("packet %d was not taken into the run", i)
		}
	}
	// The PSH packet closed the run, so the next one must not join it.
	if feed(testWireTCPPacket(4000, 1000, tcpFlagACK)) {
		t.Fatal("a packet was added to a run a PSH closed")
	}
	if err := gro.Flush(dev); err != nil {
		t.Fatalf("flush: %v", err)
	}
	got := dev.writtenPackets()
	if len(got) != 1 {
		t.Fatalf("wrote %d packets, want 1 merged super-packet", len(got))
	}
	hdr := dev.headers[0]
	if hdr.GSOType != GSOTCPv4 || hdr.Flags != FlagNeedsCsum {
		t.Fatalf("virtio header = %+v, want a TCPv4 GSO packet", hdr)
	}
	if hdr.GSOSize != 1000 || hdr.HdrLen != 40 {
		t.Fatalf("virtio header lengths = %+v, want gsoSize 1000 hdrLen 40", hdr)
	}
	if want := 40 + 3*1000; len(got[0]) != want {
		t.Fatalf("merged payload = %d bytes, want %d", len(got[0]), want)
	}
	if seq := binary.BigEndian.Uint32(got[0][24:]); seq != 1000 {
		t.Fatalf("merged header sequence = %d, want 1000", seq)
	}
	if got[0][33]&tcpFlagPSH == 0 {
		t.Fatal("merged header lost the PSH flag of the packet that ended the run")
	}
	// The payloads must appear in order: each packet's payload is offset-tagged
	// by testSuperPacket, which restarts at 0 for every packet.
	for i := 0; i < 3; i++ {
		for j := 0; j < 1000; j += 137 {
			if got[0][40+i*1000+j] != byte(j) {
				t.Fatalf("segment %d payload byte %d = %d, want %d", i, j, got[0][40+i*1000+j], byte(j))
			}
		}
	}

	// A run of one packet is written unchanged, without a GSO header.
	var single GRO
	buf := make([]byte, headroom+len(p1))
	copy(buf[headroom:], p1)
	if !single.Add(buf, headroom, len(p1)) {
		t.Fatal("a single ACK packet did not start a run")
	}
	if err := single.Flush(dev); err != nil {
		t.Fatalf("flush: %v", err)
	}
	got = dev.writtenPackets()
	if len(got) != 2 {
		t.Fatalf("wrote %d packets, want 2", len(got))
	}
	if hdr := dev.headers[1]; hdr != (Header{}) {
		t.Fatalf("single packet virtio header = %+v, want a zero header", hdr)
	}
	if len(got[1]) != len(p1) {
		t.Fatalf("single packet = %d bytes, want %d", len(got[1]), len(p1))
	}
}

// TestFragmentsAreNeverMergedOrCompacted verifies an IPv4 fragment is refused
// by every GSO path: a fragment carries no complete transport header, so
// merging one would corrupt the stream it belongs to.
func TestFragmentsAreNeverMergedOrCompacted(t *testing.T) {
	pkt := append([]byte(nil), testWireTCPPacket(1000, 1000, tcpFlagACK)...)
	// Set the more-fragments flag, as the first fragment of a datagram has.
	pkt[6] |= 0x20

	if _, _, _, _, _, ok := groCandidate(pkt); ok {
		t.Fatal("groCandidate accepted an IPv4 fragment")
	}
	hdr, sup := testSuperPacket(1000, 2)
	sup[6] |= 0x20
	if _, _, ok := (&Builder{}).Wire(sup, hdr); ok {
		t.Fatal("Builder accepted an IPv4 fragment")
	}
	buf := make([]byte, HeaderLen+2*len(pkt))
	copy(buf[HeaderLen:], pkt)
	copy(buf[HeaderLen+len(pkt):], pkt)
	if _, _, ok := CompactSuperPacket(buf, HeaderLen, 2*len(pkt), len(pkt)); ok {
		t.Fatal("CompactSuperPacket accepted a coalesced datagram of IPv4 fragments")
	}
}

// testTCPPacketWithOptions builds a complete IPv4 TCP packet carrying opts (a
// multiple of 4 bytes) in the TCP header, with payLen payload bytes.
func testTCPPacketWithOptions(seq uint32, opts []byte, payLen int, flags byte) []byte {
	iphLen, tcphLen := 20, 20+len(opts)
	hdrLen := iphLen + tcphLen
	pkt := make([]byte, hdrLen+payLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = tcp
	copy(pkt[12:16], []byte{10, 0, 0, 1})
	copy(pkt[16:20], []byte{10, 0, 0, 2})
	binary.BigEndian.PutUint16(pkt[20:], 1234)
	binary.BigEndian.PutUint16(pkt[22:], 80)
	binary.BigEndian.PutUint32(pkt[24:], seq)
	binary.BigEndian.PutUint32(pkt[28:], 555) // ack
	pkt[32] = byte(tcphLen/4) << 4
	pkt[33] = flags
	binary.BigEndian.PutUint16(pkt[34:], 8192)
	copy(pkt[40:], opts)
	for i := 0; i < payLen; i++ {
		pkt[hdrLen+i] = byte(i)
	}
	binary.BigEndian.PutUint16(pkt[10:], ^checksumFold(checksumSum(pkt[:iphLen], 0)))
	sum := pseudoHeaderSum(tcp, pkt[12:16], pkt[16:20], len(pkt)-iphLen)
	binary.BigEndian.PutUint16(pkt[iphLen+16:], ^checksumFold(checksumSum(pkt[iphLen:], sum)))
	return pkt
}

// TestCompactGSOPreservesFinalFlags verifies the FIN/PSH of a coalesced
// super-packet's last segment survive into the merged header, which is where
// the kernel looks for them when it segments the super-packet.
func TestCompactGSOPreservesFinalFlags(t *testing.T) {
	for _, flag := range []byte{tcpFlagPSH, tcpFlagFIN} {
		const segPay, nSeg = 1000, 3
		hdr, sup := testSuperPacket(segPay, nSeg)
		sup[33] |= flag // the kernel sets it on the one shared header
		var b Builder
		wire, segSize, ok := b.Wire(sup, hdr)
		if !ok {
			t.Fatalf("Builder failed for flag %#x", flag)
		}
		// Builder must have moved the flag to the final segment only.
		for i := 0; i < nSeg; i++ {
			got := wire[i*segSize+33] & flag
			if (i == nSeg-1) != (got != 0) {
				t.Fatalf("flag %#x on segment %d = %#x, want it only on the last", flag, i, got)
			}
		}
		buf := make([]byte, HeaderLen+len(wire))
		copy(buf[HeaderLen:], wire)
		out, n, ok := CompactSuperPacket(buf, HeaderLen, len(wire), segSize)
		if !ok {
			t.Fatalf("CompactSuperPacket rejected the super-packet for flag %#x", flag)
		}
		if buf[HeaderLen+33]&flag == 0 {
			t.Fatalf("compacted header lost flag %#x", flag)
		}
		if hdr := out; hdr.GSOType != GSOTCPv4 {
			t.Fatalf("compacted GSO type = %d", hdr.GSOType)
		}
		if n != HeaderLen+40+segPay*nSeg {
			t.Fatalf("compacted length = %d", n)
		}
	}
}

// TestCompactGSORejectsConnectionControl verifies a coalesced datagram whose
// first packet carries SYN or RST is not turned into a segmentation
// super-packet, so those segments are written individually instead.
func TestCompactGSORejectsConnectionControl(t *testing.T) {
	for _, flag := range []byte{tcpFlagSYN, tcpFlagRST} {
		pkt := testTCPPacketWithOptions(1000, nil, 1000, flag|tcpFlagACK)
		buf := make([]byte, HeaderLen+2*len(pkt))
		copy(buf[HeaderLen:], pkt)
		copy(buf[HeaderLen+len(pkt):], pkt)
		if _, _, ok := CompactSuperPacket(buf, HeaderLen, 2*len(pkt), len(pkt)); ok {
			t.Fatalf("CompactSuperPacket accepted a datagram with flag %#x", flag)
		}
	}
}

// TestInboundGRORejectsHeaderMismatch verifies a packet that differs from the
// run in anything but the fields that must change per segment (IP id, TCP
// sequence number, checksums, total length, PSH) is not merged: merging it
// would silently discard its header, and a differing TCP header length would
// splice option bytes into the payload.
func TestInboundGRORejectsHeaderMismatch(t *testing.T) {
	const headroom = HeaderLen
	feed := func(g *GRO, pkt []byte) bool {
		buf := make([]byte, headroom+len(pkt))
		copy(buf[headroom:], pkt)
		return g.Add(buf, headroom, len(pkt))
	}
	plain := func(seq uint32) []byte { return testWireTCPPacket(seq, 1000, tcpFlagACK) }

	cases := []struct {
		name          string
		first, second []byte
	}{
		{
			name:  "tcp ack_seq",
			first: plain(1000),
			second: func() []byte {
				p := append([]byte(nil), plain(2000)...)
				binary.BigEndian.PutUint32(p[28:], 42)
				return p
			}(),
		},
		{
			// Same total size, but the second packet's TCP header is 4 bytes
			// longer: merging would splice its option bytes into the payload.
			name:   "tcp options length",
			first:  plain(1000),
			second: testTCPPacketWithOptions(2000, []byte{2, 4, 0, 0}, 996, tcpFlagACK),
		},
		{
			name:   "tcp options content",
			first:  testTCPPacketWithOptions(1000, []byte{2, 4, 0, 0}, 996, tcpFlagACK),
			second: testTCPPacketWithOptions(1996, []byte{2, 4, 0, 1}, 996, tcpFlagACK),
		},
		{
			name:  "tcp window",
			first: plain(1000),
			second: func() []byte {
				p := plain(2000)
				binary.BigEndian.PutUint16(p[34:], 1)
				return p
			}(),
		},
		{
			name:  "ip ttl",
			first: plain(1000),
			second: func() []byte {
				p := plain(2000)
				p[8] = 1
				return p
			}(),
		},
		{
			name:  "ip tos",
			first: plain(1000),
			second: func() []byte {
				p := plain(2000)
				p[1] = 0x02
				return p
			}(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.first) != len(tc.second) {
				t.Fatalf("test bug: packet sizes differ (%d vs %d)", len(tc.first), len(tc.second))
			}
			var gro GRO
			if !feed(&gro, tc.first) {
				t.Fatal("first packet was not taken")
			}
			if feed(&gro, tc.second) {
				t.Fatalf("packet with a different %s was merged into the run", tc.name)
			}
		})
	}
}

// TestInboundGROEdgePackets covers the run boundaries: zero-payload ACKs are
// never merged, a shorter final segment with PSH does join and ends the run,
// and a run cannot grow past one packet's worth of IPv4 payload.
func TestInboundGROEdgePackets(t *testing.T) {
	const headroom = HeaderLen
	dev := &fakeWriter{}
	feed := func(g *GRO, pkt []byte) bool {
		buf := make([]byte, headroom+len(pkt))
		copy(buf[headroom:], pkt)
		return g.Add(buf, headroom, len(pkt))
	}

	// A pure ACK has no payload and must not start or join a run.
	var gro GRO
	if feed(&gro, testTCPPacketWithOptions(1000, nil, 0, tcpFlagACK)) {
		t.Fatal("a zero-payload ACK started a run")
	}

	// A shorter final segment carrying PSH joins and closes the run.
	var g2 GRO
	if !feed(&g2, testWireTCPPacket(1000, 1000, tcpFlagACK)) {
		t.Fatal("first packet rejected")
	}
	if !feed(&g2, testWireTCPPacket(2000, 1000, tcpFlagACK)) {
		t.Fatal("second packet rejected")
	}
	if !feed(&g2, testWireTCPPacket(3000, 500, tcpFlagPSH|tcpFlagACK)) {
		t.Fatal("shorter final PSH packet rejected")
	}
	if err := g2.Flush(dev); err != nil {
		t.Fatalf("flush: %v", err)
	}
	got := dev.writtenPackets()
	if len(got) != 1 {
		t.Fatalf("wrote %d packets, want 1 super-packet", len(got))
	}
	if want := 40 + 1000 + 1000 + 500; len(got[0]) != want {
		t.Fatalf("super-packet = %d bytes, want %d", len(got[0]), want)
	}

	// A shorter PSH packet that is the *second* packet of a run must also fit
	// the scratch buffer (there is no first-packet-size assumption to make).
	var g4 GRO
	if !feed(&g4, testWireTCPPacket(1000, 1000, tcpFlagACK)) {
		t.Fatal("first packet rejected")
	}
	if !feed(&g4, testWireTCPPacket(2000, 500, tcpFlagPSH|tcpFlagACK)) {
		t.Fatal("shorter second packet rejected")
	}
	if err := g4.Flush(dev); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if got := dev.writtenPackets(); len(got) != 2 || len(got[1]) != 40+1000+500 {
		t.Fatalf("shorter-second run wrote %d packets (len %d), want one %d-byte super-packet",
			len(got), len(got[len(got)-1]), 40+1000+500)
	}

	// Two packets that would exceed a single IPv4 payload must not merge.
	var g3 GRO
	if !feed(&g3, testWireTCPPacket(1000, 40000, tcpFlagACK)) {
		t.Fatal("large first packet rejected")
	}
	if feed(&g3, testWireTCPPacket(41000, 40000, tcpFlagACK)) {
		t.Fatal("merge exceeded the 16-bit IPv4 payload size")
	}
}

// TestVirtioHeaderLayout pins the on-the-wire byte layout regardless of host
// endianness: flags and gsoType are single bytes, the rest native-endian
// 16-bit words.
func TestVirtioHeaderLayout(t *testing.T) {
	h := Header{Flags: 1, GSOType: 5, HdrLen: 0x1234, GSOSize: 0x5678, CsumStart: 20, CsumOffset: 6}
	b := make([]byte, HeaderLen)
	h.encode(b)
	if b[0] != 1 || b[1] != 5 {
		t.Fatalf("flags/gsoType bytes = %#x/%#x, want 1/5", b[0], b[1])
	}
	var out Header
	if err := out.decode(b); err != nil {
		t.Fatal(err)
	}
	if out != h {
		t.Fatalf("round trip = %+v, want %+v", out, h)
	}
}

// TestWritePacketRejectsUnsupportedGSO verifies a device without UDP
// segmentation offload refuses a UDP_L4 super-packet instead of writing it to
// the kernel, which would reject it with EINVAL.
func TestWritePacketRejectsUnsupportedGSO(t *testing.T) {
	d := &Device{uso: false}
	if d.SupportsGSO(GSOUDPv4) {
		t.Fatal("SupportsGSO(GSOUDPv4) = true when uso is false")
	}
	if !d.SupportsGSO(GSOTCPv4) {
		t.Fatal("SupportsGSO(GSOTCPv4) = false, want true")
	}
	if !(&Device{uso: true}).SupportsGSO(GSOUDPv4) {
		t.Fatal("SupportsGSO(GSOUDPv4) = false when uso is true")
	}
	err := d.WritePacket(Header{GSOType: GSOUDPv4, Flags: FlagNeedsCsum}, make([]byte, HeaderLen+64))
	if !errors.Is(err, ErrUnsupportedGSO) {
		t.Fatalf("WritePacket = %v, want ErrUnsupportedGSO", err)
	}
}

// TestChecksumSumMatchesReference checks the fast word-at-a-time accumulator
// against the plain 16-bit sum, including lengths that leave a tail and inputs
// that fill the 64-bit accumulator to the brim.
func TestChecksumSumMatchesReference(t *testing.T) {
	naive := func(b []byte) uint64 {
		var s uint64
		for i := 0; i+1 < len(b); i += 2 {
			s += uint64(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			s += uint64(b[len(b)-1]) << 8
		}
		return s
	}
	inputs := [][]byte{
		{},
		{0x01},
		{0x01, 0x02},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		bytes.Repeat([]byte{0xff}, 40),
		bytes.Repeat([]byte{0xff}, 8+4),
		bytes.Repeat([]byte{0xff}, 16+2),
		bytes.Repeat([]byte{0xff}, 24+1),
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x01, 0x02},
	}
	for i := 0; i < 64; i++ {
		b := make([]byte, i)
		for j := range b {
			b[j] = byte(j*37 + i)
		}
		inputs = append(inputs, b)
	}
	for _, b := range inputs {
		got := checksumFold(checksumSum(b, 0))
		ref := naive(b)
		for ref > 0xffff {
			ref = (ref & 0xffff) + (ref >> 16)
		}
		if got != uint16(ref) {
			t.Fatalf("checksum fold of %x = %#x, want %#x", b, got, ref)
		}
	}
}

// fakeWriter records what a GRO or a write path hands to the device.
type fakeWriter struct {
	written [][]byte
	headers []Header
	err     error
}

func (f *fakeWriter) WritePacket(hdr Header, buf []byte) error {
	if f.err != nil {
		return f.err
	}
	if len(buf) < HeaderLen {
		return errors.New("short write buffer")
	}
	f.written = append(f.written, append([]byte(nil), buf[HeaderLen:]...))
	f.headers = append(f.headers, hdr)
	return nil
}

func (f *fakeWriter) writtenPackets() [][]byte { return f.written }

// BenchmarkGSOBuild measures the outbound half of the TUN GSO path: turning a
// super-packet read from the TUN device into complete wire packets. One op is
// one 46-segment super-packet, which is what a 1420-byte MTU produces.
func BenchmarkGSOBuild(b *testing.B) {
	const segPay, nSeg = 1380, 46
	hdr, sup := testSuperPacket(segPay, nSeg)
	var builder Builder
	builder.Wire(sup, hdr)
	b.ReportAllocs()
	b.SetBytes(int64(len(sup)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, ok := builder.Wire(sup, hdr); !ok {
			b.Fatal("Builder.Wire failed")
		}
	}
}

// BenchmarkCompactGSO measures the inbound half: rewriting a coalesced receive
// datagram in place into the GSO super-packet the TUN device takes.
func BenchmarkCompactGSO(b *testing.B) {
	const segPay, nSeg = 1380, 46
	hdr, sup := testSuperPacket(segPay, nSeg)
	var builder Builder
	wire, segSize, ok := builder.Wire(sup, hdr)
	if !ok {
		b.Fatal("Builder.Wire failed")
	}
	buf := make([]byte, HeaderLen+len(wire))
	copy(buf[HeaderLen:], wire)
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(buf[HeaderLen:], wire)
		if _, _, ok := CompactSuperPacket(buf, HeaderLen, len(wire), segSize); !ok {
			b.Fatal("CompactSuperPacket failed")
		}
	}
}

// testUDPSuperPacket builds a UDP GSO super-packet with nSeg segments of segPay
// payload bytes each.
func testUDPSuperPacket(segPay, nSeg int) (Header, []byte) {
	const iphLen, udphLen = 20, 8
	hdrLen := iphLen + udphLen
	total := hdrLen + segPay*nSeg
	data := make([]byte, total)

	data[0] = 0x45
	binary.BigEndian.PutUint16(data[2:], uint16(total))
	data[8] = 64
	data[9] = udp
	copy(data[12:16], []byte{10, 0, 0, 1})
	copy(data[16:20], []byte{10, 0, 0, 2})
	binary.BigEndian.PutUint16(data[iphLen:], 4000)
	binary.BigEndian.PutUint16(data[iphLen+2:], 5000)
	binary.BigEndian.PutUint16(data[iphLen+4:], uint16(udphLen+segPay*nSeg))
	for i := 0; i < segPay*nSeg; i++ {
		data[hdrLen+i] = byte(i)
	}
	return Header{
		Flags:      FlagNeedsCsum,
		GSOType:    GSOUDPv4,
		HdrLen:     uint16(hdrLen),
		GSOSize:    uint16(segPay),
		CsumStart:  uint16(iphLen),
		CsumOffset: 6,
	}, data
}

func TestBuilderWireAndCompactUDP(t *testing.T) {
	const segPay, nSeg = 1000, 3
	hdr, sup := testUDPSuperPacket(segPay, nSeg)
	// Shorten the last segment's payload to 250 bytes.
	sup = sup[:len(sup)-(segPay-250)]
	binary.BigEndian.PutUint16(sup[2:], uint16(len(sup)))
	binary.BigEndian.PutUint16(sup[24:], uint16(len(sup)-20))

	var b Builder
	wire, segSize, ok := b.Wire(sup, hdr)
	if !ok {
		t.Fatal("Builder rejected a valid UDP GSO super-packet")
	}
	const hdrLen = 28
	if segSize != hdrLen+segPay {
		t.Fatalf("segSize = %d, want %d", segSize, hdrLen+segPay)
	}
	if want := 2*segSize + hdrLen + 250; len(wire) != want {
		t.Fatalf("wire len = %d, want %d", len(wire), want)
	}
	for i := 0; i < nSeg; i++ {
		start := i * segSize
		end := start + segSize
		if end > len(wire) {
			end = len(wire)
		}
		seg := wire[start:end]
		if got := int(binary.BigEndian.Uint16(seg[2:4])); got != len(seg) {
			t.Fatalf("UDP segment %d ip.tot_len = %d, want %d", i, got, len(seg))
		}
		if got := int(binary.BigEndian.Uint16(seg[24:26])); got != len(seg)-20 {
			t.Fatalf("UDP segment %d udp.len = %d, want %d", i, got, len(seg)-20)
		}
		if !validChecksum(seg, 20) {
			t.Fatalf("UDP segment %d checksum invalid", i)
		}
	}

	buf := make([]byte, HeaderLen+len(wire))
	copy(buf[HeaderLen:], wire)
	outHdr, n, ok := CompactSuperPacket(buf, HeaderLen, len(wire), segSize)
	if !ok {
		t.Fatal("CompactSuperPacket rejected a valid coalesced UDP datagram")
	}
	if outHdr.GSOType != GSOUDPv4 || outHdr.GSOSize != segPay || outHdr.HdrLen != hdrLen || outHdr.CsumOffset != 6 {
		t.Fatalf("unexpected UDP virtio header: %+v", outHdr)
	}
	if want := HeaderLen + hdrLen + 2*segPay + 250; n != want {
		t.Fatalf("compacted len = %d, want %d", n, want)
	}
	got := buf[HeaderLen:n]
	if total := int(binary.BigEndian.Uint16(got[2:4])); total != len(got) {
		t.Fatalf("compacted UDP ip.tot_len = %d, want %d", total, len(got))
	}
	if ulen := int(binary.BigEndian.Uint16(got[24:26])); ulen != len(got)-20 {
		t.Fatalf("compacted UDP udp.len = %d, want %d", ulen, len(got)-20)
	}
}

func TestCompactSuperPacketUDPLastZeroPayloadDoesNotMutate(t *testing.T) {
	const segPay = 1000
	hdr, sup := testUDPSuperPacket(segPay, 2)
	var b Builder
	wire, segSize, ok := b.Wire(sup, hdr)
	if !ok {
		t.Fatal("Builder failed")
	}
	// Append a 28-byte (0-payload) UDP packet as the 3rd segment.
	empty := make([]byte, 28)
	copy(empty, wire[:28])
	binary.BigEndian.PutUint16(empty[2:4], 28)
	binary.BigEndian.PutUint16(empty[24:26], 8)
	datagram := append(append([]byte(nil), wire...), empty...)

	buf := make([]byte, HeaderLen+len(datagram))
	copy(buf[HeaderLen:], datagram)
	orig := append([]byte(nil), buf...)

	if _, _, ok := CompactSuperPacket(buf, HeaderLen, len(datagram), segSize); ok {
		t.Fatal("CompactSuperPacket accepted a UDP datagram with a 0-payload final segment")
	}
	if !bytes.Equal(buf, orig) {
		t.Fatal("CompactSuperPacket mutated buf despite returning false")
	}
}

func TestBuilderWireAndCompactECN(t *testing.T) {
	const segPay, nSeg = 1000, 3
	hdr, sup := testSuperPacket(segPay, nSeg)
	hdr.GSOType = GSOTCPv4 | GSOECN
	sup[33] |= tcpFlagCWR

	var b Builder
	wire, segSize, ok := b.Wire(sup, hdr)
	if !ok {
		t.Fatal("Builder rejected TCP GSO super-packet with VIRTIO_NET_HDR_GSO_ECN")
	}
	for i := 0; i < nSeg; i++ {
		hasCWR := wire[i*segSize+33]&tcpFlagCWR != 0
		if (i == 0) != hasCWR {
			t.Fatalf("segment %d CWR = %v, want %v", i, hasCWR, i == 0)
		}
		if !validChecksum(wire[i*segSize:(i+1)*segSize], 20) {
			t.Fatalf("segment %d checksum invalid", i)
		}
	}

	buf := make([]byte, HeaderLen+len(wire))
	copy(buf[HeaderLen:], wire)
	outHdr, _, ok := CompactSuperPacket(buf, HeaderLen, len(wire), segSize)
	if !ok {
		t.Fatal("CompactSuperPacket rejected a valid ECN TCP super-packet")
	}
	if outHdr.GSOType != GSOTCPv4|GSOECN {
		t.Fatalf("compacted GSOType = %#x, want %#x", outHdr.GSOType, GSOTCPv4|GSOECN)
	}
}

func TestCompactSuperPacketRejectsMismatchedSegmentsWithoutMutation(t *testing.T) {
	const segPay, nSeg = 1000, 3
	fixSegChecksums := func(seg []byte) {
		seg[10], seg[11] = 0, 0
		binary.BigEndian.PutUint16(seg[10:], ^checksumFold(checksumSum(seg[:20], 0)))
		if seg[9] == tcp {
			seg[20+16], seg[20+17] = 0, 0
			sum := pseudoHeaderSum(tcp, seg[12:16], seg[16:20], len(seg)-20)
			binary.BigEndian.PutUint16(seg[20+16:], ^checksumFold(checksumSum(seg[20:], sum)))
		}
	}

	cases := []struct {
		name   string
		mutate func(wire []byte, segSize int)
	}{
		{"forged source ip on seg 1", func(w []byte, s int) { w[s+15] = 99; fixSegChecksums(w[s : 2*s]) }},
		{"different dst ip on seg 1", func(w []byte, s int) { w[s+19] = 99; fixSegChecksums(w[s : 2*s]) }},
		{"different protocol on seg 1", func(w []byte, s int) { w[s+9] = udp; fixSegChecksums(w[s : 2*s]) }},
		{"different sport on seg 1", func(w []byte, s int) { w[s+20] ^= 1; fixSegChecksums(w[s : 2*s]) }},
		{"different dport on seg 1", func(w []byte, s int) { w[s+22] ^= 1; fixSegChecksums(w[s : 2*s]) }},
		{"seq gap on seg 1", func(w []byte, s int) { w[s+27] += 5; fixSegChecksums(w[s : 2*s]) }},
		{"SYN on seg 1", func(w []byte, s int) { w[s+33] |= tcpFlagSYN; fixSegChecksums(w[s : 2*s]) }},
		{"RST on seg 1", func(w []byte, s int) { w[s+33] |= tcpFlagRST; fixSegChecksums(w[s : 2*s]) }},
		{"CWR on seg 1", func(w []byte, s int) { w[s+33] |= tcpFlagCWR; fixSegChecksums(w[s : 2*s]) }},
		{"FIN on seg 0", func(w []byte, s int) { w[33] |= tcpFlagFIN; fixSegChecksums(w[:s]) }},
		{"PSH on middle seg 1", func(w []byte, s int) { w[s+33] |= tcpFlagPSH; fixSegChecksums(w[s : 2*s]) }},
		{"different window on seg 1", func(w []byte, s int) { w[s+35] ^= 1; fixSegChecksums(w[s : 2*s]) }},
		{"different TTL on seg 1", func(w []byte, s int) { w[s+8] = 32; fixSegChecksums(w[s : 2*s]) }},
		{"different ToS on seg 1", func(w []byte, s int) { w[s+1] = 0x04; fixSegChecksums(w[s : 2*s]) }},
		{"fragment on seg 1", func(w []byte, s int) { w[s+6] |= 0x20; fixSegChecksums(w[s : 2*s]) }},
		{"bad ip tot_len on seg 0", func(w []byte, s int) { binary.BigEndian.PutUint16(w[2:4], uint16(s-4)) }},
		{"bad ip tot_len on seg 1", func(w []byte, s int) { binary.BigEndian.PutUint16(w[s+2:s+4], uint16(s-4)) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, buf, segSize := compactedDatagram(t, segPay, nSeg)
			tc.mutate(buf[HeaderLen:], segSize)
			orig := append([]byte(nil), buf...)
			if _, _, ok := CompactSuperPacket(buf, HeaderLen, len(buf)-HeaderLen, segSize); ok {
				t.Fatalf("CompactSuperPacket accepted %s", tc.name)
			}
			if !bytes.Equal(buf, orig) {
				t.Fatalf("CompactSuperPacket mutated buf on rejected case %s", tc.name)
			}
		})
	}

	t.Run("udp different port on seg 1", func(t *testing.T) {
		hdr, sup := testUDPSuperPacket(segPay, 2)
		var b Builder
		wire, segSize, ok := b.Wire(sup, hdr)
		if !ok {
			t.Fatal("Builder failed")
		}
		buf := make([]byte, HeaderLen+len(wire))
		copy(buf[HeaderLen:], wire)
		buf[HeaderLen+segSize+22] ^= 1
		orig := append([]byte(nil), buf...)
		if _, _, ok := CompactSuperPacket(buf, HeaderLen, len(wire), segSize); ok {
			t.Fatal("CompactSuperPacket accepted UDP segments with different dst ports")
		}
		if !bytes.Equal(buf, orig) {
			t.Fatal("CompactSuperPacket mutated buf on rejected UDP case")
		}
	})
}

func TestHeaderOffsetsAndTotalLenValidation(t *testing.T) {
	hdr, sup := testSuperPacket(1000, 2)
	var b Builder
	badStart := hdr
	badStart.CsumStart = 24 // disagrees with IHL=20
	if _, _, ok := b.Wire(sup, badStart); ok {
		t.Fatal("Builder accepted mismatched CsumStart")
	}
	badOff := hdr
	badOff.CsumOffset = 6 // UDP offset on TCP packet
	if _, _, ok := b.Wire(sup, badOff); ok {
		t.Fatal("Builder accepted wrong TCP CsumOffset")
	}

	_, single := testSuperPacket(100, 1)
	csumHdr := Header{Flags: FlagNeedsCsum, CsumStart: 20, CsumOffset: 16}
	badLen := append([]byte(nil), single...)
	binary.BigEndian.PutUint16(badLen[2:4], uint16(len(badLen)-4))
	if CompleteChecksum(badLen, csumHdr) {
		t.Fatal("CompleteChecksum accepted mismatched IPv4 tot_len")
	}
	if CompleteChecksum(single, Header{Flags: FlagNeedsCsum, CsumStart: 20, CsumOffset: 6}) {
		t.Fatal("CompleteChecksum accepted wrong TCP CsumOffset")
	}

	pkt := testWireTCPPacket(1000, 100, tcpFlagACK)
	padded := append(append([]byte(nil), pkt...), 0xaa, 0xbb)
	if _, _, _, _, _, ok := groCandidate(padded); ok {
		t.Fatal("groCandidate accepted packet with trailing bytes past ip.tot_len")
	}
}

func TestBuilderWireRejectsMalformedHeaderLen(t *testing.T) {
	var b Builder
	// Exact failing seed from FuzzBuilderWire: UDP with odd HdrLen=29 (thLen=9).
	udpPkt := make([]byte, 30)
	udpPkt[0] = 0x45
	udpPkt[9] = udp
	if _, _, ok := b.Wire(udpPkt, Header{Flags: FlagNeedsCsum, GSOType: GSOUDPv4, HdrLen: 29, GSOSize: 456, CsumStart: 20, CsumOffset: 6}); ok {
		t.Fatal("Builder accepted UDP super-packet with malformed HdrLen=29")
	}

	// TCP with odd HdrLen=41 (does not match data offset 5 -> 20).
	_, tcpSup := testSuperPacket(100, 2)
	if _, _, ok := b.Wire(tcpSup, Header{Flags: FlagNeedsCsum, GSOType: GSOTCPv4, HdrLen: 41, GSOSize: 100, CsumStart: 20, CsumOffset: 16}); ok {
		t.Fatal("Builder accepted TCP super-packet with odd HdrLen=41")
	}

	// TCP with even HdrLen=44 that disagrees with data offset 5 (20 bytes).
	if _, _, ok := b.Wire(tcpSup, Header{Flags: FlagNeedsCsum, GSOType: GSOTCPv4, HdrLen: 44, GSOSize: 100, CsumStart: 20, CsumOffset: 16}); ok {
		t.Fatal("Builder accepted TCP super-packet whose HdrLen disagrees with TCP data offset")
	}
}

func TestCompactSuperPacketAckSeq(t *testing.T) {
	const segPay, nSeg = 1000, 3
	buildWithOpts := func(ipOpts, tcpOpts []byte) ([]byte, int, int) {
		iphLen := ipv4HeaderLen + len(ipOpts)
		tcphLen := 20 + len(tcpOpts)
		hdrLen := iphLen + tcphLen
		segSize := hdrLen + segPay
		var segs []byte
		for i := 0; i < nSeg; i++ {
			pkt := make([]byte, segSize)
			pkt[0] = 0x40 | byte(iphLen/4)
			binary.BigEndian.PutUint16(pkt[2:], uint16(segSize))
			pkt[8] = 64
			pkt[9] = tcp
			copy(pkt[12:16], []byte{10, 0, 0, 1})
			copy(pkt[16:20], []byte{10, 0, 0, 2})
			copy(pkt[ipv4HeaderLen:], ipOpts)
			binary.BigEndian.PutUint16(pkt[iphLen:], 1234)
			binary.BigEndian.PutUint16(pkt[iphLen+2:], 80)
			binary.BigEndian.PutUint32(pkt[iphLen+4:], uint32(1000+i*segPay))
			binary.BigEndian.PutUint32(pkt[iphLen+8:], 555) // ack_seq
			pkt[iphLen+12] = byte(tcphLen/4) << 4
			flags := byte(tcpFlagACK)
			if i == nSeg-1 {
				flags |= tcpFlagPSH
			}
			pkt[iphLen+13] = flags
			binary.BigEndian.PutUint16(pkt[iphLen+14:], 8192)
			copy(pkt[iphLen+20:], tcpOpts)
			for j := 0; j < segPay; j++ {
				pkt[hdrLen+j] = byte(j)
			}
			binary.BigEndian.PutUint16(pkt[10:], ^checksumFold(checksumSum(pkt[:iphLen], 0)))
			sum := pseudoHeaderSum(tcp, pkt[12:16], pkt[16:20], len(pkt)-iphLen)
			binary.BigEndian.PutUint16(pkt[iphLen+16:], ^checksumFold(checksumSum(pkt[iphLen:], sum)))
			segs = append(segs, pkt...)
		}
		buf := make([]byte, HeaderLen+len(segs))
		copy(buf[HeaderLen:], segs)
		return buf, segSize, iphLen
	}

	for _, tc := range []struct {
		name            string
		ipOpts, tcpOpts []byte
	}{
		{name: "plain fast path", ipOpts: nil, tcpOpts: nil},
		{name: "tcp options generic path", ipOpts: nil, tcpOpts: []byte{1, 1, 1, 1}},
		{name: "ipv4 options generic path", ipOpts: []byte{1, 1, 1, 1}, tcpOpts: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Positive control: matching ack_seq compacts cleanly.
			okBuf, segSize, iphLen := buildWithOpts(tc.ipOpts, tc.tcpOpts)
			hdrLen := segSize - segPay
			hdr, total, ok := CompactSuperPacket(okBuf, HeaderLen, len(okBuf)-HeaderLen, segSize)
			if !ok {
				t.Fatalf("CompactSuperPacket rejected matching ack_seq on %s", tc.name)
			}
			if hdr.Flags != FlagNeedsCsum || hdr.GSOType != GSOTCPv4 ||
				int(hdr.CsumStart) != iphLen || int(hdr.HdrLen) != hdrLen ||
				hdr.CsumOffset != 16 || hdr.GSOSize != segPay {
				t.Fatalf("unexpected virtio header on %s: %+v", tc.name, hdr)
			}
			comp := okBuf[HeaderLen:total]
			if int(binary.BigEndian.Uint16(comp[2:4])) != len(comp) {
				t.Fatalf("compacted tot_len = %d, want %d (%s)", binary.BigEndian.Uint16(comp[2:4]), len(comp), tc.name)
			}
			if sum := checksumFold(checksumSum(comp[:iphLen], 0)); sum != 0xffff {
				t.Fatalf("compacted IPv4 header checksum invalid: %#x (%s)", sum, tc.name)
			}

			// Mismatch on interior segment (seg 1) and final segment (seg 2).
			for _, segIdx := range []int{1, 2} {
				buf, segSize, iphLen := buildWithOpts(tc.ipOpts, tc.tcpOpts)
				seg := buf[HeaderLen+segIdx*segSize : HeaderLen+(segIdx+1)*segSize]
				binary.BigEndian.PutUint32(seg[iphLen+8:], binary.BigEndian.Uint32(seg[iphLen+8:])+1)
				// Recompute TCP checksum so ack_seq is the only difference.
				seg[iphLen+16], seg[iphLen+17] = 0, 0
				sum := pseudoHeaderSum(tcp, seg[12:16], seg[16:20], len(seg)-iphLen)
				binary.BigEndian.PutUint16(seg[iphLen+16:], ^checksumFold(checksumSum(seg[iphLen:], sum)))
				orig := append([]byte(nil), buf...)
				if _, _, ok := CompactSuperPacket(buf, HeaderLen, len(buf)-HeaderLen, segSize); ok {
					t.Fatalf("CompactSuperPacket accepted ack_seq mismatch on seg %d (%s)", segIdx, tc.name)
				}
				if !bytes.Equal(buf, orig) {
					t.Fatalf("CompactSuperPacket mutated buf on rejected seg %d (%s)", segIdx, tc.name)
				}
			}
		})
	}
}

func TestCompleteChecksumGuardsAndUDP(t *testing.T) {
	// Reject ICMP.
	_, icmp := testSuperPacket(64, 1)
	icmp[9] = 1
	if CompleteChecksum(icmp, Header{Flags: FlagNeedsCsum, CsumStart: 20, CsumOffset: 2}) {
		t.Fatal("CompleteChecksum accepted ICMP packet")
	}

	// Reject IPv4 fragment with MF set.
	_, fragMF := testSuperPacket(64, 1)
	fragMF[6] |= 0x20
	if CompleteChecksum(fragMF, Header{Flags: FlagNeedsCsum, CsumStart: 20, CsumOffset: 16}) {
		t.Fatal("CompleteChecksum accepted IPv4 fragment with MF set")
	}

	// Reject IPv4 fragment with non-zero offset.
	_, fragOff := testSuperPacket(64, 1)
	fragOff[7] = 1
	if CompleteChecksum(fragOff, Header{Flags: FlagNeedsCsum, CsumStart: 20, CsumOffset: 16}) {
		t.Fatal("CompleteChecksum accepted IPv4 fragment with non-zero offset")
	}

	// Reject short TCP transport header (< 20 bytes).
	shortTCP := make([]byte, 20+19)
	shortTCP[0] = 0x45
	binary.BigEndian.PutUint16(shortTCP[2:], uint16(len(shortTCP)))
	shortTCP[9] = tcp
	if CompleteChecksum(shortTCP, Header{Flags: FlagNeedsCsum, CsumStart: 20, CsumOffset: 16}) {
		t.Fatal("CompleteChecksum accepted truncated TCP header")
	}

	// Reject short UDP transport header (< 8 bytes).
	shortUDP := make([]byte, 20+7)
	shortUDP[0] = 0x45
	binary.BigEndian.PutUint16(shortUDP[2:], uint16(len(shortUDP)))
	shortUDP[9] = udp
	if CompleteChecksum(shortUDP, Header{Flags: FlagNeedsCsum, CsumStart: 20, CsumOffset: 6}) {
		t.Fatal("CompleteChecksum accepted truncated UDP header")
	}

	// Valid UDP checksum calculation.
	_, udpPkt := testUDPSuperPacket(100, 1)
	udpHdr := Header{Flags: FlagNeedsCsum, CsumStart: 20, CsumOffset: 6}
	if !CompleteChecksum(udpPkt, udpHdr) {
		t.Fatal("CompleteChecksum rejected valid UDP packet")
	}
	if !validChecksum(udpPkt, 20) {
		t.Fatal("CompleteChecksum produced invalid UDP checksum")
	}

	// Valid UDP packet whose computed checksum folds to 0 -> must become 0xffff.
	_, zeroUDP := testUDPSuperPacket(2, 1)
	zeroUDP[26], zeroUDP[27] = 0, 0
	zeroUDP[28], zeroUDP[29] = 0, 0
	base := pseudoHeaderSum(udp, zeroUDP[12:16], zeroUDP[16:20], len(zeroUDP)-20)
	base = checksumSum(zeroUDP[20:], base)
	binary.BigEndian.PutUint16(zeroUDP[28:], ^checksumFold(base))
	if !CompleteChecksum(zeroUDP, udpHdr) {
		t.Fatal("CompleteChecksum rejected zero-checksum UDP packet")
	}
	if got := binary.BigEndian.Uint16(zeroUDP[26:]); got != 0xffff {
		t.Fatalf("UDP zero checksum = %#x, want 0xffff", got)
	}
}

func TestInboundGRORejectsHeaderLengthMismatch(t *testing.T) {
	const headroom = HeaderLen
	feed := func(g *GRO, pkt []byte) bool {
		buf := make([]byte, headroom+len(pkt))
		copy(buf[headroom:], pkt)
		return g.Add(buf, headroom, len(pkt))
	}

	// Shorter final segment with longer TCP header (40 -> 44 bytes).
	var g1 GRO
	if !feed(&g1, testTCPPacketWithOptions(1000, nil, 1000, tcpFlagACK)) {
		t.Fatal("first packet rejected")
	}
	if feed(&g1, testTCPPacketWithOptions(2000, []byte{1, 1, 1, 1}, 500, tcpFlagPSH|tcpFlagACK)) {
		t.Fatal("GRO accepted shorter final segment with longer header")
	}

	// Shorter final segment with shorter TCP header (44 -> 40 bytes).
	var g2 GRO
	if !feed(&g2, testTCPPacketWithOptions(1000, []byte{1, 1, 1, 1}, 1000, tcpFlagACK)) {
		t.Fatal("first packet with options rejected")
	}
	if feed(&g2, testTCPPacketWithOptions(2000, nil, 500, tcpFlagPSH|tcpFlagACK)) {
		t.Fatal("GRO accepted shorter final segment with shorter header")
	}
}
