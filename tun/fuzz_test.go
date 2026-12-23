// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package tun

import (
	"bytes"
	"testing"
)

func FuzzBuilderWire(f *testing.F) {
	hdr, sup := testSuperPacket(1000, 2)
	f.Add(sup, hdr.GSOType, hdr.HdrLen, hdr.GSOSize, hdr.CsumStart, hdr.CsumOffset)
	uhdr, usup := testUDPSuperPacket(500, 2)
	f.Add(usup, uhdr.GSOType, uhdr.HdrLen, uhdr.GSOSize, uhdr.CsumStart, uhdr.CsumOffset)
	f.Add([]byte{}, uint8(GSOTCPv4), uint16(40), uint16(1000), uint16(20), uint16(16))

	var b Builder
	f.Fuzz(func(t *testing.T, data []byte, gsoType uint8, hdrLen, gsoSize, csumStart, csumOffset uint16) {
		h := Header{
			Flags:      FlagNeedsCsum,
			GSOType:    gsoType,
			HdrLen:     hdrLen,
			GSOSize:    gsoSize,
			CsumStart:  csumStart,
			CsumOffset: csumOffset,
		}
		wire, segSize, ok := b.Wire(data, h)
		if !ok {
			return
		}
		if segSize <= 0 || len(wire) == 0 {
			t.Fatalf("Wire accepted empty result: segSize=%d len=%d", segSize, len(wire))
		}
	})
}

func FuzzCompactSuperPacket(f *testing.F) {
	var b Builder
	hdr, sup := testSuperPacket(1000, 2)
	twire, tseg, _ := b.Wire(sup, hdr)
	f.Add(twire, tseg)
	uhdr, usup := testUDPSuperPacket(500, 2)
	uwire, useg, _ := b.Wire(usup, uhdr)
	f.Add(uwire, useg)
	f.Add([]byte{0x45, 0x00, 0x00, 0x28}, 20)

	f.Fuzz(func(t *testing.T, data []byte, seg int) {
		work := make([]byte, HeaderLen+len(data))
		copy(work[HeaderLen:], data)
		orig := append([]byte(nil), work...)
		_, n, ok := CompactSuperPacket(work, HeaderLen, len(data), seg)
		if !ok {
			if !bytes.Equal(work, orig) {
				t.Fatal("CompactSuperPacket mutated buf when returning false")
			}
			return
		}
		if n <= HeaderLen || n > len(work) {
			t.Fatalf("CompactSuperPacket returned out-of-range length %d (buf %d)", n, len(work))
		}
	})
}

func FuzzGROAdd(f *testing.F) {
	f.Add(testWireTCPPacket(1000, 1000, tcpFlagACK), testWireTCPPacket(2000, 500, tcpFlagPSH|tcpFlagACK))
	f.Add([]byte{}, []byte{0x45})

	f.Fuzz(func(t *testing.T, p1, p2 []byte) {
		var g GRO
		dev := &fakeWriter{}
		b1 := make([]byte, HeaderLen+len(p1))
		copy(b1[HeaderLen:], p1)
		b2 := make([]byte, HeaderLen+len(p2))
		copy(b2[HeaderLen:], p2)
		g.Add(b1, HeaderLen, len(p1))
		g.Add(b2, HeaderLen, len(p2))
		_ = g.Flush(dev)
	})
}

func FuzzCompleteChecksum(f *testing.F) {
	_, sup := testSuperPacket(100, 1)
	f.Add(sup, uint16(20), uint16(16))
	f.Add([]byte{}, uint16(20), uint16(16))

	f.Fuzz(func(t *testing.T, pkt []byte, start, off uint16) {
		work := append([]byte(nil), pkt...)
		CompleteChecksum(work, Header{Flags: FlagNeedsCsum, CsumStart: start, CsumOffset: off})
	})
}
