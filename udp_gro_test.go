// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"bytes"
	"net"
	"testing"

	"golang.org/x/net/ipv4"
)

// buildGROMessage fabricates one received datagram carrying nPackets contiguous
// IP packets of size seg, flagged as coalesced with UDP_GRO.
func buildGROMessage(seg, nPackets, headroom int) (ipv4.Message, [][]byte) {
	raw := make([]byte, headroom+seg*nPackets)
	payload := raw[headroom:]
	for i := 0; i < nPackets; i++ {
		pkt := payload[i*seg : (i+1)*seg]
		pkt[0] = 0x45
		pkt[9] = 6
		pkt[seg-1] = byte(i + 1) // marker at the tail
	}
	m := ipv4.Message{
		Buffers: [][]byte{payload},
		N:       seg * nPackets,
		OOB:     appendGROSize(nil, seg),
		Addr:    &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9000},
	}
	m.NN = len(m.OOB)
	return m, [][]byte{raw}
}

// TestReceiverSplitsGRODatagram verifies that a coalesced datagram is split into
// one write-ready buffer per IP packet, each with independent headroom, and that
// the device can stamp a virtio header into every one without clobbering a
// neighbour.
func TestReceiverSplitsGRODatagram(t *testing.T) {
	const seg, n = 1420, 4
	r := &udpBatchReceiver{
		headroom: virtioNetHdrLen,
		arena:    make([]byte, 0, maxDatagramSize),
		raw:      make([][]byte, maxUDPRecvBatch),
	}

	msg, backing := buildGROMessage(seg, n, virtioNetHdrLen)
	r.raw[0] = backing[0]
	msgs := []ipv4.Message{msg}

	bufs := r.packets(msgs, 0)
	if len(bufs) != n {
		t.Fatalf("split into %d packets, want %d", len(bufs), n)
	}

	for i, buf := range bufs {
		if len(buf) != virtioNetHdrLen+seg {
			t.Fatalf("packet %d buffer length = %d, want %d", i, len(buf), virtioNetHdrLen+seg)
		}
		// Simulate the device writing a full virtio header over each packet.
		marker := byte(0xA0 + i)
		for j := 0; j < virtioNetHdrLen; j++ {
			buf[j] = marker
		}
		if buf[virtioNetHdrLen] != 0x45 {
			t.Fatalf("packet %d lost its IP header after header stamp", i)
		}
		if got := buf[len(buf)-1]; got != byte(i+1) {
			t.Fatalf("packet %d tail = %d, want %d", i, got, i+1)
		}
	}

	// Header stamps must have stayed within each packet's own headroom.
	for i, buf := range bufs {
		for j := 0; j < virtioNetHdrLen; j++ {
			if buf[j] != byte(0xA0+i) {
				t.Fatalf("packet %d headroom byte %d corrupted: %#x", i, j, buf[j])
			}
		}
	}
}

// TestReceiverPassesThroughSingleDatagram verifies the common case: a datagram
// that was not coalesced is handed on without copying.
func TestReceiverPassesThroughSingleDatagram(t *testing.T) {
	const seg = 1420
	r := &udpBatchReceiver{
		headroom: virtioNetHdrLen,
		arena:    make([]byte, 0, maxDatagramSize),
		raw:      make([][]byte, maxUDPRecvBatch),
	}

	raw := make([]byte, virtioNetHdrLen+seg)
	raw[virtioNetHdrLen] = 0x45
	r.raw[0] = raw
	msg := ipv4.Message{
		Buffers: [][]byte{raw[virtioNetHdrLen:]},
		N:       seg,
		Addr:    &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9000},
	}

	bufs := r.packets([]ipv4.Message{msg}, 0)
	if len(bufs) != 1 {
		t.Fatalf("got %d buffers, want 1", len(bufs))
	}
	if len(r.arena) != 0 {
		t.Fatalf("single datagram was copied into the arena (%d bytes)", len(r.arena))
	}
	if &bufs[0][0] != &raw[0] {
		t.Fatalf("single datagram was not passed through zero-copy")
	}
	if !bytes.Equal(bufs[0][virtioNetHdrLen:], raw[virtioNetHdrLen:]) {
		t.Fatalf("payload changed")
	}
}

// TestReceiverSplitArenaPersistsAcrossBatch ensures splitting several coalesced
// datagrams in one batch does not reuse each other's memory.
func TestReceiverSplitArenaPersistsAcrossBatch(t *testing.T) {
	const seg, n = 1000, 3
	r := &udpBatchReceiver{
		headroom: virtioNetHdrLen,
		arena:    make([]byte, 0, maxDatagramSize),
		raw:      make([][]byte, maxUDPRecvBatch),
		split:    make([][]byte, 0, maxUDPRecvBatch),
	}

	var msgs []ipv4.Message
	for i := 0; i < 3; i++ {
		m, backing := buildGROMessage(seg, n, virtioNetHdrLen)
		// Give each datagram a distinct marker so cross-talk is visible.
		payload := m.Buffers[0]
		for j := 0; j < n; j++ {
			payload[j*seg+2] = byte(0x10 * (i + 1))
		}
		r.raw[i] = backing[0]
		msgs = append(msgs, m)
	}

	var all [][]byte
	for i := range msgs {
		all = append(all, r.packets(msgs, i)...)
	}
	if len(all) != 9 {
		t.Fatalf("got %d buffers, want 9", len(all))
	}
	for i, buf := range all {
		want := byte(0x10 * (i/3 + 1))
		if got := buf[virtioNetHdrLen+2]; got != want {
			t.Fatalf("buffer %d carries marker %#x, want %#x (arena aliased)", i, got, want)
		}
	}
}

func TestReceiverPacketsAreAllocationFree(t *testing.T) {
	const seg = 1420
	r := &udpBatchReceiver{
		headroom: virtioNetHdrLen,
		arena:    make([]byte, 0, maxDatagramSize),
		raw:      make([][]byte, maxUDPRecvBatch),
		split:    make([][]byte, 0, maxUDPRecvBatch),
	}

	raw := make([]byte, virtioNetHdrLen+seg)
	r.raw[0] = raw
	singleMsgs := []ipv4.Message{{
		Buffers: [][]byte{raw[virtioNetHdrLen:]},
		N:       seg,
	}}
	if allocs := testing.AllocsPerRun(100, func() {
		bufs := r.packets(singleMsgs, 0)
		if len(bufs) != 1 {
			t.Fatalf("got %d buffers, want 1", len(bufs))
		}
	}); allocs != 0 {
		t.Fatalf("packets(single) allocates %v times per call, want 0", allocs)
	}

	groMsg, groBacking := buildGROMessage(seg, 4, virtioNetHdrLen)
	r.raw[1] = groBacking[0]
	groMsgs := []ipv4.Message{singleMsgs[0], groMsg}
	r.packets(groMsgs, 1)
	r.resetArena()
	if allocs := testing.AllocsPerRun(100, func() {
		r.resetArena()
		bufs := r.packets(groMsgs, 1)
		if len(bufs) != 4 {
			t.Fatalf("got %d buffers, want 4", len(bufs))
		}
	}); allocs != 0 {
		t.Fatalf("packets(gro) allocates %v times per call, want 0", allocs)
	}
}
