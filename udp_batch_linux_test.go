// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestUDPBatchSenderSendmmsg(t *testing.T) {
	server := listenUDPTestSocket(t)
	defer server.Close()

	client := listenUDPTestSocket(t)
	defer client.Close()

	sender := newUDPBatchSender(client, false)

	dst := server.LocalAddr().(*net.UDPAddr)
	packetCount := maxUDPSendBatch*2 + 3
	packets := make([]udpPacket, packetCount)
	for i := range packets {
		packets[i] = udpPacket{
			data: []byte{byte(i)},
			addr: dst,
		}
	}
	n, err := sender.WriteBatch(packets)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(packets) {
		t.Fatalf("WriteBatch sent %d packets, want %d", n, len(packets))
	}

	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	for _, packet := range packets {
		n, _, err := server.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := buf[:n], packet.data; !bytes.Equal(got, want) {
			t.Fatalf("ReadFromUDP = %v, want %v", got, want)
		}
	}
}

func TestGSOControlMessageRoundTrip(t *testing.T) {
	for _, seg := range []int{1, 1420, 1472, 8192, 65535} {
		control := appendGSOSize(nil, seg)

		hdr, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			t.Fatalf("seg=%d: parse: %v", seg, err)
		}
		if hdr.Level != unix.SOL_UDP || hdr.Type != unix.UDP_SEGMENT {
			t.Fatalf("seg=%d: unexpected header level=%d type=%d", seg, hdr.Level, hdr.Type)
		}
		if len(data) < 2 {
			t.Fatalf("seg=%d: control data too short: %d", seg, len(data))
		}
		if got := int(binary.NativeEndian.Uint16(data[:2])); got != seg {
			t.Fatalf("seg=%d: round-tripped %d", seg, got)
		}
		if len(rest) != 0 {
			t.Fatalf("seg=%d: %d trailing bytes", seg, len(rest))
		}
	}
}

func TestGSOSizeFromOOB(t *testing.T) {
	if got := gsoSizeFromOOB(nil); got != 0 {
		t.Fatalf("empty OOB = %d, want 0", got)
	}
	// The kernel reports received coalescing as UDP_GRO, not UDP_SEGMENT.
	gro := appendGROSize(nil, 1400)
	if got := gsoSizeFromOOB(gro); got != 1400 {
		t.Fatalf("GRO size = %d, want 1400", got)
	}
	// A UDP_SEGMENT message (send-side only) must not be mistaken for GRO.
	if got := gsoSizeFromOOB(appendGSOSize(nil, 1400)); got != 0 {
		t.Fatalf("send-side control parsed as GRO size %d, want 0", got)
	}
	// Two control messages: the GRO one must still be found.
	combined := appendGROSize(appendGSOSize(nil, 1), 1472)
	if got := gsoSizeFromOOB(combined); got != 1472 {
		t.Fatalf("GRO size from combined OOB = %d, want 1472", got)
	}
}

// TestCoalesceGroupsRuns checks that same-sized packets for one peer collapse
// into a single UDP_SEGMENT message and that a size change breaks the run.
func TestCoalesceGroupsRuns(t *testing.T) {
	conn := listenUDPTestSocket(t)
	defer conn.Close()

	sender := newUDPBatchSender(conn, true)
	dst := conn.LocalAddr().(*net.UDPAddr)

	mk := func(n int, b byte) udpPacket {
		return udpPacket{data: bytes.Repeat([]byte{b}, n), addr: dst}
	}
	packets := []udpPacket{
		mk(1420, 1), mk(1420, 2), mk(1420, 3), // one run
		mk(100, 4),             // too small to pair with 1420
		mk(100, 5), mk(100, 6), // another run
	}

	msgs, counts := sender.coalesce(packets)
	if len(msgs) != 2 {
		t.Fatalf("coalesce produced %d messages, want 2", len(msgs))
	}
	if want := []int{3, 3}; !slices.Equal(counts, want) {
		t.Fatalf("counts = %v, want %v", counts, want)
	}
	for _, m := range msgs {
		if len(m.OOB) == 0 && len(m.Buffers[0]) > 100 {
			t.Fatalf("coalesced message has no UDP_SEGMENT control")
		}
	} // The first message must concatenate the three payloads in order.
	first := msgs[0].Buffers[0]
	if len(first) != 3*1420 {
		t.Fatalf("first message length = %d, want %d", len(first), 3*1420)
	}
	for i := 0; i < 3; i++ {
		if first[i*1420] != byte(i+1) {
			t.Fatalf("segment %d starts with %d, want %d", i, first[i*1420], i+1)
		}
	}
	if got := udpSegmentSize(msgs[0].OOB); got != 1420 {
		t.Fatalf("first message segment size = %d, want 1420", got)
	}
}

// TestUDPBatchSenderGSOEndToEnd sends mixed-sized packets through the real
// sendmmsg path and verifies the receiver sees exactly the original datagrams.
func TestUDPBatchSenderGSOEndToEnd(t *testing.T) {
	server := listenUDPTestSocket(t)
	defer server.Close()
	client := listenUDPTestSocket(t)
	defer client.Close()

	sender := newUDPBatchSender(client, true)
	dst := server.LocalAddr().(*net.UDPAddr)

	var packets []udpPacket
	for i := 0; i < 40; i++ {
		size := 1420
		if i%10 == 9 {
			size = 400
		}
		data := make([]byte, size)
		for j := range data {
			data[j] = byte(i)
		}
		packets = append(packets, udpPacket{data: data, addr: dst})
	}

	n, err := sender.WriteBatch(packets)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(packets) {
		t.Fatalf("WriteBatch sent %d, want %d", n, len(packets))
	}

	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Datagrams arrive individually: UDP_SEGMENT is reassembled by the kernel
	// before delivery, so the receiver must see one datagram per packet.
	buf := make([]byte, 1<<16)
	for i := range packets {
		got, _, err := server.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if got != len(packets[i].data) {
			t.Fatalf("packet %d length = %d, want %d", i, got, len(packets[i].data))
		}
		if buf[0] != byte(i) || buf[got-1] != byte(i) {
			t.Fatalf("packet %d content corrupted", i)
		}
	}
}

func TestUDPBatchReceiverRecvmmsg(t *testing.T) {
	server := listenUDPTestSocket(t)
	defer server.Close()

	client := listenUDPTestSocket(t)
	defer client.Close()

	receiver := newUDPBatchReceiver(server, false, 0)

	dst := server.LocalAddr().(*net.UDPAddr)
	packetCount := maxUDPRecvBatch + 3 // more than one batch to exercise reuse
	packets := make([][]byte, packetCount)
	for i := range packets {
		packets[i] = []byte{byte(i), 0xaa, byte(i)}
		if _, err := client.WriteToUDP(packets[i], dst); err != nil {
			t.Fatal(err)
		}
	}

	// Drain all sent datagrams across however many readBatch calls it takes.
	got := make(map[byte][]byte, packetCount)
	deadline := time.Now().Add(2 * time.Second)
	for len(got) < packetCount && time.Now().Before(deadline) {
		if err := server.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		msgs, err := receiver.readBatch()
		if err != nil && len(msgs) == 0 {
			// Transient timeout with no partial batch; keep waiting for the rest.
			continue
		}
		for i := range msgs {
			msg := &msgs[i]
			if msg.N <= 0 || len(msg.Buffers[0]) < msg.N {
				continue
			}
			payload := msg.Buffers[0][:msg.N]
			if msg.Addr == nil {
				t.Fatalf("received datagram with nil Addr")
			}
			// Every datagram must arrive from the client socket.
			if got := msg.Addr.String(); got != client.LocalAddr().String() {
				t.Fatalf("Addr = %s, want %s", got, client.LocalAddr().String())
			}
			if len(payload) < 1 {
				continue
			}
			got[payload[0]] = append([]byte(nil), payload...)
		}
	}

	if len(got) != packetCount {
		t.Fatalf("readBatch received %d unique datagrams, want %d", len(got), packetCount)
	}
	for i := range packets {
		want := packets[i]
		g, ok := got[byte(i)]
		if !ok {
			t.Fatalf("datagram %d missing from readBatch results", i)
		}
		if !bytes.Equal(g, want) {
			t.Fatalf("datagram %d = %v, want %v", i, g, want)
		}
	}
}

func listenUDPTestSocket(t *testing.T) *net.UDPConn {
	t.Helper()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("local UDP sockets are not permitted in this environment: %v", err)
		}
		t.Fatal(err)
	}
	conn.SetReadBuffer(4 << 20)
	conn.SetWriteBuffer(4 << 20)
	return conn
}

// TestUDPBatchReceiverSyscallError covers the shutdown crash: when recvmmsg
// fails for a reason other than EAGAIN, x/net returns the raw syscall result
// (-1) alongside the error. Slicing the message slice by that panicked with
// "slice bounds out of range [:-1]".
//
// The failure is provoked with a connected UDP socket whose peer has closed, so
// the next receive reports ECONNREFUSED from the ICMP port-unreachable.
func TestUDPBatchReceiverSyscallError(t *testing.T) {
	peerAddr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUDP("udp4", peerAddr)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("local UDP sockets are not permitted in this environment: %v", err)
		}
		t.Fatal(err)
	}
	target := listener.LocalAddr().(*net.UDPAddr)
	listener.Close() // nothing listening, so the send provokes an ICMP unreachable

	conn, err := net.DialUDP("udp4", nil, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}

	receiver := newUDPBatchReceiver(conn, false, virtioNetHdrLen)
	var msgs []ipv4.Message
	// The ICMP error is delivered asynchronously, so retry briefly.
	for attempt := 0; attempt < 50; attempt++ {
		msgs, err = receiver.readBatch()
		if err != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err == nil {
		t.Skip("no syscall error surfaced; cannot exercise the failure path here")
	}

	// The important property: a negative syscall result must never become a
	// negative slice bound. Before the fix this call panicked.
	if len(msgs) != 0 {
		t.Fatalf("readBatch returned %d messages on error, want 0", len(msgs))
	}
}

// TestUDPBatchSenderSyscallError is the send-side counterpart: a failed
// sendmmsg must not rewind the send loop or slice packets at a negative index.
func TestUDPBatchSenderSyscallError(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("local UDP sockets are not permitted in this environment: %v", err)
		}
		t.Fatal(err)
	}
	dst := peer.LocalAddr().(*net.UDPAddr)
	peer.Close() // nothing listening, so writes provoke an ICMP unreachable

	// Use a connected UDP socket with a non-nil Addr (required by x/net) so
	// repeated sends to the closed peer surface the raw ICMP ECONNREFUSED
	// syscall error (-1) from sendmmsg rather than net.ErrClosed from a closed
	// Go socket.
	conn, err := net.DialUDP("udp4", nil, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	sender := newUDPBatchSender(conn, false)
	packets := []udpPacket{{data: []byte{1}, addr: dst}}

	for attempt := 0; attempt < 50; attempt++ {
		sent, err := sender.WriteBatch(packets)
		if sent < 0 {
			t.Fatalf("WriteBatch returned negative count %d", sent)
		}
		if sent > len(packets) {
			t.Fatalf("WriteBatch returned %d, more than the %d packets given", sent, len(packets))
		}
		if err != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Skip("no ICMP ECONNREFUSED surfaced; cannot exercise the failure path here")
}

func TestShouldDisableGSO(t *testing.T) {
	conn := listenUDPTestSocket(t)
	defer conn.Close()
	sender := newUDPBatchSender(conn, true)

	plain := []ipv4.Message{{}}
	segmented := []ipv4.Message{{OOB: appendGSOSize(nil, 1420)}}

	// Ordinary unsegmented EMSGSIZE/EINVAL/EIO must NOT disable GSO. A
	// segmented EIO is how Linux rejects UDP_SEGMENT on a route whose egress
	// device lacks NETIF_F_GSO_UDP_L4, so that must disable it.
	for _, err := range []error{unix.EMSGSIZE, unix.EINVAL, unix.EIO} {
		if sender.shouldDisableGSO(plain, 0, err) {
			t.Fatalf("unsegmented %v wrongly disabled GSO", err)
		}
		if !sender.shouldDisableGSO(segmented, 0, err) {
			t.Fatalf("segmented %v failed to disable GSO", err)
		}
	}
	// Global unsupported errors disable GSO regardless of OOB.
	for _, err := range []error{unix.EOPNOTSUPP, unix.ENOPROTOOPT} {
		if !sender.shouldDisableGSO(plain, 0, err) {
			t.Fatalf("global %v failed to disable GSO", err)
		}
	}
	// Transient errors never disable GSO.
	for _, err := range []error{unix.EAGAIN, unix.ENOBUFS} {
		if sender.shouldDisableGSO(segmented, 0, err) {
			t.Fatalf("transient %v wrongly disabled GSO", err)
		}
	}
}

func TestEnsureBufsExponentialGrowth(t *testing.T) {
	conn := listenUDPTestSocket(t)
	defer conn.Close()
	sender := newUDPBatchSender(conn, false)
	initial := cap(sender.bufs)
	sender.ensureBufs(initial + 1)
	if got, want := cap(sender.bufs), initial*2; got < want {
		t.Fatalf("ensureBufs(%d) cap = %d, want at least %d", initial+1, got, want)
	}
}

func TestUDPBatchSenderBuiltSuperPacketEndToEnd(t *testing.T) {
	server := listenUDPTestSocket(t)
	defer server.Close()
	client := listenUDPTestSocket(t)
	defer client.Close()

	sender := newUDPBatchSender(client, true)
	dst := server.LocalAddr().(*net.UDPAddr)

	const segSize = 1420
	built := make([]byte, 3*segSize)
	for i := 0; i < 3; i++ {
		built[i*segSize] = byte(0xC0 + i)
	}
	n, err := sender.WriteBatch([]udpPacket{{data: built, addr: dst, gso: segSize}})
	if err != nil {
		t.Fatalf("WriteBatch built super-packet: %v", err)
	}
	if n != 1 {
		t.Fatalf("WriteBatch sent %d, want 1", n)
	}
	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1<<16)
	for i := 0; i < 3; i++ {
		got, _, err := server.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("segment %d: %v", i, err)
		}
		if got != segSize || buf[0] != byte(0xC0+i) {
			t.Fatalf("segment %d = (len %d, first %#x), want (%d, %#x)", i, got, buf[0], segSize, byte(0xC0+i))
		}
	}
}

func TestCoalesceIsAllocationFree(t *testing.T) {
	conn := listenUDPTestSocket(t)
	defer conn.Close()

	dst := conn.LocalAddr().(*net.UDPAddr)
	payload := bytes.Repeat([]byte{0x45}, 1420)
	packets := []udpPacket{
		{data: payload, addr: dst},
		{data: payload, addr: dst},
		{data: payload, addr: dst},
		{data: payload[:400], addr: dst},
	}

	for _, gso := range []bool{false, true} {
		sender := newUDPBatchSender(conn, gso)
		// Warm up once, then verify steady-state batches allocate nothing.
		sender.coalesce(packets)
		if allocs := testing.AllocsPerRun(100, func() {
			msgs, counts := sender.coalesce(packets)
			if len(msgs) == 0 || len(counts) == 0 {
				t.Fatal("coalesce returned empty batch")
			}
		}); allocs != 0 {
			t.Fatalf("coalesce(gso=%v) allocates %v times per call, want 0", gso, allocs)
		}
	}
}

// TestWriteUnbatchedDeliversEveryPacket covers the fallback path taken when a
// kernel rejects a UDP_SEGMENT super-packet: every packet must still arrive,
// exactly once, as an ordinary datagram.
func TestWriteUnbatchedDeliversEveryPacket(t *testing.T) {
	server := listenUDPTestSocket(t)
	defer server.Close()
	client := listenUDPTestSocket(t)
	defer client.Close()

	sender := newUDPBatchSender(client, false)
	dst := server.LocalAddr().(*net.UDPAddr)

	const n = maxUDPSendBatch*2 + 5 // more than one full batch
	packets := make([]udpPacket, n)
	for i := range packets {
		packets[i] = udpPacket{data: []byte{byte(i), byte(i >> 8)}, addr: dst}
	}

	sent, err := sender.writeUnbatched(packets, 0)
	if err != nil {
		t.Fatalf("writeUnbatched: %v", err)
	}
	if sent != n {
		t.Fatalf("writeUnbatched sent %d, want %d", sent, n)
	}

	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	seen := make(map[int]bool, n)
	buf := make([]byte, 32)
	for i := 0; i < n; i++ {
		m, _, err := server.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if m != 2 {
			t.Fatalf("packet %d length = %d, want 2", i, m)
		}
		idx := int(buf[0]) | int(buf[1])<<8
		if seen[idx] {
			t.Fatalf("packet %d (index %d) delivered more than once", i, idx)
		}
		seen[idx] = true
	}
	if len(seen) != n {
		t.Fatalf("delivered %d unique packets, want %d", len(seen), n)
	}
}

// TestWriteUnbatchedResumesFromOffset checks that the start offset used by the
// GSO-fallback retry is honoured, so already-sent packets are not resent.
func TestWriteUnbatchedResumesFromOffset(t *testing.T) {
	server := listenUDPTestSocket(t)
	defer server.Close()
	client := listenUDPTestSocket(t)
	defer client.Close()

	sender := newUDPBatchSender(client, false)
	dst := server.LocalAddr().(*net.UDPAddr)
	packets := []udpPacket{
		{data: []byte{0}, addr: dst},
		{data: []byte{1}, addr: dst},
		{data: []byte{2}, addr: dst},
	}

	sent, err := sender.writeUnbatched(packets, 2)
	if err != nil {
		t.Fatalf("writeUnbatched: %v", err)
	}
	if sent != 3 {
		t.Fatalf("writeUnbatched from offset 2 sent %d total, want 3", sent)
	}

	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	m, _, err := server.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if m != 1 || buf[0] != 2 {
		t.Fatalf("received %v, want only packet 2", buf[:m])
	}
	// No more packets should follow.
	_ = server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := server.ReadFromUDP(buf); err == nil {
		t.Fatal("a packet before the start offset was resent")
	}
}

// TestCoalescePassesBuiltSuperPacketThrough verifies a super-packet the TUN
// side already built is sent as one message with its own segment size and
// without being copied or merged with its neighbours.
func TestCoalescePassesBuiltSuperPacketThrough(t *testing.T) {
	conn := listenUDPTestSocket(t)
	defer conn.Close()

	sender := newUDPBatchSender(conn, true)
	dst := conn.LocalAddr().(*net.UDPAddr)

	built := make([]byte, 3*1420)
	for i := 0; i < 3; i++ {
		built[i*1420] = 0x45
		built[i*1420+1] = byte(i + 1)
	}
	single := func(b byte) udpPacket {
		return udpPacket{data: bytes.Repeat([]byte{b}, 1420), addr: dst}
	}
	packets := []udpPacket{single(1), {data: built, addr: dst, gso: 1420}, single(2)}

	msgs, counts := sender.coalesce(packets)
	if len(msgs) != 3 {
		t.Fatalf("coalesce produced %d messages, want 3 (a built super-packet is not merged)", len(msgs))
	}
	if want := []int{1, 1, 1}; !slices.Equal(counts, want) {
		t.Fatalf("counts = %v, want %v", counts, want)
	}
	if got := udpSegmentSize(msgs[1].OOB); got != 1420 {
		t.Fatalf("built super-packet segment size = %d, want 1420", got)
	}
	if &msgs[1].Buffers[0][0] != &built[0] {
		t.Fatal("built super-packet was copied instead of sent as it is")
	}
	if len(msgs[1].Buffers[0]) != len(built) {
		t.Fatalf("built super-packet length = %d, want %d", len(msgs[1].Buffers[0]), len(built))
	}
}

// TestCoalesceSplitsBuiltSuperPacketWithoutGSO verifies that when segmentation
// is unavailable a built super-packet goes out as its individual segments
// rather than as one oversized datagram.
func TestCoalesceSplitsBuiltSuperPacketWithoutGSO(t *testing.T) {
	conn := listenUDPTestSocket(t)
	defer conn.Close()

	sender := newUDPBatchSender(conn, false)
	dst := conn.LocalAddr().(*net.UDPAddr)

	built := make([]byte, 3*1420)
	for i := 0; i < 3; i++ {
		built[i*1420] = byte(0xA0 + i)
	}
	packets := []udpPacket{{data: built, addr: dst, gso: 1420}}

	msgs, counts := sender.coalesce(packets)
	if len(msgs) != 3 {
		t.Fatalf("coalesce produced %d messages, want 3 segments", len(msgs))
	}
	for i, m := range msgs {
		if len(m.OOB) != 0 {
			t.Fatalf("segment %d carries a control message without GSO", i)
		}
		if len(m.Buffers[0]) != 1420 {
			t.Fatalf("segment %d length = %d, want 1420", i, len(m.Buffers[0]))
		}
		if m.Buffers[0][0] != byte(0xA0+i) {
			t.Fatalf("segment %d starts with %#x, want %#x", i, m.Buffers[0][0], byte(0xA0+i))
		}
	}
	// Only the last segment completes the input packet, so a partial send
	// retries from the right packet.
	if want := []int{0, 0, 1}; !slices.Equal(counts, want) {
		t.Fatalf("counts = %v, want %v", counts, want)
	}
}

// TestWriteBatchSplitsBuiltSuperPacketOnGSORejection verifies that a built
// super-packet still reaches the peer as separate datagrams when the kernel
// cannot segment, which is the fallback path taken on EMSGSIZE/EINVAL.
func TestWriteBatchSplitsBuiltSuperPacketOnGSORejection(t *testing.T) {
	server := listenUDPTestSocket(t)
	defer server.Close()
	client := listenUDPTestSocket(t)
	defer client.Close()

	sender := newUDPBatchSender(client, true)
	dst := server.LocalAddr().(*net.UDPAddr)

	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	const segSize = 1420
	built := make([]byte, 3*segSize)
	for i := 0; i < 3; i++ {
		built[i*segSize] = byte(0xB0 + i)
	}
	// Force the fallback the same way a GSO rejection does.
	n, err := sender.writeUnbatched([]udpPacket{{data: built, addr: dst, gso: segSize}}, 0)
	if err != nil {
		t.Fatalf("writeUnbatched: %v", err)
	}
	if n != 1 {
		t.Fatalf("writeUnbatched sent %d packets, want 1 (its segments)", n)
	}

	buf := make([]byte, 1<<16)
	for i := 0; i < 3; i++ {
		got, _, err := server.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("segment %d: %v", i, err)
		}
		if got != segSize {
			t.Fatalf("segment %d length = %d, want %d", i, got, segSize)
		}
		if buf[0] != byte(0xB0+i) {
			t.Fatalf("segment %d starts with %#x, want %#x", i, buf[0], byte(0xB0+i))
		}
	}
}

// TestDisableGSOLogsOnce checks that the one-time fallback to unbatched sends
// is reported so an operator can see GSO was disabled by the kernel.
func TestDisableGSOLogsOnce(t *testing.T) {
	conn := listenUDPTestSocket(t)
	defer conn.Close()
	sender := newUDPBatchSender(conn, true)
	var lines []string
	sender.logf = func(format string, args ...interface{}) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	sender.disableGSO(unix.EIO)
	sender.disableGSO(unix.EIO)
	if sender.gsoEnabled {
		t.Fatal("GSO still enabled after disableGSO")
	}
	if len(lines) != 1 {
		t.Fatalf("logged %d lines, want 1: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "disabling GSO") || !strings.Contains(lines[0], "input/output error") {
		t.Fatalf("unexpected log line: %q", lines[0])
	}
}
