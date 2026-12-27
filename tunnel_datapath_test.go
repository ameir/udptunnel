// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ameir/udptunnel/tun"
)

type fakeTunPacket struct {
	hdr  tun.Header
	data []byte
}

// fakeTUN is an in-memory stand-in for the tun package's device. It lets a
// test drive the forwarding goroutines without root, a real TUN device, or a
// network namespace. Packets are queued and recorded without a virtio header,
// since a fake cannot offload; the write path's header space is still checked.
type fakeTUN struct {
	mu       sync.Mutex
	in       []fakeTunPacket // queued packets for ReadPacket to hand out
	written  [][]byte        // payloads handed to WritePacket (virtio header stripped)
	headers  []tun.Header
	readErr  error // returned by ReadPacket once the queue is empty, if set
	writeErr error // returned by WritePacket, if set
	closed   chan struct{}
	closeOne sync.Once
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{closed: make(chan struct{})}
}

func (f *fakeTUN) ReadPacket() (tun.Header, []byte, error) {
	for {
		f.mu.Lock()
		if len(f.in) > 0 {
			pkt := f.in[0]
			f.in = f.in[1:]
			f.mu.Unlock()
			return pkt.hdr, pkt.data, nil
		}
		err := f.readErr
		f.mu.Unlock()
		if err != nil {
			return tun.Header{}, nil, err
		}
		// Block briefly rather than spinning until either data arrives, the
		// device is closed, or the test times out.
		select {
		case <-f.closed:
			return tun.Header{}, nil, os.ErrClosed
		case <-time.After(time.Millisecond):
		}
	}
}

func (f *fakeTUN) WritePacket(hdr tun.Header, buf []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	if len(buf) < tun.HeaderLen {
		return errors.New("write buffer shorter than the virtio header")
	}
	f.written = append(f.written, append([]byte(nil), buf[tun.HeaderLen:]...))
	f.headers = append(f.headers, hdr)
	return nil
}

func (f *fakeTUN) Name() string { return "faketun0" }

func (f *fakeTUN) Close() error {
	f.closeOne.Do(func() {
		close(f.closed)
	})
	return nil
}

func (f *fakeTUN) queue(pkts ...[]byte) {
	f.mu.Lock()
	for _, p := range pkts {
		f.in = append(f.in, fakeTunPacket{data: p})
	}
	f.mu.Unlock()
}

func (f *fakeTUN) queueWithHeader(hdr tun.Header, data []byte) {
	f.mu.Lock()
	f.in = append(f.in, fakeTunPacket{hdr: hdr, data: data})
	f.mu.Unlock()
}

func (f *fakeTUN) writtenPackets() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.written...)
}

// waitForPackets polls until at least n packets have been written, or the test
// deadline passes.
func (f *fakeTUN) waitForPackets(t *testing.T, n int) [][]byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := f.writtenPackets()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d written packets, got %d", n, len(got))
		}
		time.Sleep(time.Millisecond)
	}
}

// TestForwardOutboundSendsToClient drives the TUN -> UDP path in server mode:
// a packet read from the device is sent to the UDP address registered for its
// destination tunnel IP.
func TestForwardOutboundSendsToClient(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP peer: %v", err)
	}
	defer peer.Close()

	tun := newTestServerTunnel(t, aliceSecret)
	tun.log = discardLogger{}
	clientAddr := peer.LocalAddr().(*net.UDPAddr)
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", clientAddr)

	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer sock.Close()
	sender := newUDPBatchSender(sock, true)

	dev := newFakeTUN()
	defer dev.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Source is an allowed protocol; the tunnel should forward it to the
	// client's registered address.
	pkt := ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2})
	dev.queue(pkt)

	go tun.forwardOutbound(ctx, dev, sender, newProtocolFilter())

	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1<<16)
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("client did not receive forwarded packet: %v", err)
	}
	if got := buf[:n]; !bytesEqual(got, pkt) {
		t.Fatalf("forwarded packet = %x, want %x", got, pkt)
	}
}

// TestForwardOutboundDropsUnknownDestination verifies the server routes by
// destination tunnel IP and drops a packet whose destination has no session.
func TestForwardOutboundDropsUnknownDestination(t *testing.T) {
	bobPeer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP bob: %v", err)
	}
	defer bobPeer.Close()

	tun := newTestServerTunnel(t, bobSecret)
	tun.log = discardLogger{}
	tun.registerAuthenticatedClient(bobSecret, "10.0.0.3", bobPeer.LocalAddr().(*net.UDPAddr))

	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sock.Close()

	dev := newFakeTUN()
	defer dev.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Queue a packet for unknown destination 10.0.0.9, followed by a valid
	// packet for bob (10.0.0.3). Bob must receive ONLY its own packet.
	unknown := ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 9})
	forBob := ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 3})
	dev.queue(unknown, forBob)
	go tun.forwardOutbound(ctx, dev, newUDPBatchSender(sock, false), newProtocolFilter())

	if err := bobPeer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1<<16)
	n, _, err := bobPeer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("bob did not receive its control packet: %v", err)
	}
	if got := buf[:n]; !bytesEqual(got, forBob) {
		t.Fatalf("bob received %x (unknown destination leaked?), want %x", got, forBob)
	}
}

func TestForwardOutboundGSOSuperPacketAndOversizedSeg(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP peer: %v", err)
	}
	defer peer.Close()

	tn := newTestServerTunnel(t, aliceSecret)
	tn.log = discardLogger{}
	tn.registerAuthenticatedClient(aliceSecret, "10.0.0.2", peer.LocalAddr().(*net.UDPAddr))

	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer sock.Close()

	dev := newFakeTUN()
	defer dev.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Oversized super-packet (hdrLen + gsoSize == 65535 > maxGSOBatchBytes)
	// must be dropped without hanging in forwardOutbound's chunking loop.
	oversized := make([]byte, 40+65495)
	oversized[0] = 0x45
	oversized[9] = tcp
	copy(oversized[12:16], []byte{10, 0, 0, 1})
	copy(oversized[16:20], []byte{10, 0, 0, 2})
	oversized[32] = 5 << 4
	dev.queueWithHeader(tun.Header{
		Flags:      tun.FlagNeedsCsum,
		GSOType:    tun.GSOTCPv4,
		HdrLen:     40,
		GSOSize:    65495,
		CsumStart:  20,
		CsumOffset: 16,
	}, oversized)

	// Followed by a valid 2-segment TCP super-packet.
	const segPay = 1000
	sup := make([]byte, 40+2*segPay)
	sup[0] = 0x45
	binary.BigEndian.PutUint16(sup[2:4], uint16(len(sup)))
	sup[8] = 64
	sup[9] = tcp
	copy(sup[12:16], []byte{10, 0, 0, 1})
	copy(sup[16:20], []byte{10, 0, 0, 2})
	binary.BigEndian.PutUint16(sup[20:22], 1234)
	binary.BigEndian.PutUint16(sup[22:24], 80)
	binary.BigEndian.PutUint32(sup[24:28], 100)
	sup[32] = 5 << 4
	sup[33] = 0x10
	dev.queueWithHeader(tun.Header{
		Flags:      tun.FlagNeedsCsum,
		GSOType:    tun.GSOTCPv4,
		HdrLen:     40,
		GSOSize:    segPay,
		CsumStart:  20,
		CsumOffset: 16,
	}, sup)

	go tn.forwardOutbound(ctx, dev, newUDPBatchSender(sock, true), newProtocolFilter())

	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1<<16)
	for i := 0; i < 2; i++ {
		n, _, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("segment %d missing: %v", i, err)
		}
		if n != 40+segPay {
			t.Fatalf("segment %d len = %d, want %d", i, n, 40+segPay)
		}
	}
}

func TestIsTransientSendError(t *testing.T) {
	for _, err := range []error{syscall.EAGAIN, syscall.EWOULDBLOCK, syscall.ENOBUFS} {
		if !isTransientSendError(err) {
			t.Errorf("isTransientSendError(%v) = false, want true", err)
		}
	}
	for _, err := range []error{syscall.EINTR, syscall.EPERM, syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EMSGSIZE, syscall.EINVAL, net.ErrClosed} {
		if isTransientSendError(err) {
			t.Errorf("isTransientSendError(%v) = true, want false", err)
		}
	}
}

func TestSendPacketsEINTRRetry(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
	mkPkts := func() []udpPacket {
		return []udpPacket{
			{data: []byte("p0"), addr: addr},
			{data: []byte("p1"), addr: addr},
			{data: []byte("p2"), addr: addr},
		}
	}

	t.Run("partial progress retries immediately without alloc or log", func(t *testing.T) {
		ctx := context.Background()
		pkts := mkPkts()
		calls := 0
		logged := 0
		writeBatch := func(batch []udpPacket) (int, error) {
			calls++
			if calls == 1 {
				if len(batch) != 3 {
					t.Fatalf("call 1 len = %d, want 3", len(batch))
				}
				return 1, syscall.EINTR
			}
			if len(batch) != 2 || string(batch[0].data) != "p1" || string(batch[1].data) != "p2" {
				t.Fatalf("call 2 did not advance past sent packet: len=%d first=%q", len(batch), batch[0].data)
			}
			return 2, nil
		}
		logErr := func(error) { logged++ }
		if rest := sendPackets(ctx, pkts, writeBatch, logErr); len(rest) != 0 {
			t.Fatalf("sendPackets returned pending %d packets, want 0", len(rest))
		}
		if calls != 2 {
			t.Fatalf("calls = %d, want 2", calls)
		}
		if logged != 0 {
			t.Fatalf("logWriteErr called %d times on EINTR, want 0", logged)
		}

		// Steady-state EINTR retry allocates nothing.
		allocs := testing.AllocsPerRun(50, func() {
			calls = 0
			if rest := sendPackets(ctx, pkts, writeBatch, logErr); len(rest) != 0 {
				t.Fatal("unexpected pending packets")
			}
		})
		if allocs != 0 {
			t.Fatalf("sendPackets EINTR retry allocated %v times per call, want 0", allocs)
		}
	})

	t.Run("exits cleanly on canceled ctx", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		calls := 0
		rest := sendPackets(ctx, mkPkts(), func(batch []udpPacket) (int, error) {
			calls++
			return 0, syscall.EINTR
		}, func(error) { t.Fatal("unexpected logWriteErr on EINTR") })
		if rest != nil || calls != 1 {
			t.Fatalf("got rest=%d calls=%d, want nil and 1", len(rest), calls)
		}
	})

	t.Run("bounds repeated EINTR without progress", func(t *testing.T) {
		calls := 0
		rest := sendPackets(context.Background(), mkPkts(), func(batch []udpPacket) (int, error) {
			calls++
			return 0, syscall.EINTR
		}, func(error) { t.Fatal("unexpected logWriteErr on EINTR") })
		if calls != maxConsecutiveEINTR+1 {
			t.Fatalf("calls = %d, want %d", calls, maxConsecutiveEINTR+1)
		}
		if len(rest) != 3 {
			t.Fatalf("pending len = %d, want 3", len(rest))
		}
	})

	t.Run("EAGAIN copies pending and logs", func(t *testing.T) {
		pkts := mkPkts()
		logged := 0
		rest := sendPackets(context.Background(), pkts, func(batch []udpPacket) (int, error) {
			return 1, syscall.EAGAIN
		}, func(err error) {
			if !errors.Is(err, syscall.EAGAIN) {
				t.Fatalf("logged %v, want EAGAIN", err)
			}
			logged++
		})
		if logged != 1 || len(rest) != 2 {
			t.Fatalf("logged=%d len(rest)=%d, want 1 and 2", logged, len(rest))
		}
		// Must be a copy so mutating the source slice does not affect pending.
		pkts[1].data[0] = 'X'
		if string(rest[0].data) != "p1" {
			t.Fatalf("pending packet aliased caller buffer: %q", rest[0].data)
		}
	})

	t.Run("EINTR partial progress then permanent error", func(t *testing.T) {
		calls := 0
		logged := 0
		rest := sendPackets(context.Background(), mkPkts(), func(batch []udpPacket) (int, error) {
			calls++
			if calls == 1 {
				if len(batch) != 3 {
					t.Fatalf("call 1 len = %d, want 3", len(batch))
				}
				return 1, syscall.EINTR
			}
			if len(batch) != 2 || string(batch[0].data) != "p1" || string(batch[1].data) != "p2" {
				t.Fatalf("call 2 unexpected batch: len=%d first=%q", len(batch), batch[0].data)
			}
			return 0, syscall.EPERM
		}, func(err error) {
			if !errors.Is(err, syscall.EPERM) {
				t.Fatalf("logged %v, want EPERM", err)
			}
			logged++
		})
		if rest != nil || calls != 2 || logged != 1 {
			t.Fatalf("got rest=%d calls=%d logged=%d, want nil, 2, 1", len(rest), calls, logged)
		}
	})

	t.Run("EINTR partial progress then EAGAIN", func(t *testing.T) {
		pkts := mkPkts()
		calls := 0
		logged := 0
		rest := sendPackets(context.Background(), pkts, func(batch []udpPacket) (int, error) {
			calls++
			if calls == 1 {
				if len(batch) != 3 {
					t.Fatalf("call 1 len = %d, want 3", len(batch))
				}
				return 1, syscall.EINTR
			}
			if len(batch) != 2 || string(batch[0].data) != "p1" || string(batch[1].data) != "p2" {
				t.Fatalf("call 2 unexpected batch: len=%d first=%q", len(batch), batch[0].data)
			}
			return 0, syscall.EAGAIN
		}, func(err error) {
			if !errors.Is(err, syscall.EAGAIN) {
				t.Fatalf("logged %v, want EAGAIN", err)
			}
			logged++
		})
		if calls != 2 || logged != 1 || len(rest) != 2 {
			t.Fatalf("got calls=%d logged=%d len(rest)=%d, want 2, 1, 2", calls, logged, len(rest))
		}
		pkts[1].data[0] = 'X'
		if string(rest[0].data) != "p1" {
			t.Fatalf("pending packet aliased caller buffer: %q", rest[0].data)
		}
	})
}

func TestForwardInboundSplitsOnAckSeqChange(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	defer srv.Close()
	own, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP own: %v", err)
	}

	tn := &tunnel{log: discardLogger{}}
	tn.setServerAddr(srv.LocalAddr().(*net.UDPAddr))
	dev := newFakeTUN()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tn.forwardInbound(ctx, dev, own, newProtocolFilter())

	mkTCP := func(seq, ack uint32, payLen int, flags byte) []byte {
		pkt := make([]byte, 40+payLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 64
		pkt[9] = tcp
		copy(pkt[12:16], []byte{10, 0, 0, 1})
		copy(pkt[16:20], []byte{10, 0, 0, 2})
		binary.BigEndian.PutUint16(pkt[20:22], 80)
		binary.BigEndian.PutUint16(pkt[22:24], 1234)
		binary.BigEndian.PutUint32(pkt[24:28], seq)
		binary.BigEndian.PutUint32(pkt[28:32], ack)
		pkt[32] = 5 << 4
		pkt[33] = flags
		return pkt
	}
	p1 := mkTCP(1000, 10, 100, 0x10)
	p2 := mkTCP(1100, 20, 100, 0x18)
	if _, err := srv.WriteToUDP(p1, own.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.WriteToUDP(p2, own.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}

	got := dev.waitForPackets(t, 2)
	if len(got) != 2 {
		t.Fatalf("wrote %d packets, want 2 separate packets", len(got))
	}
	if ack1 := binary.BigEndian.Uint32(got[0][28:32]); ack1 != 10 {
		t.Fatalf("packet 0 ack = %d, want 10", ack1)
	}
	if ack2 := binary.BigEndian.Uint32(got[1][28:32]); ack2 != 20 {
		t.Fatalf("packet 1 ack = %d, want 20", ack2)
	}
	own.Close()
	dev.Close()
}

func TestForwardInboundMergesConsecutiveTCPPackets(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	defer srv.Close()
	own, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP own: %v", err)
	}

	tn := &tunnel{log: discardLogger{}}
	tn.setServerAddr(srv.LocalAddr().(*net.UDPAddr))
	dev := newFakeTUN()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tn.forwardInbound(ctx, dev, own, newProtocolFilter())
	}()

	mkTCP := func(seq uint32, payLen int, flags byte) []byte {
		pkt := make([]byte, 40+payLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 64
		pkt[9] = tcp
		copy(pkt[12:16], []byte{10, 0, 0, 1})
		copy(pkt[16:20], []byte{10, 0, 0, 2})
		binary.BigEndian.PutUint16(pkt[20:22], 80)
		binary.BigEndian.PutUint16(pkt[22:24], 1234)
		binary.BigEndian.PutUint32(pkt[24:28], seq)
		pkt[32] = 5 << 4
		pkt[33] = flags
		return pkt
	}
	p1 := mkTCP(1000, 100, 0x10) // ACK
	p2 := mkTCP(1100, 100, 0x18) // PSH|ACK
	if _, err := srv.WriteToUDP(p1, own.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.WriteToUDP(p2, own.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	// Either merged into 1 super-packet (240 B) or written as 2 singles if
	// scheduled across separate readBatch calls; verify all payload bytes arrive.
	deadline := time.Now().Add(2 * time.Second)
	for {
		dev.mu.Lock()
		total := 0
		for _, w := range dev.written {
			total += len(w) - 40
		}
		dev.mu.Unlock()
		if total >= 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for TCP payload, got %d bytes", total)
		}
		time.Sleep(time.Millisecond)
	}

	// Closing the socket must cause forwardInbound to return even when ctx is
	// not canceled (net.ErrClosed check).
	own.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("forwardInbound did not exit after socket close")
	}
	dev.Close()
}

// TestForwardInboundWritesToTUN drives the UDP -> TUN path in client mode: a
// datagram from the configured server is written to the device, and one from
// any other source is dropped.
func TestForwardInboundWritesToTUN(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	defer srv.Close()

	// The tunnel's own socket, which forwardInbound reads from.
	own, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP own: %v", err)
	}
	tun := &tunnel{log: discardLogger{}}
	tun.setServerAddr(srv.LocalAddr().(*net.UDPAddr))

	dev := newFakeTUN()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tun.forwardInbound(ctx, dev, own, newProtocolFilter())

	// A packet from a non-server source must be dropped.
	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP other: %v", err)
	}
	if _, err := other.WriteToUDP(ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}), own.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	other.Close()
	time.Sleep(50 * time.Millisecond)
	if got := dev.writtenPackets(); len(got) != 0 {
		t.Fatalf("packet from a non-server source was written to the device: %d packets", len(got))
	}

	// A packet from the server must reach the device.
	pkt := ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2})
	if _, err := srv.WriteToUDP(pkt, own.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	got := dev.waitForPackets(t, 1)[0]
	if !bytesEqual(got, pkt) {
		t.Fatalf("device received %x, want %x", got, pkt)
	}

	// Closing the socket unblocks readBatch so the goroutine can exit.
	own.Close()
	dev.Close()
}

// TestForwardInboundContinuesAfterWriteError checks that a failing device write
// is logged and does not tear down the reader; a later datagram is still
// processed once writes succeed.
func TestForwardInboundContinuesAfterWriteError(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP server: %v", err)
	}
	defer srv.Close()
	own, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP own: %v", err)
	}

	tun := &tunnel{log: discardLogger{}}
	tun.setServerAddr(srv.LocalAddr().(*net.UDPAddr))
	dev := newFakeTUN()
	dev.writeErr = errors.New("boom")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tun.forwardInbound(ctx, dev, own, newProtocolFilter())

	// The failing write must not stop the loop; clear the error and confirm a
	// subsequent packet is written.
	pkt := ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2})
	if _, err := srv.WriteToUDP(pkt, own.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	dev.mu.Lock()
	dev.writeErr = nil
	dev.mu.Unlock()
	if _, err := srv.WriteToUDP(pkt, own.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	got := dev.waitForPackets(t, 1)[0]
	if !bytesEqual(got, pkt) {
		t.Fatalf("device received %x, want %x", got, pkt)
	}

	own.Close()
	dev.Close()
}

type noUSOWriter struct {
	fakeTUN
	rejectType uint8 // if 0, rejects any GSOType != GSONone
}

func (w *noUSOWriter) WritePacket(hdr tun.Header, buf []byte) error {
	if hdr.GSOType != tun.GSONone && (w.rejectType == 0 || hdr.GSOType == w.rejectType) {
		return tun.ErrUnsupportedGSO
	}
	return w.fakeTUN.WritePacket(hdr, buf)
}

type gsoCapWriter struct {
	noUSOWriter
	noUDP       bool
	sawGSOWrite bool
}

func (w *gsoCapWriter) SupportsGSO(gsoType uint8) bool {
	if w.noUDP && gsoType == tun.GSOUDPv4 {
		return false
	}
	return true
}

func (w *gsoCapWriter) WritePacket(hdr tun.Header, buf []byte) error {
	if hdr.GSOType != tun.GSONone {
		w.sawGSOWrite = true
	}
	return w.noUSOWriter.WritePacket(hdr, buf)
}

// TestForwardInboundCoalescedErrUnsupportedGSOFallback verifies that when a
// device cannot accept a GSO super-packet (returning tun.ErrUnsupportedGSO or
// reporting SupportsGSO == false), the fallback loop emits segments that are
// byte-identical to the original wire packets (not re-indexed over an in-place
// compacted buffer).
func TestForwardInboundCoalescedErrUnsupportedGSOFallback(t *testing.T) {
	buildSegments := func(proto uint8, segPay, nSeg, shortLast int) ([]byte, int, [][]byte) {
		var hdr tun.Header
		var sup []byte
		if proto == tcp {
			hdrLen := 40
			sup = make([]byte, hdrLen+segPay*nSeg-shortLast)
			sup[0] = 0x45
			binary.BigEndian.PutUint16(sup[2:4], uint16(len(sup)))
			sup[8] = 64
			sup[9] = tcp
			copy(sup[12:16], []byte{10, 0, 0, 1})
			copy(sup[16:20], []byte{10, 0, 0, 2})
			binary.BigEndian.PutUint16(sup[20:22], 80)
			binary.BigEndian.PutUint16(sup[22:24], 1234)
			binary.BigEndian.PutUint32(sup[24:28], 0x2000)
			sup[32] = 5 << 4
			sup[33] = 0x18 // PSH|ACK
			for i := hdrLen; i < len(sup); i++ {
				sup[i] = byte(i * 3)
			}
			hdr = tun.Header{Flags: tun.FlagNeedsCsum, GSOType: tun.GSOTCPv4, HdrLen: uint16(hdrLen), GSOSize: uint16(segPay), CsumStart: 20, CsumOffset: 16}
		} else {
			hdrLen := 28
			sup = make([]byte, hdrLen+segPay*nSeg-shortLast)
			sup[0] = 0x45
			binary.BigEndian.PutUint16(sup[2:4], uint16(len(sup)))
			sup[8] = 64
			sup[9] = udp
			copy(sup[12:16], []byte{10, 0, 0, 1})
			copy(sup[16:20], []byte{10, 0, 0, 2})
			binary.BigEndian.PutUint16(sup[20:22], 4000)
			binary.BigEndian.PutUint16(sup[22:24], 5000)
			binary.BigEndian.PutUint16(sup[24:26], uint16(len(sup)-20))
			for i := hdrLen; i < len(sup); i++ {
				sup[i] = byte(i * 7)
			}
			hdr = tun.Header{Flags: tun.FlagNeedsCsum, GSOType: tun.GSOUDPv4, HdrLen: uint16(hdrLen), GSOSize: uint16(segPay), CsumStart: 20, CsumOffset: 6}
		}
		var b tun.Builder
		wire, segSize, ok := b.Wire(sup, hdr)
		if !ok {
			t.Fatalf("Builder.Wire failed for proto %d", proto)
		}
		var want [][]byte
		for off := 0; off < len(wire); off += segSize {
			end := off + segSize
			if end > len(wire) {
				end = len(wire)
			}
			want = append(want, append([]byte(nil), wire[off:end]...))
		}
		return append([]byte(nil), wire...), segSize, want
	}

	server := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 8000}
	tn := &tunnel{log: discardLogger{}}
	tn.setServerAddr(server)
	pf := newProtocolFilter()

	for _, tc := range []struct {
		name      string
		proto     uint8
		shortLast int
		useCap    bool
	}{
		{"tcp fallback without SupportsGSO", tcp, 250, false},
		{"udp fallback without SupportsGSO", udp, 250, false},
		{"udp pre-check skip with SupportsGSO(false)", udp, 250, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, segSize, want := buildSegments(tc.proto, 1000, 3, tc.shortLast)
			buf := make([]byte, virtioNetHdrLen+len(wire))
			copy(buf[virtioNetHdrLen:], wire)

			var got [][]byte
			if tc.useCap {
				dev := &gsoCapWriter{noUDP: true}
				dev.rejectType = tun.GSOUDPv4
				tn.writeCoalescedInbound(dev, pf, buf, virtioNetHdrLen, len(wire), segSize, server, nil, 0, false, dev, nil, func(err error) {
					if err != nil {
						t.Fatalf("unexpected write error: %v", err)
					}
				})
				if dev.sawGSOWrite {
					t.Fatal("WritePacket was called with unsupported GSOUDPv4 despite SupportsGSO == false")
				}
				got = dev.writtenPackets()
			} else {
				dev := &noUSOWriter{}
				tn.writeCoalescedInbound(dev, pf, buf, virtioNetHdrLen, len(wire), segSize, server, nil, 0, false, nil, nil, func(err error) {
					if err != nil {
						t.Fatalf("unexpected write error: %v", err)
					}
				})
				got = dev.writtenPackets()
			}

			if len(got) != len(want) {
				t.Fatalf("emitted %d packets, want %d", len(got), len(want))
			}
			for i := range want {
				if !bytesEqual(got[i], want[i]) {
					t.Fatalf("segment %d differs from original wire packet (len %d vs %d)", i, len(got[i]), len(want[i]))
				}
			}
			if !bytesEqual(buf[virtioNetHdrLen:], wire) {
				t.Fatal("original receive buffer was mutated during ErrUnsupportedGSO fallback")
			}
		})
	}
}

type ptrRecordingWriter struct {
	fakeTUN
	ptrs []*byte
}

func (w *ptrRecordingWriter) WritePacket(hdr tun.Header, buf []byte) error {
	if len(buf) > 0 {
		w.ptrs = append(w.ptrs, &buf[0])
	}
	return w.fakeTUN.WritePacket(hdr, buf)
}

func TestWriteCoalescedInboundFallbackZeroCopyAndPerSegmentAccept(t *testing.T) {
	clientAddr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 51000}
	tn := newTestServerTunnel(t, aliceSecret)
	tn.log = discardLogger{}
	tn.registerAuthenticatedClient(aliceSecret, "10.0.0.2", clientAddr)
	pf := newProtocolFilter()

	seg0 := ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1})
	seg1 := ipv4UDP([4]byte{10, 0, 0, 9}, [4]byte{10, 0, 0, 1}) // spoofed source IP
	seg2 := ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1})
	segSize := len(seg0)
	wire := append(append(append([]byte(nil), seg0...), seg1...), seg2...)
	buf := make([]byte, virtioNetHdrLen+len(wire))
	copy(buf[virtioNetHdrLen:], wire)

	dev := &ptrRecordingWriter{}
	sess, sessAssigned, resolved := tn.inboundSession(buf[virtioNetHdrLen:], clientAddr)
	if !tn.acceptInboundResolved(buf[virtioNetHdrLen:], clientAddr, pf, sess, sessAssigned, resolved) {
		t.Fatal("seg0 should be accepted")
	}

	tn.writeCoalescedInbound(dev, pf, buf, virtioNetHdrLen, len(wire), segSize, clientAddr, sess, sessAssigned, resolved, nil, nil, func(err error) {
		if err != nil {
			t.Fatalf("unexpected write error: %v", err)
		}
	})

	got := dev.writtenPackets()
	if len(got) != 2 {
		t.Fatalf("wrote %d segments, want 2 (seg0 accepted, seg1 rejected, seg2 accepted)", len(got))
	}
	if !bytesEqual(got[0], seg0) || !bytesEqual(got[1], seg2) {
		t.Fatal("written segments did not match original wire packets")
	}
	if dev.ptrs[0] != &buf[0] {
		t.Fatal("segment 0 was copied into scratch instead of written directly from buf")
	}
	if dev.ptrs[1] == &buf[0] {
		t.Fatal("segment 2 unexpectedly aliased buf[0]")
	}
	if !bytesEqual(buf[virtioNetHdrLen:], wire) {
		t.Fatal("original receive buffer was mutated")
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// plainNoGSOWriter models Android VpnService's TUN fd: raw IP, no
// IFF_VNET_HDR, so any virtio GSO super-packet is rejected.
type plainNoGSOWriter struct {
	fakeTUN
}

func (w *plainNoGSOWriter) SupportsGSO(_ uint8) bool { return false }
func (w *plainNoGSOWriter) WritePacket(hdr tun.Header, buf []byte) error {
	if hdr.GSOType != tun.GSONone {
		return tun.ErrUnsupportedGSO
	}
	return w.fakeTUN.WritePacket(hdr, buf)
}

// TestForwardInboundPlainTUNDeliversTCPRun ensures consecutive TCP data
// packets all reach a plain (non-GSO) TUN device such as Android VpnService's.
// Before the groSupported guard, GRO.Flush emitted a GSOTCPv4 super-packet
// that the device rejected, collapsing download throughput to a few hundred
// Kbit/s while upload (pure ACKs) stayed fast.
func TestForwardInboundPlainTUNDeliversTCPRun(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	own, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()

	tn := &tunnel{log: discardLogger{}, enableGsoGro: true}
	tn.setServerAddr(srv.LocalAddr().(*net.UDPAddr))
	dev := &plainNoGSOWriter{}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tn.forwardInbound(ctx, dev, own, newProtocolFilter())

	mkTCP := func(seq uint32, payLen int, flags byte) []byte {
		pkt := make([]byte, 40+payLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 64
		pkt[9] = tcp
		copy(pkt[12:16], []byte{10, 0, 0, 1})
		copy(pkt[16:20], []byte{10, 0, 0, 2})
		binary.BigEndian.PutUint16(pkt[20:22], 80)
		binary.BigEndian.PutUint16(pkt[22:24], 1234)
		binary.BigEndian.PutUint32(pkt[24:28], seq)
		pkt[32] = 5 << 4
		pkt[33] = flags
		return pkt
	}
	want := [][]byte{
		mkTCP(1000, 1380, 0x10),
		mkTCP(2380, 1380, 0x10),
		mkTCP(3760, 1380, 0x18),
	}
	for _, p := range want {
		if _, err := srv.WriteToUDP(p, own.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}

	got := dev.waitForPackets(t, len(want))
	if len(got) != len(want) {
		t.Fatalf("wrote %d packets, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytesEqual(got[i], want[i]) {
			t.Fatalf("packet %d differs from the original wire packet", i)
		}
	}
}
