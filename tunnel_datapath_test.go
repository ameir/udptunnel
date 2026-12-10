// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// fakeTUN is an in-memory tun.Device. It lets a test drive the forwarding
// goroutines without root, a real TUN device, or a network namespace.
type fakeTUN struct {
	mu       sync.Mutex
	in       [][]byte       // queued packets for Read to hand out
	written  [][]byte       // payloads handed to Write (virtio header stripped)
	readErr  error          // returned by Read once the queue is empty, if set
	writeErr error          // returned by Write, if set
	batch    int            // BatchSize
	events   chan tun.Event // closed by Close
	closed   chan struct{}
	closeOne sync.Once
}

func newFakeTUN(batch int) *fakeTUN {
	return &fakeTUN{
		batch:  batch,
		events: make(chan tun.Event),
		closed: make(chan struct{}),
	}
}

func (f *fakeTUN) File() *os.File { return nil }

func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		f.mu.Lock()
		if len(f.in) > 0 && len(f.in) <= len(bufs) {
			n := len(f.in)
			for i := 0; i < n; i++ {
				copy(bufs[i][offset:], f.in[i])
				sizes[i] = len(f.in[i])
			}
			f.in = nil
			f.mu.Unlock()
			return n, nil
		}
		err := f.readErr
		f.mu.Unlock()
		if err != nil {
			return 0, err
		}
		// Block briefly rather than spinning until either data arrives, the
		// device is closed, or the test times out.
		select {
		case <-f.closed:
			return 0, os.ErrClosed
		case <-time.After(time.Millisecond):
		}
	}
}

func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	for _, b := range bufs {
		f.written = append(f.written, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}

func (f *fakeTUN) MTU() (int, error)        { return 1420, nil }
func (f *fakeTUN) Name() (string, error)    { return "faketun0", nil }
func (f *fakeTUN) Events() <-chan tun.Event { return f.events }
func (f *fakeTUN) BatchSize() int           { return f.batch }

func (f *fakeTUN) Close() error {
	f.closeOne.Do(func() {
		close(f.closed)
		close(f.events)
	})
	return nil
}

func (f *fakeTUN) queue(pkts ...[]byte) {
	f.mu.Lock()
	f.in = append(f.in, pkts...)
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

func TestTunBatchSizeClampsNonPositive(t *testing.T) {
	if got := tunBatchSize(newFakeTUN(0)); got != minTunBatch {
		t.Fatalf("tunBatchSize(batch=0) = %d, want %d", got, minTunBatch)
	}
	if got := tunBatchSize(newFakeTUN(-3)); got != minTunBatch {
		t.Fatalf("tunBatchSize(batch=-3) = %d, want %d", got, minTunBatch)
	}
	if got := tunBatchSize(newFakeTUN(128)); got != 128 {
		t.Fatalf("tunBatchSize(batch=128) = %d, want 128", got)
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

	dev := newFakeTUN(8)
	defer dev.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Source is an allowed protocol; the tunnel should forward it to the
	// client's registered address.
	pkt := ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2})
	dev.queue(pkt)

	go tun.forwardOutbound(ctx, dev, sender, newProtocolFilter(), 1420)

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
	tun := newTestServerTunnel(t, aliceSecret)
	tun.log = discardLogger{}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer sock.Close()

	dev := newFakeTUN(8)
	defer dev.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Destination 10.0.0.9 has no registered client.
	dev.queue(ipv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 9}))
	go tun.forwardOutbound(ctx, dev, newUDPBatchSender(sock, false), newProtocolFilter(), 1420)

	// Give the goroutine a chance to run, then confirm no packet was sent.
	time.Sleep(50 * time.Millisecond)
	if err := sock.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sock.ReadFromUDP(make([]byte, 1<<16)); err == nil {
		t.Fatal("packet for an unknown destination was forwarded")
	}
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

	dev := newFakeTUN(8)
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
	dev := newFakeTUN(8)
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
