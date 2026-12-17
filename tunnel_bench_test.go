package main

import (
	"net"
	"net/netip"
	"sync"
	"testing"

	"golang.org/x/net/ipv4"
)

// benchTunnel builds a server tunnel with one authenticated client, which is
// the steady state the datapath runs in.
func benchTunnel(b *testing.B) (*tunnel, *net.UDPAddr) {
	b.Helper()

	auth, err := newServerAuth([]string{aliceSecret}, netip.MustParsePrefix("10.0.0.0/24"), netip.MustParseAddr("10.0.0.1").As4())
	if err != nil {
		b.Fatalf("newServerAuth: %v", err)
	}
	tun := &tunnel{
		server:           true,
		log:              discardLogger{},
		auth:             auth,
		activeClients:    make(map[netip.AddrPort]*clientSession),
		tunnelIPtoClient: &sync.Map{},
	}
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 10000}
	tun.registerAuthenticatedClient(aliceSecret, "10.0.0.2", addr)
	return tun, addr
}

func BenchmarkAcceptInboundData(b *testing.B) {
	tun, addr := benchTunnel(b)
	pf := newProtocolFilter()
	pkt := ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !tun.acceptInbound(pkt, addr, pf) {
			b.Fatal("packet was dropped")
		}
	}
}

func BenchmarkAcceptInboundForgedSource(b *testing.B) {
	tun, addr := benchTunnel(b)
	pf := newProtocolFilter()
	pkt := ipv4UDP([4]byte{10, 0, 0, 99}, [4]byte{10, 0, 0, 1})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if tun.acceptInbound(pkt, addr, pf) {
			b.Fatal("forged packet was accepted")
		}
	}
}

func BenchmarkAcceptInboundUnregistered(b *testing.B) {
	tun, _ := benchTunnel(b)
	pf := newProtocolFilter()
	stranger := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 5555}
	pkt := ipv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if tun.acceptInbound(pkt, stranger, pf) {
			b.Fatal("unregistered packet was accepted")
		}
	}
}

// benchSocket is the benchmark analog of listenUDPTestSocket (which takes a
// *testing.T).
func benchSocket(b *testing.B) *net.UDPConn {
	b.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatalf("ListenUDP: %v", err)
	}
	b.Cleanup(func() { conn.Close() })
	conn.SetReadBuffer(4 << 20)
	conn.SetWriteBuffer(4 << 20)
	return conn
}

func benchPackets(size, n int, dst *net.UDPAddr) []udpPacket {
	pkts := make([]udpPacket, n)
	for i := range pkts {
		data := make([]byte, size)
		if size > 0 {
			data[0] = 0x45
		}
		if size > 9 {
			data[9] = udp
		}
		pkts[i] = udpPacket{data: data, addr: dst}
	}
	return pkts
}

// BenchmarkCoalesce measures the send-side batching step (grouping + GSO pack)
// in isolation, which is the per-packet work the datapath does before the
// syscall. One op is one batch of benchBatchPackets packets.
const benchBatchPackets = 64

func BenchmarkCoalesce(b *testing.B) {
	sock := benchSocket(b)
	dst := sock.LocalAddr().(*net.UDPAddr)
	for _, gso := range []bool{true, false} {
		for _, size := range []int{64, 512, 1420} {
			name := "NoGSO"
			if gso {
				name = "GSO"
			}
			b.Run(name+"/"+itoa(size), func(b *testing.B) {
				sender := newUDPBatchSender(sock, gso)
				pkts := benchPackets(size, benchBatchPackets, dst)
				sender.coalesce(pkts) // warm the reused buffers
				b.ReportAllocs()
				b.SetBytes(int64(size * benchBatchPackets))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					msgs, counts := sender.coalesce(pkts)
					if len(msgs) == 0 || len(counts) == 0 {
						b.Fatal("empty coalesce")
					}
				}
			})
		}
	}
}

// BenchmarkWriteBatch measures the full send step: coalesce + sendmmsg to a
// loopback socket nobody reads (UDP drops rather than blocks when the receive
// buffer is full, so this stays syscall/copy-bound, as on a real link).
func BenchmarkWriteBatch(b *testing.B) {
	sock := benchSocket(b)
	dst := sock.LocalAddr().(*net.UDPAddr)
	for _, gso := range []bool{true, false} {
		for _, size := range []int{64, 1420} {
			name := "NoGSO"
			if gso {
				name = "GSO"
			}
			b.Run(name+"/"+itoa(size), func(b *testing.B) {
				sender := newUDPBatchSender(sock, gso)
				pkts := benchPackets(size, benchBatchPackets, dst)
				sender.WriteBatch(pkts)
				b.ReportAllocs()
				b.SetBytes(int64(size * benchBatchPackets))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if _, err := sender.WriteBatch(pkts); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkReceiverPackets measures splitting (or passing through) one
// received datagram into write-ready TUN buffers.
func BenchmarkReceiverPackets(b *testing.B) {
	r := &udpBatchReceiver{
		headroom: virtioNetHdrLen,
		arena:    make([]byte, 0, maxDatagramSize),
		raw:      make([][]byte, maxUDPRecvBatch),
		split:    make([][]byte, 0, maxUDPRecvBatch),
	}
	const seg = 1420
	raw := make([]byte, virtioNetHdrLen+seg)
	raw[virtioNetHdrLen] = 0x45
	r.raw[0] = raw
	single := []ipv4.Message{{
		Buffers: [][]byte{raw[virtioNetHdrLen:]},
		N:       seg,
		Addr:    &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9000},
	}}

	b.Run("Single", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if got := r.packets(single, 0); len(got) != 1 {
				b.Fatal("want 1 packet")
			}
		}
	})
	b.Run("GROSplit4", func(b *testing.B) {
		msg, backing := buildGROMessage(seg, 4, virtioNetHdrLen)
		r.raw[1] = backing[0]
		msgs := []ipv4.Message{msg}
		b.ReportAllocs()
		b.SetBytes(int64(seg * 4))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			r.resetArena()
			if got := r.packets(msgs, 0); len(got) != 4 {
				b.Fatalf("want 4 packets, got %d", len(got))
			}
		}
	})
}

// BenchmarkFilter measures the protocol allow-list on the hot path.
func BenchmarkFilter(b *testing.B) {
	pf := newProtocolFilter()
	for _, size := range []int{64, 1420} {
		b.Run(itoa(size), func(b *testing.B) {
			pkt := benchPackets(size, 1, nil)[0].data
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if pf.Filter(pkt) {
					b.Fatal("dropped a valid packet")
				}
			}
		})
	}
}

// BenchmarkParseAuthMessage proves the control-path parser stays at one
// allocation (the secret copy) per message, at representative sizes.
func BenchmarkParseAuthMessage(b *testing.B) {
	payloads := [][]byte{
		[]byte("auth|alice:hunter2|0123456789abcdef0123456789abcdef"),
		[]byte("auth|alice:hunter2|0123456789abcdef0123456789abcdef|deadbeefcafe"),
		[]byte("garbage-not-an-auth-message-padding-padding-padding-padding"),
	}
	for i, p := range payloads {
		b.Run(itoa(i), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				_, _, _, _, _ = parseAuthMessage(p)
			}
		})
	}
}
