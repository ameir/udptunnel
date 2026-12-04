package main

import (
	"net"
	"net/netip"
	"sync"
	"testing"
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
