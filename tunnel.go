// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/libp2p/go-reuseport"
	"golang.zx2c4.com/wireguard/tun"
)

// virtioNetHdrLen is the size of struct virtio_net_hdr. The TUN device uses it
// to carry offload metadata (GSO type, segment size, checksum offsets) in front
// of each packet. Our own buffers reserve this much headroom so the library can
// write the header in place.
const virtioNetHdrLen = 10

// minTunBatch is the fallback batch size when a device reports one that cannot
// be used (a non-positive value). Real Linux devices report 128 with virtio
// headers, or 1 without them.
const minTunBatch = 1

type logger interface {
	Fatalf(string, ...interface{})
	Printf(string, ...interface{})
}

type tunnel struct {
	server            bool
	tunDevName        string
	tunLocalAddr      string
	tunMTU            int
	netAddr           string
	beatInterval      time.Duration
	disableGsoGro     bool
	cpuProfile        string
	cpuProfileSeconds int

	log logger

	// serverUDPAddr is atomically swapped by the heartbeat/DNS goroutine and
	// read by the outbound forwarding goroutine in client mode.
	serverUDPAddr atomic.Value // Stores *net.UDPAddr

	// For server mode:
	activeClientsMu  sync.RWMutex
	activeClients    map[netip.AddrPort]*clientSession
	tunnelIPtoClient *sync.Map // Key: client tunnel IP ([4]byte). Value: *net.UDPAddr (client public UDP Addr)
}

type clientSession struct {
	mu         sync.Mutex
	tunnelIP   string // Client's private/tunnel IP, learned from its heartbeat
	lastActive time.Time
}

type discardLogger struct{}

func (discardLogger) Fatalf(string, ...interface{}) {}
func (discardLogger) Printf(string, ...interface{}) {}

// serverClientStaleTimeout defines how long before an inactive client session is removed by the server.
const serverClientStaleTimeout = 90 * time.Second
const pingPrefix = "ping|"

// defaultTunnelMTU is the safe default across tunnels and PPPoE paths. The
// largest MTU that avoids outer fragmentation on a clean 1500-byte path is
// 1472 (1500 - 20 IP - 8 UDP), and that is what a caller can set via the MTU
// config field. It is not the default because it buys almost nothing: at these
// rates the datapath is syscall-bound, and raising the MTU from 1420 to 1472
// changes the packet count by 3.7% while measured throughput is unchanged
// within run-to-run noise.
const defaultTunnelMTU = 1420

// run starts the VPN tunnel over UDP using the provided config and logger.
// When the context is canceled, the function is guaranteed to block until
// it is fully shutdown.
func (t *tunnel) run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()

	if t.server {
		// Server mode learns clients from heartbeats and routes outbound TUN
		// packets by destination tunnel IP.
		t.activeClients = make(map[netip.AddrPort]*clientSession)
		t.tunnelIPtoClient = &sync.Map{}
		wg.Add(2)
		go func() {
			defer wg.Done()
			t.cleanupStaleClients(ctx, serverClientStaleTimeout)
		}()
		go func() {
			defer wg.Done()
			t.logConnectedClients(ctx, 10*time.Minute)
		}()
	}

	mtu := t.tunMTU
	if mtu <= 0 {
		mtu = defaultTunnelMTU
	}

	// Create a new tunnel device (requires root privileges).
	iface, err := tun.CreateTUN(t.tunDevName, mtu)
	if err != nil {
		t.log.Fatalf("error creating tun device: %v", err)
	}
	name, err := iface.Name()
	if err != nil {
		t.log.Fatalf("error reading tun device name: %v", err)
	}
	t.log.Printf("created tun device: %v (mtu %d)", name, mtu)
	defer iface.Close()

	// The device reports up/down/MTU changes on this channel. It must be
	// drained or the listener goroutine blocks and shutdown stalls.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range iface.Events() {
		}
	}()

	// Setup Linux IP properties.
	if err := exec.Command("ip", "addr", "add", t.tunLocalAddr+"/24", "dev", name).Run(); err != nil {
		t.log.Fatalf("ip addr error: %v", err)
	}
	if err := exec.Command("ip", "link", "set", "dev", name, "up").Run(); err != nil {
		t.log.Fatalf("ip link error: %v", err)
	}

	// Create a new UDP socket.
	_, port, _ := net.SplitHostPort(t.netAddr)
	if !t.server {
		// Clients should not require the same local port as the server; the
		// server learns the client's public address from heartbeats.
		port = "0"
	}
	laddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort("", port))
	if err != nil {
		t.log.Fatalf("error resolving address: %v", err)
	}
	lp, err := reuseport.ListenPacket("udp4", laddr.String())
	if err != nil {
		t.log.Fatalf("error listening on socket: %v", err)
	}
	defer lp.Close()
	sock := lp.(*net.UDPConn)
	if err := sock.SetReadBuffer(4 << 20); err != nil {
		t.log.Printf("failed to set read buffer size: %v", err)
	}
	if err := sock.SetWriteBuffer(4 << 20); err != nil {
		t.log.Printf("failed to set write buffer size: %v", err)
	}

	gsoEnabled := !t.disableGsoGro
	if gsoEnabled {
		if err := enableUDPGRO(sock); err != nil {
			// UDP_GRO is a receive-side hint and only takes effect for datagrams
			// the peer segmented. A failure here costs nothing, so keep going.
			t.log.Printf("UDP_GRO unavailable: %v", err)
		}
	}
	udpSender := newUDPBatchSender(sock, gsoEnabled)

	// TODO(dsnet): We should drop root privileges at this point since the
	// TUN device and UDP socket have been set up. However, there is no good
	// support for doing so currently: https://golang.org/issue/1435
	protocolFilter := newProtocolFilter()

	// On the client, start some goroutines to accommodate for the dynamically
	// changing environment that the client may be in.
	if !t.server {
		// Pre-allocate heartbeat message (tunLocalAddr never changes).
		heartbeatMsg := []byte(pingPrefix + t.tunLocalAddr)

		// Keep this goroutine separate from forwarding so DNS changes and NAT
		// refreshes happen even when no tunnel payload is flowing.
		beatInterval := t.beatInterval
		if beatInterval == 0 {
			beatInterval = 30 * time.Second
		}

		// Resolve the server address once synchronously before the outbound
		// forwarder starts. Otherwise the very first packets would be dropped
		// because serverUDPAddr is still nil until the heartbeat goroutine runs.
		if raddr, err := net.ResolveUDPAddr("udp4", t.netAddr); err != nil {
			t.log.Printf("error resolving server address: %v", err)
		} else {
			t.updateServerUDPAddr(raddr)
		}

		// This single goroutine handles all periodic client-side tasks:
		// 1. Resolves the server's DNS address to handle dynamic IP changes.
		// 2. Sends periodic heartbeats (if configured) to maintain NAT state.
		wg.Add(1)
		go func() {
			defer wg.Done()
			const dnsCacheInterval = 5 * time.Minute

			var cachedAddr *net.UDPAddr
			var lastResolve time.Time

			resolve := func() error {
				raddr, err := net.ResolveUDPAddr("udp4", t.netAddr)
				if err != nil {
					t.log.Printf("error resolving server address: %v", err)
					return err
				}
				cachedAddr = raddr
				lastResolve = time.Now()
				t.updateServerUDPAddr(raddr)
				return nil
			}

			sendHeartbeat := func() error {
				if cachedAddr == nil || time.Since(lastResolve) > dnsCacheInterval {
					if err := resolve(); err != nil {
						return err
					}
				}
				if _, err := sock.WriteToUDPAddrPort(heartbeatMsg, cachedAddr.AddrPort()); err != nil {
					return err
				}
				t.log.Printf("sent client heartbeat: %v", cachedAddr)
				return nil
			}

			if err := sendHeartbeat(); err != nil {
				if err := resolve(); err == nil {
					_ = sendHeartbeat()
				}
			}

			ticker := time.NewTicker(beatInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := sendHeartbeat(); err != nil && !isDone(ctx) {
						t.log.Printf("client heartbeat send error: %v", err)
						cachedAddr = nil
					}
				}
			}
		}()
	}

	// Handle outbound traffic: TUN -> UDP.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.forwardOutbound(ctx, iface, udpSender, protocolFilter, mtu)
	}()

	// Handle inbound traffic: UDP -> TUN.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.forwardInbound(ctx, iface, sock, protocolFilter)
	}()

	<-ctx.Done()
}

// forwardOutbound reads batches of packets from the TUN device and forwards
// them over UDP, coalescing same-sized packets for one peer into a single
// UDP_SEGMENT syscall.
func (t *tunnel) forwardOutbound(ctx context.Context, iface tun.Device, sender *udpBatchSender, pf *protocolFilter, mtu int) {
	batch := tunBatchSize(iface)
	var parsedServerLocalTunIP net.IP
	if t.server {
		parsedServerLocalTunIP = net.ParseIP(t.tunLocalAddr)
		if parsedServerLocalTunIP == nil {
			t.log.Fatalf("failed to parse server's local tunnel IP: %s", t.tunLocalAddr)
		}
		parsedServerLocalTunIP = parsedServerLocalTunIP.To4()
	}

	// Each buffer holds one packet. The TUN device splits GSO super-packets
	// into individual packets for us, so a per-packet buffer of MTU bytes is
	// enough.
	readBufs := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range readBufs {
		readBufs[i] = make([]byte, mtu)
	}

	packets := make([]udpPacket, 0, batch)
	// pending holds packets that could not be sent, copied into memory we own
	// because the read buffers are reused by the next Read.
	var pending []udpPacket

	send := func(pkts []udpPacket) []udpPacket {
		sent, err := sender.WriteBatch(pkts)
		if sent > len(pkts) {
			sent = len(pkts)
		}
		if err == nil {
			return pkts[sent:]
		}
		if !isDone(ctx) && !errors.Is(err, syscall.EINTR) {
			t.log.Printf("net write error: %v", err)
		}
		// Copy the unsent tail so it survives the next TUN read.
		rest := pkts[sent:]
		if len(rest) == 0 {
			return nil
		}
		out := make([]udpPacket, len(rest))
		for i, p := range rest {
			data := make([]byte, len(p.data))
			copy(data, p.data)
			out[i] = udpPacket{data: data, addr: p.addr}
		}
		return out
	}

	for {
		if len(pending) > 0 {
			pending = send(pending)
			if len(pending) > 0 {
				// Back off rather than spinning while the socket is congested.
				select {
				case <-ctx.Done():
					return
				case <-time.After(50 * time.Millisecond):
				}
				continue
			}
		}

		n, err := iface.Read(readBufs, sizes, 0)
		if err != nil {
			if isDone(ctx) {
				return
			}
			if errors.Is(err, os.ErrClosed) {
				return
			}
			t.log.Printf("tun read error: %v; attempting to continue", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}

		packets = packets[:0]
		for i := 0; i < n; i++ {
			pkt := readBufs[i][:sizes[i]]
			if len(pkt) < 20 || pkt[0]>>4 != 4 {
				continue
			}
			proto := pkt[9]
			if proto != tcp && proto != udp && proto != icmp {
				continue
			}

			var raddr *net.UDPAddr
			if t.server {
				dstTunIP := net.IP(pkt[16:20])
				if dstTunIP.Equal(parsedServerLocalTunIP) {
					continue
				}
				raddrInterface, ok := t.tunnelIPtoClient.Load(ip4Key(dstTunIP))
				if !ok {
					continue
				}
				raddr = raddrInterface.(*net.UDPAddr)
			} else {
				raddr = t.loadServerUDPAddr()
				if raddr == nil {
					continue
				}
			}
			packets = append(packets, udpPacket{data: pkt, addr: raddr})
		}

		if len(packets) == 0 {
			continue
		}
		if rest := send(packets); len(rest) > 0 {
			pending = rest
		}
	}
}

// forwardInbound reads batches of datagrams from the UDP socket and writes them
// to the TUN device in one call, letting the device coalesce same-flow packets
// with GRO before it writes to the kernel.
func (t *tunnel) forwardInbound(ctx context.Context, iface tun.Device, sock *net.UDPConn, pf *protocolFilter) {
	batch := tunBatchSize(iface)
	receiver := newUDPBatchReceiver(sock, !t.disableGsoGro, virtioNetHdrLen)

	// writeBufs collects the packet slices handed to one device Write. Each
	// retains virtioNetHdrLen bytes of capacity in front, which the device uses
	// to store the virtio header without moving the payload.
	writeBufs := make([][]byte, 0, batch)

	for {
		msgs, err := receiver.readBatch()
		receiver.resetArena()

		writeBufs = writeBufs[:0]
		for i := range msgs {
			if msgs[i].N <= 0 {
				continue
			}
			raddr, ok := msgs[i].Addr.(*net.UDPAddr)
			if !ok || raddr == nil {
				continue
			}
			for _, buf := range receiver.packets(msgs, i) {
				pkt := buf[virtioNetHdrLen:]
				if !t.acceptInbound(pkt, raddr, pf) {
					continue
				}
				writeBufs = append(writeBufs, buf)
				if len(writeBufs) == batch {
					if werr := writeTunPacket(iface, writeBufs); werr != nil && !isDone(ctx) {
						t.log.Printf("tun write error: %v", werr)
					}
					writeBufs = writeBufs[:0]
				}
			}
		}

		if len(writeBufs) > 0 {
			if werr := writeTunPacket(iface, writeBufs); werr != nil {
				if isDone(ctx) {
					return
				}
				t.log.Printf("tun write error: %v", werr)
			}
			writeBufs = writeBufs[:0]
		}

		if err != nil {
			if isDone(ctx) {
				return
			}
			// EINTR is a retryable interruption (a signal arrived during the
			// syscall), not a fault worth logging or sleeping on.
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if len(msgs) == 0 {
				t.log.Printf("net read error: %v", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			} else {
				t.log.Printf("net read error (partial batch): %v", err)
			}
			continue
		}
		if len(msgs) == 0 {
			// ReadBatch returned nothing and no error; avoid spinning.
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
}

// tunBatchSize reports how many packets the device accepts per Read/Write call,
// clamping a nonsensical value to a usable minimum.
func tunBatchSize(iface tun.Device) int {
	n := iface.BatchSize()
	if n < minTunBatch {
		return minTunBatch
	}
	return n
}

// writeTunPacket hands bufs to the device. Each buffer begins virtioNetHdrLen
// bytes of headroom before its packet data; the device writes the virtio header
// into that space and then transmits from offset virtioNetHdrLen.
func writeTunPacket(iface tun.Device, bufs [][]byte) error {
	_, err := iface.Write(bufs, virtioNetHdrLen)
	return err
}

// acceptInbound applies the per-packet inbound rules: heartbeat handling,
// client registration, and the protocol filter. It reports whether the packet
// should be written to the TUN device.
func (t *tunnel) acceptInbound(payload []byte, raddr *net.UDPAddr, pf *protocolFilter) bool {
	if len(payload) == 0 {
		return false
	}
	if t.server {
		ipPkt := ipPacket(payload)
		if ipPkt.Version() != 4 {
			// Heartbeats are deliberately non-IP control messages carried on
			// the same UDP socket as tunneled packets.
			if strings.HasPrefix(string(payload), pingPrefix) {
				clientTunIP := strings.TrimPrefix(string(payload), pingPrefix)
				parsedTunIP := net.ParseIP(clientTunIP)
				if parsedTunIP == nil || parsedTunIP.To4() == nil {
					t.log.Printf("ignoring heartbeat with invalid tunnel IP %q from %s", clientTunIP, raddr)
					return false
				}
				t.registerClientHeartbeat(clientTunIP, raddr)
				return false
			}
			t.log.Printf("Received non-IPv4 data packet from %s. Dropping.", raddr)
			return false
		}

		// Only accept tunneled data from a client that has registered itself
		// with a heartbeat, so arbitrary hosts cannot inject packets.
		t.activeClientsMu.RLock()
		_, ok := t.activeClients[raddr.AddrPort()]
		t.activeClientsMu.RUnlock()
		if !ok {
			t.log.Printf("dropping inbound data from unregistered client: %s", raddr)
			return false
		}
	}

	if pf.Filter(payload) {
		return false
	}
	return true
}

func (t *tunnel) registerClientHeartbeat(clientTunIP string, raddr *net.UDPAddr) {
	if t.log == nil {
		t.log = discardLogger{}
	}
	parsedTunIP := net.ParseIP(clientTunIP)
	if parsedTunIP == nil || parsedTunIP.To4() == nil {
		t.log.Printf("ignoring heartbeat with invalid tunnel IP %q from %s", clientTunIP, raddr)
		return
	}
	if t.activeClients == nil {
		t.activeClients = make(map[netip.AddrPort]*clientSession)
	}
	if t.tunnelIPtoClient == nil {
		t.tunnelIPtoClient = &sync.Map{}
	}

	tunIPKey := ip4Key(parsedTunIP)
	clientKey := raddr.AddrPort()

	var session *clientSession
	t.activeClientsMu.Lock()
	session, loaded := t.activeClients[clientKey]
	if !loaded {
		session = &clientSession{}
		t.activeClients[clientKey] = session
	}
	t.activeClientsMu.Unlock()
	if !loaded {
		t.log.Printf("new client connected: public=%s", raddr)
	}

	session.mu.Lock()
	previousTunnelIP := session.tunnelIP
	session.lastActive = time.Now()
	session.tunnelIP = clientTunIP
	session.mu.Unlock()

	if previousTunnelIP != "" && previousTunnelIP != clientTunIP {
		t.tunnelIPtoClient.Delete(ip4KeyFromString(previousTunnelIP))
	}

	currentAddr, _ := t.tunnelIPtoClient.Load(tunIPKey)
	currentUDPAddr, _ := currentAddr.(*net.UDPAddr)
	if currentUDPAddr == nil ||
		!currentUDPAddr.IP.Equal(raddr.IP) ||
		currentUDPAddr.Port != raddr.Port ||
		currentUDPAddr.Zone != raddr.Zone {
		t.tunnelIPtoClient.Store(tunIPKey, raddr)
		t.log.Printf("Updated tunnel IP for %s to %s", raddr, clientTunIP)
	}
}

func (t *tunnel) loadServerUDPAddr() *net.UDPAddr {
	if t.server {
		return nil // Server doesn't have one single "remote"
	}
	addr, _ := t.serverUDPAddr.Load().(*net.UDPAddr)
	return addr
}

func (t *tunnel) updateServerUDPAddr(addr *net.UDPAddr) {
	if t.server {
		return // Server doesn't use this
	}
	oldAddr, _ := t.serverUDPAddr.Load().(*net.UDPAddr)
	if addr != nil && (oldAddr == nil || !addr.IP.Equal(oldAddr.IP) || addr.Port != oldAddr.Port || addr.Zone != oldAddr.Zone) {
		t.serverUDPAddr.Store(addr)
		t.log.Printf("switching remote server address: %v", addr)
	}
}

func (t *tunnel) cleanupStaleClients(ctx context.Context, staleTimeout time.Duration) {
	if staleTimeout == 0 {
		staleTimeout = serverClientStaleTimeout
	}
	ticker := time.NewTicker(staleTimeout / 2)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()

			type staleEntry struct {
				key      netip.AddrPort
				tunnelIP string
			}
			var stale []staleEntry
			t.activeClientsMu.RLock()
			for key, session := range t.activeClients {
				session.mu.Lock()
				if now.Sub(session.lastActive) > staleTimeout {
					stale = append(stale, staleEntry{key: key, tunnelIP: session.tunnelIP})
				}
				session.mu.Unlock()
			}
			t.activeClientsMu.RUnlock()

			if len(stale) == 0 {
				continue
			}

			t.activeClientsMu.Lock()
			for _, entry := range stale {
				session, ok := t.activeClients[entry.key]
				if !ok {
					continue
				}
				session.mu.Lock()
				if now.Sub(session.lastActive) > staleTimeout {
					delete(t.activeClients, entry.key)
					session.mu.Unlock()
					t.log.Printf("Removing stale client session: %s (Tunnel IP: %s)", entry.key, entry.tunnelIP)

					// If a heartbeat already moved this tunnel IP to a new public
					// address, keep the newer mapping.
					tunIPKey := ip4KeyFromString(entry.tunnelIP)
					if raddrInterface, ok := t.tunnelIPtoClient.Load(tunIPKey); ok {
						raddr := raddrInterface.(*net.UDPAddr)
						if entry.key == raddr.AddrPort() {
							t.tunnelIPtoClient.Delete(tunIPKey)
						} else {
							t.log.Printf("Public IP for tunnel IP %s changed from %s to %s", entry.tunnelIP, entry.key, raddr)
						}
					}
				} else {
					session.mu.Unlock()
				}
			}
			t.activeClientsMu.Unlock()
		}
	}
}

func (t *tunnel) logConnectedClients(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			t.log.Printf("--- Connected clients ---")
			t.activeClientsMu.RLock()
			for key, session := range t.activeClients {
				session.mu.Lock()
				tunIP := session.tunnelIP
				session.mu.Unlock()
				if tunIP != "" {
					t.log.Printf("  public=%s  tunnel=%s", key, tunIP)
				} else {
					t.log.Printf("  public=%s  tunnel=(not yet assigned)", key)
				}
			}
			t.activeClientsMu.RUnlock()
		}
	}
}

func isDone(ctx context.Context) bool {
	return ctx.Err() != nil
}

// ip4Key converts a net.IP to a [4]byte key for use as a sync.Map key,
// avoiding the string allocation that net.IP.String() would produce.
// If ip is not a valid IPv4 address, returns a zero key (which should
// not match any real client).
func ip4Key(ip net.IP) [4]byte {
	ip4 := ip.To4()
	if ip4 == nil {
		return [4]byte{}
	}
	var key [4]byte
	copy(key[:], ip4)
	return key
}

// ip4KeyFromString parses s as an IPv4 address and returns a [4]byte key.
func ip4KeyFromString(s string) [4]byte {
	return ip4Key(net.ParseIP(s))
}

// unusedBinary keeps the encoding/binary import meaningful if the file is later
// trimmed; packet length parsing lives in callers.
var _ = binary.BigEndian
