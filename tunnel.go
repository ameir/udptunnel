// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
	tunMTU            int
	netAddr           string
	beatInterval      time.Duration
	disableGsoGro     bool
	cpuProfile        string
	cpuProfileSeconds int

	// tunNetwork is the tunnel subnet, used to give the server's own address a
	// prefix length. Without one, "ip addr add" installs a /32 and the endpoint
	// has no connected route to the rest of the subnet.
	tunNetwork netip.Prefix

	// tunLocalAddr is the address configured on the tunnel device. In server
	// mode it is fixed by the config before any goroutine starts. In client
	// mode it is empty until the server assigns one, which the control goroutine
	// applies; from then on the outbound goroutine reads it, so access goes
	// through localAddr and applyLocalAddr.
	localAddrMu  sync.RWMutex
	tunLocalAddr string

	// secret is what this client presents in client mode.
	secret string

	// noServerRoute disables the client's startup route to the server.
	noServerRoute bool

	// auth is the server's allow-list and address allocation table. It is nil
	// in client mode.
	auth *serverAuth

	// ctx is retained so control-plane replies can suppress errors caused by
	// shutdown instead of logging them as faults.
	ctx context.Context

	// replyTo writes control-plane replies. It is the same socket the datapath
	// uses; concurrent datagram writes are safe.
	replyTo *net.UDPConn

	// assignCh and denyCh carry control-plane replies from the inbound
	// goroutine (which must never block) to the control goroutine (which can
	// run "ip addr add" or shut down). Both are buffered so the handoff never
	// stalls the datapath.
	assignCh chan netip.Prefix
	denyCh   chan string

	// drops counts packets rejected on the hot path. Incrementing an atomic is
	// the entire cost of a rejected packet: no logging, no formatting, no
	// allocation, so a flood of junk cannot turn into a flood of work.
	drops dropStats

	log logger

	// serverUDPAddr is atomically swapped by the heartbeat/DNS goroutine and
	// read by the outbound forwarding goroutine in client mode.
	serverUDPAddr atomic.Value // Stores *net.UDPAddr

	// For server mode:
	activeClientsMu  sync.RWMutex
	activeClients    map[netip.AddrPort]*clientSession
	tunnelIPtoClient *sync.Map // Key: client tunnel IP ([4]byte). Value: *net.UDPAddr (client public UDP Addr)
}

// dropStats counts rejected inbound packets by reason. The counts are reported
// periodically and reset, so an operator sees a sustained flood as a rate
// without the datapath logging once per packet.
type dropStats struct {
	unregistered atomic.Uint64 // no authenticated session for the source address
	badSource    atomic.Uint64 // source address differs from the assigned one
	badPacket    atomic.Uint64 // too short to be IPv4, or not IPv4/unsupported
	control      atomic.Uint64 // unrecognised control message
	denied       atomic.Uint64 // auth request refused
}

type clientSession struct {
	mu         sync.Mutex
	secret     string // Secret that authenticated this session
	tunnelIP   string // Client's private/tunnel IP, as assigned by the server
	lastActive time.Time

	// assigned holds the client's assigned tunnel IP as a network-order uint32
	// so the inbound data path can compare a packet's source address without
	// taking session.mu. Zero means the client is not registered yet.
	assigned atomic.Uint32
}

type discardLogger struct{}

func (discardLogger) Fatalf(string, ...interface{}) {}
func (discardLogger) Printf(string, ...interface{}) {}

// serverClientStaleTimeout defines how long before an inactive client session is removed by the server.
const serverClientStaleTimeout = 90 * time.Second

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

	t.ctx = ctx

	if t.server {
		// Server mode learns clients from authenticated control messages and
		// routes outbound TUN packets by destination tunnel IP.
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
	} else {
		// The client receives its address from the inbound goroutine but must
		// apply it from this goroutine, because "ip addr add" blocks.
		t.assignCh = make(chan netip.Prefix, 1)
		t.denyCh = make(chan string, 1)
	}

	// Both modes count rejected packets on the hot path, so both must report
	// them, otherwise the counters accumulate invisibly.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.reportDrops(ctx, 30*time.Second)
	}()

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

	// Setup Linux IP properties. The server knows its address up front and
	// applies it now. A client learns its address from the server, so its
	// device comes up without one and applyAssignedAddress adds it later.
	if err := exec.Command("ip", "link", "set", "dev", name, "up").Run(); err != nil {
		t.log.Fatalf("ip link error: %v", err)
	}
	if addr := t.localAddrPrefix(); addr != "" {
		if err := t.addTunnelAddress(name, addr); err != nil {
			t.log.Fatalf("ip addr error: %v", err)
		}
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
	t.replyTo = sock

	// TODO(dsnet): We should drop root privileges at this point since the
	// TUN device and UDP socket have been set up. However, there is no good
	// support for doing so currently: https://golang.org/issue/1435
	protocolFilter := newProtocolFilter()

	// On the client, start some goroutines to accommodate for the dynamically
	// changing environment that the client may be in.
	if !t.server {
		// Keep this goroutine separate from forwarding so DNS changes and NAT
		// refreshes happen even when no tunnel payload is flowing.
		beatInterval := t.beatInterval
		if beatInterval == 0 {
			beatInterval = 30 * time.Second
		}
		// A denial is terminal: the secret is not in the server's
		// allow-list and retrying cannot change that, so stop rather than
		// silently spinning. Other failures (no address yet, network trouble)
		// are retried quickly because there is no tunnel traffic to keep alive.
		const retryInterval = 2 * time.Second

		// Resolve the server address once, synchronously, before the outbound
		// forwarder starts. Otherwise the very first packets would be dropped
		// because serverUDPAddr is still nil until the heartbeat goroutine runs.
		//
		// This happens exactly once: the server address is assumed to be stable,
		// so there is no periodic re-resolution. That also keeps it consistent
		// with the host route pinned below, which is installed once.
		raddr, err := resolveServerAddr(t.netAddr)
		if err != nil {
			t.log.Fatalf("error resolving server address %q: %v", t.netAddr, err)
		}
		t.updateServerUDPAddr(raddr)
		// Pin the server to the current default route, so that replacing the
		// default route with this tunnel later does not send the outer UDP
		// packets into the tunnel and loop it.
		if !t.noServerRoute {
			if err := t.pinServerRoute(raddr.IP); err != nil {
				t.log.Printf("warning: could not pin server route: %v", err)
			}
		}

		// This single goroutine handles all periodic client-side tasks:
		// 1. Authenticates and repeats the request until an address is assigned.
		// 2. Applies the assigned address and then keeps NAT state alive.
		wg.Add(1)
		go func() {
			defer wg.Done()

			var assigned bool

			send := func() {
				if _, err := sock.WriteToUDPAddrPort([]byte(authPrefix+t.secret), raddr.AddrPort()); err != nil && !isDone(ctx) {
					t.log.Printf("client auth send error: %v", err)
				}
			}

			send()

			for {
				delay := beatInterval
				if !assigned {
					delay = retryInterval
				}
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case prefix := <-t.assignCh:
					// The address is applied here because "ip addr add" blocks,
					// and this goroutine is the only one allowed to block.
					timer.Stop()
					if assigned {
						continue
					}
					if err := t.addTunnelAddress(name, prefix.String()); err != nil {
						t.log.Fatalf("ip addr error applying assigned address %s: %v", prefix, err)
					}
					t.applyLocalAddr(prefix.Addr().String())
					assigned = true
					t.log.Printf("applied assigned tunnel address %s", prefix)
				case reason := <-t.denyCh:
					// The secret is not in the server's allow-list. Retrying
					// cannot change that, so fail loudly instead of idling.
					timer.Stop()
					t.log.Fatalf("server denied this client: %s", reason)
				case <-timer.C:
					send()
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
		localAddr := t.localAddr()
		parsedServerLocalTunIP = net.ParseIP(localAddr)
		if parsedServerLocalTunIP == nil {
			t.log.Fatalf("failed to parse server's local tunnel IP: %s", localAddr)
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

// addTunnelAddress assigns addr (with its prefix length, e.g. "10.0.0.2/24")
// to the tunnel device. "replace" is used rather than "add" so this is
// idempotent: applying the same address twice succeeds, which matters when a
// client re-applies the assignment it was given.
func (t *tunnel) addTunnelAddress(dev, addr string) error {
	out, err := exec.Command("ip", "addr", "replace", addr, "dev", dev).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// localAddrPrefix returns the server's address with the tunnel network's prefix
// length, which is the form "ip addr add" needs. The prefix installs the
// connected route for the subnet; a bare address would be treated as a /32 and
// leave the endpoint unable to route to its peers.
func (t *tunnel) localAddrPrefix() string {
	addr := t.localAddr()
	if addr == "" || !t.tunNetwork.IsValid() {
		return addr
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is4() {
		return addr
	}
	return netip.PrefixFrom(ip, t.tunNetwork.Bits()).String()
}

// localAddr returns the address configured on the tunnel device.
func (t *tunnel) localAddr() string {
	t.localAddrMu.RLock()
	defer t.localAddrMu.RUnlock()
	return t.tunLocalAddr
}

// applyLocalAddr records the address the server assigned to this client. The
// control goroutine writes it while the outbound goroutine may read it, so it is
// guarded like any other cross-goroutine state.
func (t *tunnel) applyLocalAddr(addr string) {
	t.localAddrMu.Lock()
	t.tunLocalAddr = addr
	t.localAddrMu.Unlock()
}

// pinServerRoute installs a host route that keeps server traffic on the current
// default route, so the outer UDP packets never follow a default route that has
// been replaced with the tunnel device. That is the loop the README warns about.
//
// The current default route is read first: if it already points at the tunnel
// device, pinning would route the server into the tunnel and create the loop it
// is meant to prevent, so the route is left alone.
func (t *tunnel) pinServerRoute(ip net.IP) error {
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return fmt.Errorf("reading default route: %v", err)
	}
	dr, err := parseDefaultRoute(out)
	if err != nil {
		return err
	}
	if t.tunDevName != "" && dr.device == t.tunDevName {
		return fmt.Errorf("default route already points at %s; not routing the server into the tunnel", dr.device)
	}
	args := serverRouteArgs(ip, dr)
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	t.log.Printf("pinned server route: %s/32 via %s dev %s", ip, dr.gateway, dr.device)
	return nil
}

// writeTunPacket hands bufs to the device. Each buffer begins virtioNetHdrLen
// bytes of headroom before its packet data; the device writes the virtio header
// into that space and then transmits from offset virtioNetHdrLen.
func writeTunPacket(iface tun.Device, bufs [][]byte) error {
	_, err := iface.Write(bufs, virtioNetHdrLen)
	return err
}

// acceptInbound applies the per-packet inbound rules: control message handling,
// client registration, source address enforcement, and the protocol filter. It
// reports whether the packet should be written to the TUN device.
//
// This runs once per packet, so the reject paths only bump counters. Nothing
// here logs, formats, or allocates: a flood of junk must cost arithmetic, not
// work. Rejections are summarised periodically by reportDrops.
func (t *tunnel) acceptInbound(payload []byte, raddr *net.UDPAddr, pf *protocolFilter) bool {
	if len(payload) == 0 {
		return false
	}
	if t.server {
		if payload[0]>>4 != 4 {
			// Control messages are non-IP datagrams on the same socket, so they
			// cannot be confused with (or injected as) tunnel traffic.
			if hasPrefix(payload, authPrefix) {
				t.handleAuthRequest(payload, raddr)
			} else {
				t.drops.badPacket.Add(1)
			}
			return false
		}
		// Only accept tunneled data from a client that authenticated, and only
		// when the packet's source address is the one that client was assigned.
		// The outer UDP address selects the session; it is the one address a
		// client cannot forge without being on-path and breaking its own path
		// back. The inner source address is entirely client-controlled, so it
		// is checked against the assignment rather than trusted.
		session := t.lookupSession(raddr)
		if session == nil {
			t.drops.unregistered.Add(1)
			return false
		}
		src, ok := ipPacket(payload).sourceUint32()
		if !ok || src == 0 || src != session.assigned.Load() {
			t.drops.badSource.Add(1)
			return false
		}
	} else if payload[0]>>4 != 4 {
		// Client mode: the only non-IP datagrams expected are the server's
		// replies to this client's auth requests.
		switch {
		case hasPrefix(payload, assignPrefix):
			t.handleAssignment(payload)
		case hasPrefix(payload, denyPrefix):
			t.handleDenial(payload)
		default:
			t.drops.control.Add(1)
		}
		return false
	}

	if pf.Filter(payload) {
		return false
	}
	return true
}

// lookupSession returns the session registered for an outer UDP address, or nil
// if the client has not authenticated. It is a read-locked map lookup, matching
// the cost this check had before authentication existed.
func (t *tunnel) lookupSession(raddr *net.UDPAddr) *clientSession {
	t.activeClientsMu.RLock()
	session := t.activeClients[raddr.AddrPort()]
	t.activeClientsMu.RUnlock()
	return session
}

// handleAuthRequest authenticates a client's control message and answers with
// the address assigned to its secret. It runs on the inbound goroutine, so
// it must not block: the reply is a single datagram on the same socket, and any
// work that can block (applying an address) is handed to the control goroutine.
func (t *tunnel) handleAuthRequest(payload []byte, raddr *net.UDPAddr) {
	secret, ok := parseAuthMessage(payload)
	if !ok {
		t.drops.control.Add(1)
		return
	}

	ip, status := t.auth.assign(secret)
	if status != assignOK {
		// Not logged per event: an unauthenticated peer controls how often this
		// is reached, and the periodic drop report makes a sustained attack
		// visible without letting it drive log volume.
		t.drops.denied.Add(1)
		t.reply(raddr, denyPrefix+status.String())
		return
	}

	assigned := t.auth.prefix(ip)
	t.registerAuthenticatedClient(secret, netip.AddrFrom4(ip).String(), raddr)
	t.reply(raddr, assignPrefix+assigned.String())
}

// reply sends one control-plane datagram, ignoring errors caused by shutdown.
func (t *tunnel) reply(raddr *net.UDPAddr, msg string) {
	if _, err := t.replyTo.WriteToUDPAddrPort([]byte(msg), raddr.AddrPort()); err != nil && !isDone(t.ctx) {
		t.log.Printf("error sending control reply to %s: %v", raddr, err)
	}
}

// registerAuthenticatedClient records the binding between a client's public
// address, its assigned tunnel IP and the session used by the data path. The
// address was chosen by the server before this call.
func (t *tunnel) registerAuthenticatedClient(secret, clientTunIP string, raddr *net.UDPAddr) {
	parsedTunIP := net.ParseIP(clientTunIP).To4()
	if parsedTunIP == nil {
		t.log.Printf("ignoring assignment with invalid tunnel IP %q", clientTunIP)
		return
	}
	tunIPKey := ip4Key(parsedTunIP)
	clientKey := raddr.AddrPort()

	// A secret identifies one device. If it now arrives from a different
	// public address, the device moved: keep only the newest session so this
	// secret's tunnel address is never held by two sessions at once. A
	// second host using the same secret is indistinguishable from a move,
	// and appears here as a log line rather than as silent traffic sharing.
	if previous, moved := t.auth.bind(secret, clientKey); moved {
		t.evictSession(previous)
		t.log.Printf("secret %q moved from %s to %s", secret, previous, clientKey)
	}

	var session *clientSession
	t.activeClientsMu.Lock()
	session, loaded := t.activeClients[clientKey]
	if !loaded {
		session = &clientSession{}
		t.activeClients[clientKey] = session
	}
	t.activeClientsMu.Unlock()
	if !loaded {
		t.log.Printf("client authenticated: public=%s tunnel=%s secret=%q", raddr, clientTunIP, secret)
	}

	session.mu.Lock()
	previousTunnelIP := session.tunnelIP
	session.lastActive = time.Now()
	session.secret = secret
	session.tunnelIP = clientTunIP
	session.assigned.Store(binary.BigEndian.Uint32(tunIPKey[:]))
	session.mu.Unlock()

	if previousTunnelIP != "" && previousTunnelIP != clientTunIP {
		t.tunnelIPtoClient.Delete(ip4KeyFromString(previousTunnelIP))
	}

	// The newest session for this secret is now the only route to its
	// address, so point the outbound mapping at it.
	t.tunnelIPtoClient.Store(tunIPKey, raddr)
}

// evictSession removes a client session immediately, dropping the route to its
// tunnel address if that session still owned it. It is used when a secret
// moves to a new public address, so the old address stops being accepted on the
// next packet rather than after the stale timeout.
func (t *tunnel) evictSession(addr netip.AddrPort) {
	t.activeClientsMu.Lock()
	session, ok := t.activeClients[addr]
	delete(t.activeClients, addr)
	t.activeClientsMu.Unlock()
	if !ok {
		return
	}

	session.mu.Lock()
	tunIP := session.tunnelIP
	session.mu.Unlock()

	tunIPKey := ip4KeyFromString(tunIP)
	if current, ok := t.tunnelIPtoClient.Load(tunIPKey); ok {
		if currentAddr, ok := current.(*net.UDPAddr); ok && currentAddr.AddrPort() == addr {
			t.tunnelIPtoClient.Delete(tunIPKey)
		}
	}
}

// handleAssignRequest handles a server's reply to this client's auth request.
// It runs on the inbound goroutine, so it only hands the prefix to the control
// goroutine, which does the blocking "ip addr add".
func (t *tunnel) handleAssignment(payload []byte) {
	prefix, ok := parseAssignMessage(payload)
	if !ok {
		t.drops.control.Add(1)
		return
	}
	select {
	case t.assignCh <- prefix:
	default:
		// A pending assignment has not been applied yet; the request repeats
		// anyway, so dropping this duplicate is correct and never blocks.
	}
}

// handleDenial stops the client after the server refuses its secret.
// Retrying cannot change the outcome, so failing loudly beats spinning.
func (t *tunnel) handleDenial(payload []byte) {
	select {
	case t.denyCh <- parseDenyMessage(payload):
	default:
	}
}

// reportDrops periodically summarises rejected inbound packets and clears the
// counters, so a flood shows up as a rate rather than one log line per packet.
func (t *tunnel) reportDrops(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			entry := func(name string, c *atomic.Uint64) {
				if n := c.Swap(0); n > 0 {
					t.log.Printf("dropped %d %s in the last %v", n, name, interval)
				}
			}
			entry("unregistered packets", &t.drops.unregistered)
			entry("packets with a non-assigned source", &t.drops.badSource)
			entry("malformed or unsupported packets", &t.drops.badPacket)
			entry("unrecognised control messages", &t.drops.control)
			entry("denied clients", &t.drops.denied)
		}
	}
}

// resolveServerAddr resolves "host:port" to a UDP address, accepting both an
// IPv4 literal and a hostname. A literal is parsed directly so it never touches
// DNS, which is the common configuration and keeps startup independent of
// resolver state.
func resolveServerAddr(addr string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, fmt.Errorf("%q has no host", addr)
	}
	if ip := net.ParseIP(host); ip != nil {
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("%q is not an IPv4 address", host)
		}
		portNum, err := net.LookupPort("udp", port)
		if err != nil {
			return nil, err
		}
		return &net.UDPAddr{IP: ip4, Port: portNum}, nil
	}
	return net.ResolveUDPAddr("udp4", addr)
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
				secret   string
			}
			var stale []staleEntry
			t.activeClientsMu.RLock()
			for key, session := range t.activeClients {
				session.mu.Lock()
				if now.Sub(session.lastActive) > staleTimeout {
					stale = append(stale, staleEntry{key: key, tunnelIP: session.tunnelIP, secret: session.secret})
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

					// Forget the secret's address so its next connection is
					// treated as fresh rather than as a move from this session.
					if entry.secret != "" {
						t.auth.release(entry.secret, entry.key)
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
