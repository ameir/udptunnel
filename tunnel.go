// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"bytes"
	"context"
	"crypto/subtle"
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

	"github.com/ameir/udptunnel/tun"
	"github.com/libp2p/go-reuseport"
)

// virtioNetHdrLen is the size of struct virtio_net_hdr, which the TUN device
// keeps in front of every packet. Our receive buffers reserve this much
// headroom so a packet can be written without being moved.
const virtioNetHdrLen = tun.HeaderLen

type logger interface {
	Fatalf(string, ...interface{})
	Printf(string, ...interface{})
}

type tunnel struct {
	server bool
	// tunDevName is the configured device name, which is empty when the default
	// pattern (udpt%d) is used. tunDev is the name actually in use, recorded
	// once the device exists; route decisions must use it, because a
	// kernel-assigned name is never the empty configured value.
	tunDevName        string
	tunDev            string
	tunMTU            int
	netAddr           string
	beatInterval      time.Duration
	enableGsoGro      bool
	cpuProfile        string
	cpuProfileSeconds int

	// tunNetwork is the tunnel subnet, used to give the server's own address a
	// prefix length. Without one, "ip addr add" installs a /32 and the endpoint
	// has no connected route to the rest of the subnet. It is only set in server
	// mode; a client takes the prefix length from the assignment it is given.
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

	// androidTunSocket receives an existing TUN fd from Android's VpnService.
	androidTunSocket string

	// preferredPrefix is the tunnel address the Android VpnService already
	// configured. The client offers it to the server as its preferred address.
	preferredPrefix netip.Prefix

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

	// assignCh, denyCh, and challengeCh carry control-plane replies from the
	// inbound goroutine (which must never block) to the control goroutine
	// (which can run "ip addr add", answer challenges, or shut down). All are
	// buffered so the handoff never stalls the datapath.
	assignCh    chan netip.Prefix
	denyCh      chan string
	challengeCh chan authChallenge

	// authNonces holds the nonces of recently sent auth requests. A retry can
	// rotate the nonce while the server's reply to the previous request is
	// still in flight (for example across a lossy high-RTT link), so a reply
	// carrying the immediately previous nonce must still be accepted instead of
	// being counted as an unrecognised control message.
	authNonceMu sync.Mutex
	authNonces  []string

	// drops counts packets rejected on the hot path. Incrementing an atomic is
	// the entire cost of a rejected packet: no logging, no formatting, no
	// allocation, so a flood of junk cannot turn into a flood of work.
	drops dropStats

	// churn throttles the per-event logs on the authenticated path. Knowing a
	// valid secret is enough to authenticate from any source address, so without
	// a limit an attacker can drive log volume by re-authenticating in a loop.
	churn logThrottle

	// replyErrThrottle limits control-plane reply send error logs.
	replyErrThrottle logThrottle

	log logger

	// serverUDPAddr is the server endpoint in client mode. It is resolved once
	// at startup, before any forwarding goroutine starts, and never changes;
	// changing the server IP requires restarting the client.
	serverUDPAddr *net.UDPAddr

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
	notServer    atomic.Uint64 // datagram from an address other than the server
}

// logThrottle limits how often a repeated event is logged. Suppressed events are
// counted so the periodic report still shows the rate.
type logThrottle struct {
	mu         sync.Mutex
	last       time.Time
	suppressed atomic.Uint64
}

// allow reports whether an event may be logged now, counting it as suppressed
// otherwise. The zero value allows every event, which is what tests want.
func (l *logThrottle) allow(now time.Time, interval time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if interval <= 0 {
		return true
	}
	if !l.last.IsZero() && now.Sub(l.last) < interval {
		l.suppressed.Add(1)
		return false
	}
	l.last = now
	return true
}

// ackWatch tracks one outstanding client auth/heartbeat request. The control
// goroutine arms it on every send and clears it on any valid server reply.
type ackWatch struct {
	timeout  time.Duration
	throttle time.Duration
	timer    *time.Timer
	pending  bool
	lastMiss time.Time
}

func newAckWatch(timeout, throttle time.Duration) *ackWatch {
	w := &ackWatch{timeout: timeout, throttle: throttle, timer: time.NewTimer(timeout)}
	if !w.timer.Stop() {
		select {
		case <-w.timer.C:
		default:
		}
	}
	return w
}

// sent arms the acknowledgement deadline for a newly sent request. A resend
// while a request is still outstanding keeps the original deadline, so short
// heartbeat or retry intervals cannot push the timeout out indefinitely.
func (w *ackWatch) sent() {
	if w.pending {
		return
	}
	if !w.timer.Stop() {
		select {
		case <-w.timer.C:
		default:
		}
	}
	w.pending = true
	w.timer.Reset(w.timeout)
}

// replied clears the outstanding request and throttle state, so a later outage
// is reported immediately.
func (w *ackWatch) replied() {
	if !w.timer.Stop() {
		select {
		case <-w.timer.C:
		default:
		}
	}
	w.pending = false
	w.lastMiss = time.Time{}
}

// missed reports whether a missing acknowledgement should be logged now,
// throttling repeats to one per throttle interval.
func (w *ackWatch) missed(now time.Time) bool {
	if !w.pending {
		return false
	}
	w.pending = false
	if !w.lastMiss.IsZero() && now.Sub(w.lastMiss) < w.throttle {
		return false
	}
	w.lastMiss = now
	return true
}

func (w *ackWatch) C() <-chan time.Time { return w.timer.C }
func (w *ackWatch) stop()               { w.timer.Stop() }

type authChallenge struct {
	nonce string
	token string
	// supportsPreferred reports whether token is a challenge token minted
	// with the challengeTokenPrefix marker, which means the server accepts
	// an optional preferred IPv4 in the auth reply to this challenge.
	supportsPreferred bool
}

type clientSession struct {
	mu         sync.Mutex
	secret     string // Secret that authenticated this session
	tunnelIP   string // Client's private/tunnel IP, as assigned by the server
	lastActive time.Time
	heartbeat  authBucket // per-session rate limit for heartbeat refreshes

	// assigned holds the client's assigned tunnel IP as a network-order uint32
	// so the inbound data path can compare a packet's source address without
	// taking session.mu. Zero means the client is not registered yet.
	assigned atomic.Uint32
}

const (
	// sessionHeartbeatBurst and sessionHeartbeatRefillWindow cap heartbeat
	// replies for an already-authenticated (raddr, secret) session. They are
	// separate from the IP-keyed auth.allow limiter so an off-path spoofed-IP
	// flood cannot starve a live client into eviction.
	sessionHeartbeatBurst        = 5
	sessionHeartbeatRefillWindow = 5 * time.Second
)

// allowHeartbeatLocked reports whether a heartbeat for this session may be
// answered now. It must be called with s.mu held.
func (s *clientSession) allowHeartbeatLocked(now time.Time) bool {
	if s.heartbeat.last.IsZero() {
		s.heartbeat.tokens = sessionHeartbeatBurst
	} else {
		rate := float64(sessionHeartbeatBurst) / sessionHeartbeatRefillWindow.Seconds()
		s.heartbeat.tokens += now.Sub(s.heartbeat.last).Seconds() * rate
		if s.heartbeat.tokens > sessionHeartbeatBurst {
			s.heartbeat.tokens = sessionHeartbeatBurst
		}
	}
	s.heartbeat.last = now
	if s.heartbeat.tokens < 1 {
		return false
	}
	s.heartbeat.tokens--
	return true
}

type discardLogger struct{}

func (discardLogger) Fatalf(string, ...interface{}) {}
func (discardLogger) Printf(string, ...interface{}) {}

// serverClientStaleTimeout defines how long before an inactive client session is removed by the server.
const serverClientStaleTimeout = 90 * time.Second

// defaultTunDeviceName is the pattern passed to TUNSETIFF when TunnelDevice is
// unset. The kernel's %d suffix makes it pick the first free udptN (udpt0,
// udpt1, ...), which keeps the daemon's device distinct from the tunN devices
// other software on the host creates.
const defaultTunDeviceName = "udpt%d"

// tunOpenName returns the name to pass to tun.Open: the configured device name,
// or the kernel-numbered default pattern when none is configured.
func (t *tunnel) tunOpenName() string {
	if t.tunDevName != "" {
		return t.tunDevName
	}
	return defaultTunDeviceName
}

// defaultTunnelMTU is the safe default across tunnels and PPPoE paths. The
// largest MTU that avoids outer fragmentation on a clean 1500-byte path is
// 1472 (1500 - 20 IP - 8 UDP), and that is what a caller can set via the MTU
// config field. It is not the default because it buys almost nothing: at these
// rates the datapath is syscall-bound, and raising the MTU from 1420 to 1472
// changes the packet count by 3.7% while measured throughput is unchanged
// within run-to-run noise.
const defaultTunnelMTU = 1420

const (
	// maxTunnelMTU is the largest IP packet that fits in one UDP datagram
	// (65535 - 20 IP - 8 UDP). A device with a larger MTU produces packets that
	// WriteBatch can never send: they are copied into the retry queue and
	// retried forever, so the tunnel is dead and the log grows without bound.
	maxTunnelMTU = maxGSOBatchBytes

	// maxFragmentationFreeMTU is the largest MTU that needs no outer
	// fragmentation on a 1500-byte path. A larger value still works, but every
	// datagram is fragmented, so it is worth a warning rather than a refusal.
	maxFragmentationFreeMTU = 1472
)

// run starts the VPN tunnel over UDP using the provided config and logger.
// When the context is canceled, the function is guaranteed to block until
// it is fully shutdown.
func (t *tunnel) run(ctx context.Context) {
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	var (
		fatalOnce sync.Once
		fatalMsg  string
	)
	fail := func(format string, args ...interface{}) {
		fatalOnce.Do(func() {
			fatalMsg = fmt.Sprintf(format, args...)
			runCancel()
		})
	}
	defer func() {
		if fatalMsg != "" {
			t.log.Fatalf("%s", fatalMsg)
		}
	}()

	var pinnedServerIP net.IP
	defer func() {
		if pinnedServerIP != nil {
			t.unpinServerRoute(pinnedServerIP)
		}
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	t.ctx = runCtx

	if t.server {
		// Server mode learns clients from authenticated control messages and
		// routes outbound TUN packets by destination tunnel IP.
		t.activeClients = make(map[netip.AddrPort]*clientSession)
		t.tunnelIPtoClient = &sync.Map{}
		wg.Add(2)
		go func() {
			defer wg.Done()
			t.cleanupStaleClients(runCtx, serverClientStaleTimeout)
		}()
		go func() {
			defer wg.Done()
			t.logConnectedClients(runCtx, 10*time.Minute)
		}()
	} else {
		// The client receives its address from the inbound goroutine but must
		// apply it from this goroutine, because "ip addr add" blocks.
		t.assignCh = make(chan netip.Prefix, 1)
		t.denyCh = make(chan string, 1)
		t.challengeCh = make(chan authChallenge, 1)
	}

	// Both modes count rejected packets on the hot path, so both must report
	// them, otherwise the counters accumulate invisibly.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.reportDrops(runCtx, 30*time.Second)
	}()

	mtu := t.tunMTU
	if mtu <= 0 {
		mtu = defaultTunnelMTU
	}
	if mtu > maxTunnelMTU {
		// loadConfig rejects this, so it can only arrive from a programmatic
		// caller. Clamp rather than create a device whose packets can never be
		// sent.
		t.log.Printf("warning: MTU %d exceeds %d; using %d", mtu, maxTunnelMTU, maxTunnelMTU)
		mtu = maxTunnelMTU
	}

	// Create a new tunnel device (requires root privileges). The device is
	// ours rather than a library's per-packet wrapper, so a GSO super-packet
	// crosses the kernel boundary in one read or one write.
	var iface *tun.Device
	var err error
	if t.androidTunSocket != "" {
		iface, err = tun.OpenSocket(t.androidTunSocket)
		if err != nil {
			t.log.Fatalf("error receiving Android tun fd: %v", err)
		}
	} else {
		iface, err = tun.Open(t.tunOpenName(), mtu)
		if err != nil {
			t.log.Fatalf("error creating tun device: %v", err)
		}
	}
	name := iface.Name()
	t.tunDev = name
	if t.androidTunSocket != "" {
		t.log.Printf("using Android VpnService tun fd (mtu %d)", mtu)
	} else {
		t.log.Printf("created tun device: %v (mtu %d)", name, mtu)
	}
	defer iface.Close()

	// Setup Linux IP properties. The server knows its address up front and
	// applies it now. A client learns its address from the server, so its
	// device comes up without one and applyAssignedAddress adds it later.
	// Android's VpnService already brought its device up and gave it an
	// address before the daemon received the fd, so skip the ip commands.
	if t.androidTunSocket == "" {
		if err := exec.Command("ip", "link", "set", "dev", name, "up").Run(); err != nil {
			t.log.Fatalf("ip link error: %v", err)
		}
		if addr := t.localAddrPrefix(t.tunNetwork); addr != "" {
			if err := t.addTunnelAddress(name, addr); err != nil {
				t.log.Fatalf("ip addr error: %v", err)
			}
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
	// Bind one SO_REUSEPORT socket via go-reuseport, as upstream udptunnel
	// did. This is a single socket (not the multi-socket concurrent-receiver
	// prototype, which measured within interleaved noise on a dedicated
	// host and was not adopted): by owner decision the receive path stays
	// single-threaded, with at most one ownership trade-off — a second
	// same-euid process could bind the same port silently and split traffic
	// instead of failing with "address already in use".
	lp, err := reuseport.ListenPacket("udp4", laddr.String())
	if err != nil {
		t.log.Fatalf("error listening on socket: %v", err)
	}
	defer lp.Close()
	// The batch receiver/sender paths require a concrete *net.UDPConn.
	sock, ok := lp.(*net.UDPConn)
	if !ok {
		t.log.Fatalf("error listening on socket: reuseport returned %T, want *net.UDPConn", lp)
	}
	if err := sock.SetReadBuffer(4 << 20); err != nil {
		t.log.Printf("failed to set read buffer size: %v", err)
	}
	if err := sock.SetWriteBuffer(4 << 20); err != nil {
		t.log.Printf("failed to set write buffer size: %v", err)
	}

	gsoEnabled := t.enableGsoGro
	if gsoEnabled {
		if err := enableUDPGRO(sock); err != nil {
			// UDP_GRO is a receive-side hint and only takes effect for datagrams
			// the peer segmented. A failure here costs nothing, so keep going.
			t.log.Printf("UDP_GRO unavailable: %v", err)
		}
	}
	udpSender := newUDPBatchSender(sock, gsoEnabled)
	udpSender.logf = t.log.Printf
	t.replyTo = sock

	// TODO(dsnet): We should drop root privileges at this point since the
	// TUN device and UDP socket have been set up. However, there is no good
	// support for doing so currently: https://golang.org/issue/1435
	protocolFilter := newProtocolFilter()

	// On the client, start some goroutines to accommodate for the dynamically
	// changing environment that the client may be in.
	if !t.server {
		// Keep this goroutine separate from forwarding so auth retries, address
		// assignment, and NAT refreshes happen even when no tunnel payload is
		// flowing.
		beatInterval := t.beatInterval
		if beatInterval == 0 {
			beatInterval = defaultHeartbeatInterval
		}
		// A denial is terminal: the secret is not in the server's
		// allow-list and retrying cannot change that, so stop rather than
		// silently spinning. Other failures (no address yet, network trouble)
		// are retried quickly because there is no tunnel traffic to keep alive.
		const retryInterval = 2 * time.Second

		// Resolve the server address once at startup before any forwarding
		// goroutine starts. Changing the server IP without restarting the
		// client is unsupported, which also keeps the endpoint consistent with
		// the host route pinned below.
		raddr, err := resolveServerAddr(t.netAddr)
		if err != nil {
			t.log.Fatalf("error resolving server address %q: %v", t.netAddr, err)
		}
		t.setServerAddr(raddr)
		// Pin the server to the path it currently uses, so that replacing the
		// default route with this tunnel later does not send the outer UDP
		// packets into the tunnel and loop it.
		if !t.noServerRoute && t.androidTunSocket == "" {
			pinned, err := t.pinServerRoute(raddr.IP)
			if err != nil {
				// Without the pin, replacing the default route with the
				// tunnel would loop the outer packets back into it and
				// blackhole the client. That is a startup failure, not a
				// warning: refuse to run unpinned. An operator who pins
				// the route themselves opts out with NoServerRoute.
				fail("could not pin server route: %v", err)
				return
			}
			if pinned {
				// Remove the host route after all forwarding goroutines stop,
				// so a stale /32 does not outlive this process and blackhole
				// the server for the next run.
				pinnedServerIP = raddr.IP
			}
		}

		// This single goroutine handles all periodic client-side tasks:
		// 1. Authenticates and repeats the request until an address is assigned.
		// 2. Applies the assigned address, adopts a reassignment, and then keeps
		//    NAT state alive.
		wg.Add(1)
		go func() {
			defer wg.Done()

			// assigned is true once the server has answered with an assign.
			// On Android it stays false until then even though preferredPrefix
			// is already configured on the VPN interface: the retry timer must
			// start at retryInterval (2s) so a lost first assign is retried
			// promptly instead of after a full heartbeat (30s).
			var assigned bool
			// current is the prefix last applied to the device. A restarted
			// server may hand a client back its previous address (stated as a
			// preferred IPv4 in the challenge reply) or a different one;
			// adopting a changed address is what keeps the tunnel working
			// without a manual client restart. On Android the VpnService owns
			// the interface address, so current stays at preferredPrefix and
			// is never overwritten by an assignment.
			var current netip.Prefix
			// preferred is what the challenge reply offers to the server. On
			// Android it is the address already configured by VpnService, even
			// before the first assign arrives.
			var preferred netip.Prefix
			if t.androidTunSocket != "" && t.preferredPrefix.IsValid() {
				current = t.preferredPrefix
				preferred = t.preferredPrefix
			}

			ack := newAckWatch(ackTimeout, beatInterval)
			defer ack.stop()

			// request names the outstanding send for the missing-reply log.
			request := "auth request"
			send := func() {
				nonce := newAuthNonce()
				t.setAuthNonce(nonce)
				if _, err := sock.WriteToUDPAddrPort([]byte(authPrefix+t.secret+"|"+nonce), raddr.AddrPort()); err != nil && !isDone(runCtx) {
					t.log.Printf("client auth send error: %v", err)
				}
				ack.sent()
			}

			send()

			timer := time.NewTimer(retryInterval)
			defer timer.Stop()
			resetTimer := func(delay time.Duration) {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(delay)
			}

			for {
				select {
				case <-runCtx.Done():
					return
				case <-ack.C():
					if ack.missed(time.Now()) {
						t.log.Printf("no response from server for %s (waited %v, server %s)", request, ackTimeout, raddr)
					}
				case ch := <-t.challengeCh:
					if !t.checkAuthNonce(ch.nonce) {
						continue
					}
					ack.replied()
					msg := authChallengeReply(t.secret, ch.nonce, ch.token, ch.supportsPreferred, preferred)
					if _, err := sock.WriteToUDPAddrPort([]byte(msg), raddr.AddrPort()); err != nil && !isDone(runCtx) {
						t.log.Printf("client auth challenge send error: %v", err)
					}
					// The challenge counts as the server responding, but its
					// answer needs an assign reply, so arm the deadline again.
					if assigned {
						request = "heartbeat"
					} else {
						request = "auth request"
					}
					ack.sent()
					// Start a fresh interval after answering the challenge so
					// a stale retry tick cannot rotate the nonce while the
					// assign for the challenge nonce is still in flight.
					delay := beatInterval
					if !assigned {
						delay = retryInterval
					}
					resetTimer(delay)
				case prefix := <-t.assignCh:
					ack.replied()
					t.setAuthNonce("")
					changed := assignmentChanged(assigned, current, prefix)
					if t.androidTunSocket != "" {
						first := !assigned
						if !preferred.IsValid() {
							// No TunnelAddress was configured, so nothing is
							// fixed on the interface: adopt the assignment.
							t.applyLocalAddr(prefix.Addr().String())
							preferred, current = prefix, prefix
						} else if prefix != current {
							// The VpnService address is fixed; do not overwrite
							// it, and keep offering it as the preferred address
							// so later challenge replies stay consistent.
							t.log.Printf("warning: server assigned %s but Android VPN interface has %s", prefix, current)
						}
						if first {
							resetTimer(beatInterval)
							t.log.Printf("server assigned tunnel address %s (Android VPN interface is %s)", prefix, current)
						}
						assigned = true
						request = "heartbeat"
						continue
					}
					request = "heartbeat"
					if !changed {
						continue
					}
					// The address is applied here because "ip addr add" blocks,
					// and this goroutine is the only one allowed to block.
					if err := t.applyAssignment(name, assigned, current, prefix); err != nil {
						fail("ip addr error applying assigned address %s: %v", prefix, err)
						return
					}
					if assigned {
						t.log.Printf("server reassigned tunnel address %s -> %s", current, prefix)
					} else {
						resetTimer(beatInterval)
					}
					t.applyLocalAddr(prefix.Addr().String())
					current, preferred = prefix, prefix
					assigned = true
					t.log.Printf("applied assigned tunnel address %s", prefix)
					request = "heartbeat"
				case reason := <-t.denyCh:
					// The secret is not in the server's allow-list. Retrying
					// cannot change that, so fail loudly instead of idling.
					ack.replied()
					t.setAuthNonce("")
					fail("server denied this client: %s", reason)
					return
				case <-timer.C:
					if assigned {
						request = "heartbeat"
					} else {
						request = "auth request"
					}
					send()
					delay := beatInterval
					if !assigned {
						delay = retryInterval
					}
					timer.Reset(delay)
				}
			}
		}()
	}

	// Handle outbound traffic: TUN -> UDP.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.forwardOutbound(runCtx, iface, udpSender, protocolFilter)
	}()

	// Handle inbound traffic: UDP -> TUN.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.forwardInbound(runCtx, iface, sock, protocolFilter)
	}()

	<-runCtx.Done()
}

// forwardOutbound reads packets and GSO super-packets from the TUN device and
// forwards them over UDP. A super-packet is rebuilt in the tunnel's wire form,
// one complete IP packet per segment, and sent as a single UDP_SEGMENT
// datagram, so nothing is split into per-packet buffers on the way through and
// singles go out without any copy at all.
func (t *tunnel) forwardOutbound(ctx context.Context, iface tun.PacketReader, sender *udpBatchSender, pf *protocolFilter) {
	var serverLocalIP4 [4]byte
	if t.server {
		localAddr := t.localAddr()
		parsed := net.ParseIP(localAddr).To4()
		if parsed == nil {
			t.log.Fatalf("failed to parse server's local tunnel IP: %s", localAddr)
		}
		copy(serverLocalIP4[:], parsed)
	}

	packets := make([]udpPacket, 0, 4)
	// pending holds packets that could not be sent, copied into memory we own
	// because the read buffer is reused by the next ReadPacket.
	var pending []udpPacket
	// builder assembles the wire form of GSO super-packets in one reusable
	// buffer.
	var builder tun.Builder

	// One reusable timer serves every backoff below. time.After allocates a
	// timer per call, which is exactly when the system is already under stress.
	backoff := time.NewTimer(0)
	if !backoff.Stop() {
		<-backoff.C
	}
	defer backoff.Stop()
	wait := func(d time.Duration) bool {
		backoff.Reset(d)
		select {
		case <-ctx.Done():
			return false
		case <-backoff.C:
			return true
		}
	}

	var writeErrThrottle logThrottle
	logWriteErr := func(err error) {
		if !isDone(ctx) && !errors.Is(err, syscall.EINTR) && writeErrThrottle.allow(time.Now(), 5*time.Second) {
			t.log.Printf("net write error: %v", err)
		}
	}

	send := func(pkts []udpPacket) []udpPacket {
		return sendPackets(ctx, pkts, sender.WriteBatch, logWriteErr)
	}

	const maxPendingRetries = 20
	pendingRetries := 0

	// route returns the peer a packet whose IP header is pkt's goes to. Every
	// segment of a GSO super-packet shares that header.
	route := func(pkt []byte) (*net.UDPAddr, bool) {
		if t.server {
			dstKey := [4]byte(pkt[16:20])
			if dstKey == serverLocalIP4 {
				return nil, false
			}
			raddrInterface, ok := t.tunnelIPtoClient.Load(dstKey)
			if !ok {
				return nil, false
			}
			return raddrInterface.(*net.UDPAddr), true
		}
		if t.serverUDPAddr == nil {
			return nil, false
		}
		return t.serverUDPAddr, true
	}

	for {
		if len(pending) > 0 {
			pending = send(pending)
			if len(pending) > 0 {
				pendingRetries++
				if pendingRetries >= maxPendingRetries {
					pending = nil
					pendingRetries = 0
					continue
				}
				// Back off rather than spinning while the socket is congested.
				if !wait(50 * time.Millisecond) {
					return
				}
				continue
			}
			pendingRetries = 0
		}

		hdr, data, err := iface.ReadPacket()
		if err != nil {
			if isDone(ctx) {
				return
			}
			if errors.Is(err, os.ErrClosed) {
				return
			}
			t.log.Printf("tun read error: %v; attempting to continue", err)
			if !wait(time.Second) {
				return
			}
			continue
		}

		packets = packets[:0]
		// The same filter guards the inbound path, so a protocol accepted in
		// one direction cannot be silently dropped in the other.
		if pf.Filter(data) {
			continue
		}
		raddr, ok := route(data)
		if !ok {
			continue
		}
		if hdr.GSOType == tun.GSONone {
			// A single packet. The kernel leaves the checksum partial when the
			// packet came from its own checksum offload, so finish it here.
			if hdr.Flags&tun.FlagNeedsCsum != 0 && !tun.CompleteChecksum(data, hdr) {
				continue
			}
			packets = append(packets, udpPacket{data: data, addr: raddr})
		} else {
			built, segSize, ok := builder.Wire(data, hdr)
			if !ok || segSize <= 0 || segSize > maxGSOBatchBytes {
				continue
			}
			// One UDP datagram carries at most maxGSOBatchBytes and at most
			// maxUDPGSOSegments segments (the kernel rejects more with EINVAL,
			// which would look like "GSO unsupported" and disable it for good),
			// so a large super-packet goes out as two or more.
			limit := gsoChunkLimit(segSize)
			for rest := built; len(rest) > 0; {
				n := len(rest)
				if n > limit {
					n = (limit / segSize) * segSize
				}
				if n <= 0 {
					break
				}
				gso := segSize
				if n <= segSize {
					// A single segment needs no segmentation offload.
					gso = 0
				}
				packets = append(packets, udpPacket{data: rest[:n], addr: raddr, gso: gso})
				rest = rest[n:]
			}
		}

		if len(packets) == 0 {
			continue
		}
		if rest := send(packets); len(rest) > 0 {
			pending = rest
		}
	}
}

// forwardInbound reads datagrams from the UDP socket and writes them to the
// TUN device. A coalesced (UDP_GRO) datagram is rewritten in place into the
// GSO super-packet form the device takes and written in one call, so nothing
// is split into per-packet buffers on the way through and a single packet is
// written without any copy at all.
func (t *tunnel) forwardInbound(ctx context.Context, iface tun.PacketWriter, sock *net.UDPConn, pf *protocolFilter) {
	receiver := newUDPBatchReceiver(sock, t.enableGsoGro, virtioNetHdrLen)

	// scratch is only used to write out the packets of a coalesced datagram
	// that is not a TCP or UDP super-packet, which needs a header in front of
	// each packet.
	var scratch []byte
	// gro merges consecutive packets of one TCP flow that arrived as separate
	// datagrams, so they reach the device as one write per run.
	var gro tun.GRO

	// One reusable timer serves the two backoffs below; time.After allocates a
	// timer per call.
	backoff := time.NewTimer(0)
	if !backoff.Stop() {
		<-backoff.C
	}
	defer backoff.Stop()
	wait := func(d time.Duration) bool {
		backoff.Reset(d)
		select {
		case <-ctx.Done():
			return false
		case <-backoff.C:
			return true
		}
	}

	// gsoChecker lets forwardInbound skip in-place compaction when the device
	// cannot accept a super-packet's GSO type (e.g. UDP_L4 on pre-6.2 kernels),
	// keeping buf intact for the per-packet fallback with zero extra copies.
	gsoChecker, _ := iface.(gsoSupporter)
	// GRO.Flush writes a GSO super-packet. If the device cannot accept GSO
	// (Android VpnService's plain TUN), coalescing would make every write
	// fail with ErrUnsupportedGSO and drop the packets, so skip GRO entirely.
	// tun.GRO only ever emits GSOTCPv4, so that is the only capability to ask.
	groSupported := true
	if gsoChecker != nil && !gsoChecker.SupportsGSO(tun.GSOTCPv4) {
		groSupported = false
	}

	// Read and write errors are throttled: a failing socket or a datagram the
	// device rejects must not turn into a log line per packet.
	var writeErrThrottle logThrottle
	var readErrThrottle logThrottle
	logWrite := func(err error) {
		if err != nil && !isDone(ctx) && writeErrThrottle.allow(time.Now(), 5*time.Second) {
			t.log.Printf("tun write error: %v", err)
		}
	}

	for {
		msgs, err := receiver.readBatch()

		for i := range msgs {
			if msgs[i].N <= 0 {
				continue
			}
			raddr, ok := msgs[i].Addr.(*net.UDPAddr)
			if !ok || raddr == nil {
				continue
			}
			// payload aliases the receive buffer, which starts with
			// virtioNetHdrLen bytes of headroom for the write below.
			payload := msgs[i].Buffers[0][:msgs[i].N]
			gso := gsoSizeFromOOB(msgs[i].OOB[:msgs[i].NN])

			// Server-mode IPv4 datagrams: resolve the session (and its
			// assigned address) once per datagram and reuse it for the
			// compacted super-packet, instead of a map lookup per segment.
			// If compaction is skipped or fails, writeCoalescedInbound's
			// per-segment fallback re-resolves sessions for segments after
			// segment 0 so each segment is checked on its own headers. A cached
			// session can outlive an eviction by at most the remainder of this
			// one datagram, which is safe under the current invariants
			// (sessions are not mutated in place except for the atomic assigned
			// address, and a live session's map entry is not removed while
			// traffic flows). Control/non-IPv4 datagrams and client mode keep
			// the existing per-packet path (resolved=false).
			sess, sessAssigned, resolved := t.inboundSession(payload, raddr)
			// The first packet is checked here; a super-packet carries no other
			// headers, and the split fallback below checks each segment itself.
			if !t.acceptInboundResolved(payload, raddr, pf, sess, sessAssigned, resolved) {
				continue
			}

			buf := receiver.raw[i]
			if gso > 0 {
				// A coalesced datagram ends any run of single packets, so the
				// device sees the stream in order.
				logWrite(gro.Flush(iface))
				scratch = t.writeCoalescedInbound(iface, pf, buf, receiver.headroom, msgs[i].N, gso, raddr, sess, sessAssigned, resolved, gsoChecker, scratch, logWrite)
				continue
			}
			// A single packet: join the run it continues, or start one. If the
			// GRO is empty a rejected packet cannot start a run either, so
			// write it straight from its buffer without calling Add twice.
			// Otherwise flush the run and retry once before writing it alone.
			if !groSupported {
				logWrite(iface.WritePacket(tun.Header{}, buf[:receiver.headroom+msgs[i].N]))
				continue
			}
			if gro.Add(buf, receiver.headroom, msgs[i].N) {
				continue
			}
			if gro.Len() == 0 {
				logWrite(iface.WritePacket(tun.Header{}, buf[:receiver.headroom+msgs[i].N]))
				continue
			}
			logWrite(gro.Flush(iface))
			if gro.Add(buf, receiver.headroom, msgs[i].N) {
				continue
			}
			logWrite(iface.WritePacket(tun.Header{}, buf[:receiver.headroom+msgs[i].N]))
		}
		logWrite(gro.Flush(iface))

		if err != nil {
			if isDone(ctx) || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			// EINTR is a retryable interruption (a signal arrived during the
			// syscall), not a fault worth logging or sleeping on.
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if len(msgs) == 0 {
				if readErrThrottle.allow(time.Now(), 5*time.Second) {
					t.log.Printf("net read error: %v", err)
				}
				if !wait(time.Second) {
					return
				}
			} else if readErrThrottle.allow(time.Now(), 5*time.Second) {
				t.log.Printf("net read error (partial batch): %v", err)
			}
			continue
		}
		if len(msgs) == 0 {
			// ReadBatch returned nothing and no error; avoid spinning.
			if !wait(time.Second) {
				return
			}
		}
	}
}

// assignmentChanged reports whether a prefix received from the server must be
// applied to the device. The first assignment always is; a repeat of the current
// one is not, so a heartbeat does not re-run "ip addr". A different prefix is
// applied even when one is already in use, because the server may reassign
// (for example after a restart) and the client's old address stops
// being routed.
func assignmentChanged(assigned bool, current, next netip.Prefix) bool {
	return !assigned || next != current
}

// authChallengeReply builds the client's auth reply to a challenge received
// from the server: the challenge's nonce and token. When the token announces
// that the server supports a preferred IPv4 (the challengeTokenPrefix
// marker) and the client has an address to offer, the reply also carries that
// address as a fifth field, so a restarted server can hand it back instead of
// reallocating from the start of the pool. preferred is only valid once there
// is an address to offer: on Android from the start (VpnService already
// configured it), otherwise after the first assignment.
func authChallengeReply(secret, nonce, token string, supportsPreferred bool, preferred netip.Prefix) string {
	msg := authPrefix + secret + "|" + nonce + "|" + token
	if supportsPreferred && preferred.IsValid() {
		msg += "|" + preferred.Addr().String()
	}
	return msg
}

// applyAssignment applies next to the tunnel device, replacing current when
// assigned is true. A reassignment removes the old address before adding the
// new one: adding first would install next as a secondary IPv4, and deleting
// the primary then drops every IPv4 address on the device when
// net.ipv4.conf.<dev>.promote_secondaries=0 (both ip commands still exit 0).
//
// Failing to remove the old address is survivable: adding next alongside it
// still leaves the device with an address, so it is logged and adding
// continues. If adding next fails after the old address was removed (the
// remove succeeded), the old address is restored before returning the error,
// so the device is not left with no IPv4 address at all; the caller still
// treats the failure as fatal.
func (t *tunnel) applyAssignment(dev string, assigned bool, current, next netip.Prefix) error {
	var removed bool
	if assigned && current.IsValid() {
		if err := t.removeTunnelAddress(dev, current); err != nil {
			t.log.Printf("could not remove superseded tunnel address %s: %v; adding %s anyway", current, err, next)
		} else {
			removed = true
		}
	}
	if err := t.addTunnelAddress(dev, next.String()); err != nil {
		// The old address is gone (it was removed above), so put it back
		// before failing: the device keeps the previous address instead of
		// ending with none. If the restore also fails the device has no
		// address, but the failure is still fatal as before.
		if removed && assigned && current.IsValid() {
			if restoreErr := t.addTunnelAddress(dev, current.String()); restoreErr != nil {
				t.log.Printf("could not restore previous tunnel address %s after failed reassignment: %v", current, restoreErr)
			} else {
				t.log.Printf("restored previous tunnel address %s after failed reassignment", current)
			}
		}
		return err
	}
	return nil
}

// addTunnelAddress assigns addr (with its prefix length, e.g. "10.0.0.2/24")
// to the tunnel device. "replace" is used rather than "add" so this is
// idempotent: applying the same address twice succeeds, which matters when a
// client re-applies an assignment it was given.
//
// A different address is not added alongside an existing one; applyAssignment
// removes the superseded address first so reassignment does not depend on the
// device promoting secondaries.
func (t *tunnel) addTunnelAddress(dev, addr string) error {
	out, err := exec.Command("ip", "addr", "replace", addr, "dev", dev).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// removeTunnelAddress removes addr from the tunnel device, if it is present.
func (t *tunnel) removeTunnelAddress(dev string, addr netip.Prefix) error {
	if !addr.IsValid() {
		return nil
	}
	out, err := exec.Command("ip", "addr", "del", addr.String(), "dev", dev).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// localAddrPrefix returns the configured address with the given network's
// prefix length, which is the form "ip addr add" needs. The prefix installs the
// connected route for the subnet; a bare address would be treated as a /32 and
// leave the endpoint unable to route to its peers.
func (t *tunnel) localAddrPrefix(network netip.Prefix) string {
	addr := t.localAddr()
	if addr == "" || !network.IsValid() {
		return addr
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is4() {
		return addr
	}
	return netip.PrefixFrom(ip, network.Bits()).String()
}

// localAddr returns the address configured on the tunnel device.
func (t *tunnel) localAddr() string {
	t.localAddrMu.RLock()
	defer t.localAddrMu.RUnlock()
	return t.tunLocalAddr
}

// fromServer reports whether a datagram arrived from the configured server.
// The client's socket is bound to an ephemeral port and is never connected, so
// the source address is the only thing that separates the server from everyone
// else on the internet.
//
// This runs once per inbound packet using the allocation-free udpAddrEqual
// helper rather than net.IP.Equal, which allocates for the 16-byte form of an
// IPv4 address.
func (t *tunnel) fromServer(raddr *net.UDPAddr) bool {
	return udpAddrEqual(raddr, t.serverUDPAddr)
}

// applyLocalAddr records the address the server assigned to this client. The
// control goroutine writes it while the outbound goroutine may read it, so it is
// guarded like any other cross-goroutine state.
func (t *tunnel) applyLocalAddr(addr string) {
	t.localAddrMu.Lock()
	t.tunLocalAddr = addr
	t.localAddrMu.Unlock()
}

// pinServerRoute installs a host route that keeps server traffic on the path it
// already uses, so the outer UDP packets never follow a default route that has
// been replaced with the tunnel device. That is the loop the README warns about.
//
// The path is read with "ip route get <server>", which asks the kernel to
// resolve that specific destination. Parsing "ip route show default" instead
// would see only the main table, so it would miss an "ip rule" pointing at
// another table and miss a more-specific route to the server; in both cases the
// gateway it reports is not the one the packets actually use.
//
// If that path already runs through the tunnel device, pinning would create the
// very loop it is meant to prevent, so this returns an error. The caller treats
// any pin failure as a fatal startup failure and refuses to start; only an
// operator who opts out with NoServerRoute (checked by the caller, not here)
// skips pinning altogether. The check uses the device name actually in use,
// which is kernel-assigned when TunnelDevice is empty.
//
// It reports whether this call created the route, so the caller knows whether
// there is anything to remove on shutdown.
func (t *tunnel) pinServerRoute(ip net.IP) (bool, error) {
	if ip == nil || ip.IsUnspecified() {
		return false, nil
	}
	out, err := exec.Command("ip", "route", "get", ip.String()).Output()
	if err != nil {
		return false, fmt.Errorf("reading route to server: %v", err)
	}
	sr, err := parseRouteGet(out)
	if err != nil {
		return false, err
	}
	if dev := t.tunnelDevice(); dev != "" && sr.device == dev {
		return false, fmt.Errorf("route to the server already points at %s; not routing the server into the tunnel", sr.device)
	}
	args := serverRouteArgs(ip, sr)
	// Only take ownership of the host route when there was none. If one already
	// exists, replacing it would report success and the caller would then remove
	// a route on exit that this process never created, silently undoing an
	// operator's (or the startup script's) pin.
	existed := t.hasServerRoute(ip)
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		return false, fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	if sr.gateway != "" {
		t.log.Printf("pinned server route: %s/32 via %s dev %s", ip, sr.gateway, sr.device)
	} else {
		t.log.Printf("pinned server route: %s/32 dev %s", ip, sr.device)
	}
	return !existed, nil
}

// hasServerRoute reports whether a host route for ip is already installed. The
// presence check is what separates "I created this route" from "I found one and
// overwrote it", which decides whether shutdown may delete it.
func (t *tunnel) hasServerRoute(ip net.IP) bool {
	out, err := exec.Command("ip", "route", "show", ip.String()+"/32").Output()
	if err != nil {
		// On error assume it exists, so shutdown leaves it alone. Removing a
		// route that something else needs is worse than leaving a stale one.
		return true
	}
	return len(bytes.TrimSpace(out)) > 0
}

// unpinServerRoute removes the host route pinServerRoute installed. Without it
// the /32 survives the process and can blackhole the server for the next run or
// for anything else on the host once the gateway changes.
func (t *tunnel) unpinServerRoute(ip net.IP) {
	if ip == nil || ip.IsUnspecified() {
		return
	}
	if out, err := exec.Command("ip", "route", "del", ip.String()+"/32").CombinedOutput(); err != nil {
		t.log.Printf("warning: could not remove pinned server route %s/32: %v: %s", ip, err, bytes.TrimSpace(out))
		return
	}
	t.log.Printf("removed pinned server route: %s/32", ip)
}

// tunnelDevice returns the name of the tunnel device, preferring the name the
// device actually got over the configured one, which is empty when the kernel
// chooses.
func (t *tunnel) tunnelDevice() string {
	if t.tunDev != "" {
		return t.tunDev
	}
	return t.tunDevName
}

// acceptInbound applies the per-packet inbound rules: control message handling,
// client registration, source address enforcement, and the protocol filter. It
// reports whether the packet should be written to the TUN device.
//
// This runs once per packet, so the reject paths only bump counters. Nothing
// here logs, formats, or allocates: a flood of junk must cost arithmetic, not
// work. Rejections are summarised periodically by reportDrops.
func (t *tunnel) acceptInbound(payload []byte, raddr *net.UDPAddr, pf *protocolFilter) bool {
	return t.acceptInboundResolved(payload, raddr, pf, nil, 0, false)
}

// acceptInboundResolved is acceptInbound with an optionally pre-resolved
// server session (see forwardInbound): when resolved is true the caller has
// already done this datagram's lookupSession and loaded assigned once, so
// session/assigned are used as given (session may be nil, meaning the
// datagram's source was unregistered — the per-packet drop counter still
// applies to every segment). When resolved is false the lookup is done
// here, exactly as acceptInbound has always done it.
func (t *tunnel) acceptInboundResolved(payload []byte, raddr *net.UDPAddr, pf *protocolFilter, session *clientSession, assigned uint32, resolved bool) bool {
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
		if !resolved {
			session = t.lookupSession(raddr)
			if session != nil {
				assigned = session.assigned.Load()
			}
		}
		if session == nil {
			t.drops.unregistered.Add(1)
			return false
		}
		src, ok := ipPacket(payload).sourceUint32()
		if !ok || src == 0 || src != assigned {
			t.drops.badSource.Add(1)
			return false
		}
	} else {
		// The client's socket is unconnected, so nothing distinguishes a
		// datagram from the server from one sent by anyone else who knows the
		// local port. Without this check any host could write packets straight
		// into the tunnel device, or forge an assignment that the client would
		// then apply to its own interface.
		if !t.fromServer(raddr) {
			t.drops.notServer.Add(1)
			return false
		}
		if payload[0]>>4 != 4 {
			// The only non-IP datagrams expected are the server's replies to
			// this client's auth requests.
			switch {
			case hasPrefix(payload, challengePrefix):
				t.handleChallenge(payload)
			case hasPrefix(payload, assignPrefix):
				t.handleAssignment(payload)
			case hasPrefix(payload, denyPrefix):
				t.handleDenial(payload)
			default:
				t.drops.control.Add(1)
			}
			return false
		}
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
//
// This is reachable by any host that can send a datagram, before any session
// exists, so it is the part of the server most exposed to abuse:
//
//   - A per-source token bucket (serverAuth.allow) caps how many auth
//     messages one address can make the server parse and answer per second,
//     bounding both CPU/alloc cost and reflected reply volume.
//   - A request for an unknown secret is dropped silently rather than answered
//     with deny|. A reply of any kind would confirm to a spoofer whether a
//     guessed secret is in the allow-list, and would be a reflector; silence
//     reveals nothing. The periodic drop report still counts denials.
//   - A challenge is only sent when a valid secret is presented, so the
//     reflector amplification is gated behind knowing a secret.
func (t *tunnel) handleAuthRequest(payload []byte, raddr *net.UDPAddr) {
	now := time.Now()
	// Fast path for heartbeats from an already-authenticated (raddr, secret)
	// session: use a per-session limiter instead of the IP-keyed auth.allow
	// bucket so an off-path spoofed-IP flood cannot starve a live client into
	// eviction. Uses zero allocations on mismatch so spoofed floods stay cheap.
	if session := t.lookupSession(raddr); session != nil {
		session.mu.Lock()
		hbNonce, hbMatch := matchAuthHeartbeat(payload, session.secret)
		var hbAllowed bool
		secret := session.secret
		if hbMatch {
			hbAllowed = session.allowHeartbeatLocked(now)
		}
		session.mu.Unlock()
		if hbMatch {
			if !hbAllowed {
				t.drops.control.Add(1)
				return
			}
			ip, status := t.auth.assignWithPreference(secret, [4]byte{})
			if status != assignOK {
				t.drops.denied.Add(1)
				return
			}
			assigned := t.auth.prefix(ip)
			t.registerAuthenticatedClient(secret, netip.AddrFrom4(ip).String(), raddr)
			t.reply(raddr, assignPrefix+string(hbNonce)+"|"+assigned.String())
			return
		}
	}

	if !t.auth.allow(raddr.AddrPort(), now) {
		// Over the per-source budget: drop before parsing, so a flood costs a
		// map lookup and a token test, not a parse and a reply.
		t.drops.control.Add(1)
		return
	}
	secret, nonce, token, preferred, ok := parseAuthMessage(payload)
	if !ok {
		t.drops.control.Add(1)
		return
	}
	if !t.auth.isAllowed(secret) {
		// Silent drop: answering would leak allow-list membership and turn the
		// server into a reflector. The counter still makes a sustained attack
		// visible without logging per event.
		t.drops.denied.Add(1)
		return
	}

	// Require proof of receipt before registering or evicting a session unless
	// raddr already holds the active session for secret. That stops an off-path
	// attacker from hijacking or blackholing a session with a spoofed source
	// address while keeping steady-state heartbeats single-RTT.
	if !t.sessionMatches(raddr, secret) {
		now := time.Now()
		if len(token) == 0 || !t.auth.verifyChallenge(secret, raddr.AddrPort(), string(token), now) {
			t.reply(raddr, challengePrefix+string(nonce)+"|"+t.auth.challengeToken(secret, raddr.AddrPort(), now))
			return
		}
	}

	// Only an authenticated request allocates or claims an address, so a
	// preferred IPv4 is honored only after proof of receipt (or an existing
	// session for the source).
	ip, status := t.auth.assignWithPreference(secret, preferred)
	if status != assignOK {
		// Silent drop: the secret is not allowed or the pool is exhausted.
		// Answering would leak allow-list membership and turn the
		// server into a reflector.
		t.drops.denied.Add(1)
		return
	}

	assigned := t.auth.prefix(ip)
	t.registerAuthenticatedClient(secret, netip.AddrFrom4(ip).String(), raddr)
	t.reply(raddr, assignPrefix+string(nonce)+"|"+assigned.String())
}

func (t *tunnel) sessionMatches(raddr *net.UDPAddr, secret string) bool {
	session := t.lookupSession(raddr)
	if session == nil {
		return false
	}
	session.mu.Lock()
	match := session.secret == secret
	session.mu.Unlock()
	return match
}

// reply sends one control-plane datagram, ignoring errors caused by shutdown.
func (t *tunnel) reply(raddr *net.UDPAddr, msg string) {
	if _, err := t.replyTo.WriteToUDPAddrPort([]byte(msg), raddr.AddrPort()); err != nil && !isDone(t.ctx) && t.replyErrThrottle.allow(time.Now(), 5*time.Second) {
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

	// Publish the assignment before the session becomes visible so a concurrent
	// packet lookup never sees a zero assigned address.
	assigned := binary.BigEndian.Uint32(tunIPKey[:])

	// The session map and the secret-to-address binding are updated together
	// under activeClientsMu (lock order activeClientsMu -> auth.mu, then
	// session.mu). Keeping them in one critical section is what preserves the
	// invariant "every live session has a binding and every binding has a live
	// session" at every instant, rather than only after the call returns. A
	// takeover of the same public address (two secrets, or the same secret
	// moving) then cannot interleave between the binding update and the session
	// update and leave a session whose secret is bound elsewhere.
	t.activeClientsMu.Lock()

	// A secret identifies one device. If it now arrives from a different public
	// address, the device moved: remove the previous session so this secret's
	// tunnel address is never held by two sessions at once. A second host using
	// the same secret is indistinguishable from a move, and appears here as a
	// log line rather than as silent traffic sharing.
	previous, moved := t.auth.bind(secret, clientKey)
	var previousTunnelIP, previousSecret string
	if moved {
		previousTunnelIP, _ = t.evictSessionLocked(previous, secret)
	}

	session, loaded := t.activeClients[clientKey]
	if !loaded {
		session = &clientSession{}
		session.assigned.Store(assigned)
		session.secret = secret
		session.tunnelIP = clientTunIP
		session.lastActive = time.Now()
		t.activeClients[clientKey] = session
	}
	// Refresh the session while still holding activeClientsMu (preserving the
	// activeClientsMu -> session.mu lock order used everywhere else). Otherwise
	// cleanupStaleClients could delete the session between lookup and refresh,
	// dropping an authenticated registration and leaving auth.bind dangling.
	session.mu.Lock()
	if previousTunnelIP == "" && session.tunnelIP != "" && session.tunnelIP != clientTunIP {
		previousTunnelIP = session.tunnelIP
	}
	if previousSecret == "" {
		previousSecret = session.secret
	}
	session.lastActive = time.Now()
	session.secret = secret
	session.tunnelIP = clientTunIP
	session.assigned.Store(assigned)
	session.mu.Unlock()
	t.activeClientsMu.Unlock()

	name := t.auth.clientName(secret)

	switch {
	case !loaded && moved:
		t.logAuthEvent("client %q connected: public=%s (moved from %s) tunnel=%s", name, raddr, previous, clientTunIP)
	case !loaded:
		t.logAuthEvent("client %q connected: public=%s tunnel=%s", name, raddr, clientTunIP)
	case moved:
		t.logAuthEvent("client %q moved from %s to %s", name, previous, clientKey)
	}

	if previousSecret != "" && previousSecret != secret {
		// This public address now belongs to a different secret. Release the old
		// binding so a later auth for the old secret cannot evict this session.
		t.auth.release(previousSecret, clientKey)
	}

	if previousTunnelIP != "" && previousTunnelIP != clientTunIP {
		prevKey := ip4KeyFromString(previousTunnelIP)
		if current, ok := t.tunnelIPtoClient.Load(prevKey); ok {
			if currentAddr, ok := current.(*net.UDPAddr); ok && currentAddr.AddrPort() == clientKey {
				t.tunnelIPtoClient.Delete(prevKey)
			}
		}
	}

	// The newest session for this secret is now the only route to its
	// address, so point the outbound mapping at it.
	t.tunnelIPtoClient.Store(tunIPKey, raddr)
}

// authLogInterval bounds how often the authenticated path may log. The denied
// path is already silent per event; the success path needs the same treatment,
// because a valid secret is all an attacker needs to authenticate from any
// source address and rewrite the route in a loop.
const authLogInterval = 5 * time.Second

// logAuthEvent logs an authentication event, suppressing repeats inside
// authLogInterval. Suppressed events are reported by reportDrops, so a burst is
// still visible as a count.
func (t *tunnel) logAuthEvent(format string, args ...interface{}) {
	if t.churn.allow(time.Now(), authLogInterval) {
		t.log.Printf(format, args...)
	}
}

// evictSession removes a client session immediately, dropping the route to its
// tunnel address if that session still owned it. It is used when a secret
// moves to a new public address, so the old address stops being accepted on the
// next packet rather than after the stale timeout.
//
// The session is only removed when it still belongs to secret. A public address
// can be taken over by a different secret, and evicting on the strength of a
// stale binding would then drop the session that legitimately owns it.
func (t *tunnel) evictSession(addr netip.AddrPort, secret string) {
	t.activeClientsMu.Lock()
	tunIP, removed := t.evictSessionLocked(addr, secret)
	t.activeClientsMu.Unlock()
	if !removed {
		return
	}
	tunIPKey := ip4KeyFromString(tunIP)
	if current, ok := t.tunnelIPtoClient.Load(tunIPKey); ok {
		if currentAddr, ok := current.(*net.UDPAddr); ok && currentAddr.AddrPort() == addr {
			t.tunnelIPtoClient.Delete(tunIPKey)
		}
	}
}

// evictSessionLocked removes the session at addr when secret is empty or owns
// it, returning the removed session's tunnel IP and whether anything was
// removed. It must be called with activeClientsMu held. The caller is
// responsible for the tunnelIPtoClient cleanup, which is done outside the lock
// to keep the critical section short.
func (t *tunnel) evictSessionLocked(addr netip.AddrPort, secret string) (tunnelIP string, removed bool) {
	session, ok := t.activeClients[addr]
	if !ok {
		return "", false
	}
	session.mu.Lock()
	owned := secret == "" || session.secret == secret
	tunIP := session.tunnelIP
	session.mu.Unlock()
	if !owned {
		return "", false
	}
	delete(t.activeClients, addr)
	return tunIP, true
}

func (t *tunnel) setAuthNonce(nonce string) {
	t.authNonceMu.Lock()
	if nonce == "" {
		t.authNonces = nil
	} else {
		// Keep only a short window of in-flight nonces: enough to cover a
		// reply to a just-rotated retry, bounded so an attacker cannot grow
		// the list.
		const maxPendingNonces = 3
		t.authNonces = append(t.authNonces, nonce)
		if n := len(t.authNonces); n > maxPendingNonces {
			t.authNonces = append(t.authNonces[:0], t.authNonces[n-maxPendingNonces:]...)
		}
	}
	t.authNonceMu.Unlock()
}

func (t *tunnel) checkAuthNonce(nonce string) bool {
	t.authNonceMu.Lock()
	defer t.authNonceMu.Unlock()
	for _, want := range t.authNonces {
		if subtle.ConstantTimeCompare([]byte(nonce), []byte(want)) == 1 {
			return true
		}
	}
	return false
}

func (t *tunnel) handleChallenge(payload []byte) {
	nonce, token, ok := parseChallengeMessage(payload)
	if !ok || !t.checkAuthNonce(nonce) {
		t.drops.control.Add(1)
		return
	}
	select {
	case t.challengeCh <- authChallenge{nonce: nonce, token: token, supportsPreferred: challengeTokenSupportsPreferred(token)}:
	default:
	}
}

// handleAssignment handles a server's reply to this client's auth request.
// It runs on the inbound goroutine, so it only hands the prefix to the control
// goroutine, which does the blocking "ip addr add".
func (t *tunnel) handleAssignment(payload []byte) {
	nonce, prefix, ok := parseAssignMessage(payload)
	if !ok || !t.checkAuthNonce(nonce) {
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
	nonce, reason, ok := parseDenyMessage(payload)
	if !ok || !t.checkAuthNonce(nonce) {
		t.drops.control.Add(1)
		return
	}
	select {
	case t.denyCh <- reason:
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
			t.reportDrop("unregistered packets", &t.drops.unregistered, interval)
			t.reportDrop("packets with a non-assigned source", &t.drops.badSource, interval)
			t.reportDrop("malformed or unsupported packets", &t.drops.badPacket, interval)
			t.reportDrop("unrecognised control messages", &t.drops.control, interval)
			t.reportDrop("denied clients", &t.drops.denied, interval)
			t.reportDrop("packets not from the configured server", &t.drops.notServer, interval)
			if n := t.churn.suppressed.Swap(0); n > 0 {
				t.log.Printf("suppressed %d authentication log lines in the last %v", n, interval)
			}
		}
	}
}

// reportDrop logs and clears one counter. It is a method rather than a closure
// so the periodic report does not allocate one per counter per tick.
func (t *tunnel) reportDrop(name string, c *atomic.Uint64, interval time.Duration) {
	if n := c.Swap(0); n > 0 {
		t.log.Printf("dropped %d %s in the last %v", n, name, interval)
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

// setServerAddr records the server endpoint once before any forwarding
// goroutine starts.
func (t *tunnel) setServerAddr(addr *net.UDPAddr) {
	if t.server || addr == nil {
		return
	}
	t.serverUDPAddr = addr
	t.log.Printf("server address: %v", addr)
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
				session  *clientSession
				tunnelIP string
				secret   string
			}
			var stale []staleEntry
			t.activeClientsMu.RLock()
			for key, session := range t.activeClients {
				session.mu.Lock()
				if now.Sub(session.lastActive) > staleTimeout {
					stale = append(stale, staleEntry{key: key, session: session, tunnelIP: session.tunnelIP, secret: session.secret})
				}
				session.mu.Unlock()
			}
			t.activeClientsMu.RUnlock()

			if len(stale) == 0 {
				continue
			}

			// Delete under the map lock and remember which secrets' bindings
			// became removable, then do the slow work (logging, the route map,
			// auth.release) outside it. Logging and auth.release take locks of
			// their own, and holding activeClientsMu across them stalls the data
			// path.
			//
			// The binding is released only when no live session for the secret
			// remains. Computing that under the same lock that removed the
			// session is what keeps the invariant "every live session has a
			// binding, and every binding has a live session" true at every
			// instant, not just once cleanup returns: a takeover that raced in
			// moved the binding to a newer session, which must keep it.
			var removed []staleEntry
			type releaseOp struct {
				secret string
				addr   netip.AddrPort
			}
			var releases []releaseOp
			t.activeClientsMu.Lock()
			for _, entry := range stale {
				if cur, ok := t.activeClients[entry.key]; !ok || cur != entry.session {
					continue
				}
				entry.session.mu.Lock()
				stillStale := now.Sub(entry.session.lastActive) > staleTimeout
				entry.session.mu.Unlock()
				if !stillStale {
					continue
				}
				delete(t.activeClients, entry.key)
				removed = append(removed, entry)
				if entry.secret != "" && !t.bindingHeldBySessionLocked(entry.secret, entry.key) {
					releases = append(releases, releaseOp{secret: entry.secret, addr: entry.key})
				}
			}
			t.activeClientsMu.Unlock()

			for _, entry := range removed {
				t.log.Printf("Removing stale client session: %s (Tunnel IP: %s)", entry.key, entry.tunnelIP)

				// If a heartbeat already moved this tunnel IP to a new public
				// address, keep the newer mapping.
				tunIPKey := ip4KeyFromString(entry.tunnelIP)
				if raddrInterface, ok := t.tunnelIPtoClient.Load(tunIPKey); ok {
					if raddr, ok := raddrInterface.(*net.UDPAddr); ok {
						if entry.key == raddr.AddrPort() {
							t.tunnelIPtoClient.Delete(tunIPKey)
						} else {
							t.log.Printf("Public IP for tunnel IP %s changed from %s to %s", entry.tunnelIP, entry.key, raddr)
						}
					}
				}
			}

			// Forget each released secret's address so its next connection is
			// treated as fresh rather than as a move from a session that is
			// gone. auth.release only deletes a binding that still points at
			// addr, so a takeover that moved it after the unlock is unaffected.
			for _, op := range releases {
				t.auth.release(op.secret, op.addr)
			}
		}
	}
}

// bindingHeldBySessionLocked reports whether some live session other than
// exemptKey is bound to secret. It must be called with activeClientsMu held,
// which is what lets cleanup decide to release a binding in the same critical
// section that removed the session. It takes auth.mu, so it must not be called
// with auth.mu held.
func (t *tunnel) bindingHeldBySessionLocked(secret string, exemptKey netip.AddrPort) bool {
	t.auth.mu.Lock()
	bound, ok := t.auth.secretToAddr[secret]
	t.auth.mu.Unlock()
	if !ok || bound == exemptKey {
		return false
	}
	_, live := t.activeClients[bound]
	return live
}

// bindingHeldBySession reports whether some live session other than exemptKey
// is bound to secret. It takes both locks itself, so tests can call it without
// holding activeClientsMu; cleanup uses bindingHeldBySessionLocked instead,
// which expects that lock to be held.
func (t *tunnel) bindingHeldBySession(secret string, exemptKey netip.AddrPort) bool {
	t.activeClientsMu.RLock()
	defer t.activeClientsMu.RUnlock()
	return t.bindingHeldBySessionLocked(secret, exemptKey)
}

func (t *tunnel) logConnectedClients(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Snapshot under the lock and log outside it: formatting and writing
			// a log line per client while holding activeClientsMu stalls the map
			// once there are many clients.
			type clientLine struct {
				public string
				secret string
				tunnel string
			}
			var lines []clientLine
			t.activeClientsMu.RLock()
			for key, session := range t.activeClients {
				session.mu.Lock()
				tunIP := session.tunnelIP
				secret := session.secret
				session.mu.Unlock()
				lines = append(lines, clientLine{public: key.String(), secret: secret, tunnel: tunIP})
			}
			t.activeClientsMu.RUnlock()

			// Resolve names after releasing activeClientsMu: clientName takes
			// the auth lock, and holding the session map across it would nest
			// two unrelated locks for no reason.
			t.log.Printf("--- Connected clients ---")
			for _, line := range lines {
				name := t.auth.clientName(line.secret)
				if line.tunnel != "" {
					t.log.Printf("  client=%q  public=%s  tunnel=%s", name, line.public, line.tunnel)
				} else {
					t.log.Printf("  client=%q  public=%s  tunnel=(not yet assigned)", name, line.public)
				}
			}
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

// inboundSession resolves the client session for an inbound datagram in server
// mode, so the per-packet rules can run without a map lookup per segment. It
// reports resolved=false outside server mode and for non-IPv4 datagrams, where
// acceptInboundResolved falls back to looking the session up itself.
func (t *tunnel) inboundSession(pkt []byte, raddr *net.UDPAddr) (sess *clientSession, assigned uint32, resolved bool) {
	if !t.server || len(pkt) == 0 || pkt[0]>>4 != 4 {
		return nil, 0, false
	}
	sess = t.lookupSession(raddr)
	if sess != nil {
		assigned = sess.assigned.Load()
	}
	return sess, assigned, true
}

// gsoChunkLimit is the largest UDP_SEGMENT datagram payload to send for
// segSize-byte segments: the kernel's 64 KiB UDP ceiling, or its limit on
// segments per message, whichever is smaller.
func gsoChunkLimit(segSize int) int {
	if m := maxUDPGSOSegments * segSize; m < maxGSOBatchBytes {
		return m
	}
	return maxGSOBatchBytes
}

// gsoSupporter is optionally implemented by tun.PacketWriter devices (such as
// *tun.Device) that know ahead of time which virtio GSO types they accept. A
// device that reports support for a type must not later return
// tun.ErrUnsupportedGSO for it: the in-place compaction path relies on that
// (the fall-back-to-scratch path is for writers that do not implement
// gsoSupporter at all).
type gsoSupporter interface {
	SupportsGSO(gsoType uint8) bool
}

// writeCoalescedInbound writes a UDP_GRO-coalesced datagram (buf[headroom:headroom+msgLen])
// to iface, compacting it into a single GSO super-packet when possible and
// otherwise checking and writing each wire segment individually.
//
// In-place compaction only runs when gsoChecker confirms support for the
// datagram's GSO type; otherwise compaction runs on scratch so buf remains
// intact if WritePacket returns tun.ErrUnsupportedGSO.
func (t *tunnel) writeCoalescedInbound(
	iface tun.PacketWriter,
	pf *protocolFilter,
	buf []byte,
	headroom, msgLen, gso int,
	raddr *net.UDPAddr,
	sess *clientSession,
	sessAssigned uint32,
	resolved bool,
	gsoChecker gsoSupporter,
	scratch []byte,
	logWrite func(error),
) []byte {
	payload := buf[headroom : headroom+msgLen]
	var targetGSO uint8
	if len(payload) >= 10 {
		switch payload[9] {
		case tcp:
			targetGSO = tun.GSOTCPv4
		case udp:
			targetGSO = tun.GSOUDPv4
		}
	}

	if targetGSO != 0 {
		if gsoChecker != nil {
			// Known support from the device: compact in place on the fast path
			// (zero copy, zero alloc) when supported, or skip straight to the
			// per-packet loop without mutating buf when unsupported.
			if gsoChecker.SupportsGSO(targetGSO) {
				if hdr, n, ok := tun.CompactSuperPacket(buf, headroom, msgLen, gso); ok {
					logWrite(iface.WritePacket(hdr, buf[:n]))
					return scratch
				}
			}
		} else {
			// Device does not advertise GSO capabilities up front, so compact
			// into scratch to keep buf untouched if WritePacket returns
			// ErrUnsupportedGSO.
			need := headroom + msgLen
			if cap(scratch) < need {
				scratch = make([]byte, need)
			}
			work := scratch[:need]
			copy(work[headroom:], payload)
			if hdr, n, ok := tun.CompactSuperPacket(work, headroom, msgLen, gso); ok {
				err := iface.WritePacket(hdr, work[:n])
				if !errors.Is(err, tun.ErrUnsupportedGSO) {
					logWrite(err)
					return scratch
				}
			}
		}
	}

	// Not a shape (or offload) the device can take as a super-packet: write
	// each original wire segment on its own from buf, which is untouched here
	// because compaction either ran on scratch or was skipped. Each segment has
	// its own header, so every segment is checked in its own right.
	for off := 0; off < msgLen; off += gso {
		end := off + gso
		if end > msgLen {
			end = msgLen
		}
		pkt := buf[headroom+off : headroom+end]
		if off > 0 {
			sess, sessAssigned, resolved = t.inboundSession(pkt, raddr)
			if !t.acceptInboundResolved(pkt, raddr, pf, sess, sessAssigned, resolved) {
				continue
			}
		}
		if off == 0 && headroom >= virtioNetHdrLen {
			// Segment 0 already has virtio header headroom in buf, so write it
			// straight out without copying into scratch (matching GRO.Flush).
			logWrite(iface.WritePacket(tun.Header{}, buf[headroom-virtioNetHdrLen:headroom+end]))
			continue
		}
		if cap(scratch) < virtioNetHdrLen+len(pkt) {
			scratch = make([]byte, virtioNetHdrLen+len(pkt))
		}
		dst := scratch[:virtioNetHdrLen+len(pkt)]
		copy(dst[virtioNetHdrLen:], pkt)
		logWrite(iface.WritePacket(tun.Header{}, dst))
	}
	return scratch
}

// maxConsecutiveEINTR caps tight EINTR retries that make no forward progress
// (sent == 0) before falling back to pending/backoff so a pathological signal
// storm cannot spin the outbound forwarding loop forever.
const maxConsecutiveEINTR = 16

// sendPackets sends pkts via writeBatch. EINTR is retried immediately without
// copying or backing off because the caller's read buffers have not been reused
// yet; partial progress advances rest in place. Other transient congestion
// errors copy the unsent tail so it survives the next TUN read.
func sendPackets(
	ctx context.Context,
	pkts []udpPacket,
	writeBatch func([]udpPacket) (int, error),
	logWriteErr func(error),
) []udpPacket {
	rest := pkts
	eintrCount := 0
	for len(rest) > 0 {
		sent, err := writeBatch(rest)
		if sent < 0 {
			sent = 0
		} else if sent > len(rest) {
			sent = len(rest)
		}
		if err == nil {
			return rest[sent:]
		}
		rest = rest[sent:]
		if errors.Is(err, syscall.EINTR) {
			if len(rest) == 0 || isDone(ctx) {
				return nil
			}
			if sent > 0 {
				eintrCount = 0
			} else {
				eintrCount++
			}
			if eintrCount <= maxConsecutiveEINTR {
				continue
			}
			// Pathological repeated EINTR without progress (17th consecutive
			// zero-progress EINTR): fall through to copy-and-backoff via pending
			// rather than spinning indefinitely; logWriteErr suppresses EINTR.
		} else {
			logWriteErr(err)
			// Only retry transient congestion errors. A permanent error for one
			// destination (EPERM, ENETUNREACH, EHOSTUNREACH, EMSGSIZE, EINVAL)
			// would otherwise retry the same packet forever and stall the entire
			// TUN device for every client in server mode.
			if !isTransientSendError(err) {
				return nil
			}
		}
		// Copy the unsent tail so it survives the next TUN read.
		if len(rest) == 0 {
			return nil
		}
		out := make([]udpPacket, len(rest))
		for i, p := range rest {
			data := make([]byte, len(p.data))
			copy(data, p.data)
			out[i] = udpPacket{data: data, addr: p.addr, gso: p.gso}
		}
		return out
	}
	return nil
}

// isTransientSendError reports whether a sendmmsg error represents temporary
// congestion worth retrying with backoff rather than a permanent failure for a
// destination. EINTR is excluded because forwardOutbound retries it immediately.
func isTransientSendError(err error) bool {
	return errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.ENOBUFS)
}
