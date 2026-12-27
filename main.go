// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

// udptunnel is a daemon that sets up a point-to-point virtual private network
// between two hosts:
//   - A client host that may be behind an obtrusive NAT that frequently drops
//     TCP connections, but happens to pass UDP traffic reliably.
//   - A server host that is internet-accessible.
//
// This only supports Linux.
//
// # Example Setup
//
// The udptunnel is setup by running it on two different hosts, one in a server
// configuration, and the other in client configuration. The difference between
// a server or client is determined by the Server field in the
// configuration. If the address has an empty host portion, then the daemon
// operates in server mode. Otherwise, the daemon operates in client mode and
// will use the host to dial the server.
//
// Example server config:
//
//	{"TunnelAddress": "10.0.0.1", "TunnelNetwork": "10.0.0.0/24", "Server": ":8000", "AllowedClients": ["alice:hunter2"]}
//
// Example client config:
//
//	{"Server": "example.com:8000", "Secret": "alice:hunter2"}
//
// The server assigns each authenticated client an address from TunnelNetwork
// and remembers it for as long as it runs, so a client does not configure its
// own address.
//
// See the TunnelConfig struct for more details.
//
// # Security Considerations
//
// TUN traffic is sent ad-verbatim between the two endpoints via unencrypted
// UDP traffic. The intended use case is to run a secure protocol (like SSH;
// see github.com/dsnet/sshtunnel) on top of this simple VPN. Users of
// udptunnel should also setup firewall rules as a secondary measure to
// restrict malicious traffic.
//
// Client secrets are carried in cleartext on the same unencrypted channel,
// so they identify clients to each other without protecting against an
// observer or an on-path attacker.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path"
	"runtime/debug"
	"runtime/pprof"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/dsnet/golib/jsonfmt"
)

// Version of the udptunnel binary. May be set by linker when building.
var version string
var buildTime string
var gitCommit string

type TunnelConfig struct {
	// LogFile is where the tunnel daemon directs its output log.
	// If the path is empty, then the server outputs to os.Stderr.
	LogFile string `json:",omitempty"`

	// TunnelDevice is the name of the TUN device.
	//
	// This field is optional.
	// The default is the kernel-numbered pattern "udpt%d", which creates
	// udpt0, udpt1, ... as needed.
	TunnelDevice string

	// TunnelAddress is the private IPv4 address for the local endpoint.
	//
	// This field is required in server mode. In client mode the server owns the
	// address pool, assigns an address to this client's secret, and the client
	// applies whatever it is given. A value left in a client config is logged
	// and ignored, except for an Android client (AndroidTunSocket set), where it
	// must be the IPv4 CIDR already configured on the VpnService interface and
	// malformed input is a startup error: the client offers that address as its
	// preferred address so the server hands back the same one.
	TunnelAddress string

	// TunnelNetwork is the private IPv4 subnet (CIDR) shared by the endpoints,
	// such as "10.0.0.0/24". The server allocates client addresses from this
	// pool and ignores the network and broadcast addresses.
	//
	// This field is required in server mode and ignored in client mode.
	TunnelNetwork string `json:",omitempty"`

	// AllowedClients lists the secrets a client may present in server mode.
	// Each entry must be in "user:pass" form (see validateSecret); a client is
	// admitted when the secret it sends matches one entry exactly. Entries must
	// be unique, and neither half may contain spaces or '|'. Each secret is
	// assigned one address from TunnelNetwork and that address is kept for as
	// long as this process runs.
	//
	// This field is required in server mode and ignored in client mode.
	AllowedClients []string `json:",omitempty"`

	// Secret is what this client presents to authenticate in client mode.
	//
	// This field is required in client mode and ignored in server mode.
	Secret string `json:",omitempty"`

	// AndroidTunSocket, when set on a client, receives an existing TUN file
	// descriptor over the named abstract Unix socket instead of opening
	// /dev/net/tun. The Android VpnService owns the interface setup then, so
	// the daemon skips all "ip" commands. Only for Android clients.
	AndroidTunSocket string `json:",omitempty"`

	// NoServerRoute disables the client's startup route to the server. By
	// default the client pins the server's public address to the path the
	// kernel currently uses for it ("ip route get"), so that later routing all
	// traffic into the tunnel does not route the outer UDP packets back into
	// the tunnel and loop it.
	//
	// This field only applies to the client and defaults to false.
	NoServerRoute bool `json:",omitempty"`

	// Server is the public host and port for UDP traffic.
	// If the host portion is empty, then the daemon is operating in
	// server mode and will bind on the specified port (e.g., ":8000").
	// Otherwise, the daemon is operating in client mode and will use the
	// specified host to communicate with the server (e.g., "example.com:8000").
	Server string

	// HeartbeatInterval is the interval in seconds at which the tunnel client
	// re-authenticates and keeps its NAT state open. The server expires a client
	// it has not heard from within 90 seconds, so this must stay below that; the
	// largest accepted value is 60.
	//
	// This field only applies to the client.
	// The default value is 30.
	HeartbeatInterval *uint

	// EnableGsoGro enables Generic Segmentation Offload (GSO) and Generic
	// Receive Offload (GRO) on the outer UDP socket. It is enabled by
	// default: runs of equally sized packets for one peer are sent as a
	// single UDP_SEGMENT super-packet, and the peer's coalesced datagrams are
	// accepted with UDP_GRO.
	//
	// It replaces one sendmmsg entry per packet with one per run of up to 64
	// packets, and the wire format is unchanged because the kernel splits
	// super-packets into ordinary datagrams before they reach the network.
	// The syscall count is what this saves, and it dominates: measured
	// end-to-end with iperf3 through the tunnel, disabling it drops
	// throughput roughly 3.6-fold (~4.7 to ~1.3 Gbit/s at both 1 and 4
	// streams on the setup in docs/BENCHMARKS.md).
	//
	// Set this to false only if you encounter compatibility issues with a
	// kernel that does not support UDP offloads.
	EnableGsoGro bool

	// MTU is the MTU of the tunnel device. The default is 1420, which is safe
	// across tunnels and PPPoE. On a path with a 1500-byte MTU, 1472 is the
	// maximum that avoids outer fragmentation (1500 - 20 IP - 8 UDP); a larger
	// value is accepted with a warning. The hard limit is 65507, the largest IP
	// packet that fits in one UDP datagram, because a larger packet can never be
	// sent and would stall the tunnel.
	//
	// This field is optional.
	MTU int

	// CPUProfile, when set, writes a pprof CPU profile to this path. It is a
	// diagnostic aid for throughput tuning, not something to ship enabled.
	CPUProfile string `json:",omitempty"`

	// CPUProfileSeconds stops the CPU profile automatically after this many
	// seconds, so a profile is flushed even if the process is killed. It is
	// only meaningful together with CPUProfile.
	CPUProfileSeconds int `json:",omitempty"`
}

func loadConfig(conf string) (tunn *tunnel, logger *log.Logger, closer func() error) {
	var logBuf bytes.Buffer
	logger = log.New(io.MultiWriter(os.Stderr, &logBuf), "", log.Ldate|log.Ltime|log.Lshortfile)

	// Include the binary identity in startup logs so deployments can confirm
	// exactly which executable and config were used. os.Executable resolves the
	// real path even when started by a bare name from $PATH, and hashing is
	// best-effort: a failure leaves the hash empty rather than blocking startup.
	var hash string
	if exe, err := os.Executable(); err == nil {
		if f, err := os.Open(exe); err == nil {
			h := sha256.New()
			if _, err := io.Copy(h, f); err == nil {
				hash = fmt.Sprintf("%x", h.Sum(nil))
			}
			f.Close()
		}
	}

	// Load configuration file. EnableGsoGro is preset to true before
	// decoding so an omitted field means enabled (a plain zero-value bool
	// would silently disable GSO/GRO for every existing config), while an
	// explicit false in JSON still disables it.
	config := TunnelConfig{EnableGsoGro: true}
	c, err := os.ReadFile(conf)
	if err != nil {
		logger.Fatalf("unable to read config: %v", err)
	}
	if c, err = jsonfmt.Format(c, jsonfmt.Standardize()); err != nil {
		logger.Fatalf("unable to parse config: %v", err)
	}
	if err := json.Unmarshal(c, &config); err != nil {
		logger.Fatalf("unable to decode config: %v", err)
	}
	plan, err := planConfig(&config)
	if err != nil {
		logger.Fatalf("%v", err)
	}
	if config.MTU > maxFragmentationFreeMTU {
		logger.Printf("warning: MTU %d exceeds %d, so outer datagrams are fragmented on a 1500-byte path", config.MTU, maxFragmentationFreeMTU)
	}

	// Print the configuration.
	buildVersion, buildRevision := buildInfo()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "\t")
	// Secrets are shared values: log how many are configured, never the
	// values themselves. The config is otherwise logged verbatim to identify a
	// deployment.
	logged := config
	if len(logged.AllowedClients) > 0 {
		logged.AllowedClients = []string{fmt.Sprintf("<%d redacted>", len(logged.AllowedClients))}
	}
	if logged.Secret != "" {
		logged.Secret = "<redacted>"
	}
	if err := enc.Encode(struct {
		TunnelConfig
		BinaryVersion   string `json:",omitempty"`
		BinarySHA256    string `json:",omitempty"`
		BinaryBuildTime string
		BinaryGitCommit string
	}{logged, buildVersion, hash, valueOrUnknown(buildTime), buildRevision}); err != nil {
		logger.Fatalf("unable to encode loaded config for logging: %v", err)
	}
	logger.Printf("loaded config:\n%s", b.String())

	// Setup the log output.
	if config.LogFile == "" {
		logger.SetOutput(os.Stderr)
		closer = func() error { return nil }
	} else {
		f, err := os.OpenFile(config.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
		if err != nil {
			logger.Fatalf("error opening log file: %v", err)
		}
		if _, err := f.Write(logBuf.Bytes()); err != nil { // Write log output prior to this point
			logger.Fatalf("error writing initial log output: %v", err)
		}
		logger.Printf("suppress stderr logging (redirected to %s)", f.Name())
		logger.SetOutput(f)
		closer = f.Close
	}

	// TunnelAddress is only meaningful in server mode. A client is given its
	// address by the server, so a stale or malformed value left in a client
	// config must not abort startup for a field that has no effect. An Android
	// client is the exception: its value is the VpnService interface CIDR, and
	// planConfig has already rejected a malformed one.
	if plan.serverMode && config.TunnelAddress != "" {
		if ip, err := netip.ParseAddr(config.TunnelAddress); err != nil || !ip.Is4() {
			logger.Fatalf("private tunnel address must be valid IPv4 address")
		}
	}
	if !plan.serverMode && config.TunnelAddress != "" {
		if config.AndroidTunSocket != "" {
			logger.Printf("client preferred TunnelAddress %s", config.TunnelAddress)
		} else {
			logger.Printf("ignoring TunnelAddress %q in client mode: the server assigns the client address", config.TunnelAddress)
		}
	}

	tunn = &tunnel{
		cpuProfile:        config.CPUProfile,
		cpuProfileSeconds: config.CPUProfileSeconds,
		server:            plan.serverMode,
		tunDevName:        config.TunnelDevice,
		tunMTU:            config.MTU,
		netAddr:           config.Server,
		beatInterval:      plan.beatInterval,
		enableGsoGro:      config.EnableGsoGro,
		secret:            config.Secret,
		noServerRoute:     config.NoServerRoute,
		androidTunSocket:  config.AndroidTunSocket,
		preferredPrefix:   plan.clientPrefix,
		log:               logger,
	}
	if plan.serverMode {
		tunn.tunLocalAddr = config.TunnelAddress
		tunn.tunNetwork = plan.network

		serverIP, err := netip.ParseAddr(config.TunnelAddress)
		if err != nil {
			logger.Fatalf("private tunnel address must be valid IPv4 address")
		}
		auth, err := newServerAuth(config.AllowedClients, plan.network, serverIP.As4())
		if err != nil {
			logger.Fatalf("invalid client authorization config: %v", err)
		}
		tunn.auth = auth
	}
	return tunn, logger, closer
}

// configPlan is the validated form of a TunnelConfig: the parts of the
// configuration that depend on whether the daemon is a server or a client,
// computed once so that startup and tests share the same checks.
type configPlan struct {
	serverMode   bool
	beatInterval time.Duration
	network      netip.Prefix // server mode only
	clientPrefix netip.Prefix // client mode only, preferred tunnel address
}

// planConfig validates a decoded TunnelConfig and returns the derived settings.
// It is separated from loadConfig so the checks can be tested without reading
// files or starting a tunnel. The returned error describes the first invalid
// field in terms an operator can act on.
func planConfig(config *TunnelConfig) (configPlan, error) {
	if config.HeartbeatInterval == nil {
		config.HeartbeatInterval = new(uint)
		*config.HeartbeatInterval = 30
	}
	// A blank host means ListenPacket binds locally as a server; any host means
	// the client resolves that endpoint once at startup and sends traffic to it.
	host, port, err := net.SplitHostPort(config.Server)
	if err != nil {
		return configPlan{}, fmt.Errorf("invalid Server address: %v", err)
	}
	if p, err := strconv.Atoi(port); err == nil && (p < 0 || p > 65535) {
		return configPlan{}, fmt.Errorf("invalid Server port %q: must be between 0 and 65535", port)
	}
	plan := configPlan{serverMode: host == ""}
	if plan.serverMode {
		if config.TunnelAddress == "" {
			return configPlan{}, fmt.Errorf("required TunnelAddress field must be specified in server mode")
		}
		if config.TunnelNetwork == "" {
			return configPlan{}, fmt.Errorf("required TunnelNetwork field must be specified in server mode")
		}
		if len(config.AllowedClients) == 0 {
			return configPlan{}, fmt.Errorf("required AllowedClients field must be specified in server mode")
		}
	} else {
		if ip, err := netip.ParseAddr(host); err == nil && !ip.Is4() {
			return configPlan{}, fmt.Errorf("invalid Server address %q: only IPv4 is supported", host)
		}
		if config.Secret == "" {
			return configPlan{}, fmt.Errorf("required Secret field must be specified in client mode")
		}
		if _, err := validateSecret(config.Secret); err != nil {
			return configPlan{}, fmt.Errorf("invalid Secret: %v", err)
		}
		// TunnelAddress only has an effect in client mode for Android: the
		// VpnService already configured the interface with this CIDR and the
		// client offers it as its preferred address. For any other client the
		// field is inert, so a stale or malformed value must not abort startup
		// (loadConfig logs it and ignores it).
		if config.TunnelAddress != "" && config.AndroidTunSocket != "" {
			pref, err := netip.ParsePrefix(config.TunnelAddress)
			if err != nil || !pref.Addr().Is4() {
				return configPlan{}, fmt.Errorf("client TunnelAddress must be an IPv4 CIDR such as 10.10.10.2/24 when AndroidTunSocket is set")
			}
			plan.clientPrefix = pref
		}
		// HeartbeatInterval only applies to the client. A server ignores it, so
		// an out-of-range value left in a shared config must not block startup.
		beatInterval, err := heartbeatInterval(config.HeartbeatInterval)
		if err != nil {
			return configPlan{}, err
		}
		plan.beatInterval = beatInterval
	}
	if config.MTU < 0 {
		return configPlan{}, fmt.Errorf("MTU %d is negative; omit it for the default (%d)", config.MTU, defaultTunnelMTU)
	}
	if config.MTU > 0 && config.MTU < minTunnelMTU {
		return configPlan{}, fmt.Errorf("MTU %d is smaller than %d, the minimum IPv4 MTU", config.MTU, minTunnelMTU)
	}
	if config.MTU > maxTunnelMTU {
		return configPlan{}, fmt.Errorf("MTU %d is larger than %d, the largest IP packet that fits in one UDP datagram", config.MTU, maxTunnelMTU)
	}
	if plan.serverMode {
		network, err := netip.ParsePrefix(config.TunnelNetwork)
		if err != nil || !network.Addr().Is4() {
			return configPlan{}, fmt.Errorf("TunnelNetwork must be a valid IPv4 CIDR, such as 10.0.0.0/24")
		}
		plan.network = network.Masked()
		serverIP, err := netip.ParseAddr(config.TunnelAddress)
		if err != nil || !serverIP.Is4() {
			return configPlan{}, fmt.Errorf("private tunnel address must be valid IPv4 address")
		}
		// The network/broadcast check only applies inside the configured pool
		// bounds: a pool outside them is rejected above, so there is nothing to
		// check outside this range.
		if bits := plan.network.Bits(); bits >= minPoolBits && bits <= maxPoolBits {
			if !plan.network.Contains(serverIP) {
				return configPlan{}, fmt.Errorf("server address %s is outside the tunnel network %s", serverIP, plan.network)
			}
			if first, last := subnetBounds(plan.network); serverIP.As4() == first || serverIP.As4() == last {
				return configPlan{}, fmt.Errorf("server address %s is the network or broadcast address of %s", serverIP, plan.network)
			}
		}
	}
	return plan, nil
}

// minTunnelMTU is the minimum IPv4 MTU required by RFC 791 and Linux TUN.
const minTunnelMTU = 68

// defaultHeartbeatInterval is the client heartbeat when the config omits one.
const defaultHeartbeatInterval = 30 * time.Second

// ackTimeout is the deadline for the server reply to a client auth/heartbeat
// request. A missing reply is noticed promptly instead of waiting for the
// next heartbeat.
const ackTimeout = 2 * time.Second

// maxHeartbeatSeconds bounds HeartbeatInterval. The server expires a client it
// has not heard from within serverClientStaleTimeout (90s), so a longer
// heartbeat would evict a client that is still alive. Bounding it also keeps
// the seconds-to-Duration conversion far from overflow: a value such as
// 10000000000 wraps time.Duration negative, which makes the retry timer fire
// immediately and turns the client into a tight auth loop.
const maxHeartbeatSeconds = 60

// heartbeatInterval converts the configured seconds into a Duration, applying
// the default and rejecting values the server would treat as a dead client.
func heartbeatInterval(configured *uint) (time.Duration, error) {
	if configured == nil || *configured == 0 {
		return defaultHeartbeatInterval, nil
	}
	if *configured > maxHeartbeatSeconds {
		return 0, fmt.Errorf("HeartbeatInterval must be at most %d seconds, since the server expires a client after %v", maxHeartbeatSeconds, serverClientStaleTimeout)
	}
	return time.Second * time.Duration(*configured), nil
}

func buildInfo() (buildVersion, buildRevision string) {
	buildVersion = version
	buildRevision = gitCommit
	if info, ok := debug.ReadBuildInfo(); ok {
		if buildVersion == "" && info.Main.Version != "(devel)" {
			buildVersion = info.Main.Version
		}
		if buildRevision == "" {
			for _, setting := range info.Settings {
				if setting.Key == "vcs.revision" {
					buildRevision = setting.Value
					break
				}
			}
		}
	}
	return buildVersion, valueOrUnknown(buildRevision)
}

func valueOrUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		v, rev := buildInfo()
		fmt.Printf("udptunnel %s (%s)\n", v, rev)
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "\t%s CONFIG_PATH\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "\t%s -version\n", os.Args[0])
		os.Exit(1)
	}
	tunn, logger, closer := loadConfig(os.Args[1])
	defer closer()

	if tunn.cpuProfile != "" {
		f, err := os.Create(tunn.cpuProfile)
		if err != nil {
			logger.Fatalf("unable to create CPU profile: %v", err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			logger.Fatalf("unable to start CPU profile: %v", err)
		}
		var stopOnce sync.Once
		stopProfile := func() {
			stopOnce.Do(func() {
				pprof.StopCPUProfile()
				f.Close()
				logger.Printf("wrote CPU profile to %s", tunn.cpuProfile)
			})
		}
		defer stopProfile()
		// Stopping from a timer means the profile is flushed even when the
		// process is killed rather than shut down cleanly.
		if tunn.cpuProfileSeconds > 0 {
			const maxProfileSeconds = math.MaxInt64 / int64(time.Second)
			secs := int64(tunn.cpuProfileSeconds)
			if secs > maxProfileSeconds {
				secs = maxProfileSeconds
			}
			time.AfterFunc(time.Duration(secs)*time.Second, stopProfile)
		}
	}

	// Setup signal handler to initiate shutdown.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		sigc := make(chan os.Signal, 1)
		signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM)
		logger.Printf("received %v - initiating shutdown", <-sigc)
		cancel()
	}()

	// Start the VPN tunnel.
	if tunn.server {
		logger.Printf("%s starting in server mode", path.Base(os.Args[0]))
	} else {
		logger.Printf("%s starting in client mode", path.Base(os.Args[0]))
	}

	defer logger.Printf("%s shutdown", path.Base(os.Args[0]))
	tunn.run(ctx)
}
