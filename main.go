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
// a server or client is determined by the NetworkAddress field in the
// configuration. If the address has an empty host portion, then the daemon
// operates in server mode. Otherwise, the daemon operates in client mode and
// will use the host to dial the server.
//
// Example server config:
//
//	{"TunnelAddress": "10.0.0.1", "NetworkAddress": ":8000"}
//
// Example client config:
//
//	{"TunnelAddress": "10.0.0.2", "NetworkAddress": "example.com:8000"}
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
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path"
	"runtime/debug"
	"runtime/pprof"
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
	// The default value is some device name assigned by the operating system.
	TunnelDevice string

	// TunnelAddress is the private IPv4 address for the local endpoint.
	// The client and server should have different IP addresses both in the
	// 255.255.255.0 subnet mask.
	//
	// This field is required.
	// Recommended values are 10.0.0.1 and 10.0.0.2 for the server and client.
	TunnelAddress string

	// NetworkAddress is the public host and port for UDP traffic.
	// If the host portion is empty, then the daemon is operating in
	// server mode and will bind on the specified port (e.g., ":8000").
	// Otherwise, the daemon is operating in client mode and will use the
	// specified host to communicate with the server (e.g., "example.com:8000").
	NetworkAddress string

	// HeartbeatInterval is the interval in seconds at which the tunnel client
	// sends a heartbeat message to the server. This keeps the client's NAT state
	// open and, if the client's public address changed, informs the server of
	// the new client address.
	//
	// This field only applies to the client.
	// The default value is 30.
	HeartbeatInterval *uint

	// DisableGsoGro disables Generic Segmentation Offload (GSO) and Generic
	// Receive Offload (GRO) on the outer UDP socket. When enabled (the
	// default), runs of equally sized packets for one peer are sent as a
	// single UDP_SEGMENT super-packet, and the peer's coalesced datagrams are
	// accepted with UDP_GRO.
	//
	// This is the single largest throughput knob: it replaces one sendmmsg
	// entry per packet with one per run of up to 64 packets. The wire format
	// is unchanged, because the kernel splits super-packets into ordinary
	// datagrams before they reach the network.
	//
	// Disable this only if you encounter compatibility issues with a kernel
	// that does not support UDP offloads.
	DisableGsoGro bool

	// MTU is the MTU of the tunnel device. The default is 1420, which is safe
	// across tunnels and PPPoE. On a path with a 1500-byte MTU, 1472 is the
	// maximum that avoids outer fragmentation (1500 - 20 IP - 8 UDP).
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
	// exactly which executable and config were used.
	var hash string
	if b, _ := os.ReadFile(os.Args[0]); len(b) > 0 {
		hash = fmt.Sprintf("%x", sha256.Sum256(b))
	}

	// Load configuration file.
	var config TunnelConfig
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
	if config.TunnelAddress == "" {
		logger.Fatal("required TunnelAddress field must be specified")
	}
	if config.HeartbeatInterval == nil {
		config.HeartbeatInterval = new(uint)
		*config.HeartbeatInterval = 30
	}
	// A blank host means ListenPacket binds locally as a server; any host means
	// the client periodically resolves and sends traffic to that endpoint.
	host, _, err := net.SplitHostPort(config.NetworkAddress)
	if err != nil {
		logger.Fatalf("invalid network address: %v", err)
	}
	serverMode := host == ""

	// Print the configuration.
	buildVersion, buildRevision := buildInfo()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "\t")
	if err := enc.Encode(struct {
		TunnelConfig
		BinaryVersion   string `json:",omitempty"`
		BinarySHA256    string `json:",omitempty"`
		BinaryBuildTime string
		BinaryGitCommit string
	}{config, buildVersion, hash, valueOrUnknown(buildTime), buildRevision}); err != nil {
		logger.Fatalf("unable to encode loaded config for logging: %v", err)
	}
	logger.Printf("loaded config:\n%s", b.String())

	// Setup the log output.
	if config.LogFile == "" {
		logger.SetOutput(os.Stderr)
		closer = func() error { return nil }
	} else {
		f, err := os.OpenFile(config.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0664)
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

	if net.ParseIP(config.TunnelAddress).To4() == nil {
		logger.Fatalf("private tunnel address must be valid IPv4 address")
	}

	tunn = &tunnel{
		cpuProfile:        config.CPUProfile,
		cpuProfileSeconds: config.CPUProfileSeconds,
		server:            serverMode,
		tunDevName:        config.TunnelDevice,
		tunLocalAddr:      config.TunnelAddress,
		tunMTU:            config.MTU,
		netAddr:           config.NetworkAddress,
		beatInterval:      time.Second * time.Duration(*config.HeartbeatInterval),
		disableGsoGro:     config.DisableGsoGro,
		log:               logger,
	}
	return tunn, logger, closer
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
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "\t%s CONFIG_PATH\n", os.Args[0])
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
			time.AfterFunc(time.Duration(tunn.cpuProfileSeconds)*time.Second, stopProfile)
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
