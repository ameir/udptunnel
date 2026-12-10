// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestHeartbeatInterval(t *testing.T) {
	u := func(v uint) *uint { return &v }

	for _, tt := range []struct {
		name    string
		in      *uint
		want    time.Duration
		wantErr bool
	}{
		{name: "unset uses the default", in: nil, want: defaultHeartbeatInterval},
		{name: "explicit zero uses the default", in: u(0), want: defaultHeartbeatInterval},
		{name: "short interval", in: u(5), want: 5 * time.Second},
		{name: "at the upper bound", in: u(maxHeartbeatSeconds), want: maxHeartbeatSeconds * time.Second},
		{
			// Just past the bound the server would evict a client that is still
			// heartbeating, so it is refused rather than accepted.
			name:    "past the upper bound",
			in:      u(maxHeartbeatSeconds + 1),
			wantErr: true,
		},
		{
			// This value is a plausible typo and wraps time.Duration negative,
			// which made the retry timer fire immediately and turned the client
			// into a tight auth loop.
			name:    "value that would overflow Duration",
			in:      u(10000000000),
			wantErr: true,
		},
		{name: "max uint", in: u(^uint(0)), wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := heartbeatInterval(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("heartbeatInterval(%v) = %v, want error", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("heartbeatInterval(%v): %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("heartbeatInterval(%v) = %v, want %v", tt.in, got, tt.want)
			}
			if got <= 0 {
				t.Fatalf("heartbeatInterval(%v) = %v, want a positive interval", tt.in, got)
			}
		})
	}
}

func TestTunnelNetworkBounds(t *testing.T) {
	for _, tt := range []struct {
		name    string
		network string
		server  string
		wantErr bool
	}{
		{name: "a /24 is usable", network: "10.0.0.0/24", server: "10.0.0.1"},
		{name: "a /30 holds one client", network: "10.0.0.0/30", server: "10.0.0.1"},
		{name: "a /8 is the widest accepted", network: "10.0.0.0/8", server: "10.0.0.1"},
		{
			// A /31 has no host addresses, so every client would be refused with
			// the misleading "address pool exhausted".
			name:    "a /31 has no host address",
			network: "10.0.0.0/31",
			server:  "10.0.0.0",
			wantErr: true,
		},
		{
			// A /0 would hand out a default-route-like address.
			name:    "a /0 is refused",
			network: "0.0.0.0/0",
			server:  "10.0.0.1",
			wantErr: true,
		},
		{
			name:    "a /32 is refused",
			network: "10.0.0.1/32",
			server:  "10.0.0.1",
			wantErr: true,
		},
		{
			name:    "server outside the network",
			network: "10.0.0.0/24",
			server:  "10.0.1.1",
			wantErr: true,
		},
		{
			// The network address is not a host address, so the server cannot
			// use it and the pool would be off by one.
			name:    "server on the network address",
			network: "10.0.0.0/24",
			server:  "10.0.0.0",
			wantErr: true,
		},
		{
			name:    "server on the broadcast address",
			network: "10.0.0.0/24",
			server:  "10.0.0.255",
			wantErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ip := netip.MustParseAddr(tt.server).As4()
			_, err := newServerAuth([]string{aliceSecret}, netip.MustParsePrefix(tt.network), ip)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("newServerAuth(%s, %s) succeeded, want error", tt.network, tt.server)
				}
				return
			}
			if err != nil {
				t.Fatalf("newServerAuth(%s, %s): %v", tt.network, tt.server, err)
			}
		})
	}
}

func TestParseAssignMessageRejectsDangerousPrefixes(t *testing.T) {
	for _, tt := range []struct {
		in    string
		nonce string
		want  string
		ok    bool
	}{
		{in: "assign|n1|10.0.0.2/24", nonce: "n1", want: "10.0.0.2/24", ok: true},
		{in: "assign|n2|10.0.0.2/30", nonce: "n2", want: "10.0.0.2/30", ok: true},
		{in: "assign|n3|10.0.0.2/8", nonce: "n3", want: "10.0.0.2/8", ok: true},
		{
			// A /0 would be installed as a default-route-like address on the
			// client's tunnel device.
			in: "assign|n1|10.0.0.2/0",
		},
		{in: "assign|n1|10.0.0.2/32"},
		{in: "assign|n1|10.0.0.2/31"},
		{in: "assign|n1|10.0.0.2/7"},
		{in: "assign|n1|10.0.0.0/24"},
		{in: "assign|n1|10.0.0.255/24"},
		{in: "assign|n1|0.0.0.1/8"},
		{in: "assign|n1|127.0.0.1/8"},
		{in: "assign|n1|224.0.0.1/24"},
		{in: "assign||10.0.0.2/24"},
		{in: "assign|10.0.0.2/24"},
		{in: "assign|n1|not-an-address/24"},
		{in: "assign|n1|2001:db8::1/64"},
		{in: "assign|"},
		{in: "deny|n1|unknown secret"},
	} {
		nonce, got, ok := parseAssignMessage([]byte(tt.in))
		if ok != tt.ok {
			t.Errorf("parseAssignMessage(%q) ok = %v, want %v", tt.in, ok, tt.ok)
			continue
		}
		if ok && (nonce != tt.nonce || got.String() != tt.want) {
			t.Errorf("parseAssignMessage(%q) = (%q, %s), want (%q, %s)", tt.in, nonce, got, tt.nonce, tt.want)
		}
	}
}

func TestAssignmentChanged(t *testing.T) {
	first := netip.MustParsePrefix("10.0.0.2/24")
	second := netip.MustParsePrefix("10.0.0.5/24")

	for _, tt := range []struct {
		name     string
		assigned bool
		current  netip.Prefix
		next     netip.Prefix
		want     bool
	}{
		{name: "first assignment is applied", assigned: false, next: first, want: true},
		{name: "repeat of the current one is ignored", assigned: true, current: first, next: first, want: false},
		{
			// A restarted server reallocates from the start of its pool, so the
			// client must adopt the new address instead of keeping a stale one.
			name:     "a reassignment is adopted",
			assigned: true,
			current:  first,
			next:     second,
			want:     true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := assignmentChanged(tt.assigned, tt.current, tt.next); got != tt.want {
				t.Fatalf("assignmentChanged(%v, %v, %v) = %v, want %v", tt.assigned, tt.current, tt.next, got, tt.want)
			}
		})
	}
}

func TestTunnelDevicePrefersActualName(t *testing.T) {
	// With no configured name the kernel assigns one, and the route guard must
	// compare against that name rather than the empty configured value.
	if got := (&tunnel{tunDevName: "", tunDev: "tun0"}).tunnelDevice(); got != "tun0" {
		t.Fatalf("tunnelDevice() = %q, want tun0", got)
	}
	if got := (&tunnel{tunDevName: "mytun", tunDev: "tun0"}).tunnelDevice(); got != "tun0" {
		t.Fatalf("tunnelDevice() = %q, want the actual device name tun0", got)
	}
	if got := (&tunnel{tunDevName: "mytun"}).tunnelDevice(); got != "mytun" {
		t.Fatalf("tunnelDevice() = %q, want mytun", got)
	}
	if got := (&tunnel{}).tunnelDevice(); got != "" {
		t.Fatalf("tunnelDevice() = %q, want empty", got)
	}
}

func TestPlanConfig(t *testing.T) {
	u := func(v uint) *uint { return &v }

	tests := []struct {
		name       string
		config     TunnelConfig
		serverMode bool
		wantErr    bool
	}{
		{
			name: "valid server config",
			config: TunnelConfig{
				Server:         ":8000",
				TunnelAddress:  "10.0.0.1",
				TunnelNetwork:  "10.0.0.0/24",
				AllowedClients: []string{aliceSecret},
			},
			serverMode: true,
		},
		{
			name: "valid client config applies the default heartbeat",
			config: TunnelConfig{
				Server: "example.com:8000",
				Secret: aliceSecret,
			},
			serverMode: false,
		},
		{
			// Regression: a server ignored HeartbeatInterval but still rejected an
			// out-of-range value, so a shared config refused to start.
			name: "server ignores an out-of-range HeartbeatInterval",
			config: TunnelConfig{
				Server:            ":8000",
				TunnelAddress:     "10.0.0.1",
				TunnelNetwork:     "10.0.0.0/24",
				AllowedClients:    []string{aliceSecret},
				HeartbeatInterval: u(maxHeartbeatSeconds + 1),
			},
			serverMode: true,
		},
		{
			name: "client rejects an out-of-range HeartbeatInterval",
			config: TunnelConfig{
				Server:            "example.com:8000",
				Secret:            aliceSecret,
				HeartbeatInterval: u(maxHeartbeatSeconds + 1),
			},
			wantErr: true,
		},
		{
			name:    "missing Server",
			config:  TunnelConfig{},
			wantErr: true,
		},
		{
			name: "server missing TunnelAddress",
			config: TunnelConfig{
				Server:         ":8000",
				TunnelNetwork:  "10.0.0.0/24",
				AllowedClients: []string{aliceSecret},
			},
			wantErr: true,
		},
		{
			name: "server missing TunnelNetwork",
			config: TunnelConfig{
				Server:         ":8000",
				TunnelAddress:  "10.0.0.1",
				AllowedClients: []string{aliceSecret},
			},
			wantErr: true,
		},
		{
			name: "server missing AllowedClients",
			config: TunnelConfig{
				Server:        ":8000",
				TunnelAddress: "10.0.0.1",
				TunnelNetwork: "10.0.0.0/24",
			},
			wantErr: true,
		},
		{
			name:    "client missing Secret",
			config:  TunnelConfig{Server: "example.com:8000"},
			wantErr: true,
		},
		{
			name: "client with a malformed Secret",
			config: TunnelConfig{
				Server: "example.com:8000",
				Secret: "alice",
			},
			wantErr: true,
		},
		{
			name: "MTU above the datagram ceiling is refused",
			config: TunnelConfig{
				Server: "example.com:8000",
				Secret: aliceSecret,
				MTU:    maxTunnelMTU + 1,
			},
			wantErr: true,
		},
		{
			name: "server with a malformed TunnelNetwork",
			config: TunnelConfig{
				Server:         ":8000",
				TunnelAddress:  "10.0.0.1",
				TunnelNetwork:  "not-a-cidr",
				AllowedClients: []string{aliceSecret},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan, err := planConfig(&tt.config)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("planConfig(%+v) succeeded, want error", tt.config)
				}
				return
			}
			if err != nil {
				t.Fatalf("planConfig(%+v): %v", tt.config, err)
			}
			if plan.serverMode != tt.serverMode {
				t.Fatalf("serverMode = %v, want %v", plan.serverMode, tt.serverMode)
			}
			if !plan.serverMode && plan.beatInterval <= 0 {
				t.Fatalf("client beatInterval = %v, want positive", plan.beatInterval)
			}
			if plan.serverMode && !plan.network.IsValid() {
				t.Fatalf("server network = %v, want valid", plan.network)
			}
		})
	}
}

func TestConfigUsesServerField(t *testing.T) {
	// The UDP endpoint is "Server" now. Decoding the old "NetworkAddress" key
	// silently leaves Server empty, so the config would fail later with a
	// confusing "missing port" error; assert the new key is what populates it.
	for _, tt := range []struct {
		name string
		raw  string
		want string
	}{
		{"server mode", `{"Server":":8000"}`, ":8000"},
		{"client mode", `{"Server":"example.com:8000"}`, "example.com:8000"},
		{"old key ignored", `{"NetworkAddress":":8000"}`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var config TunnelConfig
			if err := json.Unmarshal([]byte(tt.raw), &config); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if config.Server != tt.want {
				t.Fatalf("Server = %q, want %q", config.Server, tt.want)
			}
		})
	}
}
