package main

import (
	"net"
	"reflect"
	"testing"
)

func TestParseRouteGet(t *testing.T) {
	for _, tt := range []struct {
		name    string
		in      string
		want    serverRoute
		wantErr bool
	}{
		{
			name: "via and dev, iproute2",
			in:   "203.0.113.10 via 192.168.1.1 dev eth0 src 192.168.1.20 uid 0\n    cache\n",
			want: serverRoute{gateway: "192.168.1.1", device: "eth0"},
		},
		{
			name: "via and dev, busybox has a double space and no uid",
			in:   "203.0.113.10 via 192.168.1.1 dev eth0  src 192.168.1.20\n    cache\n",
			want: serverRoute{gateway: "192.168.1.1", device: "eth0"},
		},
		{
			name: "point to point uplink without a gateway",
			in:   "203.0.113.10 dev ppp0 src 10.64.0.2 uid 0\n    cache\n",
			want: serverRoute{device: "ppp0"},
		},
		{
			// This is why the daemon asks for the destination instead of
			// reading the default route: only the former sees the path that
			// policy routing or a more-specific route actually selects. The
			// table name is not needed, because the pin goes into main, which
			// is where the lookup falls back to if the rule's table has no
			// match; it must still parse around it.
			name: "policy-routed via a non-main table",
			in:   "203.0.113.10 dev wwan0 table 100 src 10.1.2.3 uid 0\n    cache\n",
			want: serverRoute{device: "wwan0"},
		},
		{
			name: "the main table is named explicitly",
			in:   "203.0.113.10 dev eth0 table main src 192.168.1.20 uid 0\n",
			want: serverRoute{device: "eth0"},
		},
		{
			name:    "no output",
			in:      "",
			wantErr: true,
		},
		{
			name:    "route without a device",
			in:      "203.0.113.10 via 192.168.1.1 uid 0\n",
			wantErr: true,
		},
		{
			name:    "IPv6 nexthop is rejected",
			in:      "203.0.113.10 via inet6 fe80::1 dev eth0 uid 0\n",
			wantErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseRouteGet([]byte(tt.in))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseRouteGet(%q) = %+v, want error", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseRouteGet(%q): %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("parseRouteGet(%q) = %+v, want %+v", tt.in, got, tt.want)
			}
		})
	}
}

func TestServerRouteArgs(t *testing.T) {
	ip := net.IPv4(203, 0, 113, 5)
	for _, tt := range []struct {
		name string
		sr   serverRoute
		want []string
	}{
		{
			name: "via gateway",
			sr:   serverRoute{gateway: "192.168.1.1", device: "eth0"},
			want: []string{"route", "replace", "203.0.113.5/32", "via", "192.168.1.1", "dev", "eth0"},
		},
		{
			name: "point to point without gateway",
			sr:   serverRoute{device: "ppp0"},
			want: []string{"route", "replace", "203.0.113.5/32", "dev", "ppp0"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := serverRouteArgs(ip, tt.sr); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("serverRouteArgs = %v, want %v", got, tt.want)
			}
		})
	}
}
