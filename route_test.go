package main

import (
	"net"
	"reflect"
	"testing"
)

func TestParseDefaultRoute(t *testing.T) {
	for _, tt := range []struct {
		name    string
		in      string
		want    defaultRoute
		wantErr bool
	}{
		{
			name: "via and dev",
			in:   "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n",
			want: defaultRoute{gateway: "192.168.1.1", device: "eth0", metric: 100},
		},
		{
			name: "point to point uplink without gateway",
			in:   "default dev ppp0 scope link\n",
			want: defaultRoute{device: "ppp0"},
		},
		{
			name: "skips unrelated lines",
			in:   "10.0.0.0/24 dev tun0 scope link\ndefault via 10.1.2.3 dev wlan0\n",
			want: defaultRoute{gateway: "10.1.2.3", device: "wlan0"},
		},
		{
			// The kernel routes over the lowest metric, so the multi-WAN case
			// must not pin the server to whichever route was printed first.
			name: "picks the lowest metric among several defaults",
			in:   "default via 192.168.1.1 dev eth0 metric 600\ndefault via 10.1.2.3 dev wwan0 metric 100\n",
			want: defaultRoute{gateway: "10.1.2.3", device: "wwan0", metric: 100},
		},
		{
			name: "a route without a metric outranks a metric",
			in:   "default via 192.168.1.1 dev eth0 metric 100\ndefault via 10.1.2.3 dev wwan0\n",
			want: defaultRoute{gateway: "10.1.2.3", device: "wwan0"},
		},
		{
			name: "equal metrics keep the first",
			in:   "default via 192.168.1.1 dev eth0 metric 100\ndefault via 10.1.2.3 dev wwan0 metric 100\n",
			want: defaultRoute{gateway: "192.168.1.1", device: "eth0", metric: 100},
		},
		{
			name:    "no default route",
			in:      "10.0.0.0/24 dev tun0 scope link\n",
			wantErr: true,
		},
		{
			name:    "default without device",
			in:      "default via 192.168.1.1\n",
			wantErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseDefaultRoute([]byte(tt.in))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseDefaultRoute(%q) = %+v, want error", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseDefaultRoute(%q): %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("parseDefaultRoute(%q) = %+v, want %+v", tt.in, got, tt.want)
			}
		})
	}
}

func TestServerRouteArgs(t *testing.T) {
	ip := net.IPv4(203, 0, 113, 5)
	for _, tt := range []struct {
		name string
		dr   defaultRoute
		want []string
	}{
		{
			name: "via gateway",
			dr:   defaultRoute{gateway: "192.168.1.1", device: "eth0"},
			want: []string{"route", "replace", "203.0.113.5/32", "via", "192.168.1.1", "dev", "eth0"},
		},
		{
			name: "point to point without gateway",
			dr:   defaultRoute{device: "ppp0"},
			want: []string{"route", "replace", "203.0.113.5/32", "dev", "ppp0"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := serverRouteArgs(ip, tt.dr); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("serverRouteArgs = %v, want %v", got, tt.want)
			}
		})
	}
}
