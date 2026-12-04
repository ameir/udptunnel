package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// defaultRoute is the system's current default path. Traffic to the server
// already flows over it before the tunnel takes over, so pinning the server's
// address to it keeps the outer UDP packets out of the tunnel when the operator
// later replaces the default route with the tunnel device.
type defaultRoute struct {
	gateway string // empty on point-to-point links, which have no "via"
	device  string
	metric  int // 0 when the route carries no metric, which the kernel treats as lowest
}

// parseDefaultRoute extracts the default route that traffic would actually use
// from "ip route show default" output such as "default via 192.168.1.1 dev eth0
// proto dhcp metric 100".
//
// With more than one default route (multi-WAN, a VPN client, a leftover route)
// the kernel picks the lowest metric, so picking the first line instead can pin
// the server to a gateway and interface that its traffic was never using.
func parseDefaultRoute(out []byte) (defaultRoute, error) {
	var best defaultRoute
	found := false
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		var r defaultRoute
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "via":
				if i+1 < len(fields) {
					r.gateway = fields[i+1]
					i++
				}
			case "dev":
				if i+1 < len(fields) {
					r.device = fields[i+1]
					i++
				}
			case "metric":
				if i+1 < len(fields) {
					if m, err := strconv.Atoi(fields[i+1]); err == nil {
						r.metric = m
					}
					i++
				}
			}
		}
		if r.device == "" {
			return defaultRoute{}, fmt.Errorf("default route has no device: %q", line)
		}
		if !found || r.metric < best.metric {
			best, found = r, true
		}
	}
	if !found {
		return defaultRoute{}, fmt.Errorf("no default route found")
	}
	return best, nil
}

// serverRouteArgs returns the arguments to "ip" that route ip via the default
// route. A point-to-point uplink has no gateway, so the device alone suffices.
func serverRouteArgs(ip net.IP, dr defaultRoute) []string {
	args := []string{"route", "replace", ip.String() + "/32"}
	if dr.gateway != "" {
		args = append(args, "via", dr.gateway)
	}
	return append(args, "dev", dr.device)
}
