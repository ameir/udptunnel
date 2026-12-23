package main

import (
	"fmt"
	"net"
	"strings"
)

// serverRoute is the path that traffic to the server currently takes. Pinning
// the server's address to it keeps the outer UDP packets off the tunnel when
// the operator later replaces the default route with the tunnel device.
type serverRoute struct {
	gateway string // empty on point-to-point links, which have no "via"
	device  string
}

// parseRouteGet extracts the path the kernel would use for an address from
// "ip route get" output such as
//
//	203.0.113.10 via 192.168.1.1 dev eth0 src 192.168.1.20 uid 0
//
// Asking the kernel to resolve this specific destination is what makes the
// answer trustworthy. Parsing "ip route show default" instead sees only the
// main table, so it misses an "ip rule" that sends this traffic through another
// table and misses a more-specific route to the server; in both cases the
// gateway it reports is not the one the packets actually use.
//
// Only the first line is read. Both iproute2 and BusyBox follow the route with
// an indented "cache" line that carries no routing information. A policy table
// is deliberately not recorded: "ip route replace" pins into the main table,
// which is the one the lookup falls back to when the rule's table has no match,
// and the kernel rejects a main route whose gateway main cannot reach. Pinning
// main is therefore the case that keeps the tunnel from looping after a WAN
// failover drops the policy route.
func parseRouteGet(out []byte) (serverRoute, error) {
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var r serverRoute
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "via":
				if i+1 < len(fields) {
					if fields[i+1] == "inet6" {
						return serverRoute{}, fmt.Errorf("IPv6 nexthop in route is unsupported: %q", line)
					}
					r.gateway = fields[i+1]
					i++
				}
			case "dev":
				if i+1 < len(fields) {
					r.device = fields[i+1]
					i++
				}
			}
		}
		if r.device == "" {
			return serverRoute{}, fmt.Errorf("route has no device: %q", line)
		}
		return r, nil
	}
	return serverRoute{}, fmt.Errorf("no route found")
}

// serverRouteArgs returns the arguments to "ip" that route ip via the given
// path. A point-to-point uplink has no gateway, so the device alone suffices.
func serverRouteArgs(ip net.IP, r serverRoute) []string {
	args := []string{"route", "replace", ip.String() + "/32"}
	if r.gateway != "" {
		args = append(args, "via", r.gateway)
	}
	return append(args, "dev", r.device)
}
