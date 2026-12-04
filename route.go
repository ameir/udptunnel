package main

import (
	"fmt"
	"net"
	"strings"
)

// defaultRoute is the system's current default path. Traffic to the server
// already flows over it before the tunnel takes over, so pinning the server's
// address to it keeps the outer UDP packets out of the tunnel when the operator
// later replaces the default route with the tunnel device.
type defaultRoute struct {
	gateway string // empty on point-to-point links, which have no "via"
	device  string
}

// parseDefaultRoute extracts the first default route from "ip route show
// default" output such as "default via 192.168.1.1 dev eth0 proto dhcp".
func parseDefaultRoute(out []byte) (defaultRoute, error) {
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
			}
		}
		if r.device == "" {
			return defaultRoute{}, fmt.Errorf("default route has no device: %q", line)
		}
		return r, nil
	}
	return defaultRoute{}, fmt.Errorf("no default route found")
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
