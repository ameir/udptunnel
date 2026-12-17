// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeIP installs a fake `ip` binary ahead of the real one on PATH for the
// duration of a test. The script writes its arguments to a log file and prints
// whatever the test configured for that subcommand, so the route helpers can be
// exercised without touching the host's real routing table.
//
// responses maps a lowercase subcommand sequence (e.g. "route get" or
// "route show") or a full argument string (e.g. "addr del 10.0.0.2/24 dev
// tun0") to the stdout the fake should emit. Anything not listed prints
// nothing and exits 0; a key mapped to status != 0 exits non-zero.
type fakeIP struct {
	dir       string
	logPath   string
	responses map[string]fakeIPResponse
}

type fakeIPResponse struct {
	stdout string
	status int
}

func installFakeIP(t *testing.T, responses map[string]fakeIPResponse) *fakeIP {
	t.Helper()
	dir := t.TempDir()
	f := &fakeIP{
		dir:       dir,
		logPath:   filepath.Join(dir, "ip.log"),
		responses: responses,
	}
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(buildFakeIPScript(f.logPath, responses)), 0o755); err != nil {
		t.Fatalf("write fake ip: %v", err)
	}

	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return f
}

// buildFakeIPScript emits a portable sh script that dispatches on the full
// argument string first and then on "$1 $2".
func buildFakeIPScript(logPath string, responses map[string]fakeIPResponse) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("echo \"$*\" >> \"" + logPath + "\"\n")
	b.WriteString("for key in \"$*\" \"$1 $2\"; do\n")
	b.WriteString("  case \"$key\" in\n")
	for key, r := range responses {
		b.WriteString("    " + shQuote(key) + ")\n")
		if r.stdout != "" {
			b.WriteString("      printf '%s' " + shQuote(r.stdout) + "\n")
		}
		b.WriteString("      exit " + itoa(r.status) + " ;;\n")
	}
	b.WriteString("  esac\n")
	b.WriteString("done\n")
	b.WriteString("exit 0\n")
	return b.String()
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func (f *fakeIP) calls(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(f.logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("read ip log: %v", err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func newRouteTunnel() *tunnel {
	return &tunnel{log: discardLogger{}, tunDevName: "tun0", tunDev: "tun0"}
}

// TestPinServerRouteOwnership covers the created-vs-pre-existing decision: the
// caller may only remove a route it created, never one an operator installed.
func TestPinServerRouteOwnership(t *testing.T) {
	server := net.IPv4(203, 0, 113, 5)

	t.Run("creates a new route", func(t *testing.T) {
		installFakeIP(t, map[string]fakeIPResponse{
			"route get":     {stdout: "203.0.113.5 via 192.168.1.1 dev eth0 src 192.168.1.20\n"},
			"route show":    {stdout: ""}, // no pre-existing /32
			"route replace": {},
		})
		created, err := newRouteTunnel().pinServerRoute(server)
		if err != nil {
			t.Fatalf("pinServerRoute: %v", err)
		}
		if !created {
			t.Fatal("pinServerRoute reported not-created for a route it installed")
		}
	})

	t.Run("leaves a pre-existing route owned by someone else", func(t *testing.T) {
		installFakeIP(t, map[string]fakeIPResponse{
			"route get":     {stdout: "203.0.113.5 via 192.168.1.1 dev eth0\n"},
			"route show":    {stdout: "203.0.113.5 via 192.168.1.1 dev eth0\n"}, // already present
			"route replace": {},
		})
		created, err := newRouteTunnel().pinServerRoute(server)
		if err != nil {
			t.Fatalf("pinServerRoute: %v", err)
		}
		if created {
			t.Fatal("pinServerRoute claimed ownership of a pre-existing route")
		}
	})

	t.Run("refuses to pin the server into the tunnel", func(t *testing.T) {
		// route get resolves via the tunnel device itself: pinning would loop.
		installFakeIP(t, map[string]fakeIPResponse{
			"route get": {stdout: "203.0.113.5 dev tun0 src 10.0.0.2\n"},
		})
		created, err := newRouteTunnel().pinServerRoute(server)
		if err == nil {
			t.Fatal("pinServerRoute succeeded pinning the server into the tunnel")
		}
		if created {
			t.Fatal("pinServerRoute claimed to create a route it refused")
		}
	})

	t.Run("route get failure is surfaced", func(t *testing.T) {
		installFakeIP(t, map[string]fakeIPResponse{
			"route get": {status: 2},
		})
		if _, err := newRouteTunnel().pinServerRoute(server); err == nil {
			t.Fatal("pinServerRoute ignored a route-get failure")
		}
	})

	t.Run("nil and unspecified are no-ops", func(t *testing.T) {
		f := installFakeIP(t, nil)
		for _, ip := range []net.IP{nil, net.IPv4zero} {
			created, err := newRouteTunnel().pinServerRoute(ip)
			if err != nil || created {
				t.Fatalf("pinServerRoute(%v) = (%v, %v), want (false, nil)", ip, created, err)
			}
		}
		if calls := f.calls(t); len(calls) != 0 {
			t.Fatalf("pinServerRoute ran ip for a no-op input: %v", calls)
		}
	})
}

// TestHasServerRouteFailSafe checks that a failing `ip route show` is treated as
// "route exists", so shutdown will not delete something it cannot verify.
func TestHasServerRouteFailSafe(t *testing.T) {
	installFakeIP(t, map[string]fakeIPResponse{
		"route show": {status: 1},
	})
	if !newRouteTunnel().hasServerRoute(net.IPv4(203, 0, 113, 5)) {
		t.Fatal("hasServerRoute treated an ip failure as absent (unsafe)")
	}
}

// TestUnpinServerRoute checks that unpin issues the delete and that a no-op
// input does not shell out.
func TestUnpinServerRoute(t *testing.T) {
	f := installFakeIP(t, map[string]fakeIPResponse{"route del": {}})
	newRouteTunnel().unpinServerRoute(net.IPv4(203, 0, 113, 5))
	calls := f.calls(t)
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "route del 203.0.113.5/32") {
		t.Fatalf("unpin calls = %v, want a single route del 203.0.113.5/32", calls)
	}

	f2 := installFakeIP(t, nil)
	newRouteTunnel().unpinServerRoute(nil)
	if calls := f2.calls(t); len(calls) != 0 {
		t.Fatalf("unpin(nil) shelled out: %v", calls)
	}
}

// TestAddRemoveTunnelAddress checks the address helpers shell out with the
// expected arguments.
func TestAddRemoveTunnelAddress(t *testing.T) {
	f := installFakeIP(t, map[string]fakeIPResponse{
		"addr replace": {},
		"addr del":     {},
	})
	tun := newRouteTunnel()
	if err := tun.addTunnelAddress("tun0", "10.0.0.2/24"); err != nil {
		t.Fatalf("addTunnelAddress: %v", err)
	}
	if err := tun.removeTunnelAddress("tun0", mustPrefix(t, "10.0.0.2/24")); err != nil {
		t.Fatalf("removeTunnelAddress: %v", err)
	}
	calls := f.calls(t)
	if len(calls) != 2 {
		t.Fatalf("got %d ip calls, want 2: %v", len(calls), calls)
	}
	if !strings.Contains(calls[0], "addr replace 10.0.0.2/24 dev tun0") {
		t.Errorf("add call = %q", calls[0])
	}
	if !strings.Contains(calls[1], "addr del 10.0.0.2/24 dev tun0") {
		t.Errorf("remove call = %q", calls[1])
	}
}

// TestApplyAssignment checks the ordering of the client's address (re)assignment:
// a reassignment must delete the old address before adding the new one, since
// adding it as a secondary first loses all IPv4 addresses on delete when
// promote_secondaries=0. A first assignment only adds.
func TestApplyAssignment(t *testing.T) {
	oldPrefix := mustPrefix(t, "10.10.10.2/24")
	newPrefix := mustPrefix(t, "10.10.10.3/24")

	t.Run("first assignment only adds", func(t *testing.T) {
		f := installFakeIP(t, map[string]fakeIPResponse{"addr replace": {}})
		if err := newRouteTunnel().applyAssignment("tun0", false, netip.Prefix{}, newPrefix); err != nil {
			t.Fatalf("applyAssignment: %v", err)
		}
		calls := f.calls(t)
		want := []string{"addr replace 10.10.10.3/24 dev tun0"}
		if strings.Join(calls, "\n") != strings.Join(want, "\n") {
			t.Fatalf("ip calls = %q, want %q", calls, want)
		}
	})

	t.Run("reassignment deletes old before adding new", func(t *testing.T) {
		f := installFakeIP(t, map[string]fakeIPResponse{
			"addr replace": {},
			"addr del":     {},
		})
		if err := newRouteTunnel().applyAssignment("tun0", true, oldPrefix, newPrefix); err != nil {
			t.Fatalf("applyAssignment: %v", err)
		}
		calls := f.calls(t)
		want := []string{
			"addr del 10.10.10.2/24 dev tun0",
			"addr replace 10.10.10.3/24 dev tun0",
		}
		if strings.Join(calls, "\n") != strings.Join(want, "\n") {
			t.Fatalf("ip calls = %q, want %q", calls, want)
		}
	})

	t.Run("delete failure is tolerated and add still runs", func(t *testing.T) {
		f := installFakeIP(t, map[string]fakeIPResponse{
			"addr del 10.10.10.2/24 dev tun0":     {status: 2},
			"addr replace 10.10.10.3/24 dev tun0": {},
		})
		if err := newRouteTunnel().applyAssignment("tun0", true, oldPrefix, newPrefix); err != nil {
			t.Fatalf("applyAssignment: %v", err)
		}
		calls := f.calls(t)
		want := []string{
			"addr del 10.10.10.2/24 dev tun0",
			"addr replace 10.10.10.3/24 dev tun0",
		}
		if strings.Join(calls, "\n") != strings.Join(want, "\n") {
			t.Fatalf("ip calls = %q, want %q", calls, want)
		}
	})

	t.Run("add failure after delete restores old address", func(t *testing.T) {
		f := installFakeIP(t, map[string]fakeIPResponse{
			"addr del 10.10.10.2/24 dev tun0":     {},
			"addr replace 10.10.10.3/24 dev tun0": {status: 2},
			"addr replace 10.10.10.2/24 dev tun0": {},
		})
		if err := newRouteTunnel().applyAssignment("tun0", true, oldPrefix, newPrefix); err == nil {
			t.Fatal("applyAssignment ignored an addr replace failure")
		}
		calls := f.calls(t)
		want := []string{
			"addr del 10.10.10.2/24 dev tun0",
			"addr replace 10.10.10.3/24 dev tun0",
			"addr replace 10.10.10.2/24 dev tun0",
		}
		if strings.Join(calls, "\n") != strings.Join(want, "\n") {
			t.Fatalf("ip calls = %q, want %q", calls, want)
		}
	})

	t.Run("add failure after delete failure does not restore old address", func(t *testing.T) {
		f := installFakeIP(t, map[string]fakeIPResponse{
			"addr del 10.10.10.2/24 dev tun0":     {status: 2},
			"addr replace 10.10.10.3/24 dev tun0": {status: 2},
			"addr replace 10.10.10.2/24 dev tun0": {},
		})
		if err := newRouteTunnel().applyAssignment("tun0", true, oldPrefix, newPrefix); err == nil {
			t.Fatal("applyAssignment ignored an addr replace failure")
		}
		calls := f.calls(t)
		want := []string{
			"addr del 10.10.10.2/24 dev tun0",
			"addr replace 10.10.10.3/24 dev tun0",
		}
		if strings.Join(calls, "\n") != strings.Join(want, "\n") {
			t.Fatalf("ip calls = %q, want %q", calls, want)
		}
	})
}

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("ParsePrefix(%q): %v", s, err)
	}
	return p
}
