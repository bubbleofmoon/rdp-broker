package server

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckEgressIP(t *testing.T) {
	blocked := []string{
		// Loopback
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		// RFC1918 & RFC4193 private
		"10.0.0.1",
		"10.255.255.255",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.0.1",
		"192.168.255.254",
		"fc00::1",
		"fd12:3456:789a::1",
		// Link-local
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"fe80::1%eth0",
		// CGNAT (RFC 6598)
		"100.64.0.1",
		"100.127.255.254",
		// Multicast
		"224.0.0.1",
		"239.255.255.250",
		"ff02::1",
		"ff05::1:3",
		// Unspecified & broadcast
		"0.0.0.0",
		"0.0.0.1",
		"::",
		"255.255.255.255",
		// IPv4-mapped IPv6 bypass attempts
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:100.64.0.1",
		"::ffff:192.168.1.1",
	}
	for _, raw := range blocked {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if err := CheckEgressIP(addr); err == nil {
			t.Errorf("CheckEgressIP(%s) = nil, want error", raw)
		}
	}

	if err := CheckEgressIP(netip.Addr{}); err == nil {
		t.Error("CheckEgressIP(invalid) = nil, want error")
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"100.63.255.255",
		"100.128.0.0",
		"172.15.255.255",
		"172.32.0.1",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, raw := range allowed {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if err := CheckEgressIP(addr); err != nil {
			t.Errorf("CheckEgressIP(%s) = %v, want nil", raw, err)
		}
	}
}

func TestEgressDialerSocketControlBlocksPrivateAndAllowsOptIn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	denyDialer := NewEgressDialer(2*time.Second, false)
	if denyDialer.Control == nil {
		t.Fatal("NewEgressDialer(..., false).Control = nil, want non-nil socket control hook")
	}

	// Direct socket-level Control checks (simulating DNS rebinding to disallowed peers).
	for _, addr := range []string{
		"127.0.0.1:80",
		"[::1]:80",
		"10.0.0.1:80",
		"172.16.0.1:80",
		"192.168.1.1:80",
		"169.254.169.254:80",
		"[fe80::1]:80",
		"100.64.0.1:80",
		"[::ffff:127.0.0.1]:80",
		"[::ffff:169.254.169.254]:80",
	} {
		if err := denyDialer.Control("tcp", addr, nil); err == nil {
			t.Errorf("Control(%q) = nil, want error", addr)
		}
	}
	if err := denyDialer.Control("tcp4", "1.1.1.1:443", nil); err != nil {
		t.Errorf("Control(1.1.1.1:443) = %v, want nil", err)
	}

	// Real DialContext against 127.0.0.1 and localhost must fail inside Control before connect(2).
	for _, target := range []string{ln.Addr().String(), net.JoinHostPort("localhost", port)} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := denyDialer.DialContext(ctx, "tcp", target)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Fatalf("DialContext(%q) succeeded with allowPrivate=false", target)
		}
	}

	// Non-routable RFC1918/link-local/CGNAT must fail immediately via Control without waiting for 5s timeout.
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if conn, err := denyDialer.DialContext(ctx, "tcp", "169.254.169.254:80"); err == nil {
		_ = conn.Close()
		cancel()
		t.Fatal("DialContext(169.254.169.254:80) succeeded with allowPrivate=false")
	}
	cancel()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("DialContext(169.254.169.254:80) took %v, expected immediate Control rejection", elapsed)
	}

	if got := accepted.Load(); got != 0 {
		t.Fatalf("loopback listener accepted %d connections, want 0", got)
	}

	// Opt-in AllowPrivate=true permits dialing the loopback listener.
	allowDialer := NewEgressDialer(2*time.Second, true)
	conn, err := allowDialer.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("allowDialer.DialContext(%s): %v", ln.Addr(), err)
	}
	_ = conn.Close()
}
