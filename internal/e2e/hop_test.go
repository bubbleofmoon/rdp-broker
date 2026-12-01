package e2e

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func TestServerHopConfigAndGrantDefaults(t *testing.T) {
	t.Parallel()
	for _, valid := range []struct {
		ports    string
		interval time.Duration
	}{
		{"", 0},
		{"", 180 * time.Second},
		{"42200-42299", 0},
		{"42200-42299", 1 * time.Second},
		{"42200-42299", 3600 * time.Second},
	} {
		srv, err := server.New(server.Config{
			ListenAddr:  "127.0.0.1:0",
			PSK:         testPSK,
			UDPPorts:    valid.ports,
			HopInterval: valid.interval,
		})
		if err != nil {
			t.Fatalf("server.New(UDPPorts=%q, HopInterval=%v) failed: %v", valid.ports, valid.interval, err)
		}
		_ = srv.Close()
	}

	for _, bad := range []struct {
		ports    string
		interval time.Duration
	}{
		{"0-100", 0},
		{"42200-42200", 0},
		{"42299-42200", 0},
		{"bad", 0},
		{"42200-42299", -1 * time.Second},
		{"42200-42299", 500 * time.Millisecond},
		{"42200-42299", 1500 * time.Millisecond},
		{"42200-42299", 3601 * time.Second},
		{"", 500 * time.Millisecond},
		{"", 3601 * time.Second},
	} {
		if _, err := server.New(server.Config{
			ListenAddr:  "127.0.0.1:0",
			PSK:         testPSK,
			UDPPorts:    bad.ports,
			HopInterval: bad.interval,
		}); err == nil {
			t.Fatalf("server.New(UDPPorts=%q, HopInterval=%v) succeeded, want error", bad.ports, bad.interval)
		}
	}

	// Default HopInterval (0 -> 180s) delivers a valid hop schedule in SessionGrant
	// and opens active hop ports on the server.
	logger, _ := newLogger(t)
	target := startTarget(t)
	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		UDPPorts:     "42200-42219",
		AllowPrivate: true,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	cl := startClient(t, logger, srv.Addr().String(), "")
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/default-hop"); got != "hello /default-hop" {
		t.Fatalf("body = %q, want %q", got, "hello /default-hop")
	}
	if ports := boundHopPorts1to3(t, 42200, 42219); len(ports) == 0 {
		t.Fatal("expected bound UDP hop ports in 42200..42219 when UDPPorts is configured")
	}
}

func boundUDPPortsInRange(minPort, maxPort uint16) []uint16 {
	var bound []uint16
	for p := int(minPort); p <= int(maxPort); p++ {
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			bound = append(bound, uint16(p))
			continue
		}
		_ = pc.Close()
	}
	return bound
}

func boundHopPorts1to3(t *testing.T, minPort, maxPort uint16) []uint16 {
	t.Helper()
	ports := boundUDPPortsInRange(minPort, maxPort)
	if len(ports) > 3 {
		// Re-probe once in case the 100-port scan straddled a 1s bucket boundary.
		time.Sleep(20 * time.Millisecond)
		ports = boundUDPPortsInRange(minPort, maxPort)
	}
	if len(ports) == 0 || len(ports) > 3 {
		t.Fatalf("bound UDP hop ports in %d..%d = %v, want 1..3 ports", minPort, maxPort, ports)
	}
	return ports
}

func assertUDPPortBound(t *testing.T, port uint16) {
	t.Helper()
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err == nil {
		_ = pc.Close()
		t.Fatalf("expected UDP port %d to be bound, but ListenPacket succeeded", port)
	}
}

func assertUDPPortClosed(t *testing.T, port uint16) {
	t.Helper()
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("expected UDP port %d to be closed, but ListenPacket failed: %v", port, err)
	}
	_ = pc.Close()
}

func startStreamEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestTunnelUDPPortHoppingSurvivesActiveStream(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	target := startTarget(t)
	echoAddr := startStreamEchoServer(t)

	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		UDPPorts:     "42220-42259",
		HopInterval:  1 * time.Second,
		AllowPrivate: true,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	cl := startClient(t, logger, srv.Addr().String(), "")
	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)

	streamConn := socksConnect(t, cl.Addr().String(), echoAddr)
	defer streamConn.Close()
	reader := bufio.NewReader(streamConn)

	// Initial echo establishes active UDP traffic.
	initialChunk := "chunk-0000\n"
	if _, err := io.WriteString(streamConn, initialChunk); err != nil {
		t.Fatalf("initial stream write: %v", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil || line != initialChunk {
		t.Fatalf("initial stream echo = %q (err=%v), want %q", line, err, initialChunk)
	}

	initialHopPorts := boundHopPorts1to3(t, 42220, 42259)

	// Keep the single SOCKS5 stream active across >= 3 hop buckets (1s interval).
	start := time.Now()
	seq := 1
	for time.Since(start) < 3600*time.Millisecond {
		_ = streamConn.SetDeadline(time.Now().Add(5 * time.Second))
		chunk := fmt.Sprintf("chunk-%04d\n", seq)
		seq++
		if _, err := io.WriteString(streamConn, chunk); err != nil {
			t.Fatalf("stream write at %v: %v", time.Since(start), err)
		}
		got, err := reader.ReadString('\n')
		if err != nil || got != chunk {
			t.Fatalf("stream echo at %v = %q (err=%v), want %q", time.Since(start), got, err, chunk)
		}
		time.Sleep(150 * time.Millisecond)
	}

	if strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("stream unexpectedly fell back to TCP during hopping:\n%s", logBuf.String())
	}

	// New streams opened after hopping must also succeed over UDP.
	if body := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/after-hop"); body != "hello /after-hop" {
		t.Fatalf("post-hop HTTP GET = %q", body)
	}
	if strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("post-hop stream fell back to TCP:\n%s", logBuf.String())
	}

	// Verify expired sockets from initialHopPorts closed cleanly and new ports bound.
	laterHopPorts := boundHopPorts1to3(t, 42220, 42259)
	inLater := map[uint16]bool{}
	for _, p := range laterHopPorts {
		inLater[p] = true
	}
	inInitial := map[uint16]bool{}
	for _, p := range initialHopPorts {
		inInitial[p] = true
	}

	retiredCount := 0
	for _, p := range initialHopPorts {
		if !inLater[p] {
			assertUDPPortClosed(t, p)
			retiredCount++
		}
	}
	addedCount := 0
	for _, p := range laterHopPorts {
		if !inInitial[p] {
			addedCount++
		}
	}
	if retiredCount == 0 || addedCount == 0 {
		t.Fatalf("expected hop port window rotation: initial=%v later=%v", initialHopPorts, laterHopPorts)
	}

	// Closing the server must release all remaining dynamic hop sockets cleanly.
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	if rem := boundUDPPortsInRange(42220, 42259); len(rem) != 0 {
		t.Fatalf("bound hop ports after srv.Close = %v, want empty", rem)
	}
}

func TestTunnelHoppingDisabledWithoutUDPPorts(t *testing.T) {
	logger, logBuf := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")
	cl := startClient(t, logger, srv.Addr().String(), "")

	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/single-port"); got != "hello /single-port" {
		t.Fatalf("body = %q", got)
	}
	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)
	if !strings.Contains(logBuf.String(), "hop=off") || strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("unexpected log state:\n%s", logBuf.String())
	}
	if ports := boundUDPPortsInRange(42200, 42299); len(ports) != 0 {
		t.Fatalf("bound hop ports in 42200..42299 = %v, want empty when UDPPorts is unset", ports)
	}
	basePort := uint16(srv.Addr().(*net.TCPAddr).Port)
	assertUDPPortBound(t, basePort)
}

func TestClientUDPOverrideDisablesHoppingAndPreservesFailover(t *testing.T) {
	t.Parallel()
	t.Run("dead_udp_triggers_tcp_failover", func(t *testing.T) {
		t.Parallel()
		logger, logBuf := newLogger(t)
		target := startTarget(t)
		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			PSK:          testPSK,
			UDPPorts:     "42260-42279",
			HopInterval:  1 * time.Second,
			AllowPrivate: true,
			Logger:       logger,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		cl := startClientWithProbeJitter(t, logger, srv.Addr().String(), net.JoinHostPort("127.0.0.1", "1"), fastTestProbeJitter)
		waitLogContains(t, logBuf, "TCP only", 15*time.Second)

		if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/pinned-failover"); got != "hello /pinned-failover" {
			t.Fatalf("body = %q", got)
		}
	})

	t.Run("pinned_proxy_stays_pinned", func(t *testing.T) {
		t.Parallel()
		logger, logBuf := newLogger(t)
		target := startTarget(t)
		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			PSK:          testPSK,
			UDPPorts:     "42280-42299",
			HopInterval:  1 * time.Second,
			AllowPrivate: true,
			Logger:       logger,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		proxy := startUDPObserverProxy(t, srv.Addr().String())
		cl := startClient(t, logger, srv.Addr().String(), proxy.Addr())
		waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)

		prevC2S, prevS2C := 0, 0
		for i := 0; i < 3; i++ {
			path := fmt.Sprintf("/pinned-%d", i)
			if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), path); got != "hello "+path {
				t.Fatalf("body = %q", got)
			}
			c2s, s2c := proxy.Stats()
			if len(c2s) <= prevC2S || len(s2c) <= prevS2C {
				t.Fatalf("iteration %d did not route through pinned proxy: c2s=%d (prev %d) s2c=%d (prev %d)", i, len(c2s), prevC2S, len(s2c), prevS2C)
			}
			prevC2S, prevS2C = len(c2s), len(s2c)
			time.Sleep(1100 * time.Millisecond)
		}

		if !strings.Contains(logBuf.String(), "hop=pinned") || strings.Contains(logBuf.String(), "TCP fallback") {
			t.Fatalf("unexpected log state:\n%s", logBuf.String())
		}
		boundHopPorts1to3(t, 42280, 42299)
	})
}
