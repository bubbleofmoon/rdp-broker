package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

func TestE2ETransportModeTCPZeroUDP(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")
	proxy := startUDPObserverProxy(t, srv.Addr().String())

	cl := client.New(client.Config{
		ServerAddr:  srv.Addr().String(),
		UDPAddr:     proxy.Addr(),
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		Insecure:    true,
		Transport:   transport.TransportTCP,
		ProbeJitter: fastTestProbeJitter,
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	waitLogContains(t, logBuf, "primary=TCP only", 5*time.Second)

	for _, path := range []string{"/tcp-1", "/tcp-2"} {
		if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), path); got != "hello "+path {
			t.Fatalf("HTTP GET %s = %q", path, got)
		}
	}
	time.Sleep(400 * time.Millisecond)
	if pkts := proxy.Packets(); len(pkts) != 0 {
		t.Fatalf("TransportTCP emitted %d UDP packet(s), want 0", len(pkts))
	}
}

func TestE2ETransportModeUDPForcedOverHighLatency(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")
	proxy := startUDPDelayProxy(t, srv.Addr().String())
	proxy.SetOneWayDelay(100 * time.Millisecond) // ~200ms RTT > 150ms auto threshold

	cl := client.New(client.Config{
		ServerAddr:  srv.Addr().String(),
		UDPAddr:     proxy.Addr(),
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		Insecure:    true,
		Transport:   transport.TransportUDP,
		ProbeJitter: fastTestProbeJitter,
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)

	c2sBefore, s2cBefore := proxy.DataCounts()
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/forced-udp"); got != "hello /forced-udp" {
		t.Fatalf("HTTP GET = %q", got)
	}
	c2sAfter, s2cAfter := proxy.DataCounts()
	if c2sAfter <= c2sBefore || s2cAfter <= s2cBefore {
		t.Fatalf("expected UDP DATA packets under TransportUDP: c2s %d->%d s2c %d->%d",
			c2sBefore, c2sAfter, s2cBefore, s2cAfter)
	}
	if strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("unexpected TCP failover under TransportUDP:\n%s", logBuf.String())
	}
}

func TestE2ETransportModeAutoStartsTCPAndUpgradesOnRecovery(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")
	proxy := startUDPDelayProxy(t, srv.Addr().String())
	proxy.SetOneWayDelay(100 * time.Millisecond) // ~200ms UDP RTT vs ~1ms TCP RTT

	cl := client.New(client.Config{
		ServerAddr:  srv.Addr().String(),
		UDPAddr:     proxy.Addr(),
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		Insecure:    true,
		Transport:   transport.TransportAuto,
		ProbeJitter: fastTestProbeJitter,
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	waitLogContains(t, logBuf, "primary=TCP (auto:", 5*time.Second)

	// Serve requests over TCP while UDP remains slow.
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/auto-tcp"); got != "hello /auto-tcp" {
		t.Fatalf("HTTP GET over TCP = %q", got)
	}
	if strings.Contains(logBuf.String(), "back to UDP") {
		t.Fatalf("upgraded prematurely while UDP delay is 200ms:\n%s", logBuf.String())
	}

	// Drop UDP delay to 0ms -> 3 healthy OOB probes upgrade cleanly to UDP.
	proxy.SetOneWayDelay(0)
	waitLogContains(t, logBuf, "back to UDP", 15*time.Second)

	c2sBefore, s2cBefore := proxy.DataCounts()
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/auto-udp"); got != "hello /auto-udp" {
		t.Fatalf("post-upgrade HTTP GET = %q", got)
	}
	c2sAfter, s2cAfter := proxy.DataCounts()
	if c2sAfter <= c2sBefore || s2cAfter <= s2cBefore {
		t.Fatalf("post-upgrade stream did not use UDP: c2s %d->%d s2c %d->%d",
			c2sBefore, c2sAfter, s2cBefore, s2cAfter)
	}
}
