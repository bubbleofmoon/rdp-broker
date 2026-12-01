package e2e

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func adminGet(t *testing.T, url, bearer string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	hc := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer hc.CloseIdleConnections()
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestE2EServerTelemetryAdminPprofAndTeardown(t *testing.T) {
	runCycle := func() {
		const adminToken = "e2e-admin-bearer-token"
		logger, _ := newLogger(t)
		decoyAddr, dec := startDecoy(t)

		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			FallbackAddr: decoyAddr,
			PSK:          testPSK,
			UDPPorts:     "42400-42419",
			HopInterval:  5 * time.Second,
			AdminAddr:    "127.0.0.1:0",
			AdminToken:   adminToken,
			Pprof:        true,
			Logger:       logger,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		closedSrv := false
		defer func() {
			if !closedSrv {
				_ = srv.Close()
			}
		}()

		cl := client.New(client.Config{
			ServerAddr:  srv.Addr().String(),
			SOCKSAddr:   "127.0.0.1:0",
			PSK:         testPSK,
			Insecure:    true,
			ProbeJitter: fastTestProbeJitter,
			Logger:      logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("client.Start: %v", err)
		}
		closedCli := false
		defer func() {
			if !closedCli {
				_ = cl.Close()
			}
		}()

		// 1. Trigger an egress ACL block (AllowPrivate=false) to confirm active session
		// establishment and increment egress_blocked.
		if rep := socksConnectExpectReply(t, cl.Addr().String(), 0x01, net.IPv4(127, 0, 0, 1).To4(), 80); rep == 0x00 {
			t.Fatal("expected loopback SOCKS5 dial to be blocked by egress ACL")
		}

		// 2. Send a malformed UDP packet to trigger bad_header.
		udpTarget, err := net.ResolveUDPAddr("udp", srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		udpSender, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = udpSender.WriteTo([]byte{0xde, 0xad, 0xbe, 0xef}, udpTarget)
		_ = udpSender.Close()

		// 3. Send a non-TLS X.224 probe and an invalid-HMAC ClientHello probe and verify decoy parity.
		legacyConn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = legacyConn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = legacyConn.Write([]byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00})
		legacyCC := make([]byte, len(proto.X224ConnConfirm))
		if _, err := io.ReadFull(legacyConn, legacyCC); err != nil {
			_ = legacyConn.Close()
			t.Fatalf("read legacy CC: %v", err)
		}
		_, _ = legacyConn.Write([]byte{0x03, 0x00, 0x00, 0x07, 0x02, 0xf0, 0x80})
		legacyReply := make([]byte, len("DECOY-BANNER"))
		if _, err := io.ReadFull(legacyConn, legacyReply); err != nil || string(legacyReply) != "DECOY-BANNER" {
			_ = legacyConn.Close()
			t.Fatalf("legacy decoy reply = %q err=%v, want DECOY-BANNER", legacyReply, err)
		}
		_ = legacyConn.Close()

		badKnockConn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = badKnockConn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = badKnockConn.Write(proto.X224ConnReq)
		cc := make([]byte, len(proto.X224ConnConfirm))
		if _, err := io.ReadFull(badKnockConn, cc); err != nil {
			_ = badKnockConn.Close()
			t.Fatal(err)
		}
		_, _ = badKnockConn.Write(bogusClientHello())
		knockReply := make([]byte, len("DECOY-BANNER"))
		if _, err := io.ReadFull(badKnockConn, knockReply); err != nil || string(knockReply) != "DECOY-BANNER" {
			_ = badKnockConn.Close()
			t.Fatalf("failed-knock decoy reply = %q err=%v, want DECOY-BANNER", knockReply, err)
		}
		_ = badKnockConn.Close()
		if dec.Hits() < 2 {
			t.Fatalf("decoy hits = %d, want >= 2", dec.Hits())
		}

		// 4. Verify /api/v1/status reflects live telemetry and never leaks secrets.
		base := "http://" + srv.AdminAddr().String()
		resp, _ := adminGet(t, base+"/api/v1/status", "")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated /api/v1/status = %d, want 401", resp.StatusCode)
		}

		var snap server.ServerStatusSnapshot
		deadline := time.Now().Add(3 * time.Second)
		for {
			r, body := adminGet(t, base+"/api/v1/status", adminToken)
			if r.StatusCode != http.StatusOK {
				t.Fatalf("GET /api/v1/status = %d", r.StatusCode)
			}
			if strings.Contains(body, string(testPSK)) || strings.Contains(body, adminToken) {
				t.Fatalf("status JSON leaked secret: %s", body)
			}
			if err := json.Unmarshal([]byte(body), &snap); err != nil {
				t.Fatalf("unmarshal status JSON: %v", err)
			}
			if snap.ActiveSessions >= 1 &&
				snap.Knocks.OK >= 1 &&
				snap.Knocks.InvalidHMAC >= 1 &&
				snap.DecoySplices.NonTLSX224 >= 1 &&
				snap.DecoySplices.FailedKnock >= 1 &&
				snap.UDPDrops.BadHeader >= 1 &&
				snap.EgressBlocked >= 1 &&
				len(snap.ActiveHopPorts) > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for expected status telemetry, got %+v", snap)
			}
			time.Sleep(25 * time.Millisecond)
		}
		for _, p := range snap.ActiveHopPorts {
			if p < 42400 || p > 42419 {
				t.Fatalf("ActiveHopPorts contains out-of-range port %d: %v", p, snap.ActiveHopPorts)
			}
		}

		// 5. Verify /api/v1/logs and /debug/pprof/
		rLogs, logsBody := adminGet(t, base+"/api/v1/logs?level=warn&limit=20", adminToken)
		if rLogs.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/logs = %d", rLogs.StatusCode)
		}
		if strings.Contains(logsBody, string(testPSK)) || strings.Contains(logsBody, adminToken) {
			t.Fatalf("logs JSON leaked secret: %s", logsBody)
		}
		var entries []obs.LogEntry
		if err := json.Unmarshal([]byte(logsBody), &entries); err != nil {
			t.Fatalf("unmarshal logs JSON: %v", err)
		}
		if len(entries) == 0 {
			t.Fatal("expected non-empty warn logs")
		}

		rPprof, pprofBody := adminGet(t, base+"/debug/pprof/", adminToken)
		if rPprof.StatusCode != http.StatusOK || !strings.Contains(pprofBody, "goroutine") {
			t.Fatalf("GET /debug/pprof/ = %d", rPprof.StatusCode)
		}

		// 6. Clean teardown leaves zero leaked rdp-broker goroutines.
		if err := cl.Close(); err != nil {
			t.Fatalf("cl.Close: %v", err)
		}
		closedCli = true
		if err := srv.Close(); err != nil {
			t.Fatalf("srv.Close: %v", err)
		}
		closedSrv = true
	}

	// Warm up one-time global kcp-go/stdlib pools before capturing baseline.
	runCycle()
	baseline := runtime.NumGoroutine() + 2 // tolerate startDecoy listener registered on t.Cleanup

	runCycle()
	assertNoGoroutineLeak(t, baseline)
}
