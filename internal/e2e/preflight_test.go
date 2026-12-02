package e2e

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func startServerWithConfig(t *testing.T, cfg server.Config) *server.Server {
	t.Helper()
	cfg.ListenAddr = "127.0.0.1:0"
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		_ = srv.Close()
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func TestE2EPreflightDoctor(t *testing.T) {
	t.Parallel()

	t.Run("healthy_tcp", func(t *testing.T) {
		t.Parallel()
		logger, _ := newLogger(t)
		srv := startTestServer(t, logger, "")
		pin, err := proto.ParseCertPin(srv.CertPin())
		if err != nil {
			t.Fatal(err)
		}

		report := client.RunPreflight(context.Background(), client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{pin},
		}, client.PreflightOptions{})

		if !report.Passed() {
			t.Fatalf("expected healthy preflight to pass:\n%s", report.Format())
		}
		for i := 0; i < 4; i++ {
			if report.Stages[i].Status != client.PreflightPass {
				t.Fatalf("stage %d = %q, want pass\n%s", i+1, report.Stages[i].Status, report.Format())
			}
		}
		if report.Stages[4].Status != client.PreflightSkip {
			t.Fatalf("stage 5 = %q, want skip", report.Stages[4].Status)
		}
	})

	t.Run("cert_pin_mismatch", func(t *testing.T) {
		t.Parallel()
		logger, _ := newLogger(t)
		srv := startTestServer(t, logger, "")
		wrongPin, err := proto.ParseCertPin("sha256:" + strings.Repeat("0", 64))
		if err != nil {
			t.Fatal(err)
		}

		report := client.RunPreflight(context.Background(), client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{wrongPin},
		}, client.PreflightOptions{})

		if report.Passed() {
			t.Fatal("expected pin mismatch preflight to fail")
		}
		if report.Stages[0].Status != client.PreflightPass || report.Stages[1].Status != client.PreflightPass {
			t.Fatalf("expected stages 1-2 to pass, got %q, %q", report.Stages[0].Status, report.Stages[1].Status)
		}
		s3 := report.Stages[2]
		if s3.Status != client.PreflightFail {
			t.Fatalf("stage 3 = %q, want fail", s3.Status)
		}
		for _, want := range []string{"pin mismatch", srv.CertPin(), wrongPin.String()} {
			if !strings.Contains(s3.Detail, want) {
				t.Fatalf("stage 3 detail %q missing %q", s3.Detail, want)
			}
		}
		for i := 3; i < 5; i++ {
			if report.Stages[i].Status != client.PreflightSkip {
				t.Fatalf("stage %d = %q, want skip", i+1, report.Stages[i].Status)
			}
		}
	})

	t.Run("wrong_psk_decoy_splice", func(t *testing.T) {
		t.Parallel()
		certPath, keyPath, sharedTLSCert := writeSharedRSACertPair(t)
		dec := startStrictXRDPDecoy(t, sharedTLSCert, proto.X224ConnConfirm)
		logger, _ := newLogger(t)
		srv := startServerWithConfig(t, server.Config{
			FallbackAddr: dec.addr,
			PSK:          testPSK,
			CertFile:     certPath,
			KeyFile:      keyPath,
			AllowPrivate: true,
			Logger:       logger,
		})
		pin, err := proto.ParseCertPin(srv.CertPin())
		if err != nil {
			t.Fatal(err)
		}

		report := client.RunPreflight(context.Background(), client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("wrong-client-psk"),
			CertPins:   []proto.CertPin{pin},
		}, client.PreflightOptions{Timeout: 2 * time.Second})

		if report.Passed() {
			t.Fatal("expected wrong PSK decoy splice to fail")
		}
		for i := 0; i < 3; i++ {
			if report.Stages[i].Status != client.PreflightPass {
				t.Fatalf("stage %d = %q, want pass\n%s", i+1, report.Stages[i].Status, report.Format())
			}
		}
		s4 := report.Stages[3]
		if s4.Status != client.PreflightFail {
			t.Fatalf("stage 4 = %q, want fail", s4.Status)
		}
		if !strings.Contains(s4.Detail, "decoy") {
			t.Fatalf("stage 4 detail %q missing decoy splice explanation", s4.Detail)
		}
		for _, want := range []string{"PSK", "±30s"} {
			if !strings.Contains(s4.Remediation, want) {
				t.Fatalf("stage 4 remediation %q missing %q", s4.Remediation, want)
			}
		}
		if dec.tlsHandshakes.Load() != 1 {
			t.Fatalf("decoy tlsHandshakes = %d, want 1", dec.tlsHandshakes.Load())
		}
	})

	t.Run("non_tls_selected_protocol_zero_decoy", func(t *testing.T) {
		t.Parallel()
		protocolRDPCC := []byte{
			0x03, 0x00, 0x00, 0x13,
			0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
			0x02, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, // RDP_NEG_RSP selectedProtocol=0x0
		}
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
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					if _, err := proto.ReadTPKT(c); err != nil {
						return
					}
					_, _ = c.Write(protocolRDPCC)
					_, _ = io.Copy(io.Discard, c)
				}(c)
			}
		}()

		logger, _ := newLogger(t)
		srv := startTestServer(t, logger, ln.Addr().String())
		report := client.RunPreflight(context.Background(), client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
		}, client.PreflightOptions{Timeout: 2 * time.Second})

		if report.Passed() {
			t.Fatal("expected selectedProtocol=0x0 decoy to fail")
		}
		if report.Stages[0].Status != client.PreflightPass {
			t.Fatalf("stage 1 = %q, want pass", report.Stages[0].Status)
		}
		s2 := report.Stages[1]
		if s2.Status != client.PreflightFail {
			t.Fatalf("stage 2 = %q, want fail", s2.Status)
		}
		for _, want := range []string{"selectedProtocol=0x0", "PROTOCOL_RDP"} {
			if !strings.Contains(s2.Detail, want) {
				t.Fatalf("stage 2 detail %q missing %q", s2.Detail, want)
			}
		}
		for _, want := range []string{"xrdp", "ssl-cert"} {
			if !strings.Contains(s2.Remediation, want) {
				t.Fatalf("stage 2 remediation %q missing %q", s2.Remediation, want)
			}
		}
	})

	t.Run("opt_in_target_reachable_and_egress_acl_blocked", func(t *testing.T) {
		t.Parallel()
		logger, _ := newLogger(t)

		var originHits atomic.Int32
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originHits.Add(1)
			_, _ = io.WriteString(w, "ok")
		}))
		defer origin.Close()
		targetAddr := origin.Listener.Addr().String()

		// 1. AllowPrivate=true: Stage 5 succeeds over TCP.
		allowSrv := startServerWithConfig(t, server.Config{
			PSK:          testPSK,
			AllowPrivate: true,
			Logger:       logger,
		})
		allowPin, err := proto.ParseCertPin(allowSrv.CertPin())
		if err != nil {
			t.Fatal(err)
		}
		okReport := client.RunPreflight(context.Background(), client.Config{
			ServerAddr: allowSrv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{allowPin},
		}, client.PreflightOptions{Target: targetAddr})
		if !okReport.Passed() {
			t.Fatalf("expected reachable target preflight to pass:\n%s", okReport.Format())
		}
		if okReport.Stages[4].Status != client.PreflightPass {
			t.Fatalf("stage 5 = %q, want pass", okReport.Stages[4].Status)
		}
		if !strings.Contains(okReport.Stages[4].Detail, "transport=TCP") {
			t.Fatalf("stage 5 detail = %q, want transport=TCP", okReport.Stages[4].Detail)
		}

		// 2. AllowPrivate=false: loopback target blocked by default-deny egress ACL.
		denySrv := startServerWithConfig(t, server.Config{
			PSK:          testPSK,
			AllowPrivate: false,
			Logger:       logger,
		})
		denyPin, err := proto.ParseCertPin(denySrv.CertPin())
		if err != nil {
			t.Fatal(err)
		}
		aclReport := client.RunPreflight(context.Background(), client.Config{
			ServerAddr: denySrv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{denyPin},
		}, client.PreflightOptions{Target: targetAddr})
		if aclReport.Passed() {
			t.Fatal("expected egress-ACL-blocked target preflight to fail")
		}
		for i := 0; i < 4; i++ {
			if aclReport.Stages[i].Status != client.PreflightPass {
				t.Fatalf("stage %d = %q, want pass", i+1, aclReport.Stages[i].Status)
			}
		}
		s5 := aclReport.Stages[4]
		if s5.Status != client.PreflightFail {
			t.Fatalf("stage 5 = %q, want fail", s5.Status)
		}
		if !strings.Contains(s5.Detail, "egress ACL") || !strings.Contains(s5.Remediation, "-allow-private") {
			t.Fatalf("unexpected stage 5 ACL diagnostics: detail=%q remediation=%q", s5.Detail, s5.Remediation)
		}
		if hits := originHits.Load(); hits != 0 {
			t.Fatalf("origin received %d HTTP hits during preflight TCP dial test, want 0", hits)
		}
	})

	t.Run("isolated_from_active_client_and_socks_port", func(t *testing.T) {
		t.Parallel()
		logger, _ := newLogger(t)
		target := startTarget(t)
		srv := startTestServer(t, logger, "")
		cl := startClient(t, logger, srv.Addr().String())

		if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/before-doctor"); got != "hello /before-doctor" {
			t.Fatalf("before-doctor GET = %q", got)
		}

		pin, err := proto.ParseCertPin(srv.CertPin())
		if err != nil {
			t.Fatal(err)
		}
		// Pass cl.Addr() as SOCKSAddr to prove RunPreflight never binds SOCKSAddr.
		report := client.RunPreflight(context.Background(), client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  cl.Addr().String(),
			PSK:        testPSK,
			CertPins:   []proto.CertPin{pin},
		}, client.PreflightOptions{Target: target.Listener.Addr().String()})
		if !report.Passed() {
			t.Fatalf("isolated preflight failed:\n%s", report.Format())
		}

		if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/after-doctor"); got != "hello /after-doctor" {
			t.Fatalf("after-doctor GET = %q", got)
		}
	})
}
