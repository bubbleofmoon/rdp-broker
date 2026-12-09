package client

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func TestRunPreflightValidationAndTCPDialFailure(t *testing.T) {
	t.Parallel()

	t.Run("invalid_config_fails_closed", func(t *testing.T) {
		report := RunPreflight(context.Background(), Config{
			ServerAddr: "127.0.0.1:1",
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("psk"),
			// Neither CertPins nor Insecure.
		}, PreflightOptions{})

		if report.Passed() || !report.HasFailures() {
			t.Fatalf("expected failed report on invalid config, got Passed=%v", report.Passed())
		}
		if len(report.Stages) != 5 {
			t.Fatalf("stages = %d, want 5", len(report.Stages))
		}
		if report.Stages[0].Status != PreflightFail {
			t.Fatalf("Stage 1 status = %q, want %q", report.Stages[0].Status, PreflightFail)
		}
		for i := 1; i < 5; i++ {
			if report.Stages[i].Status != PreflightSkip {
				t.Fatalf("Stage %d status = %q, want %q", i+1, report.Stages[i].Status, PreflightSkip)
			}
		}
	})

	t.Run("unreachable_tcp_fails_stage_1_and_skips_rest", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddr := ln.Addr().String()
		_ = ln.Close()

		report := RunPreflight(context.Background(), Config{
			ServerAddr: deadAddr,
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("psk"),
			Insecure:   true,
		}, PreflightOptions{Timeout: 2 * time.Second})

		if report.Passed() {
			t.Fatal("expected Passed() == false on unreachable TCP server")
		}
		if len(report.Stages) != 5 {
			t.Fatalf("stages = %d, want 5", len(report.Stages))
		}
		if report.Stages[0].Status != PreflightFail {
			t.Fatalf("Stage 1 status = %q, want %q", report.Stages[0].Status, PreflightFail)
		}
		if report.Stages[0].Remediation == "" {
			t.Fatal("expected non-empty remediation on Stage 1 failure")
		}
		for i := 1; i < 5; i++ {
			if report.Stages[i].Status != PreflightSkip {
				t.Fatalf("Stage %d status = %q, want %q", i+1, report.Stages[i].Status, PreflightSkip)
			}
		}
	})
}

func TestPreflightReportSummaryAndFormatting(t *testing.T) {
	t.Parallel()

	passReport := PreflightReport{
		ServerAddr: "127.0.0.1:3389",
		Stages: []PreflightStage{
			{Number: 1, Name: "TCP Dial", Status: PreflightPass, Duration: 2 * time.Millisecond, Detail: "ok"},
			{Number: 2, Name: "X.224 CR/CC", Status: PreflightPass, Duration: 2 * time.Millisecond, Detail: "ok"},
			{Number: 3, Name: "uTLS + Cert Pin", Status: PreflightPass, Duration: 5 * time.Millisecond, Detail: "ok"},
			{Number: 4, Name: "Knock + Session Grant", Status: PreflightPass, Duration: 2 * time.Millisecond, Detail: "ok"},
			{Number: 5, Name: "SOCKS5 Target Dial", Status: PreflightSkip, Detail: "skipped", Remediation: "pass -doctor-target"},
		},
		TotalDuration: 11 * time.Millisecond,
	}
	if !passReport.Passed() || passReport.HasFailures() {
		t.Fatalf("pass+skip report should pass: Passed=%v HasFailures=%v", passReport.Passed(), passReport.HasFailures())
	}

	var buf bytes.Buffer
	if err := passReport.WriteReport(&buf); err != nil {
		t.Fatalf("WriteReport: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"[PASS]", "[SKIP]",
		"1. TCP Dial", "4. Knock + Session Grant", "5. SOCKS5 Target Dial",
		"remediation: pass -doctor-target",
		"result: PASS",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("formatted report missing %q:\n%s", want, out)
		}
	}
}

func TestRunPreflightCancellationDuringX224AndTLS(t *testing.T) {
	t.Parallel()

	t.Run("canceled_during_x224", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		accepted := make(chan struct{})
		done := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if _, err := proto.ReadTPKT(c); err == nil {
				close(accepted)
			}
			<-ctx.Done()
		}()

		go func() {
			select {
			case <-accepted:
				cancel()
			case <-time.After(3 * time.Second):
				cancel()
			}
		}()

		report := RunPreflight(ctx, Config{
			ServerAddr: ln.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("preflight-cancel-psk"),
			Insecure:   true,
		}, PreflightOptions{Timeout: 5 * time.Second})
		cancel()
		_ = ln.Close()
		<-done

		if report.Passed() {
			t.Fatal("expected canceled preflight to fail")
		}
		if report.Stages[0].Status != PreflightPass {
			t.Fatalf("stage 1 = %q, want pass", report.Stages[0].Status)
		}
		if report.Stages[1].Status != PreflightFail {
			t.Fatalf("stage 2 = %q, want fail", report.Stages[1].Status)
		}
		for i := 2; i < 5; i++ {
			if report.Stages[i].Status != PreflightSkip {
				t.Fatalf("stage %d = %q, want skip", i+1, report.Stages[i].Status)
			}
		}
	})

	t.Run("canceled_during_tls", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		stalledTLS := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if _, err := proto.ReadTPKT(c); err != nil {
				return
			}
			if _, err := c.Write(proto.X224ConnConfirm); err != nil {
				return
			}
			// Wait for client to finish X.224 stage and begin TLS handshake (ClientHello).
			var helloStart [1]byte
			if _, err := io.ReadFull(c, helloStart[:]); err != nil {
				return
			}
			close(stalledTLS)
			// Hold rest of TLS handshake unread until client cancels.
			_, _ = io.Copy(io.Discard, c)
		}()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-stalledTLS:
				cancel()
			case <-time.After(3 * time.Second):
				cancel()
			}
		}()

		report := RunPreflight(ctx, Config{
			ServerAddr: ln.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("preflight-cancel-psk"),
			Insecure:   true,
		}, PreflightOptions{Timeout: 5 * time.Second})
		cancel()
		_ = ln.Close()
		<-done

		if report.Passed() {
			t.Fatal("expected canceled preflight during TLS to fail")
		}
		if report.Stages[0].Status != PreflightPass || report.Stages[1].Status != PreflightPass {
			t.Fatalf("stages 1-2 = (%q, %q), want (pass, pass)", report.Stages[0].Status, report.Stages[1].Status)
		}
		if report.Stages[2].Status != PreflightFail {
			t.Fatalf("stage 3 = %q, want fail", report.Stages[2].Status)
		}
		for i := 3; i < 5; i++ {
			if report.Stages[i].Status != PreflightSkip {
				t.Fatalf("stage %d = %q, want skip", i+1, report.Stages[i].Status)
			}
		}
	})
}

func TestPreflightReportRedacted(t *testing.T) {
	t.Parallel()

	r := &obs.Redactor{}
	r.RegisterSecret([]byte("secret-psk-preflight"))
	const pin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	rep := PreflightReport{
		ServerAddr:   "203.0.113.50:3389",
		Target:       "app.internal.test:443",
		PresentedPin: pin,
		Stages: []PreflightStage{
			{Number: 1, Name: "TCP Dial", Status: PreflightFail, Detail: "dial 203.0.113.50:3389 psk=secret-psk-preflight", Remediation: "check 203.0.113.50"},
		},
	}

	noPriv := rep.Redacted(r, false)
	if strings.Contains(noPriv.Stages[0].Detail, "secret-psk-preflight") || noPriv.ServerAddr != "203.0.113.50:3389" {
		t.Fatalf("Redacted(false) = %+v", noPriv)
	}
	priv := rep.Redacted(r, true)
	if priv.ServerAddr != "<redacted-host>:3389" || priv.Target != "<redacted-host>:443" || priv.PresentedPin != "sha256:<redacted>" {
		t.Fatalf("Redacted(true) top-level fields not masked: %+v", priv)
	}
	if strings.Contains(priv.Stages[0].Detail, "203.0.113.50") || strings.Contains(priv.Stages[0].Detail, "secret-psk-preflight") || strings.Contains(priv.Stages[0].Remediation, "203.0.113.50") {
		t.Fatalf("Redacted(true) stage leaked host/secret: %+v", priv.Stages[0])
	}
}

func TestPreflightOptionsValidate(t *testing.T) {
	t.Parallel()

	if err := (PreflightOptions{Timeout: -time.Millisecond}).Validate(); err == nil {
		t.Fatal("Validate() succeeded with negative Timeout, want error")
	}
	if err := (PreflightOptions{Timeout: MaxPreflightTimeout + time.Millisecond}).Validate(); err == nil {
		t.Fatal("Validate() succeeded with over-cap Timeout, want error")
	}
	if err := (PreflightOptions{Target: "not-a-host-port"}).Validate(); err == nil {
		t.Fatal("Validate() succeeded with invalid Target, want error")
	}
	if err := (PreflightOptions{Timeout: MaxPreflightTimeout, Target: "example.com:443"}).Validate(); err != nil {
		t.Fatalf("Validate(valid) returned error: %v", err)
	}
}
