package client

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRunPreflightValidationAndTCPDialFailure(t *testing.T) {
	t.Parallel()

	t.Run("invalid_config_fails_closed", func(t *testing.T) {
		report := RunPreflight(context.Background(), Config{
			ServerAddr: "127.0.0.1:1",
			PSK:        []byte("psk"),
			// Neither CertPins nor Insecure.
		}, PreflightOptions{})

		if report.Passed() || !report.HasFailures() {
			t.Fatalf("expected failed report on invalid config, got Passed=%v", report.Passed())
		}
		if len(report.Stages) != 6 {
			t.Fatalf("stages = %d, want 6", len(report.Stages))
		}
		if report.Stages[0].Status != PreflightFail {
			t.Fatalf("Stage 1 status = %q, want %q", report.Stages[0].Status, PreflightFail)
		}
		for i := 1; i < 6; i++ {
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
			PSK:        []byte("psk"),
			Insecure:   true,
		}, PreflightOptions{Timeout: 2 * time.Second})

		if report.Passed() {
			t.Fatal("expected Passed() == false on unreachable TCP server")
		}
		if len(report.Stages) != 6 {
			t.Fatalf("stages = %d, want 6", len(report.Stages))
		}
		if report.Stages[0].Status != PreflightFail {
			t.Fatalf("Stage 1 status = %q, want %q", report.Stages[0].Status, PreflightFail)
		}
		if report.Stages[0].Remediation == "" {
			t.Fatal("expected non-empty remediation on Stage 1 failure")
		}
		for i := 1; i < 6; i++ {
			if report.Stages[i].Status != PreflightSkip {
				t.Fatalf("Stage %d status = %q, want %q", i+1, report.Stages[i].Status, PreflightSkip)
			}
		}
	})
}

func TestPreflightReportSummaryAndFormatting(t *testing.T) {
	t.Parallel()

	warnReport := PreflightReport{
		ServerAddr: "127.0.0.1:3389",
		Transport:  "auto",
		Stages: []PreflightStage{
			{Number: 1, Name: "TCP Dial", Status: PreflightPass, Duration: 2 * time.Millisecond, Detail: "ok"},
			{Number: 2, Name: "X.224 CR/CC", Status: PreflightPass, Duration: 2 * time.Millisecond, Detail: "ok"},
			{Number: 3, Name: "uTLS + Cert Pin", Status: PreflightPass, Duration: 5 * time.Millisecond, Detail: "ok"},
			{Number: 4, Name: "Knock + Session Grant", Status: PreflightPass, Duration: 2 * time.Millisecond, Detail: "ok"},
			{Number: 5, Name: "UDP Cover Handshake", Status: PreflightWarn, Duration: 180 * time.Millisecond, Detail: "slow udp", Remediation: "check udp"},
			{Number: 6, Name: "SOCKS5 Target Dial", Status: PreflightSkip, Detail: "skipped"},
		},
		TotalDuration: 191 * time.Millisecond,
	}
	if !warnReport.Passed() || warnReport.HasFailures() {
		t.Fatalf("warn+skip report should pass: Passed=%v HasFailures=%v", warnReport.Passed(), warnReport.HasFailures())
	}

	var buf bytes.Buffer
	if err := warnReport.WriteReport(&buf); err != nil {
		t.Fatalf("WriteReport: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"[PASS]", "[WARN]", "[SKIP]",
		"1. TCP Dial", "5. UDP Cover Handshake", "6. SOCKS5 Target Dial",
		"remediation: check udp",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("formatted report missing %q:\n%s", want, out)
		}
	}
}
