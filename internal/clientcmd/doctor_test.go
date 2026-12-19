package clientcmd

import (
	"bytes"
	"io"
	"log"
	"net"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func TestClientCLIDoctorFlagsValidation(t *testing.T) {
	t.Parallel()

	opts, err := parseClientCLI([]string{"-doctor", "-insecure", "-psk", "doc-psk"}, io.Discard)
	if err != nil {
		t.Fatalf("parseClientCLI(-doctor -insecure): %v", err)
	}
	if !opts.Doctor || opts.DoctorTarget != "" {
		t.Fatalf("unexpected opts: %+v", opts)
	}

	opts, err = parseClientCLI([]string{"-doctor", "-doctor-target", "127.0.0.1:8080", "-insecure", "-psk", "doc-psk"}, io.Discard)
	if err != nil {
		t.Fatalf("parseClientCLI(-doctor -doctor-target): %v", err)
	}
	if !opts.Doctor || opts.DoctorTarget != "127.0.0.1:8080" {
		t.Fatalf("unexpected opts: %+v", opts)
	}

	if _, err := parseClientCLI([]string{"-doctor", "-psk", "doc-psk"}, io.Discard); err == nil {
		t.Fatal("expected fail-closed error for -doctor without -pin or -insecure")
	}

	if _, err := parseClientCLI([]string{"-doctor-target", "127.0.0.1:8080", "-insecure", "-psk", "doc-psk"}, io.Discard); err == nil {
		t.Fatal("expected error when -doctor-target is passed without -doctor")
	}

	if _, err := parseClientCLI([]string{"-doctor", "-doctor-target", "not-a-host-port", "-insecure", "-psk", "doc-psk"}, io.Discard); err == nil {
		t.Fatal("expected error for malformed -doctor-target")
	}
}

func TestRunClientDoctorExitCodesAndOutput(t *testing.T) {
	t.Parallel()

	t.Run("exits_nonzero_on_failed_stage", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddr := ln.Addr().String()
		_ = ln.Close()

		var stdout, stderr bytes.Buffer
		code := runClient([]string{"-doctor", "-server", deadAddr, "-insecure", "-psk", "doc-psk"}, &stdout, &stderr, nil)
		if code == 0 {
			t.Fatalf("runClient(-doctor) against dead port exited 0, want non-zero\nstdout:\n%s", stdout.String())
		}
		out := stdout.String()
		for _, want := range []string{"[FAIL]", "1. TCP Dial", "result: FAIL"} {
			if !strings.Contains(out, want) {
				t.Fatalf("doctor output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("exits_zero_on_healthy_server_and_respects_flags", func(t *testing.T) {
		psk := "cli-doctor-test-psk"
		srv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PSK:        []byte(psk),
			Logger:     log.New(io.Discard, "", 0),
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		var stdout, stderr bytes.Buffer
		code := runClient([]string{
			"-doctor",
			"-server", srv.Addr().String(),
			"-pin", srv.CertPin(),
			"-psk", psk,
		}, &stdout, &stderr, nil)
		if code != 0 {
			t.Fatalf("runClient(-doctor) exited %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
		}
		out := stdout.String()
		for _, want := range []string{
			"[PASS] 1. TCP Dial",
			"[PASS] 2. X.224 CR/CC",
			"[PASS] 3. uTLS + Cert Pin",
			"[PASS] 4. Knock + Session Grant",
			"[SKIP] 5. SOCKS5 Target Dial",
			"result: PASS",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("doctor output missing %q:\n%s", want, out)
			}
		}

		// Pin mismatch exits non-zero and prints both presented and configured pins.
		badPin := "sha256:" + strings.Repeat("0", 64)
		stdout.Reset()
		stderr.Reset()
		code = runClient([]string{
			"-doctor",
			"-server", srv.Addr().String(),
			"-pin", badPin,
			"-psk", psk,
		}, &stdout, &stderr, nil)
		if code == 0 {
			t.Fatalf("runClient(-doctor) with bad pin exited 0, want non-zero\nstdout:\n%s", stdout.String())
		}
		badOut := stdout.String()
		for _, want := range []string{"[FAIL] 3. uTLS + Cert Pin", srv.CertPin(), badPin, "result: FAIL"} {
			if !strings.Contains(badOut, want) {
				t.Fatalf("pin mismatch output missing %q:\n%s", want, badOut)
			}
		}
	})
}
