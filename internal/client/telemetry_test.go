package client

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

func TestClientSnapshotLifecycleAndErrorCounters(t *testing.T) {
	t.Parallel()

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	cl := New(Config{
		ServerAddr: deadAddr,
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("snapshot-secret-psk"),
		Insecure:   true,
		MaxMbps:    25,
		Transport:  transport.TransportAuto,
		Logger:     log.New(io.Discard, "", 0),
	})

	snap := cl.Snapshot()
	if snap.State != StateDisconnected {
		t.Fatalf("unstarted State = %q, want %q", snap.State, StateDisconnected)
	}
	if snap.ConfiguredTransport != transport.TransportAuto || snap.MaxMbps != 25 || snap.RateCeilingBps != 25*125_000 {
		t.Fatalf("unexpected initial config telemetry: %+v", snap)
	}

	if err := cl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer cl.Close()

	// Wait for initial connect attempt to fail and record StateError + tcp_dial.
	deadline := time.Now().Add(3 * time.Second)
	for {
		snap = cl.Snapshot()
		if snap.State == StateError {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for StateError, last snapshot: %+v", snap)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if snap.LastErrorCategory != "tcp_dial" || snap.LastError == "" {
		t.Fatalf("unexpected error telemetry: category=%q err=%q", snap.LastErrorCategory, snap.LastError)
	}

	// 1. Trigger a SOCKS5 handshake error (unsupported version 0x04).
	badConn, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = badConn.Write([]byte{0x04, 0x01, 0x00})
	_ = badConn.Close()

	deadline = time.Now().Add(2 * time.Second)
	for cl.Snapshot().SOCKS5Errors.Handshake < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("SOCKS5Errors.Handshake did not increment: %+v", cl.Snapshot().SOCKS5Errors)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 2. Trigger a SOCKS5 transport error (valid SOCKS5 CONNECT while tunnel is unreachable).
	conn, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50})
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if rep[1] != 0x01 {
		t.Fatalf("reply = %#x, want 0x01", rep[1])
	}

	snap = cl.Snapshot()
	if snap.SOCKS5Errors.Transport < 1 {
		t.Fatalf("SOCKS5Errors.Transport = %d, want >= 1", snap.SOCKS5Errors.Transport)
	}
	if len(snap.RecentStreams) != 1 || snap.RecentStreams[0].Target != "127.0.0.1:80" || snap.RecentStreams[0].Outcome != "error" || snap.RecentStreams[0].Error == "" {
		t.Fatalf("expected failed stream in RecentStreams, got %+v", snap.RecentStreams)
	}

	var sawHandshakeLog bool
	for _, entry := range cl.LogStore().Entries() {
		if strings.Contains(entry.Message, "SOCKS5 handshake") {
			sawHandshakeLog = true
		}
	}
	if !sawHandshakeLog {
		t.Fatal("expected SOCKS5 handshake error to be logged in LogStore")
	}

	if err := cl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := cl.Snapshot().State; got != StateDisconnected {
		t.Fatalf("post-Close State = %q, want %q", got, StateDisconnected)
	}
}

func TestClientLiveControlsValidation(t *testing.T) {
	t.Parallel()

	cl := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("ctrl-psk"),
		Insecure:   true,
		MaxMbps:    50,
		Transport:  transport.TransportAuto,
		Logger:     log.New(io.Discard, "", 0),
	})

	if err := cl.SetMaxMbps(-1); err == nil {
		t.Fatal("SetMaxMbps(-1) succeeded, want error")
	}
	if err := cl.SetMaxMbps(15); err != nil {
		t.Fatalf("SetMaxMbps(15): %v", err)
	}
	snap := cl.Snapshot()
	if snap.MaxMbps != 15 || snap.RateCeilingBps != 15*125_000 {
		t.Fatalf("post SetMaxMbps(15) snapshot = %+v", snap)
	}
	if err := cl.SetMaxMbps(0); err != nil {
		t.Fatalf("SetMaxMbps(0): %v", err)
	}
	if snap = cl.Snapshot(); snap.MaxMbps != 0 || snap.RateCeilingBps != 0 {
		t.Fatalf("post SetMaxMbps(0) snapshot = %+v", snap)
	}

	if err := cl.SetTransportMode("quic"); err == nil {
		t.Fatal("SetTransportMode(\"quic\") succeeded, want error")
	}
	if err := cl.SetTransportMode(transport.TransportTCP); err != nil {
		t.Fatalf("SetTransportMode(tcp): %v", err)
	}
	if got := cl.Snapshot().ConfiguredTransport; got != transport.TransportTCP {
		t.Fatalf("ConfiguredTransport = %q, want tcp", got)
	}

	if err := cl.SetLogLevel("trace"); err == nil {
		t.Fatal("SetLogLevel(\"trace\") succeeded, want error")
	}
	if err := cl.SetLogLevel("debug"); err != nil {
		t.Fatalf("SetLogLevel(\"debug\"): %v", err)
	}
	if cl.LogStore().Level() != slog.LevelDebug {
		t.Fatalf("LogStore level = %v, want debug", cl.LogStore().Level())
	}

	if err := cl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := cl.SetMaxMbps(10); err != net.ErrClosed {
		t.Fatalf("post-Close SetMaxMbps = %v, want net.ErrClosed", err)
	}
	if err := cl.SetTransportMode(transport.TransportUDP); err != net.ErrClosed {
		t.Fatalf("post-Close SetTransportMode = %v, want net.ErrClosed", err)
	}
	if err := cl.Reconnect(); err != net.ErrClosed {
		t.Fatalf("post-Close Reconnect = %v, want net.ErrClosed", err)
	}
}

func TestClientSnapshotCertPinsAndRunPreflight(t *testing.T) {
	t.Parallel()

	const pinHex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	pins, err := proto.ParseCertPins("sha256:" + pinHex)
	if err != nil {
		t.Fatal(err)
	}

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	cl := New(Config{
		ServerAddr: deadAddr,
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("preflight-method-psk"),
		CertPins:   pins,
		Transport:  transport.TransportAuto,
		Logger:     log.New(io.Discard, "", 0),
	})
	defer cl.Close()

	snap := cl.Snapshot()
	if snap.Insecure {
		t.Fatal("Snapshot().Insecure = true, want false")
	}
	if len(snap.CertPins) != 1 || snap.CertPins[0] != "sha256:"+pinHex {
		t.Fatalf("Snapshot().CertPins = %v, want [sha256:%s]", snap.CertPins, pinHex)
	}

	redacted := snap.Redacted(&obs.Redactor{}, true)
	if len(redacted.CertPins) != 1 || redacted.CertPins[0] != "sha256:<redacted>" {
		t.Fatalf("Redacted().CertPins = %v, want [sha256:<redacted>]", redacted.CertPins)
	}

	if err := cl.SetTransportMode(transport.TransportTCP); err != nil {
		t.Fatalf("SetTransportMode: %v", err)
	}
	report := cl.RunPreflight(context.Background(), PreflightOptions{Timeout: 500 * time.Millisecond})
	if report.Transport != "tcp" || report.ServerAddr != deadAddr {
		t.Fatalf("unexpected RunPreflight report header: %+v", report)
	}
	if report.Passed() || report.Stages[0].Status != PreflightFail {
		t.Fatalf("expected Stage 1 failure against dead address, got %+v", report.Stages)
	}
}

func TestClassifyHandshakeErrorTypedCategories(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want proto.ErrorCategory
	}{
		{name: "pin_mismatch", err: &proto.CertPinMismatchError{}, want: proto.ErrCatCertPin},
		{name: "decoy_rdp", err: proto.ErrDecoyProtocolRDP, want: proto.ErrCatX224},
		{name: "wrapped_x224", err: &proto.HandshakeError{Category: proto.ErrCatX224, Err: errors.New("bad cc")}, want: proto.ErrCatX224},
		{name: "wrapped_tls", err: &proto.HandshakeError{Category: proto.ErrCatTLS, Err: errors.New("eof")}, want: proto.ErrCatTLS},
		{name: "wrapped_grant", err: &proto.HandshakeError{Category: proto.ErrCatSessionGrant, Err: errors.New("eof")}, want: proto.ErrCatSessionGrant},
		{name: "generic", err: errors.New("unknown"), want: proto.ErrCatTransport},
	}
	for _, tc := range cases {
		if got := classifyHandshakeError(tc.err); got != tc.want {
			t.Errorf("%s: classifyHandshakeError = %q, want %q", tc.name, got, tc.want)
		}
	}
}
