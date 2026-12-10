package client

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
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
		Logger:     log.New(io.Discard, "", 0),
	})

	snap := cl.Snapshot()
	if snap.State != StateDisconnected {
		t.Fatalf("unstarted State = %q, want %q", snap.State, StateDisconnected)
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
		Logger:     log.New(io.Discard, "", 0),
	})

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

	report := cl.RunPreflight(context.Background(), PreflightOptions{Timeout: 500 * time.Millisecond})
	if report.ServerAddr != deadAddr {
		t.Fatalf("unexpected RunPreflight report header: %+v", report)
	}
	if report.Passed() || report.Stages[0].Status != PreflightFail {
		t.Fatalf("expected Stage 1 failure against dead address, got %+v", report.Stages)
	}
}

func TestClientCountersCacheLineSeparated(t *testing.T) {
	t.Parallel()

	var c Client
	cTX := unsafe.Offsetof(c.bytesTX)
	cRX := unsafe.Offsetof(c.bytesRX)
	var cDiff uintptr
	if cRX >= cTX {
		cDiff = cRX - cTX
	} else {
		cDiff = cTX - cRX
	}
	if cDiff < 64 {
		t.Fatalf("Client.bytesTX (%d) and Client.bytesRX (%d) separated by %d bytes, want >= 64", cTX, cRX, cDiff)
	}

	var st activeStream
	sTX := unsafe.Offsetof(st.bytesTX)
	sRX := unsafe.Offsetof(st.bytesRX)
	var sDiff uintptr
	if sRX >= sTX {
		sDiff = sRX - sTX
	} else {
		sDiff = sTX - sRX
	}
	if sDiff < 64 {
		t.Fatalf("activeStream.bytesTX (%d) and activeStream.bytesRX (%d) separated by %d bytes, want >= 64", sTX, sRX, sDiff)
	}
}

func TestClientSnapshotAllowNonLoopbackSOCKS(t *testing.T) {
	t.Parallel()

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	clLoopback := New(Config{
		ServerAddr: deadAddr,
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("snapshot-loopback-psk"),
		Insecure:   true,
		Logger:     log.New(io.Discard, "", 0),
	})
	defer clLoopback.Close()

	snapFalse := clLoopback.Snapshot()
	if snapFalse.AllowNonLoopbackSOCKS {
		t.Fatal("Snapshot().AllowNonLoopbackSOCKS = true, want false")
	}
	rawFalse, err := json.Marshal(snapFalse)
	if err != nil {
		t.Fatalf("json.Marshal(snapFalse): %v", err)
	}
	if strings.Contains(string(rawFalse), "allow_non_loopback_socks") {
		t.Fatalf("JSON unexpectedly included allow_non_loopback_socks when false: %s", rawFalse)
	}

	clOptIn := New(Config{
		ServerAddr:            deadAddr,
		SOCKSAddr:             "127.0.0.1:0",
		AllowNonLoopbackSOCKS: true,
		PSK:                   []byte("snapshot-optin-psk"),
		Insecure:              true,
		Logger:                log.New(io.Discard, "", 0),
	})
	defer clOptIn.Close()

	snapTrue := clOptIn.Snapshot()
	if !snapTrue.AllowNonLoopbackSOCKS {
		t.Fatal("Snapshot().AllowNonLoopbackSOCKS = false, want true")
	}
	if !snapTrue.Redacted(&obs.Redactor{}, true).AllowNonLoopbackSOCKS {
		t.Fatal("Redacted(..., true).AllowNonLoopbackSOCKS = false, want true")
	}
	rawTrue, err := json.Marshal(snapTrue)
	if err != nil {
		t.Fatalf("json.Marshal(snapTrue): %v", err)
	}
	if !strings.Contains(string(rawTrue), `"allow_non_loopback_socks":true`) {
		t.Fatalf("JSON missing allow_non_loopback_socks:true: %s", rawTrue)
	}
	var decoded ClientStatusSnapshot
	if err := json.Unmarshal(rawTrue, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(rawTrue): %v", err)
	}
	if !decoded.AllowNonLoopbackSOCKS {
		t.Fatal("decoded.AllowNonLoopbackSOCKS = false, want true")
	}
}

func TestClientSnapshotRedactedNormalizesUnknownEnums(t *testing.T) {
	t.Parallel()
	snap := ClientStatusSnapshot{
		State:             "connecting to internal.example:3389",
		LastErrorCategory: "dial failed at 192.0.2.15",
	}
	for _, privacy := range []bool{false, true} {
		got := snap.Redacted(nil, privacy)
		if got.State != "unknown" || got.LastErrorCategory != "unknown" {
			t.Fatalf("privacy=%t: state=%q category=%q, want unknown", privacy, got.State, got.LastErrorCategory)
		}
	}
}

func TestClientSnapshotRedactedUnconditionallyStripsSecrets(t *testing.T) {
	t.Parallel()

	const secret = "super-secret-telemetry-psk"
	r := &obs.Redactor{}
	r.RegisterSecretString(secret)

	snap := ClientStatusSnapshot{
		Version:      "v1.0.0+" + secret,
		LogLevel:     "debug-" + secret,
		SessionIDHex: "deadbeef-" + secret,
		Streams: []StreamSnapshot{
			{ID: 1, Target: "target-" + secret + ".example:443"},
		},
		RecentStreams: []RecentStreamSnapshot{
			{ID: 2, Target: "recent-" + secret + ".example:80", Outcome: "err=" + secret},
		},
	}

	got := snap.Redacted(r, false)
	for _, field := range []string{
		got.Version,
		got.LogLevel,
		got.SessionIDHex,
		got.Streams[0].Target,
		got.RecentStreams[0].Target,
		got.RecentStreams[0].Outcome,
	} {
		if strings.Contains(field, secret) {
			t.Fatalf("Redacted(r, false) leaked secret in %q", field)
		}
	}
}
