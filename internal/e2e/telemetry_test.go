package e2e

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

func waitClientState(t *testing.T, cl *client.Client, want client.ConnectionState, timeout time.Duration) client.ClientStatusSnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		snap := cl.Snapshot()
		if snap.State == want {
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for client state %q (last=%+v)", want, snap)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestE2EClientSnapshotActiveStreamAndTargetUnreachable(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)

	// Quiet echo server to hold an active SOCKS5 stream open while inspecting Snapshot().
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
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

	cl := client.New(client.Config{
		ServerAddr: srv.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		Insecure:   true,
		Logger:     logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	snap := waitClientState(t, cl, client.StateConnected, 5*time.Second)
	if snap.SessionID == 0 {
		t.Fatalf("unexpected TCP snapshot: %+v", snap)
	}

	// Open an active stream and inspect live stream telemetry.
	echoAddr := echoLn.Addr().String()
	sock := socksConnect(t, cl.Addr().String(), echoAddr)
	if _, err := sock.Write([]byte("hello-telemetry")); err != nil {
		_ = sock.Close()
		t.Fatal(err)
	}
	reply := make([]byte, len("hello-telemetry"))
	if _, err := io.ReadFull(sock, reply); err != nil {
		_ = sock.Close()
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		snap = cl.Snapshot()
		if snap.ActiveStreams == 1 && len(snap.Streams) == 1 &&
			snap.BytesTX >= uint64(len(reply)) && snap.BytesRX >= uint64(len(reply)) &&
			snap.Streams[0].BytesTX >= uint64(len(reply)) && snap.Streams[0].BytesRX >= uint64(len(reply)) {
			break
		}
		if time.Now().After(deadline) {
			_ = sock.Close()
			t.Fatalf("active stream snapshot did not reflect open stream: %+v", snap)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if snap.Streams[0].Target != echoAddr {
		_ = sock.Close()
		t.Fatalf("stream metadata = %+v, want target=%s", snap.Streams[0], echoAddr)
	}
	live := cl.BuildDiagnosticBundle(client.DiagnosticBundleOptions{Privacy: true}).Snapshot
	if len(live.Streams) != 1 || live.Streams[0].Setup.Stage != transport.SetupReady ||
		live.Streams[0].Setup.SessionID == 0 || live.Streams[0].Target == echoAddr {
		_ = sock.Close()
		t.Fatal("private live diagnostics must retain setup metadata and hide the target")
	}
	_ = sock.Close()

	waitForIdleStreams(t, cl)
	if cl.Snapshot().TotalStreams < 1 {
		t.Fatalf("TotalStreams = %d, want >= 1", cl.Snapshot().TotalStreams)
	}

	// Trigger ErrTargetUnreachable via closed loopback target and verify counter.
	badConn, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = badConn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = badConn.Write([]byte{0x05, 0x01, 0x00})
	var method [2]byte
	if _, err := io.ReadFull(badConn, method[:]); err != nil {
		_ = badConn.Close()
		t.Fatal(err)
	}
	rawTarget, err := proto.EncodeSOCKS5Addr(closedAddr)
	if err != nil {
		t.Fatal(err)
	}
	req := append([]byte{0x05, 0x01, 0x00}, rawTarget...)
	_, _ = badConn.Write(req)
	var rep [10]byte
	_, _ = io.ReadFull(badConn, rep[:])
	_ = badConn.Close()

	if got := cl.Snapshot().SOCKS5Errors.TargetUnreachable; got < 1 {
		t.Fatalf("SOCKS5Errors.TargetUnreachable = %d, want >= 1", got)
	}
}

func TestE2ELiveReconnect(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")

	cl := client.New(client.Config{
		ServerAddr: srv.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		Insecure:   true,
		Logger:     logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	initialSnap := waitClientState(t, cl, client.StateConnected, 5*time.Second)
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/before-reconnect"); got != "hello /before-reconnect" {
		t.Fatalf("GET before Reconnect = %q", got)
	}

	if err := cl.Reconnect(); err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	var reconSnap client.ClientStatusSnapshot
	for {
		reconSnap = cl.Snapshot()
		if reconSnap.State == client.StateConnected && reconSnap.SessionID != 0 && reconSnap.SessionID != initialSnap.SessionID && reconSnap.ReconnectCount >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Reconnect did not produce new TCP session: %+v", reconSnap)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/after-reconnect"); got != "hello /after-reconnect" {
		t.Fatalf("GET after Reconnect = %q", got)
	}
}

func TestE2EDiagnosticBundleWithLiveTrafficAndPrivacy(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")

	pins, err := proto.ParseCertPins(srv.CertPin())
	if err != nil {
		t.Fatalf("ParseCertPins: %v", err)
	}

	cl := client.New(client.Config{
		ServerAddr: srv.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		CertPins:   pins,
		LogLevel:   "debug",
		Logger:     logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	waitClientState(t, cl, client.StateConnected, 5*time.Second)
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/diag-bundle"); got != "hello /diag-bundle" {
		t.Fatalf("GET = %q", got)
	}

	// The HTTP response can reach us before the other relay goroutine
	// records its write. Stream completion joins both byte callbacks.
	waitForIdleStreams(t, cl)
	dir := t.TempDir()
	stdPath, err := cl.ExportDiagnosticBundle(filepath.Join(dir, "diag-std.json"), client.DiagnosticBundleOptions{Privacy: false})
	if err != nil {
		t.Fatalf("ExportDiagnosticBundle(std): %v", err)
	}
	privPath, err := cl.ExportDiagnosticBundle(filepath.Join(dir, "diag-priv.json"), client.DiagnosticBundleOptions{Privacy: true})
	if err != nil {
		t.Fatalf("ExportDiagnosticBundle(priv): %v", err)
	}

	stdBytes, err := os.ReadFile(stdPath)
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, raw := range [][]byte{stdBytes, privBytes} {
		s := string(raw)
		if strings.Contains(s, string(testPSK)) || strings.Contains(s, hex.EncodeToString(testPSK)) {
			t.Fatalf("diagnostic bundle leaked PSK:\n%s", s)
		}
	}

	var stdBundle, privBundle client.DiagnosticBundle
	if err := json.Unmarshal(stdBytes, &stdBundle); err != nil {
		t.Fatalf("Unmarshal std bundle: %v", err)
	}
	if err := json.Unmarshal(privBytes, &privBundle); err != nil {
		t.Fatalf("Unmarshal priv bundle: %v", err)
	}

	for _, snap := range []client.ClientStatusSnapshot{stdBundle.Snapshot, privBundle.Snapshot} {
		if snap.State != client.StateConnected || snap.TotalStreams != 1 || len(snap.RecentStreams) != 1 ||
			snap.BytesTX == 0 || snap.BytesRX == 0 {
			t.Fatalf("expected one completed transfer, got %d streams, tx=%d rx=%d", snap.TotalStreams, snap.BytesTX, snap.BytesRX)
		}
		recent := snap.RecentStreams[0]
		if recent.BytesTX != snap.BytesTX || recent.BytesRX != snap.BytesRX ||
			recent.Setup.Stage != transport.SetupReady || recent.Setup.SessionID == 0 {
			t.Fatal("diagnostics lost final byte counts or setup metadata")
		}
	}
	if privBundle.Snapshot.RecentStreams[0].Target == target.Listener.Addr().String() {
		t.Fatal("private diagnostics exposed the completed stream target")
	}
	if len(stdBundle.Logs) == 0 || stdBundle.Runtime.NumGoroutine <= 0 {
		t.Fatalf("missing logs/runtime in bundle: logs=%d goroutines=%d", len(stdBundle.Logs), stdBundle.Runtime.NumGoroutine)
	}

	privStr := string(privBytes)
	pinHex := strings.TrimPrefix(srv.CertPin(), "sha256:")
	if strings.Contains(privStr, pinHex) {
		t.Fatalf("privacy bundle leaked cert pin %s", pinHex)
	}
	if strings.Contains(privStr, srv.Addr().String()) {
		t.Fatalf("privacy bundle leaked server address %s", srv.Addr().String())
	}
	if len(privBundle.Config.CertPins) != 1 || privBundle.Config.CertPins[0] != "sha256:<redacted>" {
		t.Fatalf("privacy bundle CertPins = %v", privBundle.Config.CertPins)
	}
}
