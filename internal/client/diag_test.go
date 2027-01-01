package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func TestClientDiagnosticBundleDefaultPathAndPermissions(t *testing.T) {
	tmp := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	cl := New(Config{
		ServerAddr: "203.0.113.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
		PSK:        []byte("diag-default-path-psk"),
		Insecure:   true,
		Logger:     log.New(io.Discard, "", 0),
	})
	defer cl.Close()

	outPath, err := cl.ExportDiagnosticBundle("", DiagnosticBundleOptions{Version: "v5-test"})
	if err != nil {
		t.Fatalf("ExportDiagnosticBundle: %v", err)
	}
	base := filepath.Base(outPath)
	if !regexp.MustCompile(`^rdp-broker-diag-\d{8}T\d{6}Z\.json$`).MatchString(base) {
		t.Fatalf("default filename = %q, want rdp-broker-diag-<UTC>.json", base)
	}

	assertOwnerOnlyDiagFile(t, outPath)

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var bundle DiagnosticBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("Unmarshal bundle: %v", err)
	}
	if bundle.Build.Version != "v5-test" || bundle.Build.GoVersion == "" {
		t.Fatalf("unexpected build info: %+v", bundle.Build)
	}
	if bundle.Runtime.NumGoroutine <= 0 || bundle.Runtime.NumCPU <= 0 {
		t.Fatalf("unexpected runtime stats: %+v", bundle.Runtime)
	}
}

func TestClientDiagnosticBundleSchemaAndRedaction(t *testing.T) {
	t.Parallel()

	const pinHex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	pins, err := proto.ParseCertPins("sha256:" + pinHex)
	if err != nil {
		t.Fatal(err)
	}

	psk := []byte("top-secret-client-psk-1234")

	cl := New(Config{
		ServerAddr: "198.51.100.42:3389",
		SOCKSAddr:  "127.0.0.1:1080",
		PSK:        psk,
		SNI:        "gateway.corp.example",
		CertPins:   pins,
		LogLevel:   "debug",
		Logger:     log.New(io.Discard, "", 0),
	})
	defer cl.Close()

	cl.LogStore().Logger("client").Info("probe event",
		"server", "198.51.100.42:3389",
		"cert_pin", "sha256:"+pinHex,
		"target", "secret-dest.example.org:8443",
		"psk", string(psk),
	)
	cl.LogStore().Logger("client").Info("raw secret token " + string(psk))

	dir := t.TempDir()
	stdPath := filepath.Join(dir, "std.json")
	if _, err := cl.ExportDiagnosticBundle(stdPath, DiagnosticBundleOptions{Privacy: false}); err != nil {
		t.Fatalf("ExportDiagnosticBundle(std): %v", err)
	}
	stdRaw, err := os.ReadFile(stdPath)
	if err != nil {
		t.Fatal(err)
	}
	stdStr := string(stdRaw)

	// PSK must NEVER appear in any encoding.
	for _, secret := range []string{
		string(psk),
		hex.EncodeToString(psk),
		base64.StdEncoding.EncodeToString(psk),
	} {
		if strings.Contains(stdStr, secret) {
			t.Fatalf("non-privacy bundle leaked secret %q", secret)
		}
	}
	if !strings.Contains(stdStr, "198.51.100.42:3389") || !strings.Contains(stdStr, pinHex) {
		t.Fatalf("non-privacy bundle unexpectedly masked non-secret fields:\n%s", stdStr)
	}

	privPath := filepath.Join(dir, "priv.json")
	if _, err := cl.ExportDiagnosticBundle(privPath, DiagnosticBundleOptions{Privacy: true}); err != nil {
		t.Fatalf("ExportDiagnosticBundle(priv): %v", err)
	}
	privRaw, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	privStr := string(privRaw)
	for _, sensitive := range []string{
		string(psk),
		"198.51.100.42",
		"gateway.corp.example",
		pinHex,
		"secret-dest.example.org",
	} {
		if strings.Contains(privStr, sensitive) {
			t.Fatalf("privacy bundle leaked sensitive value %q:\n%s", sensitive, privStr)
		}
	}

	var privBundle DiagnosticBundle
	if err := json.Unmarshal(privRaw, &privBundle); err != nil {
		t.Fatalf("Unmarshal privacy bundle: %v", err)
	}
	if !privBundle.Config.PrivacyRedacted {
		t.Fatal("PrivacyRedacted = false, want true")
	}
	if len(privBundle.Config.CertPins) != 1 || privBundle.Config.CertPins[0] != "sha256:<redacted>" {
		t.Fatalf("redacted CertPins = %v", privBundle.Config.CertPins)
	}
}

func TestClientDiagnosticBundleReflectsLiveSetLogLevel(t *testing.T) {
	t.Parallel()

	cl := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("log-level-bundle-psk"),
		Insecure:   true,
		LogLevel:   "info",
		Logger:     log.New(io.Discard, "", 0),
	})
	defer cl.Close()

	if got := cl.BuildDiagnosticBundle(DiagnosticBundleOptions{}).Config.LogLevel; got != "info" {
		t.Fatalf("initial bundle Config.LogLevel = %q, want info", got)
	}

	if err := cl.SetLogLevel("debug"); err != nil {
		t.Fatalf("SetLogLevel(debug): %v", err)
	}
	outPath := filepath.Join(t.TempDir(), "diag-debug.json")
	if _, err := cl.ExportDiagnosticBundle(outPath, DiagnosticBundleOptions{}); err != nil {
		t.Fatalf("ExportDiagnosticBundle: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var bundle DiagnosticBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Config.LogLevel != "debug" {
		t.Fatalf("bundle Config.LogLevel after SetLogLevel(debug) = %q, want debug", bundle.Config.LogLevel)
	}

	if err := cl.SetLogLevel("info"); err != nil {
		t.Fatalf("SetLogLevel(info): %v", err)
	}
	if got := cl.BuildDiagnosticBundle(DiagnosticBundleOptions{}).Config.LogLevel; got != "info" {
		t.Fatalf("bundle Config.LogLevel after SetLogLevel(info) = %q, want info", got)
	}
}

func startInProcessEchoTunnelServer(t *testing.T, psk []byte) (addr string, pin proto.CertPin) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "diag-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pin = proto.CertPinFromDER(der)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				if _, err := proto.ReadTPKT(c); err != nil {
					return
				}
				if _, err := c.Write(proto.X224ConnConfirm); err != nil {
					return
				}
				helloRaw, helloBody, err := proto.ReadTLSClientHello(c)
				if err != nil {
					return
				}
				if _, res := proto.VerifyKnockDetailed(psk, helloBody, time.Now()); res != proto.KnockOK {
					return
				}
				tc := tls.Server(proto.NewPrefixConn(c, helloRaw), &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS12,
				})
				if err := tc.Handshake(); err != nil {
					return
				}
				defer tc.Close()
				grant := proto.SessionGrant{
					Version:   proto.GrantVersion,
					SessionID: 0x10203040,
				}
				sess, err := transport.OpenServerSession(tc, grant, slog.New(slog.DiscardHandler))
				if err != nil {
					return
				}
				defer sess.Close()
				sess.Serve(func(stream net.Conn, target string) {
					defer stream.Close()
					if !strings.HasPrefix(target, "internal.corp.example:") {
						_ = proto.WriteProxyDialStatus(stream, false)
						return
					}
					if err := proto.WriteProxyDialStatus(stream, true); err != nil {
						return
					}
					_, _ = io.Copy(stream, stream)
				})
			}(raw)
		}
	}()
	return ln.Addr().String(), pin
}

func dialLocalSOCKS5Domain(t *testing.T, socksAddr, host string, port uint16) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial SOCKS5 %s: %v", socksAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil || method != [2]byte{0x05, 0x00} {
		_ = conn.Close()
		t.Fatalf("SOCKS5 method = %x err=%v", method, err)
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		_ = conn.Close()
		t.Fatalf("SOCKS5 reply read: %v", err)
	}
	if rep[1] != 0x00 {
		_ = conn.Close()
		t.Fatalf("SOCKS5 reply code = %#x, want 0x00", rep[1])
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

func TestClientDiagnosticBundleRealSOCKS5StreamAndRecentStreams(t *testing.T) {
	t.Parallel()

	psk := []byte("diag-real-socks5-psk")
	srvAddr, pin := startInProcessEchoTunnelServer(t, psk)

	cl := New(Config{
		ServerAddr: srvAddr,
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        psk,
		CertPins:   []proto.CertPin{pin},
		Logger:     log.New(io.Discard, "", 0),
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer cl.Close()

	const payload = "hello-stream-telemetry"
	dialAndEcho := func(port uint16) net.Conn {
		t.Helper()
		c := dialLocalSOCKS5Domain(t, cl.Addr().String(), "internal.corp.example", port)
		if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, payload); err != nil {
			_ = c.Close()
			t.Fatalf("write to port %d: %v", port, err)
		}
		reply := make([]byte, len(payload))
		if _, err := io.ReadFull(c, reply); err != nil || string(reply) != payload {
			_ = c.Close()
			t.Fatalf("echo from port %d = %q, want %q, err=%v", port, reply, payload, err)
		}
		return c
	}

	sock := dialAndEcho(443)
	deadline := time.Now().Add(2 * time.Second)
	for {
		snap := cl.Snapshot()
		if snap.ActiveStreams == 1 && len(snap.Streams) == 1 &&
			snap.Streams[0].BytesTX >= uint64(len(payload)) && snap.Streams[0].BytesRX >= uint64(len(payload)) {
			break
		}
		if time.Now().After(deadline) {
			_ = sock.Close()
			t.Fatalf("active SOCKS5 stream not reflected in Snapshot: %+v", snap)
		}
		time.Sleep(15 * time.Millisecond)
	}

	activeStd := cl.BuildDiagnosticBundle(DiagnosticBundleOptions{Privacy: false})
	checkSetup := func(stream any) {
		t.Helper()
		data, err := json.Marshal(stream)
		if err != nil {
			t.Fatal(err)
		}
		var record struct {
			Setup struct {
				Session  uint32 `json:"session_id"`
				Stage    string `json:"stage"`
				Attempts int    `json:"attempts"`
			} `json:"setup"`
		}
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		if record.Setup.Session != 0x10203040 || record.Setup.Stage != "ready" || record.Setup.Attempts != 1 {
			t.Fatal("stream missing session, stage or attempt count")
		}
	}
	if len(activeStd.Snapshot.Streams) != 1 || activeStd.Snapshot.Streams[0].Target != "internal.corp.example:443" {
		_ = sock.Close()
		t.Fatalf("active std Streams = %+v", activeStd.Snapshot.Streams)
	}
	activePriv := cl.BuildDiagnosticBundle(DiagnosticBundleOptions{Privacy: true})
	checkSetup(activeStd.Snapshot.Streams[0])
	if len(activePriv.Snapshot.Streams) != 1 || activePriv.Snapshot.Streams[0].Target != "<redacted-host>:443" {
		_ = sock.Close()
		t.Fatalf("active priv Streams = %+v", activePriv.Snapshot.Streams)
	}
	checkSetup(activePriv.Snapshot.Streams[0])

	_ = sock.Close()
	deadline = time.Now().Add(2 * time.Second)
	for {
		snap := cl.Snapshot()
		if snap.ActiveStreams == 0 && len(snap.RecentStreams) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("completed stream not recorded in RecentStreams: %+v", snap)
		}
		time.Sleep(15 * time.Millisecond)
	}

	closedStd := cl.BuildDiagnosticBundle(DiagnosticBundleOptions{Privacy: false})
	rs := closedStd.Snapshot.RecentStreams[0]
	checkSetup(rs)
	if rs.Target != "internal.corp.example:443" || rs.Outcome != "closed" ||
		rs.BytesTX < uint64(len(payload)) || rs.BytesRX < uint64(len(payload)) || rs.ClosedAt.IsZero() {
		t.Fatalf("unexpected RecentStreams[0]: %+v", rs)
	}

	closedPriv := cl.BuildDiagnosticBundle(DiagnosticBundleOptions{Privacy: true})
	if closedPriv.Snapshot.RecentStreams[0].Target != "<redacted-host>:443" {
		t.Fatalf("redacted RecentStreams[0].Target = %q, want <redacted-host>:443", closedPriv.Snapshot.RecentStreams[0].Target)
	}

	// Open >16 streams to verify RecentStreams retention is bounded and newest-first.
	for i := 0; i < 18; i++ {
		if i == 17 {
			waitZeroDeadline := time.Now().Add(3 * time.Second)
			for {
				if snap := cl.Snapshot(); snap.ActiveStreams == 0 && len(snap.RecentStreams) >= 16 {
					break
				}
				if time.Now().After(waitZeroDeadline) {
					t.Fatalf("timed out waiting for earlier streams to settle before final stream: %+v", cl.Snapshot())
				}
				time.Sleep(15 * time.Millisecond)
			}
		}
		c := dialAndEcho(uint16(1000 + i))
		_ = c.Close()
	}
	deadline = time.Now().Add(3 * time.Second)
	for {
		snap := cl.Snapshot()
		if snap.ActiveStreams == 0 && len(snap.RecentStreams) == 16 && snap.RecentStreams[0].Target == "internal.corp.example:1017" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected bounded 16 RecentStreams newest-first (port 1017), got len=%d top=%+v", len(snap.RecentStreams), snap.RecentStreams)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestClientDiagnosticBundleUsesSharedVersion(t *testing.T) {
	cl := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("version-diag-psk"),
		Insecure:   true,
		Logger:     log.New(io.Discard, "", 0),
	})
	defer cl.Close()

	if got := cl.BuildDiagnosticBundle(DiagnosticBundleOptions{}).Build.Version; got != "dev" {
		t.Fatalf("default Build.Version = %q, want %q", got, "dev")
	}

	origVersion := version.Version
	t.Cleanup(func() { version.Version = origVersion })
	version.Version = "v2.4.0"

	if got := cl.BuildDiagnosticBundle(DiagnosticBundleOptions{}).Build.Version; got != "v2.4.0" {
		t.Fatalf("injected Build.Version = %q, want %q", got, "v2.4.0")
	}
}

func TestWriteDiagnosticBundleFilePersistenceAndSymlinkRejection(t *testing.T) {
	t.Parallel()

	psk := []byte("diag-atomic-replace-secret-psk")
	cl := New(Config{
		ServerAddr: "203.0.113.20:3389",
		SOCKSAddr:  "127.0.0.1:1080",
		PSK:        psk,
		Insecure:   true,
		Logger:     log.New(io.Discard, "", 0),
	})
	defer cl.Close()

	dir := t.TempDir()
	outPath := filepath.Join(dir, "bundle.json")

	// First export: redacts PSK and applies owner-only permissions.
	written, err := cl.ExportDiagnosticBundle(outPath, DiagnosticBundleOptions{Version: "v1.0.0"})
	if err != nil {
		t.Fatalf("ExportDiagnosticBundle(first): %v", err)
	}
	if written != outPath {
		t.Fatalf("written path = %q, want %q", written, outPath)
	}
	assertOwnerOnlyDiagFile(t, outPath)

	raw1, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		string(psk),
		hex.EncodeToString(psk),
		base64.StdEncoding.EncodeToString(psk),
	} {
		if strings.Contains(string(raw1), secret) {
			t.Fatalf("first bundle leaked secret %q", secret)
		}
	}
	var b1 DiagnosticBundle
	if err := json.Unmarshal(raw1, &b1); err != nil {
		t.Fatalf("Unmarshal first bundle: %v", err)
	}
	if b1.Build.Version != "v1.0.0" {
		t.Fatalf("first Build.Version = %q, want v1.0.0", b1.Build.Version)
	}

	// Second export to same path: atomically replaces existing file, preserves owner-only permissions, leaves no temp files.
	if _, err := cl.ExportDiagnosticBundle(outPath, DiagnosticBundleOptions{Version: "v2.0.0"}); err != nil {
		t.Fatalf("ExportDiagnosticBundle(second): %v", err)
	}
	assertOwnerOnlyDiagFile(t, outPath)

	raw2, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var b2 DiagnosticBundle
	if err := json.Unmarshal(raw2, &b2); err != nil {
		t.Fatalf("Unmarshal second bundle: %v", err)
	}
	if b2.Build.Version != "v2.0.0" {
		t.Fatalf("second Build.Version = %q, want v2.0.0", b2.Build.Version)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "bundle.json" {
		t.Fatalf("unexpected files left in dir after replacement: %v", entries)
	}

	// Symlink target rejection (live and dangling).
	victim := filepath.Join(dir, "victim.json")
	if err := os.WriteFile(victim, []byte("keep-victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	liveSym := filepath.Join(dir, "live-sym.json")
	if err := os.Symlink(victim, liveSym); err == nil {
		if _, err := cl.ExportDiagnosticBundle(liveSym, DiagnosticBundleOptions{Version: "v3.0.0"}); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("ExportDiagnosticBundle(live symlink) err = %v, want ErrSymlink", err)
		}
		gotVictim, err := os.ReadFile(victim)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotVictim) != "keep-victim" {
			t.Fatalf("victim modified through symlink: %q", gotVictim)
		}
	}
	danglingTarget := filepath.Join(dir, "dangling-target.json")
	danglingSym := filepath.Join(dir, "dangling-sym.json")
	if err := os.Symlink(danglingTarget, danglingSym); err == nil {
		if _, err := cl.ExportDiagnosticBundle(danglingSym, DiagnosticBundleOptions{Version: "v3.0.0"}); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("ExportDiagnosticBundle(dangling symlink) err = %v, want ErrSymlink", err)
		}
		if _, err := os.Lstat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dangling symlink target unexpectedly created: err=%v", err)
		}
	}
}

func TestDiagnosticBundleRedactsRemoteSnapshotEnumFields(t *testing.T) {
	t.Parallel()
	const secret = "registered-remote-secret"
	var red obs.Redactor
	red.RegisterSecretString(secret)
	bundle := DiagnosticBundle{Snapshot: ClientStatusSnapshot{
		State:             ConnectionState("state-" + secret),
		LastErrorCategory: proto.ErrorCategory("category-" + secret),
	}}
	for _, privacy := range []bool{false, true} {
		got := bundle.Redacted(&red, privacy).Snapshot
		if strings.Contains(string(got.State), secret) || strings.Contains(string(got.LastErrorCategory), secret) {
			t.Fatalf("privacy=%v: snapshot leaked a secret: %+v", privacy, got)
		}
	}
}

func TestDiagnosticBundleRedactedStripsAllBuildMetadataAndTargets(t *testing.T) {
	t.Parallel()

	const sec = "bundle-meta-secret-999"
	var r obs.Redactor
	r.RegisterSecretString(sec)

	bundle := DiagnosticBundle{
		Build: DiagnosticBuildInfo{
			Version:   "v1.0.0-" + sec,
			GoVersion: "go1.27-" + sec,
			GOOS:      "linux-" + sec,
			GOARCH:    "amd64-" + sec,
		},
		Snapshot: ClientStatusSnapshot{
			Streams: []StreamSnapshot{
				{ID: 1, Target: "internal.corp:" + sec},
			},
			RecentStreams: []RecentStreamSnapshot{
				{Target: "db.corp:" + sec, Outcome: "ok-" + sec, Error: sec},
			},
		},
	}

	out := bundle.Redacted(&r, true)
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), sec) {
		t.Fatalf("DiagnosticBundle.Redacted leaked registered secret in payload:\n%s", string(encoded))
	}
}
