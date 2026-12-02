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
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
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

	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("Stat(%s): %v", outPath, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %#o, want 0600", info.Mode().Perm())
	}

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
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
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
				sess, err := transport.OpenServerSession(tc, grant, log.New(io.Discard, "", 0))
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

	// Open a real SOCKS5 stream to a domain target and exchange bytes.
	sock := dialLocalSOCKS5Domain(t, cl.Addr().String(), "internal.corp.example", 443)
	payload := []byte("hello-stream-telemetry")
	if _, err := sock.Write(payload); err != nil {
		_ = sock.Close()
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(sock, reply); err != nil {
		_ = sock.Close()
		t.Fatal(err)
	}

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
	if len(activeStd.Snapshot.Streams) != 1 || activeStd.Snapshot.Streams[0].Target != "internal.corp.example:443" {
		_ = sock.Close()
		t.Fatalf("active std Streams = %+v", activeStd.Snapshot.Streams)
	}
	activePriv := cl.BuildDiagnosticBundle(DiagnosticBundleOptions{Privacy: true})
	if len(activePriv.Snapshot.Streams) != 1 || activePriv.Snapshot.Streams[0].Target != "<redacted-host>:443" {
		_ = sock.Close()
		t.Fatalf("active priv Streams = %+v", activePriv.Snapshot.Streams)
	}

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
		c := dialLocalSOCKS5Domain(t, cl.Addr().String(), "internal.corp.example", uint16(1000+i))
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
