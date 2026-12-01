package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func TestServerEphemeralCertExposesAndLogsPin(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	logger, logBuf := newLogger(t)
	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        testPSK,
		Logger:     logger,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	pinStr := srv.CertPin()
	if !strings.HasPrefix(pinStr, "sha256:") || len(pinStr) != 7+64 || pinStr != strings.ToLower(pinStr) {
		t.Fatalf("CertPin() = %q, want canonical sha256:<64-lowercase-hex>", pinStr)
	}
	if _, err := proto.ParseCertPin(pinStr); err != nil {
		t.Fatalf("ParseCertPin(srv.CertPin()) error: %v", err)
	}
	if !strings.Contains(logBuf.String(), "cert_pin="+pinStr) {
		t.Fatalf("startup log %q missing cert_pin=%s", logBuf.String(), pinStr)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("ephemeral server config wrote files to disk: %v", entries)
	}
}

func TestServerAutoCertPersistenceAndReuse(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "rdp-broker-cert.pem")
	keyPath := filepath.Join(dir, "rdp-broker-key.pem")

	logger, _ := newLogger(t)
	srv1, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		AutoCertFile: certPath,
		AutoKeyFile:  keyPath,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("first server.New: %v", err)
	}
	pin1 := srv1.CertPin()

	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read persisted cert: %v", err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat persisted key: %v", err)
	}
	if runtime.GOOS != "windows" && keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key perm = %#o, want 0600", keyInfo.Mode().Perm())
	}

	// Verify generated cert is ECDSA P-256 and matches CertPin().
	block, _ := pem.Decode(certBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("persisted cert is not a CERTIFICATE PEM")
	}
	x509Cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pub, ok := x509Cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("public key = %T (curve=%v), want ECDSA P-256", x509Cert.PublicKey, pub)
	}
	if got := proto.CertPinFromDER(block.Bytes).String(); got != pin1 {
		t.Fatalf("persisted cert pin = %s, want %s", got, pin1)
	}

	// Second start reuses persisted cert and yields identical pin.
	srv2, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		AutoCertFile: certPath,
		AutoKeyFile:  keyPath,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("second server.New: %v", err)
	}
	if srv2.CertPin() != pin1 {
		t.Fatalf("restarted pin = %s, want %s", srv2.CertPin(), pin1)
	}

	// Half-configured auto paths must fail.
	if _, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		AutoCertFile: certPath,
		Logger:       logger,
	}); err == nil {
		t.Fatal("expected error when only AutoCertFile is set")
	}
	if _, err := server.New(server.Config{
		ListenAddr:  "127.0.0.1:0",
		PSK:         testPSK,
		AutoKeyFile: keyPath,
		Logger:      logger,
	}); err == nil {
		t.Fatal("expected error when only AutoKeyFile is set")
	}

	// Half-existing auto pair on disk must fail rather than regenerating.
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		AutoCertFile: certPath,
		AutoKeyFile:  keyPath,
		Logger:       logger,
	}); err == nil {
		t.Fatal("expected error when auto cert exists without auto key")
	}
}

func TestServerExplicitCertValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	validCert := filepath.Join(dir, "valid-cert.pem")
	validKey := filepath.Join(dir, "valid-key.pem")
	logger, _ := newLogger(t)

	// Generate a valid PEM pair via auto-persist in a separate path first.
	seedSrv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		AutoCertFile: validCert,
		AutoKeyFile:  validKey,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("seed server.New: %v", err)
	}

	autoFallbackCert := filepath.Join(dir, "auto-cert.pem")
	autoFallbackKey := filepath.Join(dir, "auto-key.pem")

	// Half-pair explicit paths must fail loudly without generating anything.
	if _, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		CertFile:     validCert,
		AutoCertFile: autoFallbackCert,
		AutoKeyFile:  autoFallbackKey,
		Logger:       logger,
	}); err == nil {
		t.Fatal("expected error when CertFile set without KeyFile")
	}
	if _, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		KeyFile:      validKey,
		AutoCertFile: autoFallbackCert,
		AutoKeyFile:  autoFallbackKey,
		Logger:       logger,
	}); err == nil {
		t.Fatal("expected error when KeyFile set without CertFile")
	}

	// Missing explicit file must fail loudly without generating anything.
	missingCert := filepath.Join(dir, "missing-cert.pem")
	if _, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		CertFile:     missingCert,
		KeyFile:      validKey,
		AutoCertFile: autoFallbackCert,
		AutoKeyFile:  autoFallbackKey,
		Logger:       logger,
	}); err == nil {
		t.Fatal("expected error when explicit CertFile is missing")
	}
	if _, err := os.Stat(missingCert); !os.IsNotExist(err) {
		t.Fatalf("missing explicit cert was silently generated: %v", err)
	}
	if _, err := os.Stat(autoFallbackCert); !os.IsNotExist(err) {
		t.Fatalf("auto fallback cert was generated when explicit CertFile failed: %v", err)
	}

	// Valid explicit pair succeeds with matching pin.
	srv, err := server.New(server.Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        testPSK,
		CertFile:   validCert,
		KeyFile:    validKey,
		Logger:     logger,
	})
	if err != nil {
		t.Fatalf("explicit server.New: %v", err)
	}
	if srv.CertPin() != seedSrv.CertPin() {
		t.Fatalf("explicit CertPin = %s, want %s", srv.CertPin(), seedSrv.CertPin())
	}
}

func TestClientFailClosedWithoutPinOrInsecure(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var dialed atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			_ = c.Close()
		}
	}()

	logger, _ := newLogger(t)
	cl := client.New(client.Config{
		ServerAddr: ln.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		Logger:     logger,
	})
	defer cl.Close()

	if err := cl.Start(); err == nil {
		t.Fatal("client.Start() succeeded with neither CertPins nor Insecure")
	}
	if cl.Addr() != nil {
		t.Fatal("client bound SOCKS5 listener despite missing pin/insecure")
	}
	time.Sleep(50 * time.Millisecond)
	if dialed.Load() != 0 {
		t.Fatalf("client dialed server (%d times) despite missing pin/insecure config", dialed.Load())
	}
}

func TestClientWrongPinAbortsHandshakeBeforeGrant(t *testing.T) {
	t.Parallel()
	wrongPin, err := proto.ParseCertPin("sha256:0000000000000000000000000000000000000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Against a real rdp-broker server, wrong pin rejects connection and never authenticates a grant.
	srvLogger, srvLog := newLogger(t)
	srv := startServer(t, srvLogger, "")
	cliLogger, cliLog := newLogger(t)
	cl := client.New(client.Config{
		ServerAddr: srv.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		SNI:        "WIN-DESKTOP-RDP",
		CertPins:   []proto.CertPin{wrongPin},
		Logger:     cliLogger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("cl.Start: %v", err)
	}
	defer cl.Close()

	waitLogContains(t, cliLog, "pin mismatch", 5*time.Second)
	if rep := socksConnectExpectReply(t, cl.Addr().String(), 0x01, net.IPv4(127, 0, 0, 1).To4(), 80); rep == 0x00 {
		t.Fatal("SOCKS5 connect succeeded despite wrong cert pin")
	}
	if strings.Contains(srvLog.String(), "authenticated") {
		t.Fatalf("server authenticated session despite wrong pin; logs:\n%s", srvLog.String())
	}

	// 2. Against a custom TLS listener simulating an active MITM, verify the TLS
	// handshake aborts before completion and no session grant is ever written/read.
	mitmCert := mustSelfSignedTLSCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var serverHandshakeOK atomic.Bool
	var grantAttempted atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))

		cr := make([]byte, len(proto.X224ConnReq))
		if _, err := io.ReadFull(c, cr); err != nil {
			return
		}
		if _, err := c.Write(proto.X224ConnConfirm); err != nil {
			return
		}
		tc := tls.Server(c, &tls.Config{
			Certificates: []tls.Certificate{mitmCert},
			MinVersion:   tls.VersionTLS12,
		})
		if err := tc.Handshake(); err != nil {
			return
		}
		serverHandshakeOK.Store(true)
		grantAttempted.Store(true)
		_ = proto.WriteSessionGrant(tc, proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0x11223344, Flags: 1})
	}()

	mitmLogger, mitmLog := newLogger(t)
	mitmClient := client.New(client.Config{
		ServerAddr: ln.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		SNI:        "WIN-DESKTOP-RDP",
		CertPins:   []proto.CertPin{wrongPin},
		Logger:     mitmLogger,
	})
	if err := mitmClient.Start(); err != nil {
		t.Fatalf("mitmClient.Start: %v", err)
	}
	defer mitmClient.Close()

	waitLogContains(t, mitmLog, "pin mismatch", 5*time.Second)
	<-done
	if serverHandshakeOK.Load() {
		t.Fatal("MITM server TLS handshake unexpectedly completed")
	}
	if grantAttempted.Load() {
		t.Fatal("MITM server reached session grant write despite rejected pin")
	}
}

func mustSelfSignedTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "MITM-TEST"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestClientPinnedE2EAndMultiPinRotation(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	target := startTarget(t)
	srv1 := startServer(t, logger, "")
	srv2 := startServer(t, logger, "")

	// Single pin parsed from server's canonical CertPin().
	singlePin, err := proto.ParseCertPin(srv1.CertPin())
	if err != nil {
		t.Fatal(err)
	}
	cl1 := client.New(client.Config{
		ServerAddr: srv1.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		SNI:        "WIN-DESKTOP-RDP",
		CertPins:   []proto.CertPin{singlePin},
		Logger:     logger,
	})
	if err := cl1.Start(); err != nil {
		t.Fatalf("cl1.Start: %v", err)
	}
	defer cl1.Close()

	if got := socksHTTPGet(t, cl1.Addr().String(), target.Listener.Addr().String(), "/single-pin"); got != "hello /single-pin" {
		t.Fatalf("single pin GET = %q", got)
	}

	// Comma-separated multi-pin list (supports bare uppercase hex + sha256: prefix).
	bareUpperPin1 := strings.ToUpper(strings.TrimPrefix(srv1.CertPin(), "sha256:"))
	multiPins, err := proto.ParseCertPins(bareUpperPin1 + ", " + srv2.CertPin())
	if err != nil {
		t.Fatal(err)
	}

	clRotOld := client.New(client.Config{
		ServerAddr: srv1.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		SNI:        "WIN-DESKTOP-RDP",
		CertPins:   multiPins,
		Logger:     logger,
	})
	if err := clRotOld.Start(); err != nil {
		t.Fatalf("clRotOld.Start: %v", err)
	}
	defer clRotOld.Close()

	if got := socksHTTPGet(t, clRotOld.Addr().String(), target.Listener.Addr().String(), "/rot-old"); got != "hello /rot-old" {
		t.Fatalf("rotation old GET = %q", got)
	}

	clRotNew := client.New(client.Config{
		ServerAddr: srv2.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		SNI:        "WIN-DESKTOP-RDP",
		CertPins:   multiPins,
		Logger:     logger,
	})
	if err := clRotNew.Start(); err != nil {
		t.Fatalf("clRotNew.Start: %v", err)
	}
	defer clRotNew.Close()

	if got := socksHTTPGet(t, clRotNew.Addr().String(), target.Listener.Addr().String(), "/rot-new"); got != "hello /rot-new" {
		t.Fatalf("rotation new GET = %q", got)
	}
}

func TestClientInsecureOverride(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")

	wrongPin, err := proto.ParseCertPin("sha256:0000000000000000000000000000000000000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		pins []proto.CertPin
	}{
		{name: "no_pins", pins: nil},
		{name: "bypass_wrong_pin", pins: []proto.CertPin{wrongPin}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := client.New(client.Config{
				ServerAddr: srv.Addr().String(),
				SOCKSAddr:  "127.0.0.1:0",
				PSK:        testPSK,
				SNI:        "WIN-DESKTOP-RDP",
				CertPins:   tc.pins,
				Insecure:   true,
				Logger:     logger,
			})
			if err := cl.Start(); err != nil {
				t.Fatalf("cl.Start: %v", err)
			}
			defer cl.Close()

			if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/insecure"); got != "hello /insecure" {
				t.Fatalf("insecure GET = %q", got)
			}
		})
	}
}
