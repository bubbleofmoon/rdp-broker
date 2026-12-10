package e2e

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/server"

	utls "github.com/refraction-networking/utls"
)

// TestDecoyProxiedX224SharedCertAndFailClosed verifies ADR-0004 end-to-end:
// - verbatim X.224 CC relay from decoy (including flags=0x01 and custom fields)
// - zero extra dial / X.224 RTT on probe fallback
// - identical leaf cert pin across authenticated tunnel and spliced decoy paths
// - fail-closed closure when -fallback is unreachable or fails X.224
// - local X.224 CC (flags=0x01, selectedProtocol=0x01) synthesis when FallbackAddr == ""
func TestDecoyProxiedX224SharedCertAndFailClosed(t *testing.T) {
	t.Parallel()

	t.Run("verbatim_x224_and_shared_cert_parity", func(t *testing.T) {
		t.Parallel()
		certPath, keyPath, sharedTLSCert := writeSharedRSACertPair(t)
		decoyCC := []byte{
			0x03, 0x00, 0x00, 0x13,
			0x0e, 0xd0, 0x00, 0x00, 0xab, 0xcd, 0x00, // distinct dst-ref 0xabcd
			0x02, 0x01, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, // RDP_NEG_RSP flags=0x01, PROTOCOL_HYBRID (0x02)
		}
		dec := startStrictXRDPDecoy(t, sharedTLSCert, decoyCC)

		logger, _ := newLogger(t)
		target := startTarget(t)
		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			FallbackAddr: dec.addr,
			PSK:          testPSK,
			CertFile:     certPath,
			KeyFile:      keyPath,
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

		// 1. Active probe with Cookie + RDP_CORRELATION_INFO receives the decoy's
		// exact X.224 CC and completes TLS against the decoy with identical cert pin.
		cr := buildX224CR("Cookie: mstshash=probe\r\n", true)
		probeConn, err := net.DialTimeout("tcp", srv.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("dial probe: %v", err)
		}
		defer probeConn.Close()
		_ = probeConn.SetDeadline(time.Now().Add(10 * time.Second))

		if _, err := probeConn.Write(cr); err != nil {
			t.Fatal(err)
		}
		gotCC := make([]byte, len(decoyCC))
		if _, err := io.ReadFull(probeConn, gotCC); err != nil {
			t.Fatalf("read probe X.224 CC: %v", err)
		}
		if !bytes.Equal(gotCC, decoyCC) {
			t.Fatalf("probe X.224 CC = %x, want verbatim decoy CC %x", gotCC, decoyCC)
		}

		probeTLS := tls.Client(probeConn, &tls.Config{InsecureSkipVerify: true})
		if err := probeTLS.Handshake(); err != nil {
			t.Fatalf("probe TLS handshake via spliced decoy failed: %v", err)
		}
		peers := probeTLS.ConnectionState().PeerCertificates
		if len(peers) == 0 {
			t.Fatal("probe TLS presented no certificates")
		}
		probePin := proto.CertPinFromDER(peers[0].Raw).String()
		if probePin != srv.CertPin() {
			t.Fatalf("cert pin split! probe=%s, server=%s", probePin, srv.CertPin())
		}
		marker := make([]byte, len("STRICT-XRDP-DECOY"))
		if _, err := io.ReadFull(probeTLS, marker); err != nil {
			t.Fatalf("read decoy TLS marker: %v", err)
		}
		if string(marker) != "STRICT-XRDP-DECOY" {
			t.Fatalf("decoy TLS marker = %q", marker)
		}

		if got := dec.tcpDials.Load(); got != 1 {
			t.Fatalf("decoy tcpDials after 1 probe = %d, want 1 (zero extra dial)", got)
		}
		if got := dec.x224Exchanges.Load(); got != 1 {
			t.Fatalf("decoy x224Exchanges after 1 probe = %d, want 1 (zero extra X.224 RTT)", got)
		}
		if got := dec.tlsHandshakes.Load(); got != 1 {
			t.Fatalf("decoy tlsHandshakes after 1 probe = %d, want 1", got)
		}

		// 2. Authenticated rdp-broker client using the shared cert pin accepts the
		// decoy's selectedProtocol=0x02 CC, completes TLS against rdp-broker-server,
		// and closes the idle pre-dialed decoy socket cleanly.
		pin, err := proto.ParseCertPin(srv.CertPin())
		if err != nil {
			t.Fatal(err)
		}
		cl := client.New(client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{pin},
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("client.Start: %v", err)
		}
		t.Cleanup(func() { _ = cl.Close() })

		if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/parity"); got != "hello /parity" {
			t.Fatalf("authenticated GET = %q, want %q", got, "hello /parity")
		}
		if got := dec.tcpDials.Load(); got != 2 {
			t.Fatalf("decoy tcpDials after auth client = %d, want 2", got)
		}
		if got := dec.x224Exchanges.Load(); got != 2 {
			t.Fatalf("decoy x224Exchanges after auth client = %d, want 2", got)
		}
		if got := dec.tlsHandshakes.Load(); got != 1 {
			t.Fatalf("decoy tlsHandshakes unexpectedly incremented to %d for authenticated client", got)
		}
	})

	t.Run("fail_closed_unreachable_fallback", func(t *testing.T) {
		t.Parallel()
		deadLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddr := deadLn.Addr().String()
		_ = deadLn.Close()

		logger, logBuf := newLogger(t)
		srv := startTestServer(t, logger, deadAddr)

		conn, err := net.DialTimeout("tcp", srv.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write(proto.X224ConnReq)

		var buf [64]byte
		n, rerr := conn.Read(buf[:])
		if n != 0 || rerr == nil {
			t.Fatalf("expected immediate fail-closed EOF/error with unreachable fallback, got n=%d bytes=%x err=%v", n, buf[:n], rerr)
		}
		if logBuf.String() == "" {
			t.Fatal("expected server to log fail-closed decoy dial error")
		}
	})

	t.Run("fail_closed_bad_x224_from_fallback", func(t *testing.T) {
		t.Parallel()
		badLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = badLn.Close() })
		go func() {
			for {
				c, err := badLn.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					_, _ = proto.ReadTPKT(c)
					_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				}(c)
			}
		}()

		logger, logBuf := newLogger(t)
		srv := startTestServer(t, logger, badLn.Addr().String())

		conn, err := net.DialTimeout("tcp", srv.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write(proto.X224ConnReq)

		var buf [64]byte
		n, rerr := conn.Read(buf[:])
		if n != 0 || rerr == nil {
			t.Fatalf("expected immediate fail-closed closure on invalid decoy X.224 CC, got n=%d bytes=%x err=%v", n, buf[:n], rerr)
		}
		if logBuf.String() == "" {
			t.Fatal("expected server to log fail-closed X.224 exchange error")
		}
	})

	t.Run("no_fallback_synthesizes_local_x224_cc", func(t *testing.T) {
		t.Parallel()
		logger, _ := newLogger(t)
		target := startTarget(t)
		srv := startTestServer(t, logger, "")

		conn, err := net.DialTimeout("tcp", srv.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		cr := buildX224CR("Cookie: mstshash=local\r\n", true)
		if _, err := conn.Write(cr); err != nil {
			t.Fatal(err)
		}
		cc := make([]byte, len(proto.X224ConnConfirm))
		if _, err := io.ReadFull(conn, cc); err != nil {
			t.Fatalf("read local X.224 CC: %v", err)
		}
		if !bytes.Equal(cc, proto.X224ConnConfirm) {
			t.Fatalf("local X.224 CC = %x, want %x", cc, proto.X224ConnConfirm)
		}
		if _, err := conn.Write(bogusClientHello()); err != nil {
			t.Fatal(err)
		}
		var one [1]byte
		if n, rerr := conn.Read(one[:]); n != 0 || rerr == nil {
			t.Fatalf("expected probe to close with FallbackAddr==\"\", got n=%d err=%v", n, rerr)
		}

		cl := startClient(t, logger, srv.Addr().String())
		if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/local-cc"); got != "hello /local-cc" {
			t.Fatalf("authenticated GET with FallbackAddr==\"\" = %q", got)
		}
	})
}

type strictXRDPDecoy struct {
	addr          string
	tcpDials      atomic.Int32
	x224Exchanges atomic.Int32
	tlsHandshakes atomic.Int32
}

func startStrictXRDPDecoy(t *testing.T, cert tls.Certificate, cc []byte) *strictXRDPDecoy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	d := &strictXRDPDecoy{addr: ln.Addr().String()}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.tcpDials.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))

				cr, err := proto.ReadTPKT(c)
				if err != nil {
					return
				}
				if _, err := proto.ParseX224ConnReq(cr); err != nil {
					return
				}
				if _, err := c.Write(cc); err != nil {
					return
				}
				d.x224Exchanges.Add(1)

				// Strict single-pass: the very next bytes must be TLS ClientHello
				// (not a second X.224 CR).
				tc := tls.Server(c, tlsCfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				d.tlsHandshakes.Add(1)
				_, _ = tc.Write([]byte("STRICT-XRDP-DECOY"))
				_, _ = io.Copy(io.Discard, tc)
			}(c)
		}
	}()
	return d
}

func writeSharedRSACertPair(t *testing.T) (string, string, tls.Certificate) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "xrdp-shared-parity"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "xrdp-cert.pem")
	keyPath := filepath.Join(dir, "xrdp-key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(keyPath, keyPEM); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func openPreAuthConn(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(proto.X224ConnReq); err != nil {
		_ = c.Close()
		t.Fatalf("write X.224 CR: %v", err)
	}
	cc := make([]byte, len(proto.X224ConnConfirm))
	if _, err := io.ReadFull(c, cc); err != nil {
		_ = c.Close()
		t.Fatalf("read X.224 CC: %v", err)
	}
	_ = c.SetDeadline(time.Time{})
	return c
}

func openSplicedProbe(t *testing.T, addr string) net.Conn {
	t.Helper()
	c := openPreAuthConn(t, addr)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(bogusClientHello()); err != nil {
		_ = c.Close()
		t.Fatalf("write bogus ClientHello: %v", err)
	}
	banner := make([]byte, len("DECOY-BANNER"))
	if _, err := io.ReadFull(c, banner); err != nil {
		_ = c.Close()
		t.Fatalf("read DECOY-BANNER: %v", err)
	}
	if string(banner) != "DECOY-BANNER" {
		_ = c.Close()
		t.Fatalf("banner = %q, want DECOY-BANNER", banner)
	}
	_ = c.SetDeadline(time.Time{})
	return c
}

func TestServerMaxPendingConnsCap(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	decoyAddr, _ := startDecoy(t)
	srv, err := server.New(server.Config{
		ListenAddr:       "127.0.0.1:0",
		FallbackAddr:     decoyAddr,
		PSK:              testPSK,
		MaxPendingConns:  2,
		MaxFallbackConns: 4,
		AllowPrivate:     true,
		Logger:           logger,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	p1 := openPreAuthConn(t, srv.Addr().String())
	defer p1.Close()
	p2 := openPreAuthConn(t, srv.Addr().String())
	defer p2.Close()

	// 3rd concurrent pre-auth connection must be rejected immediately.
	p3, err := net.DialTimeout("tcp", srv.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial p3: %v", err)
	}
	_ = p3.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = p3.Write(proto.X224ConnReq)
	var buf [32]byte
	n, rerr := p3.Read(buf[:])
	_ = p3.Close()
	if n != 0 || rerr == nil {
		t.Fatalf("excess pending connection was not rejected immediately: n=%d bytes=%x err=%v", n, buf[:n], rerr)
	}

	// Closing p1 frees 1 pending slot.
	_ = p1.Close()
	var p4 net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", srv.Addr().String(), time.Second)
		if derr == nil {
			_ = c.SetDeadline(time.Now().Add(time.Second))
			_, _ = c.Write(proto.X224ConnReq)
			cc := make([]byte, len(proto.X224ConnConfirm))
			if _, rerr := io.ReadFull(c, cc); rerr == nil {
				_ = c.SetDeadline(time.Time{})
				p4 = c
				break
			}
			_ = c.Close()
		}
		time.Sleep(20 * time.Millisecond)
	}
	if p4 == nil {
		t.Fatal("pending slot never freed after closing p1")
	}
	defer p4.Close()

	// Moving p2 into an active decoy splice must release its pending slot.
	_ = p2.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := p2.Write(bogusClientHello()); err != nil {
		t.Fatal(err)
	}
	banner := make([]byte, len("DECOY-BANNER"))
	if _, err := io.ReadFull(p2, banner); err != nil {
		t.Fatalf("p2 splice failed: %v", err)
	}
	_ = p2.SetDeadline(time.Time{})

	p5 := openPreAuthConn(t, srv.Addr().String())
	defer p5.Close()
}

func TestServerMaxFallbackConnsCap(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	decoyAddr, dec := startDecoy(t)
	target := startTarget(t)

	srv, err := server.New(server.Config{
		ListenAddr:       "127.0.0.1:0",
		FallbackAddr:     decoyAddr,
		PSK:              testPSK,
		MaxPendingConns:  8,
		MaxFallbackConns: 2,
		AllowPrivate:     true,
		Logger:           logger,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	f1 := openSplicedProbe(t, srv.Addr().String())
	defer f1.Close()
	f2 := openSplicedProbe(t, srv.Addr().String())
	defer f2.Close()

	// 3rd probe enters pre-auth, sends bogus ClientHello, and must be dropped
	// immediately at MaxFallbackConns without hitting decoy after-confirm.
	f3 := openPreAuthConn(t, srv.Addr().String())
	_ = f3.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = f3.Write(bogusClientHello())
	var buf [32]byte
	n, rerr := f3.Read(buf[:])
	_ = f3.Close()
	if n != 0 || rerr == nil {
		t.Fatalf("excess fallback connection was not rejected immediately: n=%d bytes=%x err=%v", n, buf[:n], rerr)
	}
	if dec.Hits() != 2 {
		t.Fatalf("decoy hits = %d, want 2 (excess fallback probe should not forward ClientHello)", dec.Hits())
	}

	// Authenticated clients do not use fallback slots and must still succeed.
	cl := startClient(t, logger, srv.Addr().String())
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/under-cap"); got != "hello /under-cap" {
		t.Fatalf("authenticated GET while fallback full = %q", got)
	}

	// Closing f1 frees a fallback slot.
	_ = f1.Close()
	var f4 net.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c := openPreAuthConn(t, srv.Addr().String())
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write(bogusClientHello())
		banner := make([]byte, len("DECOY-BANNER"))
		if _, rerr := io.ReadFull(c, banner); rerr == nil && string(banner) == "DECOY-BANNER" {
			_ = c.SetDeadline(time.Time{})
			f4 = c
			break
		}
		_ = c.Close()
		time.Sleep(20 * time.Millisecond)
	}
	if f4 == nil {
		t.Fatal("fallback slot never freed after closing f1")
	}
	_ = f4.Close()
}

func TestServerFallbackIdleTimeout(t *testing.T) {
	t.Parallel()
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
				cr, err := proto.ReadTPKT(c)
				if err != nil || len(cr) < 6 || cr[5] != 0xe0 {
					return
				}
				if _, err := c.Write(proto.X224ConnConfirm); err != nil {
					return
				}
				if _, err := readDecoyFollowUp(c); err != nil {
					return
				}
				if _, err := c.Write([]byte("ECHO-READY")); err != nil {
					return
				}
				buf := make([]byte, 64)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						cmd := string(buf[:n])
						if cmd == "PUSH" {
							for i := 0; i < 6; i++ {
								time.Sleep(50 * time.Millisecond)
								if _, werr := c.Write([]byte("TICK")); werr != nil {
									return
								}
							}
						} else {
							if _, werr := c.Write(buf[:n]); werr != nil {
								return
							}
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	const idleTimeout = 300 * time.Millisecond
	logger, _ := newLogger(t)
	srv, err := server.New(server.Config{
		ListenAddr:          "127.0.0.1:0",
		FallbackAddr:        ln.Addr().String(),
		PSK:                 testPSK,
		FallbackIdleTimeout: idleTimeout,
		AllowPrivate:        true,
		Logger:              logger,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	conn := openPreAuthConn(t, srv.Addr().String())
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(bogusClientHello()); err != nil {
		t.Fatal(err)
	}
	ready := make([]byte, len("ECHO-READY"))
	if _, err := io.ReadFull(conn, ready); err != nil || string(ready) != "ECHO-READY" {
		t.Fatalf("read ECHO-READY: err=%v got=%q", err, ready)
	}

	// 1. Client->decoy->client pings every 50ms keep the splice alive past 300ms (6x headroom).
	for i := 0; i < 6; i++ {
		time.Sleep(50 * time.Millisecond)
		if _, err := conn.Write([]byte("PING")); err != nil {
			t.Fatalf("PING %d write failed prematurely: %v", i, err)
		}
		pong := make([]byte, 4)
		if _, err := io.ReadFull(conn, pong); err != nil || string(pong) != "PING" {
			t.Fatalf("PING %d echo failed: err=%v got=%q", i, err, pong)
		}
	}

	// 2. Decoy->client ticks while client is silent also reset the deadline past idleTimeout.
	if _, err := conn.Write([]byte("PUSH")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		tick := make([]byte, 4)
		if _, err := io.ReadFull(conn, tick); err != nil || string(tick) != "TICK" {
			t.Fatalf("TICK %d read failed prematurely: %v", i, err)
		}
	}

	// 3. Complete silence in both directions must close the splice at ~idleTimeout.
	startSilent := time.Now()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var one [1]byte
	if n, rerr := conn.Read(one[:]); n != 0 || rerr == nil {
		t.Fatalf("silent splice did not close: n=%d err=%v", n, rerr)
	}
	if elapsed := time.Since(startSilent); elapsed > 1800*time.Millisecond {
		t.Fatalf("silent splice closed too late (%v > 1.8s for %v timeout)", elapsed, idleTimeout)
	}
}

type recordingSessionCache struct {
	inner utls.ClientSessionCache
	puts  atomic.Int32
}

func (c *recordingSessionCache) Get(sessionKey string) (*utls.ClientSessionState, bool) {
	return c.inner.Get(sessionKey)
}

func (c *recordingSessionCache) Put(sessionKey string, cs *utls.ClientSessionState) {
	c.puts.Add(1)
	c.inner.Put(sessionKey, cs)
}

func startServerToClientTap(t *testing.T, targetAddr string) (string, func() []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var s2c bytes.Buffer
	var first atomic.Bool

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			record := !first.Swap(true)
			go func(c net.Conn, record bool) {
				defer c.Close()
				b, err := net.Dial("tcp", targetAddr)
				if err != nil {
					return
				}
				defer b.Close()

				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(b, c)
					if tc, ok := b.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					buf := make([]byte, 4096)
					for {
						n, rerr := b.Read(buf)
						if n > 0 {
							if record {
								mu.Lock()
								if s2c.Len() < 32768 {
									s2c.Write(buf[:n])
								}
								mu.Unlock()
							}
							if _, werr := c.Write(buf[:n]); werr != nil {
								return
							}
						}
						if rerr != nil {
							if tc, ok := c.(*net.TCPConn); ok {
								_ = tc.CloseWrite()
							}
							return
						}
					}
				}()
				wg.Wait()
			}(c, record)
		}
	}()

	return ln.Addr().String(), func() []byte {
		mu.Lock()
		defer mu.Unlock()
		return append([]byte(nil), s2c.Bytes()...)
	}
}

func TestServerTLS13NoNewSessionTicket(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	srv := startTestServer(t, logger, "")
	tapAddr, getS2C := startServerToClientTap(t, srv.Addr().String())

	conn, err := net.DialTimeout("tcp", tapAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial tap: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := conn.Write(proto.X224ConnReq); err != nil {
		t.Fatal(err)
	}
	cc, err := proto.ReadTPKT(conn)
	if err != nil {
		t.Fatalf("ReadTPKT CC: %v", err)
	}
	if _, err := proto.ParseX224ConnConfirm(cc); err != nil {
		t.Fatalf("ParseX224ConnConfirm: %v", err)
	}

	cache := &recordingSessionCache{inner: utls.NewLRUClientSessionCache(8)}
	uConn := utls.UClient(conn, &utls.Config{
		InsecureSkipVerify: true,
		ClientSessionCache: cache,
	}, utls.HelloCustom)
	spec := proto.Win11SChannelSpec("")
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if err := proto.ApplyUTLSKnock(uConn, testPSK); err != nil {
		t.Fatal(err)
	}
	if err := uConn.Handshake(); err != nil {
		t.Fatalf("uTLS Handshake: %v", err)
	}
	if ver := uConn.ConnectionState().Version; ver != tls.VersionTLS13 {
		t.Fatalf("TLS version = %#x, want TLS 1.3 (%#x)", ver, tls.VersionTLS13)
	}
	grant, err := proto.ReadSessionGrant(uConn)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	if grant.Version != proto.GrantVersion {
		t.Fatalf("grant.Version = %d, want %d", grant.Version, proto.GrantVersion)
	}
	rawS2C := getS2C()
	_ = uConn.Close()

	if puts := cache.puts.Load(); puts != 0 {
		t.Fatalf("ClientSessionCache.Put called %d times, want 0 (zero NewSessionTicket records)", puts)
	}

	if len(rawS2C) <= len(cc) {
		t.Fatalf("captured server->client bytes too short: %d", len(rawS2C))
	}
	records := rawS2C[len(cc):]
	var appDataLens []int
	for pos := 0; pos+5 <= len(records); {
		recType := records[pos]
		recLen := int(binary.BigEndian.Uint16(records[pos+3 : pos+5]))
		if pos+5+recLen > len(records) {
			t.Fatalf("truncated TLS record at offset %d (need %d, have %d)", pos, 5+recLen, len(records)-pos)
		}
		if recType == 0x17 {
			appDataLens = append(appDataLens, recLen)
		}
		pos += 5 + recLen
	}

	// TLS 1.3 handshake flight emits 4 0x17 records (EncryptedExtensions,
	// Certificate, CertificateVerify, Finished [53B for SHA-256 or 69B for
	// SHA-384]) followed directly by the 8-byte SessionGrant (8 + 1 inner
	// content type + 16 AEAD tag = 25 bytes), with zero NewSessionTicket
	// records in between.
	const wantGrantRecordLen = proto.GrantLen + 1 + 16
	if len(appDataLens) != 5 ||
		(appDataLens[3] != 53 && appDataLens[3] != 69) ||
		appDataLens[4] != wantGrantRecordLen {
		t.Fatalf("server->client 0x17 record payload lengths = %v, want [EE, Cert, CV, Finished(53|69), Grant(%d)] (no NewSessionTicket)", appDataLens, wantGrantRecordLen)
	}
}

func TestDecoyNonTLSSelectedProtocolZeroWarning(t *testing.T) {
	t.Parallel()
	protocolRDPCC := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		0x02, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, // RDP_NEG_RSP selectedProtocol=0x0 (PROTOCOL_RDP)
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
				if _, err := c.Write(protocolRDPCC); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()

	srvLogger, srvLogBuf := newLogger(t)
	srv := startTestServer(t, srvLogger, ln.Addr().String())

	cliLogger, cliLogBuf := newLogger(t)
	cl := client.New(client.Config{
		ServerAddr: srv.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		Insecure:   true,
		Logger:     cliLogger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	waitLogContains(t, srvLogBuf, "selectedProtocol=0x0", 5*time.Second)
	waitLogContains(t, srvLogBuf, "PROTOCOL_RDP", 5*time.Second)
	waitLogContains(t, srvLogBuf, "ssl-cert", 5*time.Second)
	waitLogContains(t, cliLogBuf, "invalid RDP X.224 confirm", 5*time.Second)
}

func TestDecoyPostConfirmStandardRDPExchange(t *testing.T) {
	t.Parallel()
	protocolRDPCC := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		0x02, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, // RDP_NEG_RSP selectedProtocol=0x0 (PROTOCOL_RDP)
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
				if _, err := c.Write(protocolRDPCC); err != nil {
					return
				}
				// Wait for non-TLS Standard RDP payload (not a TLS ClientHello) and echo a reply.
				var buf [4]byte
				if _, err := io.ReadFull(c, buf[:]); err != nil {
					return
				}
				if string(buf[:]) == "MCS1" {
					_, _ = c.Write([]byte("MCS2"))
				}
			}(c)
		}
	}()

	srvLogger, _ := newLogger(t)
	srv := startTestServer(t, srvLogger, ln.Addr().String())

	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write(proto.X224ConnReq); err != nil {
		t.Fatalf("write CR: %v", err)
	}
	cc, err := proto.ReadTPKT(conn)
	if err != nil || !bytes.Equal(cc, protocolRDPCC) {
		t.Fatalf("CC = %x err=%v, want %x", cc, err, protocolRDPCC)
	}

	// Send a 4-byte Standard RDP follow-up (<5 bytes, so ReadTLSClientHello would block if not spliced immediately).
	if _, err := conn.Write([]byte("MCS1")); err != nil {
		t.Fatalf("write Standard RDP follow-up: %v", err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "MCS2" {
		t.Fatalf("Standard RDP reply = %q err=%v, want MCS2", reply[:], err)
	}
	_ = conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for {
		st := srv.Status()
		if st.DecoySplices.NonTLSX224 == 1 && st.DecoySplices.MalformedHello == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected decoy splice stats: %+v", st.DecoySplices)
		}
		time.Sleep(15 * time.Millisecond)
	}
}
