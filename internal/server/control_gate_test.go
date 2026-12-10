package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func newTestControlGate(t *testing.T, psk []byte, dialDecoy func(context.Context) (net.Conn, error)) (*controlGate, proto.CertPin, *replayGuard) {
	return newTestControlGateWithLogger(t, psk, dialDecoy, log.New(io.Discard, "", 0))
}

func newTestControlGateWithLogger(t *testing.T, psk []byte, dialDecoy func(context.Context) (net.Conn, error), logger *log.Logger) (*controlGate, proto.CertPin, *replayGuard) {
	t.Helper()
	cert, pin, err := resolveServerCert(Config{PSK: psk})
	if err != nil {
		t.Fatal(err)
	}
	rg, err := newReplayGuard(psk, replayGuardOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rg.Close)
	gate := newControlGate(controlGateOptions{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
		Replay:    rg,
		DialDecoy: dialDecoy,
		Logger:    logger,
	})
	return gate, pin, rg
}

func TestControlGateDialDecoyRespectsDeadline(t *testing.T) {
	psk := []byte("gate-psk")
	var gotErr error
	gate, _, _ := newTestControlGate(t, psk, func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()
		gotErr = ctx.Err()
		return nil, gotErr
	})

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if _, err := gate.dialDecoyWithDeadline(time.Now().Add(-time.Millisecond)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dialDecoyWithDeadline = %v, want context.DeadlineExceeded", err)
	}
	if !errors.Is(gotErr, context.DeadlineExceeded) {
		t.Fatalf("dialer ctx.Err() = %v, want context.DeadlineExceeded", gotErr)
	}
}

func TestControlGateAuthenticatesValidKnockAndClosesDecoy(t *testing.T) {
	psk := []byte("gate-psk")
	decoyCC := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0xab, 0xcd, 0x00,
		0x02, 0x01, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
	}

	var decoyClosed atomic.Bool
	var decoyTLSStarted atomic.Bool
	gate, pin, _ := newTestControlGate(t, psk, func(context.Context) (net.Conn, error) {
		gSide, dSide := net.Pipe()
		go func() {
			defer dSide.Close()
			defer decoyClosed.Store(true)
			cr, err := proto.ReadTPKT(dSide)
			if err != nil {
				return
			}
			if _, err := proto.ParseX224ConnReq(cr); err != nil {
				return
			}
			_, _ = dSide.Write(decoyCC)
			var one [1]byte
			if _, err := dSide.Read(one[:]); err == nil {
				decoyTLSStarted.Store(true)
			}
		}()
		return gSide, nil
	})

	cliRaw, srvRaw := net.Pipe()
	defer cliRaw.Close()

	srvResult := make(chan bool, 1)
	go func() {
		defer srvRaw.Close()
		if !gate.tryAcquirePending() {
			srvResult <- false
			return
		}
		tc, ok := gate.accept(srvRaw)
		if ok {
			_ = proto.WriteSessionGrant(tc, proto.SessionGrant{
				Version:   proto.GrantVersion,
				SessionID: 0x01020304,
			})
			_ = tc.Close()
		}
		srvResult <- ok
	}()

	conn, grant, err := proto.ClientControlHandshake(context.Background(), cliRaw, proto.ControlClientOptions{
		PSK:      psk,
		CertPins: []proto.CertPin{pin},
	})
	if err != nil {
		t.Fatalf("ClientControlHandshake: %v", err)
	}
	_ = conn.Close()
	if grant.SessionID != 0x01020304 {
		t.Fatalf("SessionID = %#x", grant.SessionID)
	}
	if !<-srvResult {
		t.Fatal("gate.accept returned false for valid knock")
	}
	time.Sleep(20 * time.Millisecond)
	if !decoyClosed.Load() {
		t.Fatal("pre-dialed decoy socket was not closed")
	}
	if decoyTLSStarted.Load() {
		t.Fatal("decoy unexpectedly received post-X.224 bytes for authenticated client")
	}
}

func TestControlGateSplicesProbesReplaysAndFailsClosed(t *testing.T) {
	psk := []byte("gate-psk")

	t.Run("non_tls_x224_spliced_verbatim", func(t *testing.T) {
		var decoyGot bytes.Buffer
		var mu sync.Mutex
		gate, _, _ := newTestControlGate(t, psk, func(context.Context) (net.Conn, error) {
			gSide, dSide := net.Pipe()
			go func() {
				defer dSide.Close()
				buf := make([]byte, 64)
				n, _ := dSide.Read(buf)
				mu.Lock()
				decoyGot.Write(buf[:n])
				mu.Unlock()
				_, _ = dSide.Write([]byte("PLAIN-DECOY"))
			}()
			return gSide, nil
		})

		cliRaw, srvRaw := net.Pipe()
		defer cliRaw.Close()
		done := make(chan bool, 1)
		go func() {
			defer srvRaw.Close()
			if !gate.tryAcquirePending() {
				done <- false
				return
			}
			_, ok := gate.accept(srvRaw)
			done <- ok
		}()

		// Legacy X.224 CR without RDP_NEG_REQ.
		legacyCR := []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00}
		if _, err := cliRaw.Write(legacyCR); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, len("PLAIN-DECOY"))
		if _, err := io.ReadFull(cliRaw, reply); err != nil || string(reply) != "PLAIN-DECOY" {
			t.Fatalf("reply = %q err=%v", reply, err)
		}
		_ = cliRaw.Close()
		if <-done {
			t.Fatal("expected gate.accept to return false for spliced probe")
		}
		mu.Lock()
		got := decoyGot.Bytes()
		mu.Unlock()
		if !bytes.Equal(got, legacyCR) {
			t.Fatalf("decoy got %x, want %x", got, legacyCR)
		}
	})

	t.Run("bad_knock_spliced_with_zero_extra_dial", func(t *testing.T) {
		var dials atomic.Int32
		gate, _, _ := newTestControlGate(t, psk, func(context.Context) (net.Conn, error) {
			dials.Add(1)
			gSide, dSide := net.Pipe()
			go func() {
				defer dSide.Close()
				_, _ = proto.ReadTPKT(dSide)
				_, _ = dSide.Write(proto.X224ConnConfirm)
				var ch [5]byte
				if _, err := io.ReadFull(dSide, ch[:]); err != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(ch[3:5]))
				body := make([]byte, recLen)
				_, _ = io.ReadFull(dSide, body)
				_, _ = dSide.Write([]byte("DECOY-BANNER"))
			}()
			return gSide, nil
		})

		cliRaw, srvRaw := net.Pipe()
		defer cliRaw.Close()
		done := make(chan bool, 1)
		go func() {
			defer srvRaw.Close()
			if !gate.tryAcquirePending() {
				done <- false
				return
			}
			_, ok := gate.accept(srvRaw)
			done <- ok
		}()

		_, _ = cliRaw.Write(proto.X224ConnReq)
		cc, err := proto.ReadTPKT(cliRaw)
		if err != nil || !bytes.Equal(cc, proto.X224ConnConfirm) {
			t.Fatalf("cc = %x err=%v", cc, err)
		}
		badCH := make([]byte, 48)
		badCH[0], badCH[1], badCH[2], badCH[4] = 0x16, 0x03, 0x01, 43
		badCH[5] = 0x01
		badCH[8] = 39
		_, _ = cliRaw.Write(badCH)

		banner := make([]byte, len("DECOY-BANNER"))
		if _, err := io.ReadFull(cliRaw, banner); err != nil || string(banner) != "DECOY-BANNER" {
			t.Fatalf("banner = %q err=%v", banner, err)
		}
		_ = cliRaw.Close()
		if <-done {
			t.Fatal("expected false for bad knock")
		}
		if dials.Load() != 1 {
			t.Fatalf("decoy dials = %d, want 1", dials.Load())
		}
	})

	t.Run("fail_closed_bad_decoy_cc", func(t *testing.T) {
		gate, _, _ := newTestControlGate(t, psk, func(context.Context) (net.Conn, error) {
			gSide, dSide := net.Pipe()
			go func() {
				defer dSide.Close()
				_, _ = proto.ReadTPKT(dSide)
				_, _ = dSide.Write([]byte("HTTP/1.1 400 Bad Request\r\n"))
			}()
			return gSide, nil
		})
		cliRaw, srvRaw := net.Pipe()
		defer cliRaw.Close()
		done := make(chan bool, 1)
		go func() {
			defer srvRaw.Close()
			if !gate.tryAcquirePending() {
				done <- false
				return
			}
			_, ok := gate.accept(srvRaw)
			done <- ok
		}()
		_, _ = cliRaw.Write(proto.X224ConnReq)
		var buf [16]byte
		if n, err := cliRaw.Read(buf[:]); n != 0 || err == nil {
			t.Fatalf("expected immediate EOF on bad decoy CC, got n=%d err=%v", n, err)
		}
		if <-done {
			t.Fatal("expected false")
		}
	})

	t.Run("no_decoy_synthesizes_cc_and_drops_probe", func(t *testing.T) {
		gate, _, _ := newTestControlGate(t, psk, nil)
		cliRaw, srvRaw := net.Pipe()
		defer cliRaw.Close()
		done := make(chan bool, 1)
		go func() {
			defer srvRaw.Close()
			if !gate.tryAcquirePending() {
				done <- false
				return
			}
			_, ok := gate.accept(srvRaw)
			done <- ok
		}()
		_, _ = cliRaw.Write(proto.X224ConnReq)
		cc, err := proto.ReadTPKT(cliRaw)
		if err != nil || !bytes.Equal(cc, proto.X224ConnConfirm) {
			t.Fatalf("cc = %x err=%v", cc, err)
		}
		_, _ = cliRaw.Write([]byte("GET / HTTP/1.1\r\n"))
		var one [1]byte
		if n, err := cliRaw.Read(one[:]); n != 0 || err == nil {
			t.Fatalf("expected drop, got n=%d err=%v", n, err)
		}
		if <-done {
			t.Fatal("expected false")
		}
	})
}

func TestControlGateWarnsOnNonTLSDecoyProtocolRDP(t *testing.T) {
	psk := []byte("gate-psk")
	protocolRDPCC := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		0x02, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, // RDP_NEG_RSP selectedProtocol=0x0 (PROTOCOL_RDP)
	}

	t.Run("non_tls_probe_warns_and_splices", func(t *testing.T) {
		var logMu sync.Mutex
		var logBuf bytes.Buffer
		logger := log.New(&syncWriter{mu: &logMu, buf: &logBuf}, "", 0)

		var decoyGot bytes.Buffer
		var gotMu sync.Mutex
		gate, _, _ := newTestControlGateWithLogger(t, psk, func(context.Context) (net.Conn, error) {
			gSide, dSide := net.Pipe()
			go func() {
				defer dSide.Close()
				if _, err := proto.ReadTPKT(dSide); err != nil {
					return
				}
				if _, err := dSide.Write(protocolRDPCC); err != nil {
					return
				}
				gotPDU, err := proto.ReadTPKT(dSide)
				if err != nil {
					return
				}
				gotMu.Lock()
				decoyGot.Write(gotPDU)
				gotMu.Unlock()
				_, _ = dSide.Write([]byte("PLAIN-RDP-OK"))
			}()
			return gSide, nil
		}, logger)

		cliRaw, srvRaw := net.Pipe()
		defer cliRaw.Close()
		done := make(chan bool, 1)
		go func() {
			defer srvRaw.Close()
			if !gate.tryAcquirePending() {
				done <- false
				return
			}
			_, ok := gate.accept(srvRaw)
			done <- ok
		}()

		if _, err := cliRaw.Write(proto.X224ConnReq); err != nil {
			t.Fatal(err)
		}
		cc, err := proto.ReadTPKT(cliRaw)
		if err != nil || !bytes.Equal(cc, protocolRDPCC) {
			t.Fatalf("cc = %x err=%v, want %x", cc, err, protocolRDPCC)
		}
		nonTLSFollowUp := []byte{0x03, 0x00, 0x00, 0x07, 0x02, 0xf0, 0x80}
		if _, err := cliRaw.Write(nonTLSFollowUp); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, len("PLAIN-RDP-OK"))
		if _, err := io.ReadFull(cliRaw, reply); err != nil || string(reply) != "PLAIN-RDP-OK" {
			t.Fatalf("reply = %q err=%v", reply, err)
		}
		_ = cliRaw.Close()
		if <-done {
			t.Fatal("expected gate.accept to return false for spliced non-TLS probe")
		}
		gotMu.Lock()
		got := decoyGot.Bytes()
		gotMu.Unlock()
		if !bytes.Equal(got, nonTLSFollowUp) {
			t.Fatalf("decoy got %x, want %x", got, nonTLSFollowUp)
		}

		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		for _, want := range []string{"selectedProtocol=0x0", "PROTOCOL_RDP", "ssl-cert"} {
			if !strings.Contains(logs, want) {
				t.Fatalf("expected warning log to contain %q, got:\n%s", want, logs)
			}
		}
	})

	t.Run("rdp-broker_client_rejects_and_closes_cleanly", func(t *testing.T) {
		var logMu sync.Mutex
		var logBuf bytes.Buffer
		logger := log.New(&syncWriter{mu: &logMu, buf: &logBuf}, "", 0)

		var decoyClosed atomic.Bool
		gate, pin, _ := newTestControlGateWithLogger(t, psk, func(context.Context) (net.Conn, error) {
			gSide, dSide := net.Pipe()
			go func() {
				defer dSide.Close()
				defer decoyClosed.Store(true)
				if _, err := proto.ReadTPKT(dSide); err != nil {
					return
				}
				_, _ = dSide.Write(protocolRDPCC)
				_, _ = io.Copy(io.Discard, dSide)
			}()
			return gSide, nil
		}, logger)

		cliRaw, srvRaw := net.Pipe()
		defer cliRaw.Close()
		done := make(chan bool, 1)
		go func() {
			defer srvRaw.Close()
			if !gate.tryAcquirePending() {
				done <- false
				return
			}
			_, ok := gate.accept(srvRaw)
			done <- ok
		}()

		_, _, err := proto.ClientControlHandshake(context.Background(), cliRaw, proto.ControlClientOptions{
			PSK:      psk,
			CertPins: []proto.CertPin{pin},
		})
		if err == nil || !strings.Contains(err.Error(), "selectedProtocol 0x0") {
			t.Fatalf("ClientControlHandshake err = %v, want non-TLS selectedProtocol 0x0 error", err)
		}
		_ = cliRaw.Close()
		if <-done {
			t.Fatal("expected gate.accept to return false when client disconnects on selectedProtocol=0x0")
		}
		time.Sleep(20 * time.Millisecond)
		if !decoyClosed.Load() {
			t.Fatal("pre-dialed decoy socket was not closed")
		}

		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		for _, want := range []string{"selectedProtocol=0x0", "PROTOCOL_RDP", "ssl-cert"} {
			if !strings.Contains(logs, want) {
				t.Fatalf("expected warning log to contain %q, got:\n%s", want, logs)
			}
		}
	})
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

type stallAfterSecondWriteConn struct {
	net.Conn
	writes  atomic.Int32
	onTwo   func()
	release <-chan struct{}
}

func (c *stallAfterSecondWriteConn) Write(p []byte) (int, error) {
	n := c.writes.Add(1)
	if n == 2 && c.onTwo != nil {
		res, err := c.Conn.Write(p)
		c.onTwo()
		return res, err
	}
	if n >= 3 {
		<-c.release
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func TestControlGateHoldsPendingSlotAndDeadlineThroughTLSHandshake(t *testing.T) {
	psk := []byte("gate-tls-pending-psk")
	cert, pin, err := resolveServerCert(Config{PSK: psk})
	if err != nil {
		t.Fatal(err)
	}
	rg, err := newReplayGuard(psk, replayGuardOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer rg.Close()

	gate := newControlGate(controlGateOptions{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
		Replay:          rg,
		MaxPendingConns: 1,
		PreAuthTimeout:  120 * time.Millisecond,
		Logger:          log.New(io.Discard, "", 0),
	})

	cliRaw, srvRaw := net.Pipe()
	defer cliRaw.Close()

	done := make(chan bool, 1)
	if !gate.tryAcquirePending() {
		t.Fatal("initial tryAcquirePending failed")
	}
	go func() {
		defer srvRaw.Close()
		_, ok := gate.accept(srvRaw)
		done <- ok
	}()

	helloSent := make(chan struct{})
	releaseWrite := make(chan struct{})
	stalledConn := &stallAfterSecondWriteConn{
		Conn:    cliRaw,
		onTwo:   func() { close(helloSent) },
		release: releaseWrite,
	}

	cliDone := make(chan struct{})
	go func() {
		defer close(cliDone)
		_, _, _ = proto.ClientControlHandshake(context.Background(), stalledConn, proto.ControlClientOptions{
			PSK:      psk,
			CertPins: []proto.CertPin{pin},
		})
	}()

	<-helloSent
	// Give the server goroutine a moment to read ClientHello, verify knock, and enter tlsConn.Handshake().
	time.Sleep(25 * time.Millisecond)

	// While TLS handshake is still incomplete, pending slot MUST remain held.
	if gate.tryAcquirePending() {
		t.Fatal("pending slot was released before TLS handshake completed")
	}

	// PreAuthTimeout (120ms) must abort the stalled TLS handshake and release the pending slot.
	select {
	case ok := <-done:
		if ok {
			t.Fatal("gate.accept unexpectedly succeeded on stalled TLS handshake")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled TLS handshake was not bounded by PreAuthTimeout")
	}

	if !gate.tryAcquirePending() {
		t.Fatal("pending slot not released after TLS handshake failure")
	}
	// Release the test permit cleanly.
	gate.releasePending(nil)
	close(releaseWrite)
	_ = cliRaw.Close()
	<-cliDone
}

func TestControlGateNonTLSConfirmSplicesImmediatelyWithoutClientHelloWait(t *testing.T) {
	psk := []byte("gate-nontls-immediate-psk")
	protocolRDPCC := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		0x02, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, // selectedProtocol=0x0 (PROTOCOL_RDP)
	}

	gate, _, _ := newTestControlGateWithLogger(t, psk, func(context.Context) (net.Conn, error) {
		gSide, dSide := net.Pipe()
		go func() {
			defer dSide.Close()
			if _, err := proto.ReadTPKT(dSide); err != nil {
				return
			}
			if _, err := dSide.Write(protocolRDPCC); err != nil {
				return
			}
			// Send banner immediately without waiting for client TLS ClientHello.
			_, _ = dSide.Write([]byte("RDP-STD"))
			_, _ = io.Copy(io.Discard, dSide)
		}()
		return gSide, nil
	}, log.New(io.Discard, "", 0))

	cliRaw, srvRaw := net.Pipe()
	defer cliRaw.Close()
	done := make(chan bool, 1)
	if !gate.tryAcquirePending() {
		t.Fatal("tryAcquirePending failed")
	}
	go func() {
		defer srvRaw.Close()
		_, ok := gate.accept(srvRaw)
		done <- ok
	}()

	if _, err := cliRaw.Write(proto.X224ConnReq); err != nil {
		t.Fatal(err)
	}
	cc, err := proto.ReadTPKT(cliRaw)
	if err != nil || !bytes.Equal(cc, protocolRDPCC) {
		t.Fatalf("cc = %x err=%v", cc, err)
	}

	// Decoy's immediate Standard RDP banner must arrive without client sending anything else.
	_ = cliRaw.SetReadDeadline(time.Now().Add(time.Second))
	banner := make([]byte, len("RDP-STD"))
	if _, err := io.ReadFull(cliRaw, banner); err != nil || string(banner) != "RDP-STD" {
		t.Fatalf("banner = %q err=%v, want RDP-STD immediately", banner, err)
	}
	_ = cliRaw.Close()
	if <-done {
		t.Fatal("expected gate.accept to return false")
	}
	stats := gate.decoyStats()
	if stats.NonTLSX224 != 1 || stats.MalformedHello != 0 {
		t.Fatalf("decoyStats = %+v, want NonTLSX224=1 MalformedHello=0", stats)
	}
}

func TestControlGateDoesNotPreDialOnIdleTCPAndLimitsPerIP(t *testing.T) {
	t.Parallel()

	var dials atomic.Int32
	gate := newControlGate(controlGateOptions{
		MaxPendingConns: 8,
		MaxPendingPerIP: 2,
		PreAuthTimeout:  80 * time.Millisecond,
		DialDecoy: func(context.Context) (net.Conn, error) {
			dials.Add(1)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
		Logger: log.New(io.Discard, "", 0),
	})

	// 1. Connect-and-idle / EOF without sending bytes must not dial decoy.
	cli, srv := net.Pipe()
	if !gate.tryAcquirePending(srv.RemoteAddr()) {
		t.Fatal("tryAcquirePending failed")
	}
	_ = cli.Close()
	if _, ok := gate.accept(srv); ok {
		t.Fatal("gate.accept(immediate EOF) succeeded, want false")
	}
	_ = srv.Close()
	if got := dials.Load(); got != 0 {
		t.Fatalf("decoy dials on 0-byte EOF = %d, want 0", got)
	}

	// 2. Per-IP pending cap (2) must reject 3rd connection from same IP even when global cap is 8.
	ipA := &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 1111}
	ipB := &net.TCPAddr{IP: net.ParseIP("198.51.100.11"), Port: 2222}
	if !gate.tryAcquirePending(ipA) || !gate.tryAcquirePending(ipA) {
		t.Fatal("expected first 2 pending permits for ipA to succeed")
	}
	if gate.tryAcquirePending(ipA) {
		t.Fatal("expected 3rd pending permit for ipA to fail under per-IP cap")
	}
	if !gate.tryAcquirePending(ipB) {
		t.Fatal("expected different IP ipB to acquire pending permit despite ipA saturation")
	}
	gate.releasePending(ipA)
	gate.releasePending(ipA)
	gate.releasePending(ipB)
	if !gate.tryAcquirePending(ipA) {
		t.Fatal("expected ipA pending permit to be freed after releasePending")
	}
	gate.releasePending(ipA)
}

func TestControlGateFallbackMaxLifetimeEnforced(t *testing.T) {
	t.Parallel()

	cli, srv := net.Pipe()
	defer cli.Close()
	backendEnd, backendPeer := net.Pipe()
	defer backendEnd.Close()
	defer backendPeer.Close()

	gate := newControlGate(controlGateOptions{
		MaxPendingConns:     4,
		MaxFallbackConns:    4,
		PreAuthTimeout:      500 * time.Millisecond,
		FallbackIdleTimeout: 5 * time.Second,
		FallbackMaxLifetime: 120 * time.Millisecond,
		DialDecoy: func(context.Context) (net.Conn, error) {
			return backendEnd, nil
		},
		Logger: log.New(io.Discard, "", 0),
	})

	if !gate.tryAcquirePending(srv.RemoteAddr()) {
		t.Fatal("tryAcquirePending failed")
	}
	done := make(chan bool, 1)
	go func() {
		defer srv.Close()
		_, ok := gate.accept(srv)
		done <- ok
	}()

	// Non-TLS initial bytes (4-byte non-TPKT prefix) route directly into fallback splice.
	if _, err := cli.Write([]byte("GET ")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(backendPeer, buf); err != nil {
		t.Fatal(err)
	}
	// Keep sending small pings faster than FallbackIdleTimeout; hard max lifetime
	// must still terminate the splice promptly.
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			if _, err := cli.Write([]byte("x")); err != nil {
				return
			}
		}
	}()
	go func() {
		_, _ = io.Copy(io.Discard, backendPeer)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("fallback splice survived past FallbackMaxLifetime")
	}
}
