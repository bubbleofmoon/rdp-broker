package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func selfSignedTunnelCert(t *testing.T) (tls.Certificate, proto.CertPin) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "TUNNEL-TEST"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, proto.CertPinFromDER(der)
}

func startLoopbackControlServer(t *testing.T, psk []byte, grant proto.SessionGrant) (string, proto.CertPin) {
	t.Helper()
	cert, pin := selfSignedTunnelCert(t)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}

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
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(raw net.Conn) {
				defer wg.Done()
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
				cr, err := proto.ReadTPKT(raw)
				if err != nil || !bytes.Equal(cr, proto.X224ConnReq) {
					return
				}
				if _, err := raw.Write(proto.X224ConnConfirm); err != nil {
					return
				}
				rawHello, body, err := proto.ReadTLSClientHello(raw)
				if err != nil {
					return
				}
				if _, res := proto.VerifyKnockDetailed(psk, body, time.Now()); res != proto.KnockOK {
					return
				}
				tc := tls.Server(proto.NewPrefixConn(raw, rawHello), tlsCfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				defer tc.Close()
				_ = tc.SetDeadline(time.Time{})
				ss, err := OpenServerSession(tc, grant, slog.New(slog.DiscardHandler))
				if err != nil {
					return
				}
				defer ss.Close()
				ss.Serve(func(stream net.Conn, _ string) {
					_ = proto.WriteProxyDialStatus(stream, true)
					_ = stream.Close()
				})
			}(c)
		}
	}()

	return ln.Addr().String(), pin
}

func newTestPipeClientSession(t *testing.T, id uint32) *ClientSession {
	t.Helper()
	cConn, sConn := net.Pipe()
	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: id}
	srvReady := make(chan *ServerSession, 1)
	go func() {
		ss, err := OpenServerSession(sConn, grant, slog.New(slog.DiscardHandler))
		if err != nil {
			_ = sConn.Close()
			return
		}
		srvReady <- ss
		ss.Serve(func(stream net.Conn, _ string) {
			_ = proto.WriteProxyDialStatus(stream, true)
			_ = stream.Close()
		})
	}()
	gotGrant, err := proto.ReadSessionGrant(cConn)
	if err != nil {
		_ = cConn.Close()
		_ = sConn.Close()
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := DialClientSession(cConn, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		TCPRTT:     5 * time.Millisecond,
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		_ = cConn.Close()
		_ = sConn.Close()
		t.Fatalf("DialClientSession: %v", err)
	}
	var ss *ServerSession
	select {
	case ss = <-srvReady:
	case <-time.After(2 * time.Second):
		_ = cs.Close()
		_ = sConn.Close()
		t.Fatal("timed out waiting for OpenServerSession")
	}
	t.Cleanup(func() {
		_ = cs.Close()
		_ = ss.Close()
		_ = cConn.Close()
		_ = sConn.Close()
	})
	return cs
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
		if got := ClassifyHandshakeError(tc.err); got != tc.want {
			t.Errorf("%s: ClassifyHandshakeError = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDialControlStagesAndSubTickRTTClamping(t *testing.T) {
	t.Parallel()

	t.Run("tcp_dial_failure_reports_tcp_dial_category_and_callback", func(t *testing.T) {
		deadLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddr := deadLn.Addr().String()
		_ = deadLn.Close()

		var tcpCallbackCalled bool
		var tcpCallbackErr error
		_, cat, err := DialControl(context.Background(), DialControlOptions{
			ServerAddr:  deadAddr,
			PSK:         []byte("psk"),
			Insecure:    true,
			DialTimeout: time.Second,
			OnTCPDial: func(_ time.Duration, derr error) {
				tcpCallbackCalled = true
				tcpCallbackErr = derr
			},
		})
		if err == nil || cat != proto.ErrCatTCPDial {
			t.Fatalf("DialControl = (%q, %v), want category %q and error", cat, err, proto.ErrCatTCPDial)
		}
		if !tcpCallbackCalled || tcpCallbackErr == nil {
			t.Fatalf("OnTCPDial = (%v, %v), want called with error", tcpCallbackCalled, tcpCallbackErr)
		}
	})

	t.Run("clamps_positive_sub_tick_rtt_and_invokes_stage_callbacks", func(t *testing.T) {
		psk := []byte("dial-control-test-psk")
		wantGrant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0x0badbeef}
		addr, pin := startLoopbackControlServer(t, psk, wantGrant)

		fixedNow := time.Unix(1700000000, 0)
		var tcpDialDur time.Duration
		var tcpDialCalled bool
		var stages []proto.ControlStage

		res, cat, err := DialControl(context.Background(), DialControlOptions{
			ServerAddr:   addr,
			PSK:          psk,
			CertPins:     []proto.CertPin{pin},
			DialTimeout:  2 * time.Second,
			StageTimeout: 2 * time.Second,
			Now:          func() time.Time { return fixedNow },
			OnTCPDial: func(dur time.Duration, derr error) {
				tcpDialCalled = true
				tcpDialDur = dur
				if derr != nil {
					t.Errorf("OnTCPDial unexpected err: %v", derr)
				}
			},
			OnStage: func(ev proto.StageEvent) {
				stages = append(stages, ev.Stage)
			},
		})
		if err != nil || cat != "" {
			t.Fatalf("DialControl = (cat=%q, err=%v), want nil", cat, err)
		}
		defer res.Conn.Close()

		if !tcpDialCalled {
			t.Fatal("OnTCPDial was not invoked")
		}
		if tcpDialDur <= 0 || res.DialRTT <= 0 || res.TCPRTT <= 0 {
			t.Fatalf("expected positive clamped RTTs, got tcpDialDur=%v DialRTT=%v TCPRTT=%v", tcpDialDur, res.DialRTT, res.TCPRTT)
		}
		if res.Grant.SessionID != wantGrant.SessionID {
			t.Fatalf("Grant.SessionID = %#x, want %#x", res.Grant.SessionID, wantGrant.SessionID)
		}
		if len(stages) != 3 || stages[0] != proto.StageX224 || stages[1] != proto.StageTLS || stages[2] != proto.StageSessionGrant {
			t.Fatalf("stages = %v, want [x224 tls session_grant]", stages)
		}
	})

	t.Run("cert_pin_mismatch_returns_cert_pin_category", func(t *testing.T) {
		psk := []byte("pin-mismatch-psk")
		addr, _ := startLoopbackControlServer(t, psk, proto.SessionGrant{Version: proto.GrantVersion, SessionID: 1})
		wrongPin, err := proto.ParseCertPin("sha256:" + strings.Repeat("0", 64))
		if err != nil {
			t.Fatal(err)
		}

		_, cat, err := DialControl(context.Background(), DialControlOptions{
			ServerAddr:   addr,
			PSK:          psk,
			CertPins:     []proto.CertPin{wrongPin},
			DialTimeout:  2 * time.Second,
			StageTimeout: 2 * time.Second,
		})
		if err == nil || cat != proto.ErrCatCertPin {
			t.Fatalf("DialControl = (%q, %v), want category %q", cat, err, proto.ErrCatCertPin)
		}
	})
}

func TestTunnelSingleFlightCoalescingAndCancellation(t *testing.T) {
	t.Parallel()

	t.Run("initial_dial_and_concurrent_callers_coalesce_to_single_dial", func(t *testing.T) {
		s1 := newTestPipeClientSession(t, 0x1111)
		entered := make(chan struct{})
		release := make(chan struct{})
		var dialCalls atomic.Int32

		tun := NewTunnel(TunnelOptions{
			ServerAddr: "127.0.0.1:3389",
			PoolSize:   1,
			Logger:     slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				if dialCalls.Add(1) == 1 {
					close(entered)
					<-release
				}
				return s1, "", nil
			},
		})
		defer tun.Close()

		tun.StartInitialDial()
		if st := tun.Status(); !st.Connecting {
			t.Fatalf("Status().Connecting = false immediately after StartInitialDial")
		}
		<-entered

		const callers = 5
		var wg sync.WaitGroup
		var enteredCallers atomic.Int32
		errs := make(chan error, callers)
		rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				enteredCallers.Add(1)
				c, err := tun.OpenProxyStream(context.Background(), rawAddr)
				if c != nil {
					_ = c.Close()
				}
				errs <- err
			}()
		}

		for enteredCallers.Load() < callers {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(15 * time.Millisecond)
		close(release)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("coalesced OpenProxyStream: %v", err)
			}
		}
		if got := dialCalls.Load(); got != 1 {
			t.Fatalf("DialSession calls = %d, want 1", got)
		}
		st := tun.Status()
		if !st.Connected || st.SessionID != 0x1111 {
			t.Fatalf("Status() = %+v, want Connected with SessionID 0x1111", st)
		}
	})

	t.Run("canceled_callers_return_promptly_without_queuing_reconnects", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var dialCalls atomic.Int32

		tun := NewTunnel(TunnelOptions{
			ServerAddr: "127.0.0.1:3389",
			Logger:     slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				dialCalls.Add(1)
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
				}
				return nil, proto.ErrCatTCPDial, context.Canceled
			},
		})
		defer tun.Close()

		tun.StartInitialDial()
		<-entered

		const callers = 5
		var wg sync.WaitGroup
		errs := make(chan error, callers)
		rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}
		start := time.Now()
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
				_, err := tun.OpenProxyStream(ctx, rawAddr)
				errs <- err
			}()
		}
		wg.Wait()
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("canceled callers took %v, want prompt return", elapsed)
		}
		close(errs)
		for err := range errs {
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("OpenProxyStream err = %v, want context.DeadlineExceeded", err)
			}
		}
		close(release)
		time.Sleep(100 * time.Millisecond)
		if got := dialCalls.Load(); got != 1 {
			t.Fatalf("DialSession calls = %d, want 1", got)
		}
	})
}

func TestTunnelSupersededReconnectDoesNotPublishStaleSession(t *testing.T) {
	t.Parallel()

	s1 := newTestPipeClientSession(t, 101)
	s2 := newTestPipeClientSession(t, 202)

	attempt1Entered := make(chan struct{})
	releaseAttempt1 := make(chan struct{})
	var calls atomic.Int32

	tun := NewTunnel(TunnelOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     slog.New(slog.DiscardHandler),
		DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
			if calls.Add(1) == 1 {
				close(attempt1Entered)
				<-releaseAttempt1
				// Deliberately ignore ctx cancellation to exercise the superseded-attempt guard.
				return s1, "", nil
			}
			return s2, "", nil
		},
	})
	defer tun.Close()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}
	res1ErrCh := make(chan error, 1)
	go func() {
		c, err := tun.OpenProxyStream(context.Background(), rawAddr)
		if c != nil {
			_ = c.Close()
		}
		res1ErrCh <- err
	}()

	<-attempt1Entered
	if err := tun.Reconnect(); err != nil {
		t.Fatalf("Reconnect: %v", err)
	}

	// Second OpenProxyStream uses the new session s2 while attempt 1 is still blocked.
	c2, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("OpenProxyStream #2: %v", err)
	}
	_ = c2.Close()

	if st := tun.Status(); !st.Connected || st.SessionID != 202 || st.ReconnectCount != 1 {
		t.Fatalf("Status() = %+v, want Connected SessionID=202 ReconnectCount=1", st)
	}

	// Release attempt 1; it must NOT publish s1, must close s1, and must return an error to caller 1.
	close(releaseAttempt1)
	if err := <-res1ErrCh; err == nil {
		t.Fatal("superseded OpenProxyStream #1 succeeded, want error")
	}
	if !s1.IsClosed() {
		t.Fatal("superseded session s1 was not closed")
	}
	if st := tun.Status(); !st.Connected || st.SessionID != 202 {
		t.Fatalf("Status() after superseded attempt = %+v, want SessionID=202", st)
	}

	// Close tears down s2 and makes subsequent operations fail with net.ErrClosed.
	tun.Close()
	if !s2.IsClosed() {
		t.Fatal("active session s2 was not closed on Tunnel.Close()")
	}
	if err := tun.Reconnect(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-Close Reconnect = %v, want net.ErrClosed", err)
	}
	if _, err := tun.OpenProxyStream(context.Background(), rawAddr); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-Close OpenProxyStream = %v, want net.ErrClosed", err)
	}
}

func TestTunnelRecordErrorRedactsSecrets(t *testing.T) {
	t.Parallel()

	red := &obs.Redactor{}
	red.RegisterSecret([]byte("super-secret-psk"))
	tun := NewTunnel(TunnelOptions{
		ServerAddr: "127.0.0.1:3389",
		Redactor:   red,
		Logger:     slog.New(slog.DiscardHandler),
	})
	defer tun.Close()

	tun.RecordError(proto.ErrCatSOCKS5Handshake, "failed with super-secret-psk")
	st := tun.Status()
	if st.LastErrorCategory != proto.ErrCatSOCKS5Handshake {
		t.Fatalf("LastErrorCategory = %q, want %q", st.LastErrorCategory, proto.ErrCatSOCKS5Handshake)
	}
	if strings.Contains(st.LastError, "super-secret-psk") {
		t.Fatalf("LastError leaked secret: %q", st.LastError)
	}
}

func TestTunnelDialDefaultLogsStructuredSlog(t *testing.T) {
	t.Parallel()

	psk := []byte("tunnel-slog-test-psk")
	addr, pin := startLoopbackControlServer(t, psk, proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0xcafebabe})
	store := obs.NewLogStore(obs.LogStoreOptions{Level: slog.LevelInfo})

	tun := NewTunnel(TunnelOptions{
		ServerAddr:   addr,
		PSK:          psk,
		CertPins:     []proto.CertPin{pin},
		DialTimeout:  2 * time.Second,
		StageTimeout: 2 * time.Second,
		Logger:       store.Logger("client"),
	})
	defer tun.Close()

	stream, err := tun.OpenProxyStream(context.Background(), []byte{0x01, 127, 0, 0, 1, 0x00, 0x50})
	if err != nil {
		t.Fatalf("OpenProxyStream: %v", err)
	}
	_ = stream.Close()

	var found bool
	for _, e := range store.Entries() {
		plain := e.FormatPlain()
		if strings.Contains(plain, "connected to") && strings.Contains(plain, "transport=TCP") && strings.Contains(plain, "cafebabe") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected structured slog entry with connected to + transport=TCP, got %+v", store.Entries())
	}

	// Nil Logger must default cleanly to slog.Default() without panicking.
	nilLoggerTun := NewTunnel(TunnelOptions{
		ServerAddr:   addr,
		PSK:          psk,
		CertPins:     []proto.CertPin{pin},
		DialTimeout:  2 * time.Second,
		StageTimeout: 2 * time.Second,
	})
	defer nilLoggerTun.Close()
	if s2, err := nilLoggerTun.OpenProxyStream(context.Background(), []byte{0x01, 127, 0, 0, 1, 0x00, 0x50}); err != nil {
		t.Fatalf("OpenProxyStream(nil logger): %v", err)
	} else {
		_ = s2.Close()
	}
}

type testPipeSession struct {
	cs          *ClientSession
	ss          *ServerSession
	cConn       net.Conn
	sConn       net.Conn
	streamCount atomic.Int32
}

func newTestEchoPipeSession(t *testing.T, id uint32, onStream func(stream net.Conn, target string)) *testPipeSession {
	t.Helper()
	cConn, sConn := net.Pipe()
	return newTestSessionOnPipe(t, id, onStream, cConn, sConn)
}

func newTestSessionOnPipe(t *testing.T, id uint32, onStream func(net.Conn, string), cConn, sConn net.Conn) *testPipeSession {
	t.Helper()
	ps := &testPipeSession{
		cConn: cConn,
		sConn: sConn,
	}
	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: id}
	srvReady := make(chan *ServerSession, 1)
	go func() {
		ss, err := OpenServerSession(sConn, grant, slog.New(slog.DiscardHandler))
		if err != nil {
			_ = sConn.Close()
			return
		}
		srvReady <- ss
		ss.Serve(func(stream net.Conn, target string) {
			ps.streamCount.Add(1)
			if onStream != nil {
				onStream(stream, target)
				return
			}
			_ = proto.WriteProxyDialStatus(stream, true)
			_, _ = io.Copy(stream, stream)
			_ = stream.Close()
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cConn)
	if err != nil {
		_ = cConn.Close()
		_ = sConn.Close()
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := DialClientSession(cConn, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		TCPRTT:     5 * time.Millisecond,
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		_ = cConn.Close()
		_ = sConn.Close()
		t.Fatalf("DialClientSession: %v", err)
	}
	var ss *ServerSession
	select {
	case ss = <-srvReady:
	case <-time.After(2 * time.Second):
		_ = cs.Close()
		_ = sConn.Close()
		t.Fatal("timed out waiting for OpenServerSession")
	}
	ps.cs = cs
	ps.ss = ss
	t.Cleanup(func() {
		_ = cs.Close()
		_ = ss.Close()
		_ = cConn.Close()
		_ = sConn.Close()
	})
	return ps
}

func TestTunnelPoolIdleSingleStreamAndPoolOne(t *testing.T) {
	t.Parallel()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}

	t.Run("pool_greater_than_one_keeps_single_conn_when_idle_or_sequential", func(t *testing.T) {
		var dialCalls atomic.Int32
		tun := NewTunnel(TunnelOptions{
			ServerAddr: "127.0.0.1:3389",
			PoolSize:   3,
			Logger:     slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				n := dialCalls.Add(1)
				return newTestPipeClientSession(t, uint32(n)), "", nil
			},
		})
		defer tun.Close()

		tun.StartInitialDial()
		deadline := time.Now().Add(2 * time.Second)
		for !tun.Status().Connected && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !tun.Status().Connected {
			t.Fatal("tunnel did not connect initially")
		}
		if got := dialCalls.Load(); got != 1 {
			t.Fatalf("initial dialCalls = %d, want 1", got)
		}

		for i := 0; i < 4; i++ {
			c, err := tun.OpenProxyStream(context.Background(), rawAddr)
			if err != nil {
				t.Fatalf("sequential stream %d: %v", i, err)
			}
			_ = c.Close()
		}
		if got := dialCalls.Load(); got != 1 {
			t.Fatalf("dialCalls after sequential streams = %d, want 1", got)
		}
	})

	t.Run("pool_one_keeps_single_conn_under_concurrency", func(t *testing.T) {
		var dialCalls atomic.Int32
		tun := NewTunnel(TunnelOptions{
			ServerAddr: "127.0.0.1:3389",
			PoolSize:   1,
			Logger:     slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				n := dialCalls.Add(1)
				return newTestEchoPipeSession(t, uint32(n), nil).cs, "", nil
			},
		})
		defer tun.Close()

		var held []net.Conn
		for i := 0; i < 5; i++ {
			c, err := tun.OpenProxyStream(context.Background(), rawAddr)
			if err != nil {
				t.Fatalf("concurrent stream %d: %v", i, err)
			}
			held = append(held, c)
		}
		for _, c := range held {
			_ = c.Close()
		}
		if got := dialCalls.Load(); got != 1 {
			t.Fatalf("PoolSize=1 dialCalls under concurrency = %d, want 1", got)
		}
	})
}

func TestTunnelPoolLazyScaleUpStripingAndFallback(t *testing.T) {
	t.Parallel()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}

	t.Run("lazy_scale_up_and_even_striping_up_to_pool_size", func(t *testing.T) {
		var dialCalls atomic.Int32
		sessions := make([]*testPipeSession, 0, 3)
		var mu sync.Mutex

		tun := NewTunnel(TunnelOptions{
			ServerAddr: "127.0.0.1:3389",
			PoolSize:   3,
			Logger:     slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				n := dialCalls.Add(1)
				ps := newTestEchoPipeSession(t, uint32(100+n), nil)
				mu.Lock()
				sessions = append(sessions, ps)
				mu.Unlock()
				return ps.cs, "", nil
			},
		})
		defer tun.Close()

		held := make([]net.Conn, 0, 6)
		for i := 0; i < 6; i++ {
			c, err := tun.OpenProxyStream(context.Background(), rawAddr)
			if err != nil {
				t.Fatalf("OpenProxyStream(%d): %v", i, err)
			}
			held = append(held, c)
		}
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()

		if got := dialCalls.Load(); got != 3 {
			t.Fatalf("dialCalls = %d, want 3 (lazy scale-up capped at PoolSize)", got)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(sessions) != 3 {
			t.Fatalf("sessions len = %d, want 3", len(sessions))
		}
		for idx, ps := range sessions {
			if got := ps.streamCount.Load(); got != 2 {
				t.Fatalf("session[%d] streamCount = %d, want 2 (even striping across 6 streams)", idx, got)
			}
		}
	})

	t.Run("scale_up_dial_failure_falls_back_to_healthy_session", func(t *testing.T) {
		var dialCalls atomic.Int32
		var ps0 *testPipeSession

		tun := NewTunnel(TunnelOptions{
			ServerAddr: "127.0.0.1:3389",
			PoolSize:   2,
			Logger:     slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				n := dialCalls.Add(1)
				if n == 1 {
					ps0 = newTestEchoPipeSession(t, 1, nil)
					return ps0.cs, "", nil
				}
				return nil, proto.ErrCatTCPDial, errors.New("simulated scale-up dial failure")
			},
		})
		defer tun.Close()

		c1, err := tun.OpenProxyStream(context.Background(), rawAddr)
		if err != nil {
			t.Fatalf("OpenProxyStream #1: %v", err)
		}
		defer c1.Close()

		c2, err := tun.OpenProxyStream(context.Background(), rawAddr)
		if err != nil {
			t.Fatalf("OpenProxyStream #2 after scale-up dial failure: %v", err)
		}
		defer c2.Close()

		if got := dialCalls.Load(); got != 2 {
			t.Fatalf("dialCalls = %d, want 2", got)
		}
		if got := ps0.streamCount.Load(); got != 2 {
			t.Fatalf("fallback session streamCount = %d, want 2", got)
		}
	})
}

func TestTunnelPoolSingleSocketFailureRecoveryAndReconnect(t *testing.T) {
	t.Parallel()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}
	var dialCalls atomic.Int32
	var ps0, ps1, ps2 *testPipeSession
	var dropSlot0OnNextStream atomic.Bool
	var s0FirstOnce sync.Once
	s0FirstClosed := make(chan struct{})

	tun := NewTunnel(TunnelOptions{
		ServerAddr: "127.0.0.1:3389",
		PoolSize:   2,
		Logger:     slog.New(slog.DiscardHandler),
		DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
			n := dialCalls.Add(1)
			switch n {
			case 1:
				var p *testPipeSession
				p = newTestEchoPipeSession(t, 10, func(stream net.Conn, _ string) {
					if dropSlot0OnNextStream.Load() {
						// Simulate transport death mid-OpenProxyStream on slot 0 before smux sends FIN.
						_ = p.sConn.Close()
						return
					}
					defer s0FirstOnce.Do(func() { close(s0FirstClosed) })
					_ = proto.WriteProxyDialStatus(stream, true)
					_, _ = io.Copy(stream, stream)
					_ = stream.Close()
				})
				ps0 = p
				return ps0.cs, "", nil
			case 2:
				ps1 = newTestEchoPipeSession(t, 20, nil)
				return ps1.cs, "", nil
			case 3:
				ps2 = newTestEchoPipeSession(t, 30, nil)
				return ps2.cs, "", nil
			default:
				return newTestEchoPipeSession(t, uint32(10*n), nil).cs, "", nil
			}
		},
	})
	defer tun.Close()

	// Open stream on slot 0 and immediately close it so slot 0 stays at 0 streams.
	s0Warm, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("warm OpenProxyStream: %v", err)
	}
	// Hold a second stream so slot 1 scales up, then close s0Warm so slot 0 has 0 streams
	// and slot 1 has 1 active stream.
	// First hold s0Warm so slot 1 scales up:
	s1Active, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("active OpenProxyStream on slot 1: %v", err)
	}
	defer s1Active.Close()
	_ = s0Warm.Close()

	// Wait for the server-side handler of s0Warm to finish before checking slot 1 / slot 0 rebalance.
	select {
	case <-s0FirstClosed:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for slot 0 warm stream handler to close")
	}

	// Verify active stream on slot 1 is alive.
	if _, err := s1Active.Write([]byte("before")); err != nil {
		t.Fatalf("write s1Active before failure: %v", err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(s1Active, buf); err != nil || string(buf) != "before" {
		t.Fatalf("read s1Active before failure = %q err=%v", buf, err)
	}

	// Arm slot 0 to fail transport mid-OpenProxyStream; slot 0 has 0 streams < slot 1's 1 stream,
	// so OpenProxyStream selects slot 0, sees transport error + IsClosed, evicts slot 0, and
	// retries once on healthy slot 1 without disturbing s1Active!
	dropSlot0OnNextStream.Store(true)
	recovered, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("OpenProxyStream failover retry failed: %v", err)
	}
	if _, err := recovered.Write([]byte("ok")); err != nil {
		t.Fatalf("write recovered stream: %v", err)
	}
	rbuf := make([]byte, 2)
	if _, err := io.ReadFull(recovered, rbuf); err != nil || string(rbuf) != "ok" {
		t.Fatalf("read recovered stream = %q err=%v", rbuf, err)
	}
	_ = recovered.Close()

	if !ps0.cs.IsClosed() {
		t.Fatal("failed slot 0 session was not closed/evicted")
	}
	if ps1.cs.IsClosed() {
		t.Fatal("healthy slot 1 session was unexpectedly closed")
	}

	// Active stream on slot 1 must remain completely undisturbed.
	if _, err := s1Active.Write([]byte("after!")); err != nil {
		t.Fatalf("write s1Active after slot 0 failure: %v", err)
	}
	if _, err := io.ReadFull(s1Active, buf); err != nil || string(buf) != "after!" {
		t.Fatalf("read s1Active after slot 0 failure = %q err=%v", buf, err)
	}

	// While s1Active is still open (minStreams >= 1) and slot 0 is free, opening another
	// stream scales slot 0 back up cleanly (dialCalls == 3).
	recoveredSlot0, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("scale-back-up OpenProxyStream: %v", err)
	}
	_ = recoveredSlot0.Close()
	if got := dialCalls.Load(); got != 3 {
		t.Fatalf("dialCalls after recovery scale-up = %d, want 3", got)
	}

	// Reconnect retires ALL pool sessions and re-dials slot 0 fresh.
	if err := tun.Reconnect(); err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	if !ps1.cs.IsClosed() || !ps2.cs.IsClosed() {
		t.Fatal("Reconnect did not retire all pool sessions")
	}
	st := tun.Status()
	if st.ReconnectCount != 1 {
		t.Fatalf("ReconnectCount = %d, want 1", st.ReconnectCount)
	}
}

func TestTunnelSingleSlotSocketDeathRecovery(t *testing.T) {
	t.Parallel()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}
	var dialCalls atomic.Int32
	var ps0, ps1 *testPipeSession
	var dropOnNextStream atomic.Bool

	tun := NewTunnel(TunnelOptions{
		ServerAddr: "127.0.0.1:3389",
		PoolSize:   1,
		Logger:     slog.New(slog.DiscardHandler),
		DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
			n := dialCalls.Add(1)
			if n == 1 {
				var p *testPipeSession
				p = newTestEchoPipeSession(t, 10, func(stream net.Conn, _ string) {
					if dropOnNextStream.Load() {
						_ = p.sConn.Close()
						return
					}
					_ = proto.WriteProxyDialStatus(stream, true)
					_, _ = io.Copy(stream, stream)
					_ = stream.Close()
				})
				ps0 = p
				return ps0.cs, "", nil
			}
			ps1 = newTestEchoPipeSession(t, 20, nil)
			return ps1.cs, "", nil
		},
	})
	defer tun.Close()

	warm, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("warm OpenProxyStream: %v", err)
	}
	_ = warm.Close()

	// Kill the sole pool socket mid-OpenProxyStream; Tunnel must evict ps0, re-dial ps1, and succeed.
	dropOnNextStream.Store(true)
	recovered, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("single-slot OpenProxyStream recovery failed: %v", err)
	}
	defer recovered.Close()

	if _, err := recovered.Write([]byte("sole-ok")); err != nil {
		t.Fatalf("write recovered stream: %v", err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(recovered, buf); err != nil || string(buf) != "sole-ok" {
		t.Fatalf("read recovered stream = %q err=%v", buf, err)
	}
	if !ps0.cs.IsClosed() {
		t.Fatal("dead sole-slot session ps0 was not evicted/closed")
	}
	if got := dialCalls.Load(); got != 2 {
		t.Fatalf("dialCalls = %d, want 2", got)
	}
}

func TestTunnelPoolAllSocketsDeathRecovery(t *testing.T) {
	t.Parallel()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}
	var dialCalls atomic.Int32
	var ps0, ps1, ps2 *testPipeSession
	var dropBothOnNextStream atomic.Bool

	tun := NewTunnel(TunnelOptions{
		ServerAddr: "127.0.0.1:3389",
		PoolSize:   2,
		Logger:     slog.New(slog.DiscardHandler),
		DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
			n := dialCalls.Add(1)
			switch n {
			case 1:
				var p *testPipeSession
				p = newTestEchoPipeSession(t, 10, func(stream net.Conn, _ string) {
					if dropBothOnNextStream.Load() {
						_ = p.sConn.Close()
						return
					}
					_ = proto.WriteProxyDialStatus(stream, true)
					_, _ = io.Copy(stream, stream)
					_ = stream.Close()
				})
				ps0 = p
				return ps0.cs, "", nil
			case 2:
				var p *testPipeSession
				p = newTestEchoPipeSession(t, 20, func(stream net.Conn, _ string) {
					if dropBothOnNextStream.Load() {
						_ = p.sConn.Close()
						return
					}
					_ = proto.WriteProxyDialStatus(stream, true)
					_, _ = io.Copy(stream, stream)
					_ = stream.Close()
				})
				ps1 = p
				return ps1.cs, "", nil
			case 3:
				ps2 = newTestEchoPipeSession(t, 30, nil)
				return ps2.cs, "", nil
			default:
				return newTestEchoPipeSession(t, uint32(10*n), nil).cs, "", nil
			}
		},
	})
	defer tun.Close()

	// Populate both slots 0 and 1 so PoolSize=2 has two active sockets.
	s0, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("OpenProxyStream #1: %v", err)
	}
	s1, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("OpenProxyStream #2: %v", err)
	}
	_ = s0.Close()
	_ = s1.Close()

	if got := dialCalls.Load(); got != 2 {
		t.Fatalf("initial dialCalls = %d, want 2", got)
	}

	// Arm both sockets to die mid-OpenProxyStream; caller must evict both dead
	// slots, re-dial a fresh session (dialCalls == 3), and succeed.
	dropBothOnNextStream.Store(true)
	recovered, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("OpenProxyStream recovery across 2 dead sockets failed: %v", err)
	}
	defer recovered.Close()

	if _, err := recovered.Write([]byte("both-ok")); err != nil {
		t.Fatalf("write recovered stream: %v", err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(recovered, buf); err != nil || string(buf) != "both-ok" {
		t.Fatalf("read recovered stream = %q err=%v", buf, err)
	}
	if !ps0.cs.IsClosed() || !ps1.cs.IsClosed() {
		t.Fatalf("expected both dead sessions evicted/closed: ps0=%v ps1=%v", ps0.cs.IsClosed(), ps1.cs.IsClosed())
	}
	if got := dialCalls.Load(); got != 3 {
		t.Fatalf("dialCalls = %d, want 3 (fresh recovery dial after both slots died)", got)
	}
}

func TestTunnelPoolStalledScaleUpFallsBackToHealthySlot(t *testing.T) {
	t.Parallel()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}
	var dialCalls atomic.Int32
	var ps0 atomic.Pointer[testPipeSession]
	var ps1 atomic.Pointer[testPipeSession]
	scaleEntered := make(chan struct{})
	releaseScale := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(releaseScale) })
	})

	tun := NewTunnel(TunnelOptions{
		ServerAddr: "127.0.0.1:3389",
		PoolSize:   2,
		Logger:     slog.New(slog.DiscardHandler),
		DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
			n := dialCalls.Add(1)
			if n == 1 {
				p0 := newTestEchoPipeSession(t, 1, nil)
				ps0.Store(p0)
				return p0.cs, "", nil
			}
			close(scaleEntered)
			select {
			case <-releaseScale:
			case <-ctx.Done():
				return nil, proto.ErrCatTCPDial, ctx.Err()
			}
			p1 := newTestEchoPipeSession(t, 2, nil)
			ps1.Store(p1)
			return p1.cs, "", nil
		},
	})
	defer tun.Close()

	// Hold stream #1 on slot 0 so stream #2 triggers speculative scale-up.
	c1, err := tun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("OpenProxyStream #1: %v", err)
	}
	defer c1.Close()

	start := time.Now()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 4000*time.Millisecond)
	defer cancel2()
	c2, err := tun.OpenProxyStream(ctx2, rawAddr)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("OpenProxyStream #2 with stalled scale-up failed: %v", err)
	}
	defer c2.Close()

	if elapsed > 2500*time.Millisecond {
		t.Fatalf("OpenProxyStream #2 stalled for %v, want bounded fallback (~500ms, 5x ceiling 2.5s)", elapsed)
	}
	<-scaleEntered

	// Verify c2 works over slot 0.
	if _, err := c2.Write([]byte("slot0-fb")); err != nil {
		t.Fatalf("write c2: %v", err)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "slot0-fb" {
		t.Fatalf("read c2 = %q err=%v", buf, err)
	}

	// Release the background scale-up dial; slot 1 should become populated for subsequent streams.
	releaseOnce.Do(func() { close(releaseScale) })
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c4, err := tun.OpenProxyStream(context.Background(), rawAddr)
		if err != nil {
			t.Fatalf("OpenProxyStream #4: %v", err)
		}
		_ = c4.Close()
		if p1 := ps1.Load(); p1 != nil && p1.streamCount.Load() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if p1 := ps1.Load(); p1 == nil || p1.streamCount.Load() == 0 {
		t.Fatalf("expected background scale-up dial to populate slot 1 for subsequent streams (ps1=%v)", p1)
	}
	if got := dialCalls.Load(); got != 2 {
		t.Fatalf("dialCalls = %d, want 2", got)
	}

	// Tight opCtx deadline (< 500ms scaleWait) must cap scaleWait and still succeed on healthy slot 0.
	var tightCalls atomic.Int32
	tightRelease := make(chan struct{})
	var tightReleaseOnce sync.Once
	t.Cleanup(func() { tightReleaseOnce.Do(func() { close(tightRelease) }) })
	tightTun := NewTunnel(TunnelOptions{
		ServerAddr: "127.0.0.1:3389",
		PoolSize:   2,
		Logger:     slog.New(slog.DiscardHandler),
		DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
			if tightCalls.Add(1) == 1 {
				return newTestEchoPipeSession(t, 11, nil).cs, "", nil
			}
			select {
			case <-tightRelease:
			case <-ctx.Done():
				return nil, proto.ErrCatTCPDial, ctx.Err()
			}
			return newTestEchoPipeSession(t, 12, nil).cs, "", nil
		},
	})
	defer tightTun.Close()

	tc1, err := tightTun.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("tightTun #1: %v", err)
	}
	defer tc1.Close()

	tightCtx, tightCancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer tightCancel()
	tc2, err := tightTun.OpenProxyStream(tightCtx, rawAddr)
	if err != nil {
		t.Fatalf("tightTun #2 with 300ms deadline stalled/failed: %v", err)
	}
	_ = tc2.Close()
	tightReleaseOnce.Do(func() { close(tightRelease) })
}

func TestTunnelPoolCloseZeroGoroutineLeaks(t *testing.T) {
	// Not parallel so runtime.NumGoroutine() is deterministic.
	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}

	runPoolCycle := func() {
		tun := NewTunnel(TunnelOptions{
			ServerAddr: "127.0.0.1:3389",
			PoolSize:   3,
			Logger:     slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				return newTestEchoPipeSession(t, 1, nil).cs, "", nil
			},
		})
		held := make([]net.Conn, 0, 4)
		for i := 0; i < 4; i++ {
			c, err := tun.OpenProxyStream(context.Background(), rawAddr)
			if err != nil {
				t.Fatalf("OpenProxyStream(%d): %v", i, err)
			}
			held = append(held, c)
		}
		for _, c := range held {
			_ = c.Close()
		}
		tun.Close()
	}

	runPoolCycle()
	baseline := runtime.NumGoroutine()

	for i := 0; i < 2; i++ {
		runPoolCycle()
		deadline := time.Now().Add(2 * time.Second)
		for runtime.NumGoroutine() > baseline && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := runtime.NumGoroutine(); got > baseline {
			t.Fatalf("iter %d goroutine leak after Tunnel.Close: got %d, baseline %d", i, got, baseline)
		}
	}
}

func TestPlatformSocketRefusalDoesNotRedial(t *testing.T) {
	refused := errors.New("platform socket policy declined")
	var calls atomic.Int32
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	tun := NewTunnel(TunnelOptions{
		ServerAddr: "127.0.0.1:1", PSK: []byte("platform-socket-fixture"), Insecure: true,
		DialTCP: func(ctx context.Context, address string) (net.Conn, error) {
			calls.Add(1)
			if _, ok := ctx.Deadline(); !ok || address != "127.0.0.1:1" {
				t.Error("missing target or deadline")
			}
			return nil, refused
		},
	})
	defer tun.Close()
	if err := tun.CheckDatagrams(ctx); !errors.Is(err, refused) || calls.Load() != 1 {
		t.Fatalf("platform dial was not authoritative, calls=%d err=%v", calls.Load(), err)
	}
}

func TestDatagramCapabilityTracksLiveSession(t *testing.T) {
	for _, flags := range []uint32{0, 1, 2, 0x800001} {
		t.Run(fmt.Sprintf("flags-%x", flags), func(t *testing.T) {
			key := []byte("fixture-capability")
			addr, pin := startLoopbackControlServer(t, key, proto.SessionGrant{Version: 4, Flags: flags, SessionID: 17})
			tun := NewTunnel(TunnelOptions{ServerAddr: addr, PSK: key, CertPins: []proto.CertPin{pin}, PoolSize: 1})
			defer tun.Close()
			if tun.Status().SupportsUDP {
				t.Fatal("unconnected pool advertised UDP")
			}
			conn, err := tun.OpenProxyStream(t.Context(), []byte{1, 127, 0, 0, 1, 0, 80})
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			if st := tun.Status(); !st.Connected || st.SupportsUDP != (flags&1 != 0) {
				t.Fatalf("live capabilities with flags %x: %+v", flags, st)
			}
			tun.Close()
			if tun.Status().SupportsUDP {
				t.Fatal("closed pool still advertises UDP")
			}
		})
	}
}
