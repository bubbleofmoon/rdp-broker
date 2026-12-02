package client

import (
	"bytes"
	"context"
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
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

func TestClientConfigValidate(t *testing.T) {
	t.Parallel()

	cfg := Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("psk"),
		Insecure:   true,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Config.Validate() unexpected error: %v", err)
	}

	bad := Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		Insecure:   true,
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("Config{PSK: nil}.Validate() succeeded, want error")
	}

	for _, addr := range []string{"", "   "} {
		for _, allow := range []bool{false, true} {
			emptyCfg := Config{
				ServerAddr:            "127.0.0.1:1",
				SOCKSAddr:             addr,
				AllowNonLoopbackSOCKS: allow,
				PSK:                   []byte("psk"),
				Insecure:              true,
			}
			err := emptyCfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "empty -socks address") {
				t.Fatalf("Config{SOCKSAddr:%q, AllowNonLoopbackSOCKS:%v}.Validate() err = %v, want empty -socks address", addr, allow, err)
			}
		}
	}

	for _, addr := range []string{":0", ":1080", "0.0.0.0:1080", "[::]:1080", "192.0.2.50:1080"} {
		nonLoop := Config{
			ServerAddr: "127.0.0.1:1",
			SOCKSAddr:  addr,
			PSK:        []byte("psk"),
			Insecure:   true,
		}
		if err := nonLoop.Validate(); err == nil {
			t.Fatalf("Config{SOCKSAddr:%q}.Validate() succeeded without AllowNonLoopbackSOCKS", addr)
		}
		nonLoop.AllowNonLoopbackSOCKS = true
		if err := nonLoop.Validate(); err != nil {
			t.Fatalf("Config{SOCKSAddr:%q, AllowNonLoopbackSOCKS:true}.Validate() err: %v", addr, err)
		}
	}

	// Malformed SOCKSAddr must fail even with AllowNonLoopbackSOCKS=true.
	for _, badAddr := range []string{"not-a-host-port", "127.0.0.1"} {
		badSOCKS := Config{
			ServerAddr:            "127.0.0.1:1",
			SOCKSAddr:             badAddr,
			AllowNonLoopbackSOCKS: true,
			PSK:                   []byte("psk"),
			Insecure:              true,
		}
		if err := badSOCKS.Validate(); err == nil {
			t.Fatalf("Config{SOCKSAddr:%q, AllowNonLoopbackSOCKS:true}.Validate() succeeded, want error", badAddr)
		}
	}
}

func TestClientSOCKS5SeamErrors(t *testing.T) {
	t.Parallel()

	t.Run("start_requires_pin_or_insecure", func(t *testing.T) {
		cl := New(Config{
			ServerAddr: "127.0.0.1:1",
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("psk"),
			Logger:     log.New(io.Discard, "", 0),
		})
		defer cl.Close()
		if err := cl.Start(); err == nil {
			t.Fatal("Start succeeded without CertPins or Insecure")
		}
		if cl.Addr() != nil {
			t.Fatalf("Addr() = %v, want nil when Start fails", cl.Addr())
		}
	})

	t.Run("socks5_connect_replies_0x01_when_tunnel_unreachable", func(t *testing.T) {
		deadLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddr := deadLn.Addr().String()
		_ = deadLn.Close()

		cl := New(Config{
			ServerAddr: deadAddr,
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("psk"),
			Insecure:   true,
			Logger:     log.New(io.Discard, "", 0),
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer cl.Close()

		conn, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		var method [2]byte
		if _, err := io.ReadFull(conn, method[:]); err != nil || method != [2]byte{0x05, 0x00} {
			t.Fatalf("method = %x err=%v", method, err)
		}
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50})
		var rep [10]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if rep[1] != 0x01 {
			t.Fatalf("SOCKS5 reply code = %#x, want 0x01 (general failure)", rep[1])
		}
	})
}

type syncLogWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncLogWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestClientLogLevelValidationAndStructuredLogStore(t *testing.T) {
	t.Parallel()

	badCfg := Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("client-secret-psk"),
		Insecure:   true,
		LogLevel:   "trace",
	}
	if err := badCfg.Validate(); err == nil {
		t.Fatal("Validate() succeeded with invalid LogLevel \"trace\"")
	}

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	// Info level filters out debug entries while bridging legacy Logger.
	infoBuf := &syncLogWriter{}
	clInfo := New(Config{
		ServerAddr: deadAddr,
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("client-secret-psk"),
		Insecure:   true,
		LogLevel:   "info",
		Logger:     log.New(infoBuf, "", 0),
	})
	if err := clInfo.Start(); err != nil {
		t.Fatalf("clInfo.Start: %v", err)
	}
	_ = clInfo.Close()

	if clInfo.LogStore() == nil {
		t.Fatal("clInfo.LogStore() = nil")
	}
	for _, e := range clInfo.LogStore().Entries() {
		if e.Level == "DEBUG" {
			t.Fatalf("unexpected DEBUG log entry at info level: %+v", e)
		}
	}
	if !strings.Contains(infoBuf.String(), "SOCKS5 proxy listening") {
		t.Fatalf("legacy Logger buffer missing SOCKS5 listening log:\n%s", infoBuf.String())
	}

	// Debug level emits DEBUG entries into LogStore and strips PSK if logged.
	dbgBuf := &syncLogWriter{}
	clDbg := New(Config{
		ServerAddr: deadAddr,
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("client-secret-psk"),
		Insecure:   true,
		LogLevel:   "debug",
		Logger:     log.New(dbgBuf, "", 0),
	})
	if err := clDbg.Start(); err != nil {
		t.Fatalf("clDbg.Start: %v", err)
	}
	clDbg.LogStore().Logger("client").Debug("secret leak probe", "psk", "client-secret-psk")
	_ = clDbg.Close()

	var sawDebug bool
	for _, e := range clDbg.LogStore().Entries() {
		if e.Level == "DEBUG" {
			sawDebug = true
		}
		if strings.Contains(e.FormatPlain(), "client-secret-psk") {
			t.Fatalf("LogStore leaked PSK in entry: %+v", e)
		}
	}
	if !sawDebug {
		t.Fatal("expected at least one DEBUG log entry when LogLevel=debug")
	}
}

func TestClientCloseCancelsInFlightConnectAndHalfOpenSOCKS5(t *testing.T) {
	t.Parallel()

	tarpitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tarpitLn.Close()

	accepted := make(chan net.Conn, 4)
	var tarpitMu sync.Mutex
	var tarpitConns []net.Conn
	defer func() {
		tarpitMu.Lock()
		for _, c := range tarpitConns {
			_ = c.Close()
		}
		tarpitMu.Unlock()
	}()
	go func() {
		for {
			c, err := tarpitLn.Accept()
			if err != nil {
				return
			}
			tarpitMu.Lock()
			tarpitConns = append(tarpitConns, c)
			tarpitMu.Unlock()
			accepted <- c
		}
	}()

	cl := New(Config{
		ServerAddr: tarpitLn.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("psk"),
		Insecure:   true,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Wait for Start()'s initial ensureRouter() to dial and block in handshake.
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		_ = cl.Close()
		t.Fatal("client never dialed server")
	}

	// Open a half-open SOCKS5 client (sends 1 byte and stalls).
	halfOpen, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
	if err != nil {
		_ = cl.Close()
		t.Fatal(err)
	}
	defer halfOpen.Close()
	_, _ = halfOpen.Write([]byte{0x05})

	// Open a second SOCKS5 client that finishes local greeting+CONNECT and waits on ensureRouter().
	waitingSocks, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
	if err != nil {
		_ = cl.Close()
		t.Fatal(err)
	}
	defer waitingSocks.Close()
	_, _ = waitingSocks.Write([]byte{0x05, 0x01, 0x00})
	var method [2]byte
	if _, err := io.ReadFull(waitingSocks, method[:]); err != nil {
		_ = cl.Close()
		t.Fatal(err)
	}
	_, _ = waitingSocks.Write([]byte{0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50})

	// Give handleSOCKS5 a moment to enter ensureRouter() / AcceptSOCKS5().
	time.Sleep(30 * time.Millisecond)

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- cl.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Client.Close: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Client.Close() hung or deadlocked with in-flight connect and half-open SOCKS5")
	}
}

func TestClientDialContextCancellationDoesNotQueueReconnects(t *testing.T) {
	t.Parallel()

	tarpitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tarpitLn.Close()

	var acceptCount atomic.Int32
	var mu sync.Mutex
	var conns []net.Conn
	firstAccepted := make(chan struct{})
	var firstOnce sync.Once
	go func() {
		for {
			c, err := tarpitLn.Accept()
			if err != nil {
				return
			}
			acceptCount.Add(1)
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			firstOnce.Do(func() { close(firstAccepted) })
		}
	}()
	defer func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	cl := New(Config{
		ServerAddr: tarpitLn.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("psk"),
		Insecure:   true,
		Logger:     log.New(io.Discard, "", 0),
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer cl.Close()

	select {
	case <-firstAccepted:
	case <-time.After(2 * time.Second):
		t.Fatal("initial connect never dialed server")
	}

	const callers = 5
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	start := time.Now()
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			_, derr := cl.DialContext(ctx, "tcp", "example.com:80")
			errs <- derr
		}()
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("canceled DialContext callers took %v, want fast return", elapsed)
	}
	close(errs)
	for derr := range errs {
		if !errors.Is(derr, context.DeadlineExceeded) {
			t.Fatalf("DialContext err = %v, want context.DeadlineExceeded", derr)
		}
	}

	// Dropping the stalled server-side socket must NOT trigger queued reconnect dials from the 5 canceled callers.
	mu.Lock()
	for _, c := range conns {
		_ = c.Close()
	}
	mu.Unlock()
	time.Sleep(80 * time.Millisecond)

	if got := acceptCount.Load(); got != 1 {
		t.Fatalf("server saw %d dial attempts after canceled callers, want 1 (singleflight)", got)
	}
}

func TestClientSOCKS5AdmissionCap(t *testing.T) {
	t.Parallel()

	if err := (Config{
		ServerAddr:    "127.0.0.1:1",
		SOCKSAddr:     "127.0.0.1:0",
		PSK:           []byte("psk"),
		Insecure:      true,
		MaxSOCKSConns: -1,
	}).Validate(); err == nil {
		t.Fatal("expected error for negative MaxSOCKSConns")
	}

	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	cl := New(Config{
		ServerAddr:    deadAddr,
		SOCKSAddr:     "127.0.0.1:0",
		PSK:           []byte("psk"),
		Insecure:      true,
		MaxSOCKSConns: 2,
		Logger:        log.New(io.Discard, "", 0),
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer cl.Close()

	// Occupy both SOCKS5 slots with half-open handshakes.
	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte{0x05})
		held = append(held, c)
	}
	time.Sleep(40 * time.Millisecond)

	// 3rd connection must be rejected/closed immediately while cap is full.
	extra, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetDeadline(time.Now().Add(time.Second))
	_, _ = extra.Write([]byte{0x05, 0x01, 0x00})
	var buf [2]byte
	if _, err := io.ReadFull(extra, buf[:]); err == nil {
		t.Fatalf("3rd SOCKS5 connection got %x while cap=2 was full, want immediate close", buf)
	}
	_ = held
}

func newTestPipeClientSession(t *testing.T, id uint32) (*transport.ClientSession, func()) {
	t.Helper()
	cConn, sConn := net.Pipe()
	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: id}
	srvReady := make(chan *transport.ServerSession, 1)
	go func() {
		ss, err := transport.OpenServerSession(sConn, grant, log.New(io.Discard, "", 0))
		if err != nil {
			_ = sConn.Close()
			return
		}
		srvReady <- ss
	}()
	gotGrant, err := proto.ReadSessionGrant(cConn)
	if err != nil {
		_ = cConn.Close()
		_ = sConn.Close()
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := transport.DialClientSession(cConn, gotGrant, transport.ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		_ = cConn.Close()
		_ = sConn.Close()
		t.Fatalf("DialClientSession: %v", err)
	}
	var ss *transport.ServerSession
	select {
	case ss = <-srvReady:
	case <-time.After(2 * time.Second):
		_ = cs.Close()
		_ = sConn.Close()
		t.Fatal("timed out waiting for OpenServerSession")
	}
	cleanup := func() {
		_ = cs.Close()
		_ = ss.Close()
		_ = cConn.Close()
		_ = sConn.Close()
	}
	t.Cleanup(cleanup)
	return cs, cleanup
}

func TestTunnelSupersededReconnectDoesNotPublishStaleSession(t *testing.T) {
	t.Parallel()

	cfg := Config{
		ServerAddr: "127.0.0.1:3389",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("superseded-psk"),
		Insecure:   true,
	}

	t.Run("superseded_attempt_with_uncanceled_ctx_not_published", func(t *testing.T) {
		s1, _ := newTestPipeClientSession(t, 1)
		tun := newTunnel(cfg, log.New(io.Discard, "", 0), nil, nil)
		defer tun.close()

		tun.connectFn = func(context.Context, Config) (*transport.ClientSession, proto.ErrorCategory, error) {
			return s1, "", nil
		}

		// Simulate the exact race window where beginReconnect cleared t.inFlight
		// before attempt1's attemptCtx was canceled.
		staleAttempt := &dialAttempt{done: make(chan struct{}), ctx: context.Background()}
		tun.wg.Add(1)
		tun.runDialAttempt(staleAttempt, staleAttempt.ctx, func() {}, cfg)

		if staleAttempt.sess != nil {
			t.Fatalf("staleAttempt.sess = %v, want nil when superseded", staleAttempt.sess)
		}
		if staleAttempt.err == nil {
			t.Fatal("staleAttempt.err = nil, want non-nil error")
		}
		if !s1.IsClosed() {
			t.Fatal("superseded ClientSession s1 was not closed")
		}
		tun.mu.Lock()
		published := tun.sess
		tun.mu.Unlock()
		if published != nil {
			t.Fatalf("tun.sess = %v, want nil (must not publish superseded session)", published)
		}
	})

	t.Run("reconnect_replaces_in_flight_attempt_and_publishes_new_session", func(t *testing.T) {
		s1, _ := newTestPipeClientSession(t, 101)
		s2, _ := newTestPipeClientSession(t, 202)
		tun := newTunnel(cfg, log.New(io.Discard, "", 0), nil, nil)
		defer tun.close()

		attempt1Entered := make(chan struct{})
		releaseAttempt1 := make(chan struct{})
		var calls atomic.Int32
		tun.connectFn = func(ctx context.Context, _ Config) (*transport.ClientSession, proto.ErrorCategory, error) {
			if calls.Add(1) == 1 {
				close(attempt1Entered)
				<-releaseAttempt1
				return s1, "", nil
			}
			return s2, "", nil
		}

		type ensureRes struct {
			sess *transport.ClientSession
			err  error
		}
		res1Ch := make(chan ensureRes, 1)
		go func() {
			s, err := tun.ensureSession(context.Background())
			res1Ch <- ensureRes{sess: s, err: err}
		}()

		<-attempt1Entered
		if err := tun.beginReconnect(); err != nil {
			t.Fatalf("beginReconnect: %v", err)
		}

		got2, err := tun.ensureSession(context.Background())
		if err != nil {
			t.Fatalf("ensureSession #2: %v", err)
		}
		if got2 != s2 {
			t.Fatalf("ensureSession #2 returned session %v, want s2 (%v)", got2, s2)
		}

		close(releaseAttempt1)
		res1 := <-res1Ch
		if res1.err == nil || res1.sess != nil {
			t.Fatalf("superseded ensureSession #1 = (%v, %v), want (nil, error)", res1.sess, res1.err)
		}
		if !s1.IsClosed() {
			t.Fatal("superseded session s1 was not closed")
		}
		gotCurrent, err := tun.ensureSession(context.Background())
		if err != nil || gotCurrent != s2 {
			t.Fatalf("subsequent ensureSession = (%v, %v), want s2", gotCurrent, err)
		}
	})
}

func TestClientStartSetsConnectingSynchronously(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var connsMu sync.Mutex
	var held []net.Conn
	defer func() {
		connsMu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		connsMu.Unlock()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			held = append(held, c)
			connsMu.Unlock()
		}
	}()

	for i := 0; i < 10; i++ {
		cl := New(Config{
			ServerAddr: ln.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("start-race-psk"),
			Insecure:   true,
			Logger:     log.New(io.Discard, "", 0),
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("iter %d Start: %v", i, err)
		}
		snap := cl.Snapshot()
		_ = cl.Close()
		if snap.State != StateConnecting {
			t.Fatalf("iter %d immediate Snapshot().State after Start() = %q, want %q", i, snap.State, StateConnecting)
		}
	}
}
