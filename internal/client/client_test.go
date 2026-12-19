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

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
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

func TestClientConfigPoolSizeValidation(t *testing.T) {
	t.Parallel()

	base := func(pool int) Config {
		return Config{
			ServerAddr: "127.0.0.1:3389",
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("pool-cfg-psk"),
			Insecure:   true,
			PoolSize:   pool,
		}
	}

	for _, okPool := range []int{0, 1, 2, 8, 16} {
		if err := base(okPool).Validate(); err != nil {
			t.Fatalf("Validate(PoolSize=%d) = %v, want nil", okPool, err)
		}
	}
	for _, badPool := range []int{-1, 17} {
		if err := base(badPool).Validate(); err == nil {
			t.Fatalf("Validate(PoolSize=%d) = nil, want error", badPool)
		}
	}
}

func TestClientConfigRejectsBadServerAndSOCKSAndMasksNonLoopbackSOCKS(t *testing.T) {
	t.Parallel()

	badServer := Config{ServerAddr: "bad-host", SOCKSAddr: "127.0.0.1:1080", PSK: []byte("psk"), Insecure: true}
	if err := badServer.Validate(); err == nil {
		t.Fatal("expected invalid ServerAddr to fail Validate")
	}
	badSOCKS := Config{ServerAddr: "127.0.0.1:3389", SOCKSAddr: "127.0.0.1:abc", PSK: []byte("psk"), Insecure: true}
	if err := badSOCKS.Validate(); err == nil {
		t.Fatal("expected non-numeric SOCKSAddr port to fail Validate")
	}

	snap := ClientStatusSnapshot{
		ServerAddr: "198.51.100.10:3389",
		SOCKSAddr:  "0.0.0.0:1080",
	}
	masked := snap.Redacted(nil, true)
	if masked.SOCKSAddr == "0.0.0.0:1080" || !strings.HasSuffix(masked.SOCKSAddr, ":1080") {
		t.Fatalf("Redacted(privacy=true).SOCKSAddr = %q, want masked IP with :1080", masked.SOCKSAddr)
	}
}

type clientTransientAcceptListener struct {
	net.Listener
	errsRemaining atomic.Int32
	acceptedOnce  sync.Once
	acceptedCh    chan struct{}
}

func (l *clientTransientAcceptListener) Accept() (net.Conn, error) {
	if l.errsRemaining.Add(-1) >= 0 {
		return nil, errors.New("simulated EMFILE transient accept failure")
	}
	conn, err := l.Listener.Accept()
	if err == nil && l.acceptedCh != nil {
		l.acceptedOnce.Do(func() { close(l.acceptedCh) })
	}
	return conn, err
}

func TestClientStartWarnsOnShortPSK(t *testing.T) {
	t.Parallel()

	const shortPSK = "tiny-psk"
	var logBuf bytes.Buffer
	c := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte(shortPSK),
		Insecure:   true,
		Logger:     log.New(&logBuf, "", 0),
	})
	if err := c.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	_ = c.Close()

	logs := logBuf.String()
	if !strings.Contains(logs, "shorter than recommended minimum") {
		t.Fatalf("expected short-PSK warning in logs, got:\n%s", logs)
	}
	if strings.Contains(logs, shortPSK) {
		t.Fatalf("short PSK value leaked in warning logs:\n%s", logs)
	}
}

type terminalAcceptListener struct {
	net.Listener
	err   error
	calls atomic.Int32
}

func (l *terminalAcceptListener) Accept() (net.Conn, error) {
	l.calls.Add(1)
	return nil, l.err
}

func testTerminalAcceptError(t *testing.T, acceptErr error) {
	t.Parallel()
	ln := &terminalAcceptListener{err: &net.OpError{Op: "accept", Net: "tcp", Err: acceptErr}}
	srv := New(Config{PSK: []byte("terminal-accept-test")})
	t.Cleanup(func() { _ = srv.Close() })
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		srv.acceptLoop(ln)
	}()
	select {
	case <-srv.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("terminal Accept error did not signal shutdown")
	}
	if err := srv.Err(); !errors.Is(err, acceptErr) {
		t.Fatalf("Err() = %v, want %v", err, acceptErr)
	}
	if calls := ln.calls.Load(); calls != 1 {
		t.Fatalf("Accept called %d times, want 1", calls)
	}
}

func TestClientDoneReportsUnexpectedListenerClose(t *testing.T) {
	t.Parallel()
	c := New(Config{ServerAddr: "127.0.0.1:1", SOCKSAddr: "127.0.0.1:0", PSK: []byte("test-psk"), Insecure: true})
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	if err := c.ln.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("client did not stop after its listener closed")
	}
	if err := c.Err(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Client.Err() = %v, want net.ErrClosed", err)
	}
}

func TestClientAcceptLoopRetriesTransientNonTimeoutError(t *testing.T) {
	t.Parallel()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &clientTransientAcceptListener{
		Listener:   rawLn,
		acceptedCh: make(chan struct{}),
	}
	wrapped.errsRemaining.Store(13)

	var logBuf bytes.Buffer
	c := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("0123456789abcdef-strong-psk"),
		Insecure:   true,
		Logger:     log.New(&logBuf, "", 0),
	})
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.acceptLoop(wrapped)
	}()

	conn, err := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
	if err != nil {
		_ = rawLn.Close()
		_ = c.Close()
		t.Fatalf("Dial after transient Accept error: %v", err)
	}
	select {
	case <-wrapped.acceptedCh:
	case <-time.After(15 * time.Second):
		_ = conn.Close()
		_ = rawLn.Close()
		_ = c.Close()
		t.Fatal("timed out waiting for acceptLoop to accept after transient Accept errors")
	}
	_ = conn.Close()
	_ = rawLn.Close()
	_ = c.Close()

	if !strings.Contains(logBuf.String(), "SOCKS5 Accept error; retrying") {
		t.Fatalf("expected retry warning log, got:\n%s", logBuf.String())
	}
}

func TestVerifyLoopbackListenerAddr(t *testing.T) {
	t.Parallel()

	for _, okAddr := range []net.Addr{
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1080},
		&net.TCPAddr{IP: net.ParseIP("::1"), Port: 1080},
		&net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 1080},
	} {
		if err := adminapi.VerifyLoopbackListenerAddr(okAddr); err != nil {
			t.Fatalf("VerifyLoopbackListenerAddr(%v) = %v, want nil", okAddr, err)
		}
	}
	for _, badAddr := range []net.Addr{
		nil,
		&net.TCPAddr{IP: net.ParseIP("192.0.2.50"), Port: 1080},
		&net.TCPAddr{IP: net.IPv4zero, Port: 1080},
		&net.TCPAddr{IP: net.IPv6zero, Port: 1080},
	} {
		if err := adminapi.VerifyLoopbackListenerAddr(badAddr); err == nil {
			t.Fatalf("VerifyLoopbackListenerAddr(%v) = nil, want error", badAddr)
		}
	}
}
