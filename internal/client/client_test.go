package client

import (
	"bytes"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

func TestClientConfigValidateTransportMode(t *testing.T) {
	t.Parallel()

	valid := []transport.TransportMode{"", "auto", "AUTO", " udp ", "tcp", transport.TransportAuto, transport.TransportUDP, transport.TransportTCP}
	for _, mode := range valid {
		cfg := Config{
			ServerAddr: "127.0.0.1:1",
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        []byte("psk"),
			Insecure:   true,
			Transport:  mode,
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Config{Transport: %q}.Validate() unexpected error: %v", mode, err)
		}
	}

	cfg := Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("psk"),
		Insecure:   true,
		Transport:  "quic",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Config{Transport: \"quic\"}.Validate() succeeded, want error")
	}

	cl := New(cfg)
	defer cl.Close()
	if err := cl.Start(); err == nil {
		t.Fatal("Start succeeded with invalid Transport \"quic\"")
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
