package e2e

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func leakedTunnelGoroutines() (int, string) {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	stacks := string(buf[:n])
	var leaked []string
	for _, block := range strings.Split(stacks, "\n\n") {
		if strings.Contains(block, "github.com/bubbleofmoon/rdp-broker/internal/client.") ||
			strings.Contains(block, "github.com/bubbleofmoon/rdp-broker/internal/server.") ||
			strings.Contains(block, "github.com/bubbleofmoon/rdp-broker/internal/transport.") ||
			strings.Contains(block, "github.com/bubbleofmoon/rdp-broker/internal/proto.") {
			leaked = append(leaked, block)
		}
	}
	return len(leaked), strings.Join(leaked, "\n\n")
}

func assertNoGoroutineLeak(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		runtime.Gosched()
		count := runtime.NumGoroutine()
		leakedCount, leakedStacks := leakedTunnelGoroutines()
		if leakedCount == 0 && count <= baseline {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			t.Fatalf("goroutine leak after teardown: num=%d baseline=%d leaked_tunnel=%d\n--- leaked tunnel stacks ---\n%s\n--- all stacks ---\n%s",
				count, baseline, leakedCount, leakedStacks, string(buf[:n]))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestTeardownNoGoroutineLeak verifies that Client.Close() and Server.Close()
// join all background monitor, replay-cleanup, hop-pool, session, relay, and
// SOCKS5 goroutines back to baseline without leaks.
func TestTeardownNoGoroutineLeak(t *testing.T) {
	runCycle := func() {
		logger, _ := newLogger(t)
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))

		decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			ts.Close()
			t.Fatal(err)
		}
		var decoyWg sync.WaitGroup
		decoyWg.Add(1)
		go func() {
			defer decoyWg.Done()
			for {
				c, err := decoyLn.Accept()
				if err != nil {
					return
				}
				decoyWg.Add(1)
				go func(c net.Conn) {
					defer decoyWg.Done()
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					if _, err := proto.ReadTPKT(c); err != nil {
						return
					}
					_, _ = c.Write(proto.X224ConnConfirm)
					buf := make([]byte, 512)
					if _, err := c.Read(buf); err == nil {
						_, _ = c.Write([]byte("DECOY-BANNER"))
					}
				}(c)
			}
		}()

		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			FallbackAddr: decoyLn.Addr().String(),
			PSK:          testPSK,
			UDPPorts:     "42200-42219",
			HopInterval:  5 * time.Second,
			AllowPrivate: true,
			Logger:       logger,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}

		cl := client.New(client.Config{
			ServerAddr:  srv.Addr().String(),
			SOCKSAddr:   "127.0.0.1:0",
			PSK:         testPSK,
			Insecure:    true,
			ProbeJitter: fastTestProbeJitter,
			Logger:      logger,
		})
		if err := cl.Start(); err != nil {
			_ = srv.Close()
			t.Fatal(err)
		}

		// 1. Active SOCKS5 -> HTTP GET over UDP data plane.
		if got := socksHTTPGet(t, cl.Addr().String(), ts.Listener.Addr().String(), "/leak-check"); got != "ok" {
			t.Fatalf("socksHTTPGet = %q, want ok", got)
		}

		// 2. Active unauthenticated probe spliced to decoy.
		probeConn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = probeConn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = probeConn.Write(proto.X224ConnReq)
		cc := make([]byte, 19)
		_, _ = io.ReadFull(probeConn, cc)
		_, _ = probeConn.Write(bogusClientHello())
		banner := make([]byte, len("DECOY-BANNER"))
		_, _ = io.ReadFull(probeConn, banner)
		if !bytes.Equal(banner, []byte("DECOY-BANNER")) {
			_ = probeConn.Close()
			t.Fatalf("decoy banner = %q", banner)
		}
		_ = probeConn.Close()

		// 3. Half-open SOCKS5 client left open across Close().
		halfOpen, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = halfOpen.Write([]byte{0x05})

		if err := cl.Close(); err != nil {
			t.Fatalf("cl.Close: %v", err)
		}
		_ = halfOpen.Close()
		if err := srv.Close(); err != nil {
			t.Fatalf("srv.Close: %v", err)
		}
		ts.Close()
		_ = decoyLn.Close()
		decoyWg.Wait()
	}

	// Warm up one cycle so one-time runtime/std-lib worker pools are initialized
	// before capturing baseline.
	runCycle()
	baseline := runtime.NumGoroutine()

	for i := 0; i < 2; i++ {
		runCycle()
		assertNoGoroutineLeak(t, baseline)
	}
}

// TestTeardownCancelsInFlightConnectAndHalfOpenSOCKS5 verifies end-to-end that
// Client.Close() cancels a stalled tunnel handshake promptly without leaking
// goroutines.
func TestTeardownCancelsInFlightConnectAndHalfOpenSOCKS5(t *testing.T) {
	tarpitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var tarpitMu sync.Mutex
	var tarpitConns []net.Conn
	accepted := make(chan struct{}, 4)
	var tarpitWg sync.WaitGroup
	tarpitWg.Add(1)
	go func() {
		defer tarpitWg.Done()
		for {
			c, err := tarpitLn.Accept()
			if err != nil {
				return
			}
			tarpitMu.Lock()
			tarpitConns = append(tarpitConns, c)
			tarpitMu.Unlock()
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}()

	baseline := runtime.NumGoroutine()
	logger, _ := newLogger(t)
	cl := client.New(client.Config{
		ServerAddr: tarpitLn.Addr().String(),
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        testPSK,
		Insecure:   true,
		Logger:     logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		_ = cl.Close()
		t.Fatal("client never dialed tarpit server")
	}

	halfOpen, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
	if err != nil {
		_ = cl.Close()
		t.Fatal(err)
	}
	_, _ = halfOpen.Write([]byte{0x05})

	closeStart := time.Now()
	if err := cl.Close(); err != nil {
		t.Fatalf("cl.Close: %v", err)
	}
	if elapsed := time.Since(closeStart); elapsed > time.Second {
		t.Fatalf("cl.Close took %v, want < 1s", elapsed)
	}

	_ = halfOpen.Close()
	_ = tarpitLn.Close()
	tarpitMu.Lock()
	for _, c := range tarpitConns {
		_ = c.Close()
	}
	tarpitMu.Unlock()
	tarpitWg.Wait()

	assertNoGoroutineLeak(t, baseline)
}
