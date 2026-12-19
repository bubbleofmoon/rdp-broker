package e2e

import (
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

type countingTCPProxy struct {
	ln          net.Listener
	upstream    string
	acceptCount atomic.Int32
	mu          sync.Mutex
	conns       []net.Conn
	wg          sync.WaitGroup
}

func startCountingTCPProxy(t *testing.T, upstream string) *countingTCPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &countingTCPProxy{
		ln:       ln,
		upstream: upstream,
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.acceptCount.Add(1)
			up, derr := net.DialTimeout("tcp", upstream, 2*time.Second)
			if derr != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c)
			p.mu.Unlock()

			p.wg.Add(1)
			go func(a, b net.Conn) {
				defer p.wg.Done()
				defer a.Close()
				defer b.Close()
				transport.RelayOptions{}.Relay(a, b)
			}(c, up)
		}
	}()
	t.Cleanup(func() {
		p.Close()
	})
	return p
}

func (p *countingTCPProxy) Addr() string {
	return p.ln.Addr().String()
}

func (p *countingTCPProxy) Count() int32 {
	return p.acceptCount.Load()
}

func (p *countingTCPProxy) WaitCount(t *testing.T, want int32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if p.Count() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("proxy acceptCount = %d, want >= %d", p.Count(), want)
}

func (p *countingTCPProxy) CloseConnAt(t *testing.T, idx int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		if idx < len(p.conns) {
			c := p.conns[idx]
			p.mu.Unlock()
			_ = c.Close()
			return
		}
		p.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("proxy conn[%d] never arrived", idx)
}

func (p *countingTCPProxy) Close() {
	_ = p.ln.Close()
	p.mu.Lock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func startLoopbackEchoTarget(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	var closeOnce sync.Once
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	closeFn := func() {
		closeOnce.Do(func() {
			_ = ln.Close()
			mu.Lock()
			for _, c := range conns {
				_ = c.Close()
			}
			mu.Unlock()
			wg.Wait()
		})
	}
	t.Cleanup(closeFn)
	return ln.Addr().String(), closeFn
}

func waitForIdleStreams(t *testing.T, cl *client.Client) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for cl.Snapshot().ActiveStreams != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("ActiveStreams did not return to 0: %+v", cl.Snapshot())
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestPoolIdleSingleStreamAndPoolOneE2E(t *testing.T) {
	t.Parallel()

	t.Run("default_pool_opens_single_conn_for_idle_and_sequential_streams", func(t *testing.T) {
		logger, _ := newLogger(t)
		target := startTarget(t)
		srv := startServer(t, logger, "")
		proxy := startCountingTCPProxy(t, srv.Addr().String())

		cl := client.New(client.Config{
			ServerAddr: proxy.Addr(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		waitClientConnected(t, cl, 5*time.Second)

		if got := proxy.Count(); got != 1 {
			t.Fatalf("idle TCP connections = %d, want 1", got)
		}

		for i := 0; i < 3; i++ {
			path := fmt.Sprintf("/seq-%d", i)
			want := "hello " + path
			if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), path); got != want {
				t.Fatalf("socksHTTPGet(%s) = %q, want %q", path, got, want)
			}
			// Reading the HTTP body can finish before the SOCKS handler
			// observes EOF. Ensure the next request is actually sequential.
			waitForIdleStreams(t, cl)
		}
		if got := proxy.Count(); got != 1 {
			t.Fatalf("TCP connections after sequential single streams = %d, want 1", got)
		}
	})

	t.Run("pool_one_opens_single_conn_under_concurrency", func(t *testing.T) {
		logger, _ := newLogger(t)
		echoAddr, _ := startLoopbackEchoTarget(t)
		srv := startServer(t, logger, "")
		proxy := startCountingTCPProxy(t, srv.Addr().String())

		cl := client.New(client.Config{
			ServerAddr: proxy.Addr(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
			PoolSize:   1,
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		waitClientConnected(t, cl, 5*time.Second)

		var conns []net.Conn
		for i := 0; i < 4; i++ {
			c := socksConnect(t, cl.Addr().String(), echoAddr)
			conns = append(conns, c)
		}
		for _, c := range conns {
			_ = c.Close()
		}
		if got := proxy.Count(); got != 1 {
			t.Fatalf("PoolSize=1 TCP connections under concurrency = %d, want 1", got)
		}
	})
}

func TestPoolLazyScaleUpAndSingleSocketFailureRecoveryE2E(t *testing.T) {
	t.Parallel()

	for _, limit := range []int{3, 8, 16} {
		t.Run(fmt.Sprintf("pool_%d_lazily_scales_under_concurrent_streams", limit), func(t *testing.T) {
			logger, _ := newLogger(t)
			echoAddr, _ := startLoopbackEchoTarget(t)
			srv := startServer(t, logger, "")
			proxy := startCountingTCPProxy(t, srv.Addr().String())

			cl := client.New(client.Config{
				ServerAddr: proxy.Addr(),
				SOCKSAddr:  "127.0.0.1:0",
				PSK:        testPSK,
				Insecure:   true,
				PoolSize:   limit,
				Logger:     logger,
			})
			if err := cl.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cl.Close() })
			waitClientConnected(t, cl, 5*time.Second)

			held := make([]net.Conn, 0, limit+2)
			defer func() {
				for _, c := range held {
					_ = c.Close()
				}
			}()

			for i := 0; i < limit+2; i++ {
				c := socksConnect(t, cl.Addr().String(), echoAddr)
				held = append(held, c)
				msg := fmt.Sprintf("msg-%d", i)
				if _, err := c.Write([]byte(msg)); err != nil {
					t.Fatalf("write stream %d: %v", i, err)
				}
				buf := make([]byte, len(msg))
				if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
					t.Fatalf("echo stream %d = %q err=%v", i, buf, err)
				}
			}

			proxy.WaitCount(t, int32(limit), 2*time.Second)
			if got := proxy.Count(); int(got) != limit {
				t.Fatalf("proxy acceptCount = %d, want %d", got, limit)
			}
			if snap := cl.Snapshot(); snap.PoolActive != limit || snap.PoolSize != limit {
				t.Fatalf("dashboard shows %d/%d, want %d/%d", snap.PoolActive, snap.PoolSize, limit, limit)
			}
		})
	}

	t.Run("single_socket_drop_preserves_active_stream_on_healthy_pool_socket", func(t *testing.T) {
		logger, _ := newLogger(t)
		echoAddr, _ := startLoopbackEchoTarget(t)
		target := startTarget(t)
		srv := startServer(t, logger, "")
		proxy := startCountingTCPProxy(t, srv.Addr().String())

		cl := client.New(client.Config{
			ServerAddr: proxy.Addr(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
			PoolSize:   2,
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		waitClientConnected(t, cl, 5*time.Second)

		// Stream 1 opens on slot 0 (proxy conn 0).
		c1 := socksConnect(t, cl.Addr().String(), echoAddr)
		// Stream 2 opens while Stream 1 is active -> lazily dials slot 1 (proxy conn 1)
		// and opens Stream 2 on slot 1.
		c2 := socksConnect(t, cl.Addr().String(), echoAddr)
		defer c2.Close()

		proxy.WaitCount(t, 2, 2*time.Second)

		if _, err := c2.Write([]byte("ping1")); err != nil {
			t.Fatalf("c2 write before drop: %v", err)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "ping1" {
			t.Fatalf("c2 read before drop = %q err=%v", buf, err)
		}

		// Close Stream 1, then drop slot 0's underlying TCP socket at the proxy.
		_ = c1.Close()
		proxy.CloseConnAt(t, 0)

		// Active Stream 2 on slot 1 must stay alive and echo cleanly.
		if _, err := c2.Write([]byte("ping2")); err != nil {
			t.Fatalf("c2 write after slot 0 drop: %v", err)
		}
		if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "ping2" {
			t.Fatalf("c2 read after slot 0 drop = %q err=%v", buf, err)
		}

		// New SOCKS5 traffic recovers onto healthy slot 1 / replacement slot 0 without
		// dropping c2.
		if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/recovered"); got != "hello /recovered" {
			t.Fatalf("socksHTTPGet after single-socket drop = %q, want %q", got, "hello /recovered")
		}

		if _, err := c2.Write([]byte("ping3")); err != nil {
			t.Fatalf("c2 write after recovery: %v", err)
		}
		if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "ping3" {
			t.Fatalf("c2 read after recovery = %q err=%v", buf, err)
		}
	})
}

func TestPoolTeardownZeroGoroutineLeakE2E(t *testing.T) {
	runCycle := func() {
		logger, _ := newLogger(t)
		echoAddr, closeEcho := startLoopbackEchoTarget(t)
		srv := startServer(t, logger, "")
		cl := client.New(client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
			PoolSize:   3,
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			closeEcho()
			t.Fatal(err)
		}
		waitClientConnected(t, cl, 5*time.Second)

		var conns []net.Conn
		for i := 0; i < 4; i++ {
			conns = append(conns, socksConnect(t, cl.Addr().String(), echoAddr))
		}
		for _, c := range conns {
			_ = c.Close()
		}
		if err := cl.Close(); err != nil {
			t.Fatalf("cl.Close: %v", err)
		}
		if err := srv.Close(); err != nil {
			t.Fatalf("srv.Close: %v", err)
		}
		closeEcho()
	}

	runCycle()
	baseline := runtime.NumGoroutine()

	for i := 0; i < 2; i++ {
		runCycle()
		assertNoGoroutineLeak(t, baseline)
	}
}
