package transport

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

var poolTestAddr = []byte{1, 127, 0, 0, 1, 0, 80}

func TestPoolBurstAndIdleCollection(t *testing.T) {
	if extraSessionIdle != 5*time.Minute || DefaultPoolSize != 8 || MaxPoolSize != 16 {
		t.Fatal("unexpected pool defaults")
	}
	for _, limit := range []int{8, 16} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			var calls, pending, peak atomic.Int32
			barrier := make(chan struct{})
			var once sync.Once
			tun := NewTunnel(TunnelOptions{PoolSize: limit, Logger: slog.New(slog.DiscardHandler), DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				id := calls.Add(1)
				n := pending.Add(1)
				defer pending.Add(-1)
				for {
					old := peak.Load()
					if old >= n || peak.CompareAndSwap(old, n) {
						break
					}
				}
				if id > 1 {
					if n == maxParallelScale {
						once.Do(func() { close(barrier) })
					}
					select {
					case <-barrier:
					case <-ctx.Done():
						return nil, "", ctx.Err()
					}
				}
				return newTestEchoPipeSession(t, uint32(id), nil).cs, "", nil
			}})
			defer tun.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			var wg sync.WaitGroup
			conns := make([]net.Conn, limit*2)
			for i := range conns {
				wg.Go(func() {
					conn, err := tun.OpenProxyStream(ctx, poolTestAddr)
					if err != nil {
						t.Errorf("burst stream %d: %v", i, err)
						return
					}
					conns[i] = conn
				})
			}
			wg.Wait()
			if t.Failed() {
				return
			}
			if st := tun.Status(); st.PoolActive != limit || st.PoolSize != limit || int(calls.Load()) != limit || peak.Load() != maxParallelScale {
				t.Fatalf("active/limit %d/%d dials %d peak %d", st.PoolActive, st.PoolSize, calls.Load(), peak.Load())
			}
			for i, conn := range conns {
				if i != 0 {
					_ = conn.Close()
				}
			}
			now := time.Now()
			tun.pruneIdle(now.Add(4 * time.Minute))
			if tun.Status().PoolActive != limit {
				t.Fatal("collected idle sessions too soon")
			}
			tun.pruneIdle(now.Add(5 * time.Minute))
			if tun.Status().PoolActive != 1 {
				t.Fatal("did not shrink to the one active session")
			}
			if _, err := conns[0].Write([]byte("ok")); err != nil {
				t.Fatal(err)
			}
			var buf [2]byte
			if _, err := io.ReadFull(conns[0], buf[:]); err != nil || string(buf[:]) != "ok" {
				t.Fatalf("busy stream lost after pruning: %v", err)
			}
			next, err := tun.OpenProxyStream(ctx, poolTestAddr)
			if err != nil || tun.Status().PoolActive != 2 {
				t.Fatalf("did not grow again: %v", err)
			}
			_ = next.Close()
			_ = conns[0].Close()
			tun.pruneIdle(time.Now().Add(6 * time.Minute))
			if tun.Status().PoolActive != 1 {
				t.Fatal("fully idle client must keep one healthy session")
			}
		})
	}
}

func TestPoolPrefersQuietSessionForNewStream(t *testing.T) {
	var calls atomic.Uint32
	tun := NewTunnel(TunnelOptions{PoolSize: 2, DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
		return newTestEchoPipeSession(t, calls.Add(1), nil).cs, "", nil
	}})
	defer tun.Close()
	open := func() *pooledStream {
		c, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c.(*pooledStream)
	}
	a, b := open(), open()
	if a.slot == b.slot {
		t.Fatal("did not expand pool")
	}
	buf := make([]byte, 32<<10)
	for range 8 {
		if _, err := a.Write(buf); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(a, buf); err != nil {
			t.Fatal(err)
		}
	}
	if open().slot != b.slot {
		t.Fatal("new stream assigned to busy session")
	}
	if a.slot.traffic.sample(time.Now().Add(2*time.Second), 0) != 0 {
		t.Fatal("stale load continued to penalize a session")
	}
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestParallelPoolDialsCanceledByClose(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{}, maxParallelScale)
	tun := NewTunnel(TunnelOptions{PoolSize: 16, DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
		if calls.Add(1) == 1 {
			return newTestEchoPipeSession(t, 1, nil).cs, "", nil
		}
		entered <- struct{}{}
		<-ctx.Done()
		return nil, "", ctx.Err()
	}})
	defer tun.Close()
	warm, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer warm.Close()
	var wg sync.WaitGroup
	for range maxParallelScale {
		wg.Go(func() {
			conn, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
			if err == nil {
				_ = conn.Close()
				t.Error("opened stream after close")
			}
		})
	}
	for range maxParallelScale {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("not scaling in parallel")
		}
	}
	tun.Close()
	wg.Wait()
	if st := tun.Status(); st.PoolActive != 0 || !st.Closed || st.Connecting {
		t.Fatalf("pool still active after close: %+v", st)
	}
}

func TestBusyOpenQueueRetriesBeforeTargetSubmission(t *testing.T) {
	t.Parallel()
	var submissions, attempts atomic.Int32
	// Give the first healthy mux a queue without a reader. It must never
	// receive a target header if the request times out in the local queue.
	tun := NewTunnel(TunnelOptions{PoolSize: 2, DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
		id := attempts.Add(1)
		ps := newTestEchoPipeSession(t, uint32(id), func(conn net.Conn, _ string) {
			defer conn.Close()
			submissions.Add(1)
			_ = proto.WriteProxyDialStatus(conn, true)
		})
		if id == 1 {
			return &ClientSession{tcpMux: ps.cs.tcpMux, closed: make(chan struct{}), openCh: make(chan *openReq)}, "", nil
		}
		return ps.cs, "", nil
	}})
	defer tun.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := tun.OpenProxyStream(ctx, poolTestAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if attempts.Load() != 2 || submissions.Load() != 1 {
		t.Fatal("expected exactly one target submission on a fresh session")
	}
}

func TestPoolNeverRetriesTargetRefusal(t *testing.T) {
	var submissions, attempts atomic.Uint32
	tun := NewTunnel(TunnelOptions{PoolSize: 16, DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
		ps := newTestEchoPipeSession(t, attempts.Add(1), func(conn net.Conn, _ string) {
			defer conn.Close()
			submissions.Add(1)
			_ = proto.WriteProxyDialStatus(conn, false)
		})
		return ps.cs, "", nil
	}})
	defer tun.Close()
	if _, err := tun.OpenProxyStream(context.Background(), poolTestAddr); !errors.Is(err, proto.ErrTargetUnreachable) {
		t.Fatalf("refusal: %v", err)
	}
	if attempts.Load() != 1 || submissions.Load() != 1 {
		t.Fatal("refused target was retried")
	}
}

func TestCompletedTransferDoesNotBiasFollowingBurst(t *testing.T) {
	// The single-download phase ends before the four simultaneous streams.
	// With a cap of two they should split evenly, even on a warm session.
	var opened [2]atomic.Int32
	var calls atomic.Int32
	tun := NewTunnel(TunnelOptions{PoolSize: 2, DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
		i := calls.Add(1) - 1
		ps := newTestEchoPipeSession(t, uint32(i+1), func(stream net.Conn, _ string) {
			defer stream.Close()
			opened[i].Add(1)
			_ = proto.WriteProxyDialStatus(stream, true)
			_, _ = io.Copy(stream, stream)
		})
		return ps.cs, "", nil
	}})
	defer tun.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open := func() net.Conn {
		conn, err := tun.OpenProxyStream(ctx, poolTestAddr)
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	warm := open()
	buf := make([]byte, 32<<10)
	for range 8 {
		if _, err := warm.Write(buf); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(warm, buf); err != nil {
			t.Fatal(err)
		}
	}
	_ = warm.Close()
	for range 4 {
		conn := open()
		defer conn.Close()
	}
	first, second := opened[0].Load()-1, opened[1].Load()
	if first != 2 || second != 2 {
		t.Fatalf("four downloads split %d and %d after warming one idle socket", first, second)
	}
}
