package transport

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func TestRelayIdleAfterThrottledPayload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, a := net.Pipe()
		b, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		const idle = 4 * time.Second
		done := make(chan time.Time, 1)
		go func() {
			RelayWithIdleTimeout(a, b, idle)
			done <- time.Now()
		}()
		synctest.Wait()
		time.Sleep(900 * time.Millisecond)
		if _, err := left.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		var data [1]byte
		if _, err := io.ReadFull(right, data[:]); err != nil || data[0] != 'x' {
			t.Fatalf("forwarded %q, err=%v", data, err)
		}
		last := time.Now()
		if silence := (<-done).Sub(last); silence < idle {
			t.Fatalf("relay stopped after %v without data, want at least %v", silence, idle)
		}
	})
}

func TestLastSessionPreservedOnFailedRedial(t *testing.T) {
	var calls atomic.Int32
	var first *testPipeSession
	first = newTestEchoPipeSession(t, 42, func(net.Conn, string) {
		_ = first.ss.Close()
	})
	refused := errors.New("replacement dial refused")
	tun := NewTunnel(TunnelOptions{
		PoolSize: 1,
		Logger:   slog.New(slog.DiscardHandler),
		DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
			if calls.Add(1) == 1 {
				return first.cs, "", nil
			}
			return nil, proto.ErrCatTCPDial, refused
		},
	})
	defer tun.Close()
	_, setup, err := tun.OpenMeasuredStream(t.Context(), poolTestAddr)
	if !errors.Is(err, refused) || setup.Retry != RetryClosed || setup.Attempts != 1 {
		t.Fatalf("expected failed redial, got %+v err=%v", setup, err)
	}
	if setup.SessionID != 42 {
		t.Fatalf("session_id=%d, want 42", setup.SessionID)
	}
}

func TestWaitersShareFailedTCPRetry(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		refused := errors.New("connection refused")
		tun := NewTunnel(TunnelOptions{
			PoolSize: 1,
			Logger:   slog.New(slog.DiscardHandler),
			DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
				if calls.Add(1) == 1 {
					return nil, proto.ErrCatTCPDial, tcpTimeout()
				}
				return nil, proto.ErrCatTCPDial, refused
			},
		})
		defer tun.Close()
		tun.StartInitialDial()
		synctest.Wait()
		const callers = 4
		results := make(chan error, callers)
		for range callers {
			go func() {
				_, err := tun.OpenProxyStream(t.Context(), poolTestAddr)
				results <- err
			}()
		}
		synctest.Wait()
		if calls.Load() != 1 || tun.Status().TCPRetryAt.Sub(time.Now()) != time.Second {
			t.Fatal("callers did not start in initial backoff")
		}
		time.Sleep(time.Second)
		for range callers {
			if err := <-results; !errors.Is(err, refused) {
				t.Fatalf("unexpected stream error: %v", err)
			}
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("%d waiting callers caused %d total dials, want 2", callers, got)
		}
	})
}
