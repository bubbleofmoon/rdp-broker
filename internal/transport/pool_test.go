package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

var poolTestAddr = []byte{1, 127, 0, 0, 1, 0, 80}

// smux and the open queue reuse channels in global sync.Pools. A channel
// cannot cross a synctest clock, so run each virtual-time scenario in its
// own test process. This exercises the production timers without hooks.
func withPoolClock(t *testing.T, run func(*testing.T)) {
	t.Helper()
	const key = "RDP_BROKER_TEST_POOL_CLOCK"
	if os.Getenv(key) == t.Name() {
		synctest.Test(t, run)
		return
	}
	pattern := "^" + strings.ReplaceAll(t.Name(), "/", "$/^") + "$"
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run", pattern, "-test.timeout=30s", "-test.v")
	child.Env = append(os.Environ(), key+"="+t.Name())
	if out, err := child.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name()+" ")) {
		t.Fatalf("pool clock scenario %s: %v\n%s", t.Name(), err, out)
	}
}

func TestInitialServerLookupRecovery(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		var attempts atomic.Int32
		session := newTestPipeClientSession(t, 123)
		tun := NewTunnel(TunnelOptions{
			ServerAddr: "server.invalid:3389", PoolSize: 1,
			Logger: slog.New(slog.DiscardHandler),
			DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
				if attempts.Add(1) == 1 {
					err := &net.DNSError{Err: "no such host", Name: "server.invalid", IsNotFound: true}
					return nil, proto.ErrCatTCPDial, &net.OpError{Op: "dial", Net: "tcp", Err: err}
				}
				return session, "", nil
			},
		})
		defer tun.Close()
		tun.StartInitialDial()
		synctest.Wait()
		st := tun.Status()
		if st.LastErrorCategory != proto.ErrCatServerDNS || st.DNSRetryAt.Sub(time.Now()) != time.Second {
			t.Errorf("lookup failure classified as %q, next retry %v", st.LastErrorCategory, st.DNSRetryAt)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		st = tun.Status()
		if !st.Connected || attempts.Load() != 2 || st.LastErrorCategory != "" || !st.DNSRetryAt.IsZero() {
			t.Fatalf("server DNS restored, no new traffic: attempts=%d connected=%v", attempts.Load(), tun.Status().Connected)
		}
	})
}

func TestServerLookupRetryBounds(t *testing.T) {
	for _, scenario := range []string{"bounded", "close", "manual", "demand", "other_failure", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			withPoolClock(t, func(t *testing.T) {
				var attempts atomic.Int32
				resume := make(chan struct{})
				tun := NewTunnel(TunnelOptions{
					Logger: slog.New(slog.DiscardHandler),
					DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
						n := attempts.Add(1)
						if scenario == "cancelled" {
							return nil, proto.ErrCatTCPDial, context.Canceled
						}
						if n == 2 {
							if scenario == "demand" {
								select {
								case <-resume:
								case <-ctx.Done():
									return nil, proto.ErrCatTCPDial, ctx.Err()
								}
							}
							if scenario != "bounded" {
								return nil, proto.ErrCatTCPDial, errors.New("connection refused")
							}
						}
						return nil, proto.ErrCatTCPDial, &net.DNSError{Name: "server.invalid", IsTimeout: true}
					},
				})
				defer tun.Close()
				tun.StartInitialDial()
				synctest.Wait()
				want := int32(2)
				switch scenario {
				case "bounded":
					for i, seconds := range []int{1, 2, 4, 8, 15} {
						delay := time.Duration(seconds) * time.Second
						if attempts.Load() != int32(i+1) || tun.Status().DNSRetryAt.Sub(time.Now()) != delay {
							t.Fatalf("unexpected retry schedule at step %d", i)
						}
						time.Sleep(delay)
						synctest.Wait()
					}
					want = 6
				case "close":
					tun.Close()
					want = 1
				case "cancelled":
					want = 1
				case "manual":
					if err := tun.Reconnect(); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if attempts.Load() != 2 {
						t.Fatal("manual reconnect was delayed")
					}
				case "demand":
					done := make(chan error, 1)
					go func() {
						_, err := tun.OpenProxyStream(t.Context(), poolTestAddr)
						done <- err
					}()
					synctest.Wait()
					time.Sleep(2 * time.Second)
					synctest.Wait()
					if attempts.Load() != 2 {
						t.Fatal("an automatic retry overlapped the active request")
					}
					close(resume)
					if err := <-done; !errors.Is(err, ErrTunnelUnavailable) {
						t.Fatalf("expected a failed dial, got %v", err)
					}
				}
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if attempts.Load() != want || !tun.Status().DNSRetryAt.IsZero() {
					t.Fatalf("unexpected pending retry after %d attempts, want %d", attempts.Load(), want)
				}
			})
		})
	}
}

func TestPoolBurstAndIdleCollection(t *testing.T) {
	if extraSessionIdle != 5*time.Minute || DefaultPoolSize != 8 || MaxPoolSize != 16 {
		t.Fatal("unexpected pool defaults")
	}
	for _, limit := range []int{8, 16} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			withPoolClock(t, func(t *testing.T) {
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
				time.Sleep(4 * time.Minute)
				synctest.Wait()
				if tun.Status().PoolActive != limit {
					t.Fatal("collected idle sessions too soon")
				}
				time.Sleep(time.Minute)
				synctest.Wait()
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
				next, err := tun.OpenProxyStream(t.Context(), poolTestAddr)
				if err != nil || tun.Status().PoolActive != 2 {
					t.Fatalf("did not grow again: %v", err)
				}
				_ = next.Close()
				_ = conns[0].Close()
				time.Sleep(5 * time.Minute)
				synctest.Wait()
				if tun.Status().PoolActive != 1 {
					t.Fatal("fully idle client must keep one healthy session")
				}
			})
		})
	}
}

func TestPoolPrefersQuietSessionForNewStream(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		var calls atomic.Uint32
		tun := NewTunnel(TunnelOptions{PoolSize: 2, DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
			return newTestEchoPipeSession(t, calls.Add(1), nil).cs, "", nil
		}})
		defer tun.Close()
		open := func() net.Conn {
			c, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			return c
		}
		a, b := open(), open()
		if SessionForStream(a) == SessionForStream(b) {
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
		c := open()
		if SessionForStream(c) != SessionForStream(b) {
			t.Fatal("new stream assigned to busy session")
		}
		_ = c.Close()
		time.Sleep(2 * time.Second)
		if SessionForStream(open()) != SessionForStream(a) {
			t.Fatal("stale load continued to penalize a session")
		}
		if err := a.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Read(buf); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF, got %v", err)
		}
	})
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
	// Block the first socket's writes before the mux submits a target.
	unblock := make(chan struct{})
	tun := NewTunnel(TunnelOptions{PoolSize: 2, DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
		id := attempts.Add(1)
		onStream := func(conn net.Conn, _ string) {
			defer conn.Close()
			submissions.Add(1)
			_ = proto.WriteProxyDialStatus(conn, true)
		}
		c, s := net.Pipe()
		if id == 1 {
			blocked := &stallWriteConn{Conn: c, unblock: unblock}
			blocked.stall.Store(true)
			c = blocked
		}
		ps := newTestSessionOnPipe(t, uint32(id), onStream, c, s)
		return ps.cs, "", nil
	}})
	defer tun.Close()
	defer close(unblock)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, setup, err := tun.OpenMeasuredStream(ctx, poolTestAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if setup.Stage != "ready" || setup.SessionID != 2 || setup.PreviousSessionID != 1 || setup.Attempts != 2 || setup.Retry != "queue" || setup.Open < time.Second {
		t.Fatalf("bad retry attribution: %+v", setup)
	}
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
	_, setup, err := tun.OpenMeasuredStream(context.Background(), poolTestAddr)
	if !errors.Is(err, proto.ErrTargetUnreachable) {
		t.Fatalf("refusal: %v", err)
	}
	if setup.Stage != "status" || setup.SessionID != 1 || setup.Attempts != 1 || setup.Retry != "" {
		t.Fatalf("wrong refusal trace: %+v", setup)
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

func TestPoolRecoversWhileMultipleDialsArePending(t *testing.T) {
	for _, scenario := range []string{"ready-first", "failure-first", "all-fail", "cancel", "reconnect", "close"} {
		t.Run(scenario, func(t *testing.T) {
			withPoolClock(t, func(t *testing.T) {
				var dials atomic.Int32
				original := newTestEchoPipeSession(t, 1, nil)
				fast := newTestEchoPipeSession(t, 2, nil)
				first, second := make(chan struct{}), make(chan struct{})
				refused := errors.New("controlled dial failure")
				tun := NewTunnel(TunnelOptions{PoolSize: 3, Logger: slog.New(slog.DiscardHandler), DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
					switch dials.Add(1) {
					case 1:
						return original.cs, "", nil
					case 2:
						select {
						case <-first:
							if scenario == "all-fail" {
								return nil, proto.ErrCatTCPDial, refused
							}
							return fast.cs, "", nil
						case <-ctx.Done():
							return nil, "", ctx.Err()
						}
					case 3:
						select {
						case <-second:
							return nil, proto.ErrCatTCPDial, refused
						case <-ctx.Done():
							return nil, "", ctx.Err()
						}
					case 4:
						if scenario == "reconnect" {
							return newTestEchoPipeSession(t, 4, nil).cs, "", nil
						}
					}
					return nil, "", errors.New("unexpected additional dial")
				}})
				defer tun.Close()
				warm, err := tun.OpenProxyStream(t.Context(), poolTestAddr)
				if err != nil {
					t.Fatal(err)
				}
				defer warm.Close()
				// Let two callers trigger speculative dials, then leave the dials
				// in progress while the last established session goes away.
				for range 2 {
					ctx, cancel := context.WithCancel(t.Context())
					go func() {
						conn, _ := tun.OpenProxyStream(ctx, poolTestAddr)
						if conn != nil {
							_ = conn.Close()
						}
					}()
					synctest.Wait()
					cancel()
					synctest.Wait()
				}
				if dials.Load() != 3 {
					t.Fatal("expected two speculative dials")
				}
				_ = original.cs.Close()
				synctest.Wait()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				result := make(chan error, 1)
				go func() {
					c, err := tun.OpenProxyStream(ctx, poolTestAddr)
					if err == nil {
						_ = c.Close()
					}
					result <- err
				}()
				synctest.Wait()
				var want error
				switch scenario {
				case "ready-first":
					close(first)
				case "failure-first":
					close(second)
					synctest.Wait()
					select {
					case <-result:
						t.Fatal("failed before the other dial finished")
					default:
					}
					close(first)
				case "all-fail":
					close(first)
					close(second)
					want = refused
				case "cancel":
					cancel()
					want = context.Canceled
				case "reconnect":
					if err := tun.Reconnect(); err != nil {
						t.Fatal(err)
					}
					want = net.ErrClosed
				case "close":
					tun.Close()
					want = net.ErrClosed
				}
				synctest.Wait()
				select {
				case got := <-result:
					if !errors.Is(got, want) {
						t.Fatalf("request returned %v, want %v", got, want)
					}
				default:
					t.Fatal("request still blocked after outcome was known")
				}
				if got := fast.streamCount.Load(); (want == nil && got != 1) || (want != nil && got != 0) {
					t.Fatalf("submitted %d target requests", got)
				}
				if scenario != "reconnect" && dials.Load() != 3 {
					t.Fatal("launched another dial after terminal result")
				}
			})
		})
	}
}

func TestMeasuredSetupBoundaries(t *testing.T) {
	for _, tc := range []string{"wait-status", "queue", "pool", "cancel"} {
		t.Run(tc, func(t *testing.T) {
			withPoolClock(t, func(t *testing.T) {
				var submissions, dials atomic.Int32
				release := make(chan struct{})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				tun := NewTunnel(TunnelOptions{PoolSize: 2, DialSession: func(dctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
					id := dials.Add(1)
					if tc == "pool" {
						<-dctx.Done()
						return nil, "", dctx.Err()
					}
					c, s := net.Pipe()
					if tc == "queue" && id == 1 {
						slow := &stallWriteConn{Conn: c, unblock: release}
						slow.stall.Store(true)
						c = slow
					}
					sess := newTestSessionOnPipe(t, uint32(id), func(conn net.Conn, _ string) {
						defer conn.Close()
						submissions.Add(1)
						if tc == "cancel" {
							// Reading the header does not imply the sender has
							// returned from Write. Wait for the peer to block on
							// status, so this exercises cancellation in that stage.
							synctest.Wait()
							cancel()
						}
						if tc == "queue" {
							_ = proto.WriteProxyDialStatus(conn, true)
							return
						}
						<-release
					}, c, s)
					return sess.cs, "", nil
				}})
				defer tun.Close()
				defer close(release)
				if tc == "queue" {
					var done context.CancelFunc
					ctx, done = context.WithTimeout(ctx, 600*time.Millisecond)
					defer done()
				}
				conn, trace, err := tun.OpenMeasuredStream(ctx, poolTestAddr)
				if conn != nil {
					defer conn.Close()
				}
				switch tc {
				case "queue":
					if err != nil || trace.Retry != "queue" || trace.Attempts != 2 || trace.SessionID != 2 || trace.Open != 300*time.Millisecond || submissions.Load() != 1 {
						t.Fatalf("short deadline did not reserve retry time: %+v %v", trace, err)
					}
				case "cancel":
					if err == nil || trace.Stage != "status" || trace.Retry != "" || submissions.Load() != 1 {
						t.Fatalf("cancelled setup: %+v %v", trace, err)
					}
				case "wait-status":
					if err == nil || trace.Stage != "status" || trace.Status != 15*time.Second || trace.Elapsed() != 15*time.Second || submissions.Load() != 1 {
						t.Fatalf("wrong stage or replayed request: %+v %v", trace, err)
					}
				case "pool":
					if err == nil || trace.Stage != "pool" || trace.PoolWait != 15*time.Second || trace.Attempts != 0 || trace.SessionID != 0 {
						t.Fatalf("wrong pool attribution: %+v %v", trace, err)
					}
				}
			})
		})
	}
}

func TestSetupClockMonotonicAndZeroDoubleCount(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		var clock setupClock
		clock.enter(SetupPool)
		time.Sleep(10 * time.Millisecond)
		clock.enter(SetupOpen)
		time.Sleep(25 * time.Millisecond)
		// Simulated retry back to pool -> open -> request -> status -> ready.
		clock.enter(SetupPool)
		time.Sleep(15 * time.Millisecond)
		clock.enter(SetupOpen)
		time.Sleep(5 * time.Millisecond)
		clock.enter(SetupRequest)
		time.Sleep(7 * time.Millisecond)
		clock.enter(SetupStatus)
		time.Sleep(33 * time.Millisecond)
		clock.enter(SetupReady)
		// Closing out SetupReady must not add extra time.
		time.Sleep(40 * time.Millisecond)
		clock.enter(clock.Stage)

		got := clock.StreamSetup
		if got.PoolWait != 25*time.Millisecond || got.Open != 30*time.Millisecond || got.Request != 7*time.Millisecond || got.Status != 33*time.Millisecond {
			t.Fatalf("unexpected stage breakdown: %+v", got)
		}
		sum := got.PoolWait + got.Open + got.Request + got.Status
		if got.Elapsed() != sum || sum != 95*time.Millisecond {
			t.Fatalf("Elapsed() = %v, sum = %v, want 95ms", got.Elapsed(), sum)
		}
		if got.PoolWait < 0 || got.Open < 0 || got.Request < 0 || got.Status < 0 {
			t.Fatalf("negative stage duration in %+v", got)
		}
	})
}

func TestQueueFailoverWith180msReplacementDial(t *testing.T) {
	for _, tc := range []struct {
		name  string
		class AcquireClass
	}{
		{"interactive", AcquireInteractive},
		{"datagram", AcquireDatagram},
		{"default", AcquireDefault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withPoolClock(t, func(t *testing.T) {
				var attempts, submissions atomic.Int32
				unblock := make(chan struct{})
				tun := NewTunnel(TunnelOptions{
					PoolSize:       2,
					SchedulingMode: SchedulingLatencyAware,
					Logger:         slog.New(slog.DiscardHandler),
					DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
						id := attempts.Add(1)
						if id == 2 {
							timer := time.NewTimer(180 * time.Millisecond)
							defer timer.Stop()
							select {
							case <-timer.C:
							case <-ctx.Done():
								return nil, proto.ErrCatTCPDial, ctx.Err()
							}
						}
						c, s := net.Pipe()
						if id == 1 {
							blocked := &stallWriteConn{Conn: c, unblock: unblock}
							blocked.stall.Store(true)
							c = blocked
						}
						ps := newTestUDPEchoPipeSession(t, uint32(id), func(conn net.Conn, _ string) {
							defer conn.Close()
							submissions.Add(1)
							_ = proto.WriteProxyDialStatus(conn, true)
						}, c, s)
						return ps.cs, "", nil
					},
				})
				defer tun.Close()
				defer close(unblock)

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				c, setup, err := tun.OpenMeasuredStreamWithClass(ctx, tc.class, poolTestAddr)
				if err != nil {
					t.Fatalf("OpenMeasuredStreamWithClass(%s): %v", tc.name, err)
				}
				defer c.Close()

				if setup.Retry != RetryQueue || setup.PreviousSessionID != 1 || setup.SessionID != 2 || setup.Attempts != 2 {
					t.Fatalf("failover did not land on 180ms replacement session: %+v", setup)
				}
				if got := setup.PoolWait + setup.Open + setup.Request + setup.Status; got != setup.Elapsed() {
					t.Fatalf("setupClock sum %v != Elapsed() %v", got, setup.Elapsed())
				}
				if attempts.Load() != 2 || submissions.Load() != 1 {
					t.Fatalf("attempts=%d submissions=%d, want 2 and 1", attempts.Load(), submissions.Load())
				}
			})
		})
	}
}

func newTestUDPEchoPipeSession(t *testing.T, id uint32, onStream func(net.Conn, string), cConn, sConn net.Conn) *testPipeSession {
	t.Helper()
	ps := &testPipeSession{cConn: cConn, sConn: sConn}
	grant := proto.SessionGrant{Version: proto.GrantVersion, Flags: proto.GrantUDP, SessionID: id}
	srvReady := make(chan *ServerSession, 1)
	go func() {
		ss, err := OpenServerSession(sConn, grant, slog.New(slog.DiscardHandler))
		if err != nil {
			_ = sConn.Close()
			return
		}
		srvReady <- ss
		handler := func(stream net.Conn, target string) {
			ps.streamCount.Add(1)
			if onStream != nil {
				onStream(stream, target)
				return
			}
			_ = proto.WriteProxyDialStatus(stream, true)
			_, _ = io.Copy(stream, stream)
			_ = stream.Close()
		}
		ss.ServeStreams(handler, handler, nil)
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
