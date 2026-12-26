package transport

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func tcpTimeout() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
}

// The service can be completely idle after a timeout. Neither reopening the
// dashboard nor making a new request should be needed to recover.
func TestTCPTimeoutRecoversWithoutTraffic(t *testing.T) {
	for _, manual := range []bool{false, true} {
		name := "startup"
		if manual {
			name = "manual"
		}
		t.Run(name, func(t *testing.T) {
			withPoolClock(t, func(t *testing.T) {
				var calls atomic.Int32
				ready := newTestPipeClientSession(t, 123)
				tun := NewTunnel(TunnelOptions{
					Logger: slog.New(slog.DiscardHandler),
					DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
						if calls.Add(1) == 1 {
							time.Sleep(10 * time.Second)
							return nil, proto.ErrCatTCPDial, tcpTimeout()
						}
						return ready, "", nil
					},
				})
				defer tun.Close()
				if manual {
					if err := tun.Reconnect(); err != nil {
						t.Fatal(err)
					}
				} else {
					tun.StartInitialDial()
				}
				time.Sleep(10 * time.Second)
				synctest.Wait()
				if st := tun.Status(); st.LastErrorCategory != proto.ErrCatTCPDial || st.Connected || !st.DNSRetryAt.IsZero() {
					t.Fatalf("unexpected state after TCP timeout: %+v", st)
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if st := tun.Status(); !st.Connected || calls.Load() != 2 || st.LastErrorCategory != "" {
					t.Fatalf("no idle recovery after TCP timeout: calls=%d connected=%t", calls.Load(), st.Connected)
				}
			})
		})
	}
}

func TestTCPTimeoutBurstSharesIdleRecovery(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		var calls atomic.Int32
		ready := newTestPipeClientSession(t, 456)
		tun := NewTunnel(TunnelOptions{Logger: slog.New(slog.DiscardHandler),
			DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
				if calls.Add(1) == 1 {
					time.Sleep(10 * time.Second)
					return nil, proto.ErrCatTCPDial, tcpTimeout()
				}
				return ready, "", nil
			},
		})
		defer tun.Close()
		done := make(chan bool, 4)
		for range 4 {
			go func() {
				_, setup, err := tun.OpenMeasuredStream(context.Background(), poolTestAddr)
				done <- errors.Is(err, ErrTunnelUnavailable) && setup.Stage == SetupPool &&
					setup.Attempts == 0 && setup.PoolWait == 10*time.Second
			}()
		}
		for range 4 {
			if !<-done {
				t.Fatal("expected four requests to time out waiting for one cold dial")
			}
		}
		if calls.Load() != 1 {
			t.Fatalf("burst opened %d control channels", calls.Load())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if st := tun.Status(); !st.Connected || calls.Load() != 2 {
			t.Fatalf("missing shared retry after all callers returned: calls=%d connected=%t", calls.Load(), st.Connected)
		}
	})
}

func TestTCPBackoffCapAndReset(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		var calls atomic.Int32
		ready := newTestPipeClientSession(t, 100)
		tun := NewTunnel(TunnelOptions{Logger: slog.New(slog.DiscardHandler),
			DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
				if calls.Add(1) == 8 {
					return ready, "", nil
				}
				return nil, proto.ErrCatTCPDial, tcpTimeout()
			},
		})
		defer tun.Close()
		tun.StartInitialDial()
		synctest.Wait()
		for i, seconds := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
			wait := seconds * time.Second
			st := tun.Status()
			if st.TCPRetryAt.Sub(time.Now()) != wait || !st.DNSRetryAt.IsZero() || st.Connecting || st.Connected {
				t.Fatalf("step %d expected TCP backoff of %v, got %+v", i, wait, st)
			}
			// A router's periodic EnsureConnected must respect the delay.
			tun.StartInitialDial()
			time.Sleep(wait - time.Millisecond)
			synctest.Wait()
			if n := calls.Load(); n != int32(i)+1 {
				t.Fatalf("early retry at step %d, dials=%d", i, n)
			}
			time.Sleep(time.Millisecond)
			synctest.Wait()
		}
		if st := tun.Status(); !st.Connected || !st.TCPRetryAt.IsZero() || st.LastError != "" || st.ReconnectCount != 0 {
			t.Fatalf("retry state after recovery: %+v", st)
		}
		ready.Close()
		tun.StartInitialDial()
		synctest.Wait()
		if tun.Status().TCPRetryAt.Sub(time.Now()) != time.Second {
			t.Fatal("success did not reset the TCP backoff")
		}
		tun.Close()
		tun.NetworkChanged()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if calls.Load() != 9 || !tun.Status().TCPRetryAt.IsZero() {
			t.Fatal("shutdown left a scheduled retry")
		}
	})
}

func TestTCPRetryPreservesCallerDeadlines(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		var calls atomic.Int32
		ready := newTestPipeClientSession(t, 58)
		tun := NewTunnel(TunnelOptions{PoolSize: 1, Logger: slog.New(slog.DiscardHandler),
			DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
				if calls.Add(1) == 1 {
					return nil, proto.ErrCatTCPDial, tcpTimeout()
				}
				return ready, "", nil
			},
		})
		defer tun.Close()
		tun.StartInitialDial()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		_, trace, err := tun.OpenMeasuredStream(ctx, poolTestAddr)
		if !errors.Is(err, context.DeadlineExceeded) || trace.Attempts != 0 || calls.Load() != 1 {
			t.Fatalf("short request bypassed backoff: attempts=%d err=%v", trace.Attempts, err)
		}
		result := make(chan error, 4)
		for range 4 {
			go func() {
				c, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
				if c != nil {
					_ = c.Close()
				}
				result <- err
			}()
		}
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("a new request bypassed TCP backoff")
		}
		time.Sleep(750 * time.Millisecond)
		for range 4 {
			if err := <-result; err != nil {
				t.Fatalf("waiting caller: %v", err)
			}
		}
		if calls.Load() != 2 {
			t.Fatal("callers failed to share the retry")
		}
	})
}

func TestNetworkAndManualRecovery(t *testing.T) {
	for _, action := range []string{"network", "manual", "stop"} {
		t.Run(action, func(t *testing.T) {
			withPoolClock(t, func(t *testing.T) {
				var calls atomic.Int32
				ready := newTestPipeClientSession(t, 712)
				tun := NewTunnel(TunnelOptions{PoolSize: 1, Logger: slog.New(slog.DiscardHandler),
					DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
						if calls.Add(1) <= 6 {
							return nil, proto.ErrCatTCPDial, tcpTimeout()
						}
						return ready, "", nil
					},
				})
				defer tun.Close()
				tun.StartInitialDial()
				time.Sleep(31 * time.Second)
				synctest.Wait()
				if tun.Status().TCPRetryAt.Sub(time.Now()) != 30*time.Second {
					t.Fatal("did not reach the cap")
				}
				connResult := make(chan error, 1)
				go func() {
					conn, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
					if conn != nil {
						_ = conn.Close()
					}
					connResult <- err
				}()
				synctest.Wait()
				now := time.Now()
				switch action {
				case "network":
					tun.NetworkChanged()
				case "manual":
					if err := tun.Reconnect(); err != nil {
						t.Fatal(err)
					}
				case "stop":
					tun.Close()
				}
				synctest.Wait()
				select {
				case err := <-connResult:
					if action == "stop" {
						if !errors.Is(err, net.ErrClosed) {
							t.Fatalf("close returned %v", err)
						}
					} else if err != nil || !tun.Status().Connected || !tun.Status().TCPRetryAt.IsZero() {
						t.Fatalf("wake failed: %v status=%+v", err, tun.Status())
					}
				default:
					t.Fatalf("%s failed to wake the waiting caller", action)
				}
				if !time.Now().Equal(now) {
					t.Fatal("wake waited for a timer")
				}
				for range 8 {
					tun.NetworkChanged()
				}
				time.Sleep(60 * time.Second)
				synctest.Wait()
				if action == "stop" {
					if calls.Load() != 6 {
						t.Fatal("redial after close")
					}
				} else if calls.Load() != 7 || !tun.Status().Connected || ready.IsClosed() {
					t.Fatal("old timer or repeated notifications disturbed a healthy session")
				}
			})
		})
	}
}

func TestNetworkChangeReplacesStalledDial(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		stale, ready := newTestPipeClientSession(t, 11), newTestPipeClientSession(t, 12)
		tun := NewTunnel(TunnelOptions{PoolSize: 1, Logger: slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				if calls.Add(1) == 1 {
					<-ctx.Done()
					<-release
					return stale, "", nil
				}
				return ready, "", nil
			},
		})
		defer tun.Close()
		result := make(chan error, 1)
		go func() {
			conn, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
			if conn != nil {
				_ = conn.Close()
			}
			result <- err
		}()
		synctest.Wait()
		for range 4 {
			tun.NetworkChanged()
		}
		synctest.Wait()
		got := calls.Load()
		close(release)
		if got != 1 {
			t.Fatal("started a second cold dial during cancellation")
		}
		synctest.Wait()
		if st := tun.Status(); calls.Load() != 2 || st.SessionID != 12 || !stale.IsClosed() {
			t.Fatalf("obsolete result published: calls=%d status=%+v", calls.Load(), st)
		}
		if err := <-result; err != nil {
			t.Errorf("network switch failed the waiting request: %v", err)
		}
	})
}

func TestNetworkChangePreservesAcceptedTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	tun := NewTunnel(TunnelOptions{
		ServerAddr: ln.Addr().String(), PSK: []byte("temporary-loopback-only"),
		Insecure: true, Logger: slog.New(slog.DiscardHandler),
	})
	defer tun.Close()
	tun.StartInitialDial()
	sock, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	if err := sock.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := proto.ReadTPKT(sock); err != nil {
		t.Fatal(err)
	}
	tun.NetworkChanged()
	if _, err := sock.Write(proto.X224ConnConfirm); err != nil {
		t.Fatal(err)
	}
	if _, _, err := proto.ReadTLSClientHello(sock); err != nil {
		t.Fatalf("network notification interrupted the accepted TCP connection: %v", err)
	}
}

func TestNetworkChangeJustBeforeSessionLoss(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		first, next := newTestPipeClientSession(t, 1), newTestPipeClientSession(t, 2)
		var dials atomic.Int32
		tun := NewTunnel(TunnelOptions{Logger: slog.New(slog.DiscardHandler),
			DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
				if dials.Add(1) == 1 {
					return first, "", nil
				}
				return next, "", nil
			},
		})
		defer tun.Close()
		tun.StartInitialDial()
		synctest.Wait()
		tun.NetworkChanged()
		time.Sleep(3 * time.Second)
		if first.IsClosed() || dials.Load() != 1 {
			t.Fatal("healthy session was replaced")
		}
		// The OS can announce a new route before the old socket sees EOF.
		first.Close()
		time.Sleep(time.Second)
		synctest.Wait()
		if st := tun.Status(); !st.Connected || st.SessionID != 2 || dials.Load() != 2 {
			t.Fatalf("no recovery after the old path failed: %+v", st)
		}
		next.Close()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if dials.Load() != 2 {
			t.Fatal("stale route notification reached a new session")
		}
	})
}

func TestNetworkChangeAfterIdlePoolCleanup(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		var calls atomic.Int32
		tun := NewTunnel(TunnelOptions{Logger: slog.New(slog.DiscardHandler),
			DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
				id := calls.Add(1)
				if id == 4 {
					return nil, proto.ErrCatCertPin, &proto.CertPinMismatchError{}
				}
				return newTestEchoPipeSession(t, uint32(id), nil).cs, "", nil
			},
		})
		defer tun.Close()
		tun.NetworkChanged()
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatal("network event dialed an unused client")
		}
		// Hold the first stream open so the second starts pool maintenance.
		a, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
		if err != nil {
			t.Fatal(err)
		}
		b, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
		if err != nil {
			t.Fatal(err)
		}
		first, second := SessionForStream(a), SessionForStream(b)
		if first == second || calls.Load() != 2 {
			t.Fatal("fixture did not scale up")
		}
		a.Close()
		b.Close()
		first.Close()
		second.Close()
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if tun.Status().PoolActive != 0 || calls.Load() != 2 {
			t.Fatal("unexpected idle connection before network change")
		}
		tun.NetworkChanged()
		synctest.Wait()
		if calls.Load() != 3 || !tun.Status().Connected || tun.Status().SessionID != 3 {
			t.Fatalf("network change missed the cleaned-up pool: dials=%d", calls.Load())
		}
		c, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
		if err != nil {
			t.Fatal(err)
		}
		replacement := SessionForStream(c)
		c.Close()
		replacement.Close()
		time.Sleep(6 * time.Minute)
		tun.NetworkChanged()
		synctest.Wait()
		if calls.Load() != 4 || tun.Status().LastErrorCategory != proto.ErrCatCertPin {
			t.Fatal("expected the replacement network to report a pin failure")
		}
		tun.NetworkChanged()
		time.Sleep(time.Minute)
		if calls.Load() != 4 {
			t.Fatal("eviction history overrode a later pin failure")
		}
	})
}

func TestTCPRetryStopsAtAuthenticationFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		tun := NewTunnel(TunnelOptions{Logger: slog.New(slog.DiscardHandler),
			DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
				if calls.Add(1) == 1 {
					return nil, proto.ErrCatTCPDial, tcpTimeout()
				}
				return nil, proto.ErrCatCertPin, &proto.CertPinMismatchError{}
			},
		})
		defer tun.Close()
		tun.StartInitialDial()
		time.Sleep(time.Second)
		synctest.Wait()
		tun.NetworkChanged()
		time.Sleep(time.Minute)
		if st := tun.Status(); calls.Load() != 2 || st.LastErrorCategory != proto.ErrCatCertPin || !st.TCPRetryAt.IsZero() {
			t.Fatalf("retry continued after a pin failure: %+v", st)
		}
	})
}

func TestScaleFailureSurvivesLateSessionCleanup(t *testing.T) {
	for _, parallel := range []bool{false, true} {
		name := "single"
		if parallel {
			name = "concurrent"
		}
		t.Run(name, func(t *testing.T) {
			withPoolClock(t, func(t *testing.T) {
				var calls atomic.Int32
				reject := make(chan struct{})
				timeout := make(chan struct{})
				original := newTestEchoPipeSession(t, 1, nil).cs
				tun := NewTunnel(TunnelOptions{Logger: slog.New(slog.DiscardHandler),
					DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
						switch calls.Add(1) {
						case 1:
							return original, "", nil
						case 2:
							<-reject
							return nil, proto.ErrCatCertPin, &proto.CertPinMismatchError{}
						default:
							select {
							case <-ctx.Done():
								return nil, proto.ErrCatTCPDial, ctx.Err()
							case <-timeout:
								return nil, proto.ErrCatTCPDial, tcpTimeout()
							}
						}
					},
				})
				defer tun.Close()
				held, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
				if err != nil {
					t.Fatal(err)
				}
				defer held.Close()
				count := 1
				if parallel {
					count++
				}
				done := make(chan error, count)
				for range count {
					go func() {
						_, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
						done <- err
					}()
				}
				synctest.Wait()
				original.Close()
				close(reject)
				synctest.Wait()
				close(timeout)
				for range count {
					if err := <-done; err == nil {
						t.Fatal("expected scale-up failure")
					}
				}
				synctest.Wait()
				tun.NetworkChanged()
				time.Sleep(6 * time.Minute)
				tun.NetworkChanged()
				synctest.Wait()
				if st := tun.Status(); calls.Load() != int32(1+count) || !st.TCPRetryAt.IsZero() || st.LastErrorCategory != proto.ErrCatCertPin {
					t.Fatalf("stale slot or parallel timeout overrode a pin failure: dials=%d category=%s", calls.Load(), st.LastErrorCategory)
				}
			})
		})
	}
}

func TestTCPRetryExcludesOtherFailures(t *testing.T) {
	for _, tt := range []struct {
		kind proto.ErrorCategory
		err  error
	}{
		{proto.ErrCatTCPDial, context.Canceled},
		{proto.ErrCatTCPDial, errors.New("connection refused")},
		{proto.ErrCatTCPDial, errors.New("i/o timeout")},
		{proto.ErrCatX224, tcpTimeout()},
		{proto.ErrCatCertPin, tcpTimeout()},
		{proto.ErrCatTLS, tcpTimeout()},
		{proto.ErrCatSessionGrant, tcpTimeout()},
		{proto.ErrCatTransport, tcpTimeout()},
		{proto.ErrCatTargetUnreachable, tcpTimeout()},
		{proto.ErrCatConfig, tcpTimeout()},
	} {
		t.Run(string(tt.kind), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				tun := NewTunnel(TunnelOptions{Logger: slog.New(slog.DiscardHandler), DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
					calls.Add(1)
					return nil, tt.kind, tt.err
				}})
				defer tun.Close()
				tun.StartInitialDial()
				synctest.Wait()
				if tt.kind != proto.ErrCatTCPDial || errors.Is(tt.err, context.Canceled) {
					tun.NetworkChanged()
				}
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if calls.Load() != 1 || !tun.Status().TCPRetryAt.IsZero() {
					t.Fatal("unrelated failure triggered a TCP retry")
				}
			})
		})
	}
}
