package transport

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func withScheduleClock(t *testing.T, run func(*testing.T)) {
	t.Helper()
	const key = "RDP_BROKER_TEST_SCHEDULE_CLOCK"
	if os.Getenv(key) == t.Name() {
		synctest.Test(t, run)
		return
	}
	pattern := "^" + strings.ReplaceAll(t.Name(), "/", "$/^") + "$"
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run", pattern, "-test.timeout=30s", "-test.v")
	child.Env = append(os.Environ(), key+"="+t.Name())
	out, err := child.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name()+" ")) {
		t.Fatalf("schedule clock scenario %s: %v\n%s", t.Name(), err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "SCHEDULE:") {
			t.Log(strings.TrimSpace(line))
		}
	}
}

type simWANProfile struct {
	name        string
	rtt         time.Duration
	jitter      time.Duration
	stallProb   float64
	stallDelay  time.Duration
	bytesPerSec int64
	seed        uint64
}

type simChunk struct {
	data      []byte
	deliverAt time.Time
}

type simDirection struct {
	profile simWANProfile
	inCh    chan simChunk
	closed  chan struct{}

	rngMu       sync.Mutex
	rngState    uint64
	lastDeliver time.Time

	rxMu     sync.Mutex
	rxBuf    []byte
	rxNotify chan struct{}
	rxClosed bool
}

func newSimDirection(profile simWANProfile, seedOffset uint64, closed chan struct{}) *simDirection {
	seed := profile.seed ^ seedOffset
	if seed == 0 {
		seed = 0x9e3779b97f4a7c15 ^ seedOffset
	}
	return &simDirection{
		profile:  profile,
		inCh:     make(chan simChunk, 256),
		closed:   closed,
		rngState: seed,
		rxNotify: make(chan struct{}, 1),
	}
}

func (d *simDirection) nextRandLocked() uint64 {
	x := d.rngState
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	d.rngState = x
	return x * 2685821657736338717
}

func (d *simDirection) computeDeliverAt(now time.Time, n int) time.Time {
	d.rngMu.Lock()
	defer d.rngMu.Unlock()

	delay := d.profile.rtt / 2
	if d.profile.jitter > 0 {
		span := uint64(2*d.profile.jitter) + 1
		off := time.Duration(d.nextRandLocked()%span) - d.profile.jitter
		delay += off
		if delay < 0 {
			delay = 0
		}
	}
	if d.profile.stallProb > 0 && d.profile.stallDelay > 0 {
		// Deterministic uniform [0, 1) from top 53 bits.
		u := float64(d.nextRandLocked()>>11) / float64(uint64(1)<<53)
		if u < d.profile.stallProb {
			delay += d.profile.stallDelay
		}
	}

	deliverAt := now.Add(delay)
	var serial time.Duration
	if d.profile.bytesPerSec > 0 && n > 0 {
		serial = time.Duration(int64(n) * int64(time.Second) / d.profile.bytesPerSec)
	}
	// Preserve TCP FIFO ordering and per-connection serialization pacing.
	base := d.lastDeliver
	if base.After(deliverAt) {
		deliverAt = base
	}
	if serial > 0 {
		if now.After(d.lastDeliver) {
			d.lastDeliver = now.Add(serial)
		} else {
			d.lastDeliver = d.lastDeliver.Add(serial)
		}
		if d.lastDeliver.After(deliverAt) {
			deliverAt = d.lastDeliver
		}
	} else {
		d.lastDeliver = deliverAt
	}
	return deliverAt
}

func (d *simDirection) run(wg *sync.WaitGroup) {
	defer wg.Done()
	defer func() {
		d.rxMu.Lock()
		d.rxClosed = true
		d.rxMu.Unlock()
		select {
		case d.rxNotify <- struct{}{}:
		default:
		}
	}()
	for {
		select {
		case <-d.closed:
			return
		case chunk := <-d.inCh:
			if wait := time.Until(chunk.deliverAt); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-d.closed:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			d.rxMu.Lock()
			d.rxBuf = append(d.rxBuf, chunk.data...)
			d.rxMu.Unlock()
			select {
			case d.rxNotify <- struct{}{}:
			default:
			}
		}
	}
}

type simAddr string

func (a simAddr) Network() string { return "simwan" }
func (a simAddr) String() string  { return string(a) }

type simWANConn struct {
	tx           *simDirection
	rx           *simDirection
	closed       chan struct{}
	closeFn      func()
	localAddr    net.Addr
	remoteAddr   net.Addr
	bytesWritten atomic.Int64

	dlMu      sync.Mutex
	readDL    time.Time
	writeDL   time.Time
	readPoke  chan struct{}
	writePoke chan struct{}
}

func newSimWANPair(t *testing.T, profile simWANProfile) (*simWANConn, *simWANConn) {
	t.Helper()
	closed := make(chan struct{})
	c2s := newSimDirection(profile, 0x11111111, closed)
	s2c := newSimDirection(profile, 0x22222222, closed)

	var wg sync.WaitGroup
	wg.Add(2)
	go c2s.run(&wg)
	go s2c.run(&wg)

	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() { close(closed) })
	}

	c := &simWANConn{
		tx:         c2s,
		rx:         s2c,
		closed:     closed,
		closeFn:    closeAll,
		localAddr:  simAddr("sim-client"),
		remoteAddr: simAddr("sim-server"),
		readPoke:   make(chan struct{}, 1),
		writePoke:  make(chan struct{}, 1),
	}
	s := &simWANConn{
		tx:         s2c,
		rx:         c2s,
		closed:     closed,
		closeFn:    closeAll,
		localAddr:  simAddr("sim-server"),
		remoteAddr: simAddr("sim-client"),
		readPoke:   make(chan struct{}, 1),
		writePoke:  make(chan struct{}, 1),
	}
	t.Cleanup(func() {
		closeAll()
		wg.Wait()
	})
	return c, s
}

func (c *simWANConn) Read(p []byte) (int, error) {
	for {
		c.rx.rxMu.Lock()
		if len(c.rx.rxBuf) > 0 {
			n := copy(p, c.rx.rxBuf)
			c.rx.rxBuf = c.rx.rxBuf[n:]
			if len(c.rx.rxBuf) == 0 {
				c.rx.rxBuf = nil
			}
			c.rx.rxMu.Unlock()
			return n, nil
		}
		if c.rx.rxClosed {
			c.rx.rxMu.Unlock()
			return 0, io.EOF
		}
		c.rx.rxMu.Unlock()

		c.dlMu.Lock()
		dl := c.readDL
		c.dlMu.Unlock()

		var timeout <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, osDeadlineErr{}
			}
			timer = time.NewTimer(rem)
			timeout = timer.C
		}

		select {
		case <-c.rx.rxNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-c.readPoke:
			if timer != nil {
				timer.Stop()
			}
		case <-timeout:
			return 0, osDeadlineErr{}
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		}
	}
}

func (c *simWANConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}

	deliverAt := c.tx.computeDeliverAt(time.Now(), len(p))
	chunk := simChunk{data: bytes.Clone(p), deliverAt: deliverAt}

	for {
		c.dlMu.Lock()
		dl := c.writeDL
		c.dlMu.Unlock()

		var timeout <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, osDeadlineErr{}
			}
			timer = time.NewTimer(rem)
			timeout = timer.C
		}

		select {
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case c.tx.inCh <- chunk:
			if timer != nil {
				timer.Stop()
			}
			c.bytesWritten.Add(int64(len(p)))
			return len(p), nil
		case <-c.writePoke:
			if timer != nil {
				timer.Stop()
			}
		case <-timeout:
			return 0, osDeadlineErr{}
		}
	}
}

func (c *simWANConn) Close() error {
	c.closeFn()
	return nil
}

func (c *simWANConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *simWANConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *simWANConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *simWANConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDL = t
	c.dlMu.Unlock()
	select {
	case c.readPoke <- struct{}{}:
	default:
	}
	return nil
}

func (c *simWANConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.writeDL = t
	c.dlMu.Unlock()
	select {
	case c.writePoke <- struct{}{}:
	default:
	}
	return nil
}

type osDeadlineErr struct{}

func (osDeadlineErr) Error() string   { return "i/o timeout" }
func (osDeadlineErr) Timeout() bool   { return true }
func (osDeadlineErr) Temporary() bool { return true }

func percentileDuration(samples []time.Duration, pct float64) time.Duration {
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	idx := int(float64(len(sorted)-1) * pct)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func TestScheduleInteractiveAndDatagramLatencyUnderBulkLoad(t *testing.T) {
	const (
		dialDelay = 180 * time.Millisecond
		trials    = 12
	)
	for _, tc := range []struct {
		name  string
		class AcquireClass
	}{
		{"interactive", AcquireInteractive},
		{"datagram", AcquireDatagram},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withScheduleClock(t, func(t *testing.T) {
				measure := func(mode SchedulingMode) (poolWaits []time.Duration, bgCompleted int) {
					poolWaits = make([]time.Duration, 0, trials)
					for trial := 0; trial < trials; trial++ {
						var dials atomic.Int32
						scaleDone := make(chan struct{}, 1)
						tun := NewTunnel(TunnelOptions{
							PoolSize:       8,
							SchedulingMode: mode,
							Logger:         slog.New(slog.DiscardHandler),
							DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
								id := dials.Add(1)
								if id > 1 {
									timer := time.NewTimer(dialDelay)
									defer timer.Stop()
									select {
									case <-timer.C:
									case <-ctx.Done():
										return nil, proto.ErrCatTCPDial, ctx.Err()
									}
									select {
									case scaleDone <- struct{}{}:
									default:
									}
								}
								c, s := net.Pipe()
								ps := newTestUDPEchoPipeSession(t, uint32(id), nil, c, s)
								return ps.cs, "", nil
							},
						})

						// Hold an active bulk stream on slot 0 so slot 0 is busy.
						bulk, _, err := tun.OpenMeasuredStreamWithClass(context.Background(), AcquireBulk, poolTestAddr)
						if err != nil {
							tun.Close()
							t.Fatalf("bulk open: %v", err)
						}
						chunk := bytes.Repeat([]byte("B"), 32<<10)
						for range 4 {
							if _, err := bulk.Write(chunk); err != nil {
								tun.Close()
								t.Fatalf("bulk write: %v", err)
							}
							if _, err := io.ReadFull(bulk, chunk); err != nil {
								tun.Close()
								t.Fatalf("bulk read: %v", err)
							}
						}

						// Open interactive/datagram stream while slot 0 is busy and scale-up dial takes 180ms.
						probe, setup, err := tun.OpenMeasuredStreamWithClass(context.Background(), tc.class, poolTestAddr)
						if err != nil {
							_ = bulk.Close()
							tun.Close()
							t.Fatalf("probe open (mode=%d): %v", mode, err)
						}
						poolWaits = append(poolWaits, setup.PoolWait)
						_ = probe.Close()

						// Confirm background speculative scale-up finishes and populates pool.
						select {
						case <-scaleDone:
							bgCompleted++
						case <-time.After(time.Second):
						}
						synctest.Wait()
						_ = bulk.Close()
						tun.Close()
					}
					return poolWaits, bgCompleted
				}

				latSamples, latBG := measure(SchedulingLatencyAware)
				refSamples, refBG := measure(SchedulingReference)

				latP50 := percentileDuration(latSamples, 0.50)
				latP95 := percentileDuration(latSamples, 0.95)
				refP50 := percentileDuration(refSamples, 0.50)
				refP95 := percentileDuration(refSamples, 0.95)
				improvement := (1.0 - float64(latP95)/float64(refP95)) * 100.0

				t.Logf("SCHEDULE: class=%s LatencyAware p50=%v p95=%v (bg_scale_done=%d/%d) | Reference p50=%v p95=%v (bg_scale_done=%d/%d) | p95_improvement=%.1f%%",
					tc.name, latP50, latP95, latBG, trials, refP50, refP95, refBG, trials, improvement)

				if latP95 > 25*time.Millisecond {
					t.Fatalf("LatencyAware p95 = %v, want <= 25ms", latP95)
				}
				if refP95 < 150*time.Millisecond {
					t.Fatalf("Reference p95 = %v, expected ~180ms scale-up wait", refP95)
				}
				if improvement < 20.0 {
					t.Fatalf("p95 improvement = %.1f%%, want >= 20%%", improvement)
				}
				if latBG != trials {
					t.Fatalf("background speculative scale-up completed %d/%d times, want %d", latBG, trials, trials)
				}
			})
		})
	}
}

func TestScheduleQueueFailoverAvoidsStalledSessionOnWAN(t *testing.T) {
	profile := simWANProfile{
		name:   "wan_180ms_jitter30ms",
		rtt:    180 * time.Millisecond,
		jitter: 30 * time.Millisecond,
		seed:   4242,
	}
	for _, tc := range []struct {
		name  string
		class AcquireClass
	}{
		{"interactive", AcquireInteractive},
		{"datagram", AcquireDatagram},
		{"default", AcquireDefault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withScheduleClock(t, func(t *testing.T) {
				var dials, submissions atomic.Int32
				unblock := make(chan struct{})
				tun := NewTunnel(TunnelOptions{
					PoolSize:       2,
					SchedulingMode: SchedulingLatencyAware,
					Logger:         slog.New(slog.DiscardHandler),
					DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
						id := dials.Add(1)
						if id == 2 {
							timer := time.NewTimer(180 * time.Millisecond)
							defer timer.Stop()
							select {
							case <-timer.C:
							case <-ctx.Done():
								return nil, proto.ErrCatTCPDial, ctx.Err()
							}
						}
						cRaw, sRaw := newSimWANPair(t, profile)
						var c net.Conn = cRaw
						if id == 1 {
							blocked := &stallWriteConn{Conn: cRaw, unblock: unblock}
							blocked.stall.Store(true)
							c = blocked
						}
						ps := newTestUDPEchoPipeSession(t, uint32(id), func(conn net.Conn, _ string) {
							defer conn.Close()
							submissions.Add(1)
							_ = proto.WriteProxyDialStatus(conn, true)
						}, c, sRaw)
						return ps.cs, "", nil
					},
				})
				defer tun.Close()
				defer close(unblock)

				conn, setup, err := tun.OpenMeasuredStreamWithClass(context.Background(), tc.class, poolTestAddr)
				if err != nil {
					t.Fatalf("OpenMeasuredStreamWithClass(%s): %v", tc.name, err)
				}
				defer conn.Close()

				if setup.Retry != RetryQueue || setup.PreviousSessionID != 1 || setup.SessionID != 2 || setup.Attempts != 2 {
					t.Fatalf("WAN queue failover failed to land on replacement session: %+v", setup)
				}
				if submissions.Load() != 1 {
					t.Fatalf("submissions = %d, want 1", submissions.Load())
				}
			})
		})
	}
}

func TestScheduleBulkConcurrencyAndThroughput(t *testing.T) {
	profiles := []simWANProfile{
		{name: "clean", rtt: 0, jitter: 0, bytesPerSec: 4 << 20, seed: 101},
		{name: "wan_180ms_jitter30ms", rtt: 180 * time.Millisecond, jitter: 30 * time.Millisecond, bytesPerSec: 2 << 20, seed: 202},
		{name: "wan_180ms_stall1pct", rtt: 180 * time.Millisecond, jitter: 30 * time.Millisecond, stallProb: 0.01, stallDelay: 40 * time.Millisecond, bytesPerSec: 2 << 20, seed: 303},
		{name: "wan_180ms_stall5pct", rtt: 180 * time.Millisecond, jitter: 30 * time.Millisecond, stallProb: 0.05, stallDelay: 40 * time.Millisecond, bytesPerSec: 2 << 20, seed: 404},
	}

	const payloadSize = 128 << 10

	runTransfer := func(t *testing.T, profile simWANProfile, mode SchedulingMode, class AcquireClass, streams int) (throughputBps float64, distinctSessions int) {
		t.Helper()
		var dials atomic.Int32
		dialDelay := profile.rtt
		tun := NewTunnel(TunnelOptions{
			PoolSize:       4,
			SchedulingMode: mode,
			Logger:         slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				id := dials.Add(1)
				if id > 1 && dialDelay > 0 {
					timer := time.NewTimer(dialDelay)
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-ctx.Done():
						return nil, proto.ErrCatTCPDial, ctx.Err()
					}
				}
				c, s := newSimWANPair(t, profile)
				ps := newTestSessionOnPipe(t, uint32(id), func(stream net.Conn, _ string) {
					defer stream.Close()
					_ = proto.WriteProxyDialStatus(stream, true)
					_, _ = io.Copy(stream, stream)
				}, c, s)
				return ps.cs, "", nil
			},
		})
		defer tun.Close()

		// Warm initial session so measurement isolates scale-up and transfer behavior.
		warm, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
		if err != nil {
			t.Fatalf("warm open: %v", err)
		}
		_ = warm.Close()

		payload := bytes.Repeat([]byte("T"), payloadSize)
		sessions := make(map[uint32]struct{})
		var sessMu sync.Mutex

		start := time.Now()
		var wg sync.WaitGroup
		errCh := make(chan error, streams)
		for i := 0; i < streams; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, setup, err := tun.OpenMeasuredStreamWithClass(context.Background(), class, poolTestAddr)
				if err != nil {
					errCh <- err
					return
				}
				defer conn.Close()
				sessMu.Lock()
				sessions[setup.SessionID] = struct{}{}
				sessMu.Unlock()

				writeDone := make(chan error, 1)
				go func() {
					_, werr := conn.Write(payload)
					writeDone <- werr
				}()
				buf := make([]byte, payloadSize)
				if _, rerr := io.ReadFull(conn, buf); rerr != nil {
					errCh <- rerr
					return
				}
				if werr := <-writeDone; werr != nil {
					errCh <- werr
					return
				}
				errCh <- nil
			}()
		}
		wg.Wait()
		elapsed := time.Since(start)
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatalf("stream transfer (%s, mode=%d, streams=%d): %v", profile.name, mode, streams, err)
			}
		}
		if elapsed <= 0 {
			elapsed = time.Nanosecond
		}
		totalBytes := float64(streams * payloadSize)
		return totalBytes / elapsed.Seconds(), len(sessions)
	}

	for _, profile := range profiles {
		t.Run(profile.name, func(t *testing.T) {
			withScheduleClock(t, func(t *testing.T) {
				// 1. Single-stream bulk throughput: LatencyAware >= 95% of Reference.
				lat1, _ := runTransfer(t, profile, SchedulingLatencyAware, AcquireBulk, 1)
				ref1, _ := runTransfer(t, profile, SchedulingReference, AcquireBulk, 1)
				ratio1 := lat1 / ref1
				t.Logf("SCHEDULE: profile=%s 1-stream bulk: LatencyAware=%.0f B/s Reference=%.0f B/s ratio=%.3f", profile.name, lat1, ref1, ratio1)
				if ratio1 < 0.95 {
					t.Fatalf("1-stream bulk ratio = %.3f, want >= 0.95", ratio1)
				}

				// 2. 4-stream concurrent AcquireBulk & AcquireDefault spread across sessions and >= 90% of Reference.
				for _, tc := range []struct {
					name  string
					class AcquireClass
				}{
					{"bulk", AcquireBulk},
					{"default", AcquireDefault},
				} {
					lat4, latSess := runTransfer(t, profile, SchedulingLatencyAware, tc.class, 4)
					ref4, refSess := runTransfer(t, profile, SchedulingReference, tc.class, 4)
					ratio4 := lat4 / ref4
					t.Logf("SCHEDULE: profile=%s 4-stream %s: LatencyAware=%.0f B/s (sessions=%d) Reference=%.0f B/s (sessions=%d) ratio=%.3f",
						profile.name, tc.name, lat4, latSess, ref4, refSess, ratio4)
					if latSess < 4 {
						t.Fatalf("4-stream %s used only %d distinct sessions under LatencyAware, want 4", tc.name, latSess)
					}
					if ratio4 < 0.90 {
						t.Fatalf("4-stream %s throughput ratio = %.3f, want >= 0.90", tc.name, ratio4)
					}
				}
			})
		})
	}
}

func TestScheduleIdleTunnelZeroExtraKeepaliveBytes(t *testing.T) {
	withPoolClock(t, func(t *testing.T) {
		var clientLink *simWANConn
		tun := NewTunnel(TunnelOptions{
			PoolSize:       2,
			SchedulingMode: SchedulingLatencyAware,
			Logger:         slog.New(slog.DiscardHandler),
			DialSession: func(context.Context) (*ClientSession, proto.ErrorCategory, error) {
				c, s := newSimWANPair(t, simWANProfile{name: "clean", seed: 777})
				clientLink = c
				ps := newTestSessionOnPipe(t, 1, nil, c, s)
				return ps.cs, "", nil
			},
		})
		defer tun.Close()

		stream, err := tun.OpenProxyStream(context.Background(), poolTestAddr)
		if err != nil {
			t.Fatal(err)
		}
		_ = stream.Close()
		// Let FIN settle before snapshotting idle byte counter.
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()

		before := clientLink.bytesWritten.Load()
		time.Sleep(9 * time.Second)
		synctest.Wait()
		afterPreKeepAlive := clientLink.bytesWritten.Load()
		if delta := afterPreKeepAlive - before; delta != 0 {
			t.Fatalf("idle TCP tunnel sent %d unexpected bytes before smux KeepAliveInterval (10s)", delta)
		}

		// Cross smux's 10s KeepAliveInterval: only the standard 8-byte smux cmdNOP header should be sent.
		time.Sleep(2 * time.Second)
		synctest.Wait()
		afterKeepAlive := clientLink.bytesWritten.Load()
		if delta := afterKeepAlive - afterPreKeepAlive; delta != 8 {
			t.Fatalf("idle TCP tunnel sent %d bytes across smux KeepAliveInterval, want exactly 8 (smux cmdNOP)", delta)
		}
	})
}

func TestScheduleZeroGoroutineLeaksAfterBurstsAndCancel(t *testing.T) {
	// Not parallel so runtime.NumGoroutine() stays deterministic.
	info := proto.NewClientInfo([16]byte{9}, "v0.8.0", "Windows 11")

	runCycle := func() {
		var dials atomic.Int32
		tun := NewTunnel(TunnelOptions{
			PoolSize:       4,
			SchedulingMode: SchedulingLatencyAware,
			Logger:         slog.New(slog.DiscardHandler),
			DialSession: func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
				id := dials.Add(1)
				if id > 1 {
					timer := time.NewTimer(40 * time.Millisecond)
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-ctx.Done():
						return nil, proto.ErrCatTCPDial, ctx.Err()
					}
				}
				c, s := net.Pipe()
				ps := newTestUDPEchoPipeSession(t, uint32(id), nil, c, s)
				ps.cs.reportClientAsync(info)
				return ps.cs, "", nil
			},
		})

		var wg sync.WaitGroup
		classes := []AcquireClass{AcquireDefault, AcquireInteractive, AcquireBulk, AcquireDatagram}
		for i := 0; i < 12; i++ {
			class := classes[i%len(classes)]
			wg.Add(1)
			go func(idx int, cls AcquireClass) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if idx%4 == 3 {
					// Cancel mid-flight to exercise cancellation cleanup.
					cctx, ccancel := context.WithTimeout(ctx, 5*time.Millisecond)
					defer ccancel()
					conn, _, err := tun.OpenMeasuredStreamWithClass(cctx, cls, poolTestAddr)
					if err == nil {
						_ = conn.Close()
					}
					return
				}
				conn, _, err := tun.OpenMeasuredStreamWithClass(ctx, cls, poolTestAddr)
				if err == nil {
					_ = conn.Close()
				}
			}(i, class)
		}
		wg.Wait()
		tun.Close()
	}

	runCycle()
	baseline := runtime.NumGoroutine()

	for i := 0; i < 2; i++ {
		runCycle()
		deadline := time.Now().Add(2 * time.Second)
		for runtime.NumGoroutine() > baseline && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := runtime.NumGoroutine(); got > baseline {
			t.Fatalf("iter %d goroutine leak after burst/cancel/Close: got %d, baseline %d", i, got, baseline)
		}
	}
}
