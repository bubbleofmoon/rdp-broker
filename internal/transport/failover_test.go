package transport

import (
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

type fakeMux struct {
	name      string
	closed    atomic.Bool
	openErr   atomic.Bool
	onStream  func(net.Conn)
	openCount atomic.Int32
}

func (m *fakeMux) OpenStream() (net.Conn, error) {
	m.openCount.Add(1)
	if m.closed.Load() || m.openErr.Load() {
		return nil, net.ErrClosed
	}
	c, s := net.Pipe()
	go m.onStream(s)
	return c, nil
}

func (m *fakeMux) IsClosed() bool { return m.closed.Load() }
func (m *fakeMux) Close() error {
	m.closed.Store(true)
	return nil
}

type probeSample struct {
	ts      uint64
	advised uint32
	timeout time.Duration
}

type fakeUDPProber struct {
	clk         *fakeClock
	delay       atomic.Int64 // nanoseconds simulated via clk.Advance
	corruptNext atomic.Bool
	dropNext    atomic.Bool
	advisedCh   chan uint32
	sampleCh    chan probeSample
}

func newFakeUDPProber(clk *fakeClock) *fakeUDPProber {
	return &fakeUDPProber{
		clk:       clk,
		advisedCh: make(chan uint32, 64),
		sampleCh:  make(chan probeSample, 64),
	}
}

func (p *fakeUDPProber) Probe(_ <-chan struct{}, timeout time.Duration, ts uint64, advised uint32) (udpProbeMsg, error) {
	if p.dropNext.Swap(false) {
		if p.clk != nil {
			p.clk.Advance(timeout)
		}
		select {
		case p.sampleCh <- probeSample{ts: ts, advised: advised, timeout: timeout}:
		default:
		}
		return udpProbeMsg{}, errors.New("udp probe timeout")
	}
	if d := time.Duration(p.delay.Load()); d > 0 && p.clk != nil {
		p.clk.Advance(d)
	}
	replyAdvised := advised
	if p.corruptNext.Swap(false) {
		replyAdvised ^= 0xff
	}
	select {
	case p.advisedCh <- replyAdvised:
	default:
	}
	select {
	case p.sampleCh <- probeSample{ts: ts, advised: replyAdvised, timeout: timeout}:
	default:
	}
	return udpProbeMsg{
		timestamp:      ts,
		advisedRateBps: replyAdvised,
	}, nil
}

func fixedJitter(d time.Duration) func(min, max time.Duration) time.Duration {
	return func(_, _ time.Duration) time.Duration { return d }
}

func TestFailoverRouterOOBProbeAndEchoMismatch(t *testing.T) {
	t.Parallel()
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	fup := newFakeUDPProber(clk)
	tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
	udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

	fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
		Prober:     fup,
		CeilingBps: 0,
		Now:        clk.Now,
		Jitter:     fixedJitter(10 * time.Millisecond),
		Logger:     log.New(io.Discard, "", 0),
	})
	defer fr.Close()

	if got := fr.activeRateBps(); got != 0 {
		t.Fatalf("activeRateBps = %d, want 0", got)
	}

	select {
	case samp := <-fup.sampleCh:
		if samp.advised != 0 {
			t.Fatalf("unlimited advisedRateBps = %d, want 0", samp.advised)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first OOB probe")
	}

	// Echo mismatch on advisedRateBps fails probes cleanly and triggers TCP failover after 2 failures.
	fup.corruptNext.Store(true)
	select {
	case <-fup.sampleCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for 2nd probe")
	}
	time.Sleep(5 * time.Millisecond)
	if fr.mode() != routeUDP {
		t.Fatalf("mode after 1 echo mismatch = %s, want UDP", fr.mode())
	}

	fup.corruptNext.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for fr.mode() != routeTCP {
		if time.Now().After(deadline) {
			t.Fatalf("echo mismatches did not fail over to TCP (mode=%s)", fr.mode())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if fr.activeRateBps() != 0 {
		t.Fatalf("unlimited activeRateBps changed to %d", fr.activeRateBps())
	}
}

func TestFailoverRouterNilProberSkipsProbing(t *testing.T) {
	t.Parallel()
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
	udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

	fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
		Now:    clk.Now,
		Jitter: fixedJitter(5 * time.Millisecond),
		Logger: log.New(io.Discard, "", 0),
	})
	defer fr.Close()

	time.Sleep(50 * time.Millisecond)
	if fr.mode() != routeUDP {
		t.Fatalf("mode with nil Prober = %s, want UDP", fr.mode())
	}
}

func TestFailoverRouterAdaptiveBackoffRecoveryAndTCPReset(t *testing.T) {
	t.Parallel()
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	fup := newFakeUDPProber(clk)
	tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
	udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

	var mu sync.Mutex
	var changes []uint32
	changeCh := make(chan uint32, 16)

	fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
		Prober:     fup,
		CeilingBps: 1_250_000, // 10 Mbps
		Now:        clk.Now,
		Jitter:     fixedJitter(10 * time.Millisecond),
		Logger:     log.New(io.Discard, "", 0),
		OnRateChange: func(bps uint32) {
			mu.Lock()
			changes = append(changes, bps)
			mu.Unlock()
			changeCh <- bps
		},
	})
	defer fr.Close()

	if got := fr.activeRateBps(); got != 1_250_000 {
		t.Fatalf("initial activeRateBps = %d, want 1250000", got)
	}

	select {
	case advised := <-fup.advisedCh:
		if advised != 1_250_000 {
			t.Fatalf("initial advised = %d, want 1250000", advised)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial probe")
	}

	// Simulate 310ms RTT instantly via fakeClock.
	fup.delay.Store(int64(310 * time.Millisecond))

	var stepped uint32
	select {
	case stepped = <-changeCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for adaptive step-down")
	}
	if stepped != 875_000 || fr.activeRateBps() != 875_000 {
		t.Fatalf("stepped = %d (active=%d), want 875000", stepped, fr.activeRateBps())
	}
	if fr.mode() != routeUDP {
		t.Fatalf("false TCP failover at 310ms RTT: mode=%s", fr.mode())
	}

	// Wait for the next probe carrying advisedRateBps == 875,000 (1 congestion probe).
	deadline := time.Now().Add(2 * time.Second)
	for {
		select {
		case adv := <-fup.advisedCh:
			if adv == 875_000 {
				goto sawAdvised
			}
		case <-time.After(time.Until(deadline)):
			t.Fatal("subsequent probe never advertised stepped-down rate 875000")
		}
	}
sawAdvised:
	time.Sleep(5 * time.Millisecond)
	fr.forceTCP()
	// Recover naturally back to UDP via healthy probes (60ms is inside the [40ms, 80ms]
	// deadband at minRTT=0 and < 400ms failoverRecoverThreshold) so neither congestion
	// nor recovery streaks change during mode recovery.
	fup.delay.Store(int64(60 * time.Millisecond))
	recDeadline := time.Now().Add(2 * time.Second)
	for fr.mode() != routeUDP {
		if time.Now().After(recDeadline) {
			t.Fatalf("did not recover back to UDP via healthy probes (mode=%s)", fr.mode())
		}
		time.Sleep(5 * time.Millisecond)
	}
	fup.delay.Store(int64(310 * time.Millisecond))

	// First 310ms probe after forceTCP reset must NOT step down.
	select {
	case <-fup.advisedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for post-recovery probe")
	}
	time.Sleep(5 * time.Millisecond)
	if got := fr.activeRateBps(); got != 875_000 {
		t.Fatalf("rate stepped down on first probe after TCP reset: got %d, want 875000", got)
	}

	// Second 310ms probe triggers 612,500 B/s.
	select {
	case stepped = <-changeCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for 2nd step-down after TCP reset")
	}
	if stepped != 612_500 {
		t.Fatalf("2nd step-down = %d, want 612500", stepped)
	}

	// Clear simulated delay -> 3 healthy probes recover to 737,500.
	fup.delay.Store(0)
	select {
	case recovered := <-changeCh:
		if recovered != 737_500 {
			t.Fatalf("recovered = %d, want 737500", recovered)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for rate recovery")
	}
	if fr.mode() != routeUDP {
		t.Fatalf("unexpected TCP mode after recovery: %s", fr.mode())
	}

	mu.Lock()
	gotChanges := append([]uint32(nil), changes...)
	mu.Unlock()
	wantChanges := []uint32{875_000, 612_500, 737_500}
	if len(gotChanges) != len(wantChanges) {
		t.Fatalf("rate change callbacks = %v, want %v", gotChanges, wantChanges)
	}
	for i := range wantChanges {
		if gotChanges[i] != wantChanges[i] {
			t.Fatalf("rate change #%d = %d, want %d (all=%v)", i, gotChanges[i], wantChanges[i], gotChanges)
		}
	}
}

func TestFailoverRouterJitteredIntervals(t *testing.T) {
	t.Parallel()
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	fup := newFakeUDPProber(clk)
	tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
	udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

	type jitterRange struct {
		min, max time.Duration
	}
	jitterCh := make(chan jitterRange, 64)
	fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
		Prober: fup,
		Now:    clk.Now,
		Logger: log.New(io.Discard, "", 0),
		Jitter: func(min, max time.Duration) time.Duration {
			select {
			case jitterCh <- jitterRange{min: min, max: max}:
			default:
			}
			return 15 * time.Millisecond
		},
	})
	defer fr.Close()

	waitRange := func(wantMin, wantMax time.Duration, desc string) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case got := <-jitterCh:
				if got.min == wantMin && got.max == wantMax {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %s range [%v, %v]", desc, wantMin, wantMax)
			}
		}
	}
	drainJitter := func() {
		for {
			select {
			case <-jitterCh:
			default:
				return
			}
		}
	}

	waitRange(10*time.Second, 30*time.Second, "idle UDP")
	select {
	case <-fup.sampleCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for idle probe")
	}

	openAt := clk.Now()
	drainJitter()
	s, mode, err := fr.openStream()
	if err != nil || mode != routeUDP {
		t.Fatalf("openStream = (%s, %v)", mode, err)
	}
	if _, ok := s.(interface{ CloseWrite() error }); !ok {
		t.Fatal("tracked stream does not preserve CloseWrite()")
	}
	clk.Advance(20 * time.Second)
	waitRange(1500*time.Millisecond, 4000*time.Millisecond, "active open-stream UDP")

	_ = s.Close()
	// Set clock to openAt + 9s (inside 10s tail window).
	clk.mu.Lock()
	clk.t = openAt.Add(9 * time.Second)
	clk.mu.Unlock()
	drainJitter()
	waitRange(1500*time.Millisecond, 4000*time.Millisecond, "active tail-window UDP")

	clk.Advance(2 * time.Second) // openAt + 11s (past 10s tail window)
	drainJitter()
	waitRange(10*time.Second, 30*time.Second, "post-tail idle UDP")

	fr.forceTCP()
	drainJitter()
	waitRange(6*time.Second, 14*time.Second, "TCP fallback")

	// Healthy probes automatically recover back to idle UDP.
	waitRange(10*time.Second, 30*time.Second, "recovered idle UDP")
}

func TestOpenProxyStreamRetryAndTargetFailure(t *testing.T) {
	t.Parallel()
	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}

	t.Run("target_unreachable_does_not_failover_to_tcp", func(t *testing.T) {
		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		fup := newFakeUDPProber(clk)
		tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
		udpMux := &fakeMux{
			name: "udp",
			onStream: func(s net.Conn) {
				defer s.Close()
				_, _, err := proto.ReadStreamHeader(s)
				if err != nil {
					return
				}
				_ = proto.WriteProxyDialStatus(s, false)
			},
		}

		fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
			Prober: fup,
			Now:    clk.Now,
			Jitter: fixedJitter(time.Hour),
			Logger: log.New(io.Discard, "", 0),
		})
		defer fr.Close()

		_, err := fr.OpenProxyStream(rawAddr)
		if !errors.Is(err, proto.ErrTargetUnreachable) {
			t.Fatalf("OpenProxyStream err = %v, want ErrTargetUnreachable", err)
		}
		if fr.mode() != routeUDP {
			t.Fatalf("target failure falsely triggered TCP failover (mode=%s)", fr.mode())
		}
		if tcpMux.openCount.Load() != 0 {
			t.Fatalf("tcpMux opened %d streams, want 0", tcpMux.openCount.Load())
		}
	})

	t.Run("dead_udp_stream_retries_on_tcp_and_pins_tcp", func(t *testing.T) {
		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		udpMux := &fakeMux{
			name: "udp",
			onStream: func(s net.Conn) {
				// Simulate silent UDP blackout: close stream before replying dial status.
				_ = s.Close()
			},
		}
		tcpMux := &fakeMux{
			name: "tcp",
			onStream: func(s net.Conn) {
				defer s.Close()
				st, target, err := proto.ReadStreamHeader(s)
				if err != nil || st != proto.StreamTypeProxy || target != "10.0.0.1:80" {
					return
				}
				_ = proto.WriteProxyDialStatus(s, true)
				_, _ = s.Write([]byte("tcp-ok"))
			},
		}

		fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
			Now:    clk.Now,
			Jitter: fixedJitter(time.Hour),
			Logger: log.New(io.Discard, "", 0),
		})
		defer fr.Close()

		s, err := fr.OpenProxyStream(rawAddr)
		if err != nil {
			t.Fatalf("OpenProxyStream retry failed: %v", err)
		}
		defer s.Close()

		buf := make([]byte, 6)
		if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "tcp-ok" {
			t.Fatalf("got %q err=%v", buf, err)
		}
		if fr.mode() != routeTCP {
			t.Fatalf("mode = %s, want TCP after UDP stream retry", fr.mode())
		}
	})
}

func TestFailoverRouterDefaultCSPRNGActiveJitter(t *testing.T) {
	t.Parallel()
	fup := newFakeUDPProber(nil)
	tcpDummy := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
	udpDummy := &fakeMux{name: "udp", onStream: func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }}

	fr := newFailoverRouter(tcpDummy, udpDummy, failoverOptions{
		Prober: fup,
		Logger: log.New(io.Discard, "", 0),
	})
	defer fr.Close()

	s, mode, err := fr.openStream()
	if err != nil || mode != routeUDP {
		t.Fatalf("openStream = (%s, %v)", mode, err)
	}
	defer s.Close()

	start := time.Now()
	select {
	case <-fup.sampleCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first CSPRNG-jittered active probe")
	}
	d1 := time.Since(start)
	if d1 < 1300*time.Millisecond || d1 > 4500*time.Millisecond {
		t.Fatalf("first active probe elapsed = %v, want in [1.5s, 4.0s] (+slack)", d1)
	}
}

func waitSamples(t *testing.T, ch <-chan probeSample, n int) probeSample {
	t.Helper()
	var last probeSample
	for i := 0; i < n; i++ {
		select {
		case last = <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for probe sample #%d/%d", i+1, n)
		}
	}
	return last
}

func drainSamples(ch <-chan probeSample) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func TestFailoverRouterMinRTTBaselines(t *testing.T) {
	t.Parallel()

	t.Run("30ms_baseline_and_downward_minrtt_update", func(t *testing.T) {
		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		fup := newFakeUDPProber(clk)
		fup.delay.Store(int64(30 * time.Millisecond))
		tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
		udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

		changeCh := make(chan uint32, 16)
		fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
			Prober:        fup,
			CeilingBps:    1_250_000,
			InitialMinRTT: 30 * time.Millisecond,
			Now:           clk.Now,
			Jitter:        fixedJitter(5 * time.Millisecond),
			Logger:        log.New(io.Discard, "", 0),
			OnRateChange: func(bps uint32) {
				changeCh <- bps
			},
		})
		defer fr.Close()

		samp := waitSamples(t, fup.sampleCh, 1)
		if samp.timeout != 1200*time.Millisecond {
			t.Fatalf("30ms baseline probe timeout = %v, want 1200ms", samp.timeout)
		}

		// 110ms is at congestionThreshold(30ms) -> no step-down.
		fup.delay.Store(int64(110 * time.Millisecond))
		drainSamples(fup.sampleCh)
		waitSamples(t, fup.sampleCh, 3)
		if got := fr.activeRateBps(); got != 1_250_000 {
			t.Fatalf("rate stepped down at 110ms boundary: got %d, want 1250000", got)
		}

		// 120ms (> 110ms) x2 -> step-down, no failover.
		fup.delay.Store(int64(120 * time.Millisecond))
		select {
		case rate := <-changeCh:
			if rate != 875_000 {
				t.Fatalf("stepped rate = %d, want 875000", rate)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for step-down at 120ms")
		}
		if fr.mode() != routeUDP {
			t.Fatalf("false failover at 120ms: mode=%s", fr.mode())
		}

		// 601ms (> failoverThreshold(30ms) = 600ms) x2 -> TCP failover.
		fup.delay.Store(int64(601 * time.Millisecond))
		deadline := time.Now().Add(2 * time.Second)
		for fr.mode() != routeTCP {
			if time.Now().After(deadline) {
				t.Fatalf("did not fail over at 601ms (mode=%s)", fr.mode())
			}
			time.Sleep(5 * time.Millisecond)
		}

		// 400ms is NOT < failoverRecoverThreshold(30ms) = 400ms -> stays TCP.
		fup.delay.Store(int64(400 * time.Millisecond))
		drainSamples(fup.sampleCh)
		waitSamples(t, fup.sampleCh, 3)
		time.Sleep(5 * time.Millisecond)
		if fr.mode() != routeTCP {
			t.Fatalf("recovered early at 400ms boundary")
		}

		// 399ms (< 400ms) x2 -> recovers to UDP.
		fup.delay.Store(int64(399 * time.Millisecond))
		recDeadline := time.Now().Add(2 * time.Second)
		for fr.mode() != routeUDP {
			if time.Now().After(recDeadline) {
				t.Fatalf("did not recover at 399ms (mode=%s)", fr.mode())
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Lower probe (10ms) updates minRTT downward to 10ms (congestionThreshold(10ms)=90ms).
		fup.delay.Store(int64(10 * time.Millisecond))
		drainSamples(fup.sampleCh)
		waitSamples(t, fup.sampleCh, 2)
		drainSamples(fup.sampleCh)
		for len(changeCh) > 0 {
			<-changeCh
		}

		before := fr.activeRateBps()
		fup.delay.Store(int64(100 * time.Millisecond)) // > 90ms (10ms baseline), <= 110ms (30ms baseline)
		select {
		case after := <-changeCh:
			if after >= before {
				t.Fatalf("expected step-down at 100ms after minRTT lowered to 10ms, got %d -> %d", before, after)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("100ms did not step down after minRTT updated downward from 30ms to 10ms")
		}
	})

	t.Run("286ms_baseline_no_false_backoff_or_failover", func(t *testing.T) {
		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		fup := newFakeUDPProber(clk)
		fup.delay.Store(int64(286 * time.Millisecond))
		tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
		udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

		changeCh := make(chan uint32, 16)
		fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
			Prober:        fup,
			CeilingBps:    1_250_000,
			InitialMinRTT: 286 * time.Millisecond,
			Now:           clk.Now,
			Jitter:        fixedJitter(5 * time.Millisecond),
			Logger:        log.New(io.Discard, "", 0),
			OnRateChange: func(bps uint32) {
				changeCh <- bps
			},
		})
		defer fr.Close()

		samp := waitSamples(t, fup.sampleCh, 1)
		if want := 1215 * time.Millisecond; samp.timeout != want {
			t.Fatalf("286ms baseline probe timeout = %v, want %v", samp.timeout, want)
		}

		// Healthy 286ms-400ms probes must never step down or fail over.
		for _, d := range []time.Duration{286 * time.Millisecond, 340 * time.Millisecond, 400 * time.Millisecond} {
			fup.delay.Store(int64(d))
			drainSamples(fup.sampleCh)
			waitSamples(t, fup.sampleCh, 3)
			time.Sleep(5 * time.Millisecond)
			if fr.mode() != routeUDP {
				t.Fatalf("false TCP failover on 286ms corridor at rtt=%v", d)
			}
			if got := fr.activeRateBps(); got != 1_250_000 {
				t.Fatalf("false rate step-down on 286ms corridor at rtt=%v: got %d", d, got)
			}
		}

		// 700ms (> 429ms congestionThreshold, <= 915ms failoverThreshold) steps down without failing over.
		fup.delay.Store(int64(700 * time.Millisecond))
		select {
		case rate := <-changeCh:
			if rate != 875_000 {
				t.Fatalf("stepped rate at 700ms = %d, want 875000", rate)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for step-down at 700ms")
		}
		if fr.mode() != routeUDP {
			t.Fatalf("false TCP failover at 700ms (failoverThreshold(286ms)=915ms)")
		}

		// 916ms (> 915ms) x2 -> TCP failover.
		fup.delay.Store(int64(916 * time.Millisecond))
		deadline := time.Now().Add(2 * time.Second)
		for fr.mode() != routeTCP {
			if time.Now().After(deadline) {
				t.Fatalf("did not fail over at 916ms (mode=%s)", fr.mode())
			}
			time.Sleep(5 * time.Millisecond)
		}

		// 615ms (>= failoverRecoverThreshold(286ms)=614.8ms) stays TCP; 614ms recovers to UDP.
		fup.delay.Store(int64(615 * time.Millisecond))
		drainSamples(fup.sampleCh)
		waitSamples(t, fup.sampleCh, 3)
		time.Sleep(5 * time.Millisecond)
		if fr.mode() != routeTCP {
			t.Fatalf("recovered early at 615ms (>= 614.8ms)")
		}

		fup.delay.Store(int64(614 * time.Millisecond))
		recDeadline := time.Now().Add(2 * time.Second)
		for fr.mode() != routeUDP {
			if time.Now().After(recDeadline) {
				t.Fatalf("did not recover at 614ms (< 614.8ms), mode=%s", fr.mode())
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

func TestFailoverRouterNilUDPMuxDoesNotProbe(t *testing.T) {
	t.Parallel()
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	fup := newFakeUDPProber(clk)
	tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}

	fr := newFailoverRouter(tcpMux, nil, failoverOptions{
		Prober:     fup,
		StartOnTCP: true,
		Now:        clk.Now,
		Jitter:     fixedJitter(5 * time.Millisecond),
		Logger:     log.New(io.Discard, "", 0),
	})
	defer fr.Close()

	if fr.mode() != routeTCP {
		t.Fatalf("mode = %s, want TCP", fr.mode())
	}
	select {
	case samp := <-fup.sampleCh:
		t.Fatalf("unexpected probe sent when udpMux is nil: %+v", samp)
	case <-time.After(60 * time.Millisecond):
	}
}

func TestFailoverRouterAutoStartOnTCPAndAntiFlapHysteresis(t *testing.T) {
	t.Parallel()

	t.Run("hysteresis_resets_and_requires_3_consecutive_probes", func(t *testing.T) {
		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		fup := newFakeUDPProber(clk)
		// Initial slow UDP (200ms > 150ms AutoMaxUDPRTT).
		fup.delay.Store(int64(200 * time.Millisecond))

		tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
		udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

		fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
			Prober:        fup,
			StartOnTCP:    true,
			AutoMaxUDPRTT: 150 * time.Millisecond, // 85% hysteresis ceiling = 127.5ms
			InitialMinRTT: 200 * time.Millisecond,
			Now:           clk.Now,
			Jitter:        fixedJitter(5 * time.Millisecond),
			Logger:        log.New(io.Discard, "", 0),
		})
		defer fr.Close()

		if fr.mode() != routeTCP {
			t.Fatalf("initial mode = %s, want TCP", fr.mode())
		}
		s, m, err := fr.openStream()
		if err != nil || m != routeTCP {
			t.Fatalf("initial openStream = (%s, %v), want TCP", m, err)
		}
		_ = s.Close()

		// Hovering at 135ms (<= 150ms AutoMaxUDPRTT, > 127.5ms hysteresis ceiling) must stay TCP.
		fup.delay.Store(int64(135 * time.Millisecond))
		drainSamples(fup.sampleCh)
		waitSamples(t, fup.sampleCh, 4)
		time.Sleep(5 * time.Millisecond)
		if fr.mode() != routeTCP {
			t.Fatalf("upgraded prematurely while hovering at 135ms (> 127.5ms ceiling)")
		}

		// Pause probing by setting large delay? Wait for 2 healthy 120ms probes, then
		// inject 135ms probe to verify okCount resets to 0.
		// Gate probes deterministically using a paused jitter channel via a wrapper?
		// Instead, use a controlled jitter in a dedicated subtest for exact 2+1+2+1 sequence.
	})

	t.Run("exact_3_probe_streak_and_reset_on_hysteresis_breach", func(t *testing.T) {
		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		fup := newFakeUDPProber(clk)
		fup.delay.Store(int64(120 * time.Millisecond))

		tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
		udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

		stepGate := make(chan struct{})
		fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
			Prober:        fup,
			StartOnTCP:    true,
			AutoMaxUDPRTT: 150 * time.Millisecond, // 85% = 127.5ms
			InitialMinRTT: 200 * time.Millisecond,
			Now:           clk.Now,
			Jitter: func(_, _ time.Duration) time.Duration {
				<-stepGate
				return time.Millisecond
			},
			Logger: log.New(io.Discard, "", 0),
		})
		defer func() {
			close(stepGate)
			fr.Close()
		}()

		step := func(rtt time.Duration) {
			fup.delay.Store(int64(rtt))
			stepGate <- struct{}{}
			select {
			case <-fup.sampleCh:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for probe at rtt=%v", rtt)
			}
			time.Sleep(5 * time.Millisecond)
		}

		// 2 probes <= 127.5ms -> still TCP.
		step(120 * time.Millisecond)
		step(120 * time.Millisecond)
		if fr.mode() != routeTCP {
			t.Fatalf("upgraded after only 2 probes")
		}

		// 1 probe > 127.5ms -> resets okCount = 0.
		step(135 * time.Millisecond)
		if fr.mode() != routeTCP {
			t.Fatalf("upgraded on 135ms probe")
		}

		// 2 more probes <= 127.5ms -> STILL TCP (proves okCount was reset).
		step(120 * time.Millisecond)
		step(120 * time.Millisecond)
		if fr.mode() != routeTCP {
			t.Fatalf("upgraded after only 2 probes post-reset; okCount was not reset")
		}

		// 3rd consecutive probe <= 127.5ms -> upgrades to UDP.
		step(120 * time.Millisecond)
		if fr.mode() != routeUDP {
			t.Fatalf("did not upgrade to UDP after 3 consecutive probes <= 127.5ms (mode=%s)", fr.mode())
		}

		s, m, err := fr.openStream()
		if err != nil || m != routeUDP {
			t.Fatalf("post-upgrade openStream = (%s, %v), want UDP", m, err)
		}
		_ = s.Close()
	})

	t.Run("requires_both_recover_threshold_and_hysteresis_ceiling", func(t *testing.T) {
		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		fup := newFakeUDPProber(clk)
		tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
		udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

		fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
			Prober:        fup,
			StartOnTCP:    true,
			AutoMaxUDPRTT: 600 * time.Millisecond, // 85% = 510ms
			InitialMinRTT: 20 * time.Millisecond,  // failoverRecoverThreshold(20ms) = 400ms
			Now:           clk.Now,
			Jitter:        fixedJitter(5 * time.Millisecond),
			Logger:        log.New(io.Discard, "", 0),
		})
		defer fr.Close()

		// 450ms <= 510ms hysteresis ceiling, but >= 400ms failoverRecoverThreshold -> stays TCP.
		fup.delay.Store(int64(450 * time.Millisecond))
		drainSamples(fup.sampleCh)
		waitSamples(t, fup.sampleCh, 4)
		time.Sleep(5 * time.Millisecond)
		if fr.mode() != routeTCP {
			t.Fatalf("upgraded at 450ms (>= failoverRecoverThreshold 400ms)")
		}

		// 350ms (< 400ms and <= 510ms) x3 -> upgrades to UDP.
		fup.delay.Store(int64(350 * time.Millisecond))
		deadline := time.Now().Add(2 * time.Second)
		for fr.mode() != routeUDP {
			if time.Now().After(deadline) {
				t.Fatalf("did not upgrade at 350ms (mode=%s)", fr.mode())
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

type blockingProber struct {
	started chan struct{}
	once    sync.Once
	done    atomic.Bool
}

func (p *blockingProber) Probe(done <-chan struct{}, _ time.Duration, ts uint64, advised uint32) (udpProbeMsg, error) {
	p.once.Do(func() { close(p.started) })
	<-done
	time.Sleep(40 * time.Millisecond)
	p.done.Store(true)
	return udpProbeMsg{}, errors.New("closed")
}

func TestFailoverRouterCloseJoinsMonitorLoop(t *testing.T) {
	t.Parallel()
	prober := &blockingProber{started: make(chan struct{})}
	tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) { _ = c.Close() }}
	udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) { _ = c.Close() }}

	fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
		Prober: prober,
		Jitter: fixedJitter(time.Millisecond),
		Logger: log.New(io.Discard, "", 0),
	})

	select {
	case <-prober.started:
	case <-time.After(2 * time.Second):
		t.Fatal("monitorLoop never invoked Probe")
	}

	fr.Close()
	if !prober.done.Load() {
		t.Fatal("FailoverRouter.Close() returned before monitorLoop exited")
	}
}

func TestFailoverRouterTelemetryAndLiveSetMaxMbps(t *testing.T) {
	t.Parallel()
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	fup := newFakeUDPProber(clk)
	fup.delay.Store(int64(25 * time.Millisecond))

	tcpMux := &fakeMux{name: "tcp", onStream: func(c net.Conn) {
		defer c.Close()
		var buf [512]byte
		_, _ = c.Read(buf[:])
		_, _ = c.Write([]byte{proto.StreamDialOK})
	}}
	udpMux := &fakeMux{name: "udp", onStream: func(c net.Conn) {
		defer c.Close()
		var buf [512]byte
		_, _ = c.Read(buf[:])
		_, _ = c.Write([]byte{proto.StreamDialOK})
	}}

	var rateChanges []uint32
	var rateMu sync.Mutex
	fr := newFailoverRouter(tcpMux, udpMux, failoverOptions{
		Prober:        fup,
		CeilingBps:    mbpsToBps(20),
		InitialMinRTT: 20 * time.Millisecond,
		SessionID:     0xdeadbeef,
		TCPRTT:        5 * time.Millisecond,
		UDPCoverRTT:   20 * time.Millisecond,
		FECData:       10,
		FECParity:     3,
		Now:           clk.Now,
		Jitter:        fixedJitter(10 * time.Millisecond),
		OnRateChange: func(bps uint32) {
			rateMu.Lock()
			rateChanges = append(rateChanges, bps)
			rateMu.Unlock()
		},
		Logger: log.New(io.Discard, "", 0),
	})
	defer fr.Close()

	// Wait for at least 1 probe so LatestUDPRTT is populated.
	select {
	case <-fup.sampleCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for probe")
	}
	time.Sleep(20 * time.Millisecond)

	snap := fr.TelemetrySnapshot()
	if snap.SessionID != 0xdeadbeef || snap.TCPRTT != 5*time.Millisecond || snap.UDPCoverRTT != 20*time.Millisecond {
		t.Fatalf("unexpected static session telemetry: %+v", snap)
	}
	if snap.MinRTT != 20*time.Millisecond || snap.LatestUDPRTT != 25*time.Millisecond {
		t.Fatalf("unexpected RTTs: min=%v latest=%v", snap.MinRTT, snap.LatestUDPRTT)
	}
	if snap.RateCeilingBps != mbpsToBps(20) || snap.ActiveRateBps != mbpsToBps(20) {
		t.Fatalf("unexpected rates: active=%d ceiling=%d", snap.ActiveRateBps, snap.RateCeilingBps)
	}
	if snap.FailoverThreshold != failoverThreshold(20*time.Millisecond) {
		t.Fatalf("FailoverThreshold = %v, want %v", snap.FailoverThreshold, failoverThreshold(20*time.Millisecond))
	}

	// Open stream reports UDP plane.
	s, err := fr.OpenProxyStream([]byte{0x01, 1, 2, 3, 4, 0x00, 0x50})
	if err != nil {
		t.Fatalf("OpenProxyStream: %v", err)
	}
	if ps, ok := s.(interface{ Plane() string }); !ok || ps.Plane() != "UDP" {
		t.Fatalf("stream Plane() = %v (ok=%v), want UDP", ps, ok)
	}
	_ = s.Close()

	// Live SetMaxMbps updates pacer & fires OnRateChange without closing router.
	if err := fr.SetMaxMbps(-1); err == nil {
		t.Fatal("SetMaxMbps(-1) succeeded, want error")
	}
	if err := fr.SetMaxMbps(5); err != nil {
		t.Fatalf("SetMaxMbps(5): %v", err)
	}
	snap = fr.TelemetrySnapshot()
	if snap.RateCeilingBps != mbpsToBps(5) || snap.ActiveRateBps != mbpsToBps(5) {
		t.Fatalf("post SetMaxMbps(5) rates = (%d, %d)", snap.ActiveRateBps, snap.RateCeilingBps)
	}
	rateMu.Lock()
	gotRates := append([]uint32(nil), rateChanges...)
	rateMu.Unlock()
	if len(gotRates) == 0 || gotRates[len(gotRates)-1] != mbpsToBps(5) {
		t.Fatalf("OnRateChange history = %v, want trailing %d", gotRates, mbpsToBps(5))
	}
}
