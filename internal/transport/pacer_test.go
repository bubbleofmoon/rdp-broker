package transport

import (
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

func TestMbpsToBps(t *testing.T) {
	cases := []struct {
		mbps int
		want uint32
	}{
		{mbps: -10, want: 0},
		{mbps: -1, want: 0},
		{mbps: 0, want: 0},
		{mbps: 1, want: 125_000},
		{mbps: 50, want: 6_250_000},
		{mbps: 34_359, want: 4_294_875_000},
		{mbps: 34_360, want: math.MaxUint32},
		{mbps: 100_000, want: math.MaxUint32},
	}
	for _, tc := range cases {
		if got := mbpsToBps(tc.mbps); got != tc.want {
			t.Errorf("mbpsToBps(%d) = %d, want %d", tc.mbps, got, tc.want)
		}
	}
}

func TestEffectiveServerRate(t *testing.T) {
	cases := []struct {
		name          string
		serverCeiling uint32
		advisedRate   uint32
		want          uint32
	}{
		{name: "both_unlimited", serverCeiling: 0, advisedRate: 0, want: 0},
		{name: "server_unlimited_client_advised", serverCeiling: 0, advisedRate: 1_250_000, want: 1_250_000},
		{name: "server_capped_client_unlimited", serverCeiling: 6_250_000, advisedRate: 0, want: 6_250_000},
		{name: "client_advises_above_server_ceiling", serverCeiling: 6_250_000, advisedRate: 12_500_000, want: 6_250_000},
		{name: "client_advises_below_server_ceiling", serverCeiling: 6_250_000, advisedRate: 3_000_000, want: 3_000_000},
		{name: "equal_rates", serverCeiling: 1_250_000, advisedRate: 1_250_000, want: 1_250_000},
	}
	for _, tc := range cases {
		if got := effectiveServerRate(tc.serverCeiling, tc.advisedRate); got != tc.want {
			t.Errorf("%s: effectiveServerRate(%d, %d) = %d, want %d",
				tc.name, tc.serverCeiling, tc.advisedRate, got, tc.want)
		}
	}
}

func TestRatePacerInitAndUnlimited(t *testing.T) {
	unlim := newRatePacer(0)
	if got := unlim.currentRate(); got != 0 {
		t.Fatalf("unlimited currentRate = %d, want 0", got)
	}
	for i := 0; i < 5; i++ {
		if rate, changed := unlim.onProbe(400*time.Millisecond, 30*time.Millisecond); changed || rate != 0 {
			t.Fatalf("unlimited onProbe(400ms) #%d = (%d, %v), want (0, false)", i, rate, changed)
		}
	}
	for i := 0; i < 5; i++ {
		if rate, changed := unlim.onProbe(20*time.Millisecond, 30*time.Millisecond); changed || rate != 0 {
			t.Fatalf("unlimited onProbe(20ms) #%d = (%d, %v), want (0, false)", i, rate, changed)
		}
	}

	capped := newRatePacer(6_250_000)
	if got := capped.currentRate(); got != 6_250_000 {
		t.Fatalf("capped initial currentRate = %d, want 6250000", got)
	}
}

func TestRatePacerStepDownAndFloorClamp(t *testing.T) {
	p := newRatePacer(6_250_000)

	if rate, changed := p.onProbe(81*time.Millisecond, 0); changed || rate != 6_250_000 {
		t.Fatalf("after 1st >80ms probe = (%d, %v), want (6250000, false)", rate, changed)
	}
	if rate, changed := p.onProbe(80*time.Millisecond, 0); changed || rate != 6_250_000 {
		t.Fatalf("after 80ms boundary probe = (%d, %v), want (6250000, false)", rate, changed)
	}
	if rate, changed := p.onProbe(81*time.Millisecond, 0); changed || rate != 6_250_000 {
		t.Fatalf("after 1st >80ms probe post-reset = (%d, %v), want (6250000, false)", rate, changed)
	}
	if rate, changed := p.onProbe(300*time.Millisecond, 0); !changed || rate != 4_375_000 {
		t.Fatalf("after 2nd >80ms probe = (%d, %v), want (4375000, true)", rate, changed)
	}

	if rate, changed := p.onProbe(300*time.Millisecond, 0); changed || rate != 4_375_000 {
		t.Fatalf("after 3rd >80ms probe = (%d, %v), want (4375000, false)", rate, changed)
	}
	if rate, changed := p.onProbe(300*time.Millisecond, 0); !changed || rate != 3_062_500 {
		t.Fatalf("after 4th >80ms probe = (%d, %v), want (3062500, true)", rate, changed)
	}

	wantSteps := []uint32{2_143_750, 1_500_625, 1_250_000}
	for i, want := range wantSteps {
		if rate, changed := p.onProbe(320*time.Millisecond, 0); changed || rate != p.currentRate() {
			t.Fatalf("step %d first probe unexpected change: (%d, %v)", i, rate, changed)
		}
		if rate, changed := p.onProbe(320*time.Millisecond, 0); !changed || rate != want {
			t.Fatalf("step %d second probe = (%d, %v), want (%d, true)", i, rate, changed, want)
		}
	}

	for i := 0; i < 4; i++ {
		if rate, changed := p.onProbe(400*time.Millisecond, 0); changed || rate != 1_250_000 {
			t.Fatalf("at floor probe #%d = (%d, %v), want (1250000, false)", i, rate, changed)
		}
	}

	low := newRatePacer(250_000)
	_, _ = low.onProbe(300*time.Millisecond, 0)
	rate, changed := low.onProbe(300*time.Millisecond, 0)
	if !changed || rate != 175_000 {
		t.Fatalf("2 Mbps step 1 = (%d, %v), want (175000, true)", rate, changed)
	}
	_, _ = low.onProbe(300*time.Millisecond, 0)
	rate, changed = low.onProbe(300*time.Millisecond, 0)
	if !changed || rate != 125_000 {
		t.Fatalf("2 Mbps floor clamp = (%d, %v), want (125000, true)", rate, changed)
	}

	tiny := newRatePacer(62_500)
	_, _ = tiny.onProbe(300*time.Millisecond, 0)
	if rate, changed := tiny.onProbe(300*time.Millisecond, 0); changed || rate != 62_500 {
		t.Fatalf("sub-1Mbps floor exceeded ceiling: (%d, %v), want (62500, false)", rate, changed)
	}
}

func TestRatePacerRecoveryDeadbandAndReset(t *testing.T) {
	p := newRatePacer(6_250_000)

	_, _ = p.onProbe(300*time.Millisecond, 0)
	rate, changed := p.onProbe(300*time.Millisecond, 0)
	if !changed || rate != 4_375_000 {
		t.Fatalf("step-down = (%d, %v), want (4375000, true)", rate, changed)
	}

	for i := 0; i < 2; i++ {
		if r, ch := p.onProbe(39*time.Millisecond, 0); ch || r != 4_375_000 {
			t.Fatalf("healthy probe #%d = (%d, %v), want (4375000, false)", i+1, r, ch)
		}
	}
	if r, ch := p.onProbe(40*time.Millisecond, 0); ch || r != 4_375_000 {
		t.Fatalf("40ms boundary probe = (%d, %v), want (4375000, false)", r, ch)
	}
	for i := 0; i < 2; i++ {
		if r, ch := p.onProbe(20*time.Millisecond, 0); ch || r != 4_375_000 {
			t.Fatalf("post-reset healthy probe #%d = (%d, %v), want (4375000, false)", i+1, r, ch)
		}
	}
	if r, ch := p.onProbe(20*time.Millisecond, 0); !ch || r != 5_000_000 {
		t.Fatalf("3rd healthy probe = (%d, %v), want (5000000, true)", r, ch)
	}

	for _, want := range []uint32{5_625_000, 6_250_000} {
		_, _ = p.onProbe(20*time.Millisecond, 0)
		_, _ = p.onProbe(20*time.Millisecond, 0)
		if r, ch := p.onProbe(20*time.Millisecond, 0); !ch || r != want {
			t.Fatalf("recovery step = (%d, %v), want (%d, true)", r, ch, want)
		}
	}
	_, _ = p.onProbe(20*time.Millisecond, 0)
	_, _ = p.onProbe(20*time.Millisecond, 0)
	if r, ch := p.onProbe(20*time.Millisecond, 0); ch || r != 6_250_000 {
		t.Fatalf("at ceiling recovery = (%d, %v), want (6250000, false)", r, ch)
	}

	_, _ = p.onProbe(300*time.Millisecond, 0)
	p.resetStreaks()
	if r, ch := p.onProbe(300*time.Millisecond, 0); ch || r != 6_250_000 {
		t.Fatalf("congestion probe after resetStreaks stepped down early: (%d, %v)", r, ch)
	}
	if r, ch := p.onProbe(300*time.Millisecond, 0); !ch || r != 4_375_000 {
		t.Fatalf("2nd congestion probe after resetStreaks = (%d, %v), want (4375000, true)", r, ch)
	}

	_, _ = p.onProbe(20*time.Millisecond, 0)
	_, _ = p.onProbe(20*time.Millisecond, 0)
	p.resetStreaks()
	for i := 0; i < 2; i++ {
		if r, ch := p.onProbe(20*time.Millisecond, 0); ch || r != 4_375_000 {
			t.Fatalf("recovery probe #%d after resetStreaks stepped up early: (%d, %v)", i+1, r, ch)
		}
	}
	if r, ch := p.onProbe(20*time.Millisecond, 0); !ch || r != 5_000_000 {
		t.Fatalf("3rd recovery probe after resetStreaks = (%d, %v), want (5000000, true)", r, ch)
	}
}

func TestMinRTTThresholds(t *testing.T) {
	cases := []struct {
		name          string
		minRTT        time.Duration
		wantCongest   time.Duration
		wantRecover   time.Duration
		wantFailover  time.Duration
		wantFailRecov time.Duration
	}{
		{
			name:          "zero",
			minRTT:        0,
			wantCongest:   80 * time.Millisecond,
			wantRecover:   40 * time.Millisecond,
			wantFailover:  600 * time.Millisecond,
			wantFailRecov: 400 * time.Millisecond,
		},
		{
			name:          "30ms_corridor",
			minRTT:        30 * time.Millisecond,
			wantCongest:   110 * time.Millisecond,
			wantRecover:   70 * time.Millisecond,
			wantFailover:  600 * time.Millisecond,
			wantFailRecov: 400 * time.Millisecond,
		},
		{
			name:          "286ms_corridor",
			minRTT:        286 * time.Millisecond,
			wantCongest:   429 * time.Millisecond,
			wantRecover:   357500 * time.Microsecond,
			wantFailover:  915 * time.Millisecond,
			wantFailRecov: 614800 * time.Microsecond,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := congestionThreshold(tc.minRTT); got != tc.wantCongest {
				t.Errorf("congestionThreshold(%v) = %v, want %v", tc.minRTT, got, tc.wantCongest)
			}
			if got := recoveryThreshold(tc.minRTT); got != tc.wantRecover {
				t.Errorf("recoveryThreshold(%v) = %v, want %v", tc.minRTT, got, tc.wantRecover)
			}
			if got := failoverThreshold(tc.minRTT); got != tc.wantFailover {
				t.Errorf("failoverThreshold(%v) = %v, want %v", tc.minRTT, got, tc.wantFailover)
			}
			if got := failoverRecoverThreshold(tc.minRTT); got != tc.wantFailRecov {
				t.Errorf("failoverRecoverThreshold(%v) = %v, want %v", tc.minRTT, got, tc.wantFailRecov)
			}
		})
	}
}

func TestRatePacerMinRTTBaselines(t *testing.T) {
	t.Run("30ms_baseline", func(t *testing.T) {
		const minRTT = 30 * time.Millisecond
		p := newRatePacer(6_250_000)

		for i := 0; i < 4; i++ {
			if r, ch := p.onProbe(110*time.Millisecond, minRTT); ch || r != 6_250_000 {
				t.Fatalf("at 110ms boundary #%d: (%d, %v), want (6250000, false)", i, r, ch)
			}
		}
		_, _ = p.onProbe(111*time.Millisecond, minRTT)
		if r, ch := p.onProbe(111*time.Millisecond, minRTT); !ch || r != 4_375_000 {
			t.Fatalf("2x 111ms step-down = (%d, %v), want (4375000, true)", r, ch)
		}

		for i := 0; i < 4; i++ {
			if r, ch := p.onProbe(70*time.Millisecond, minRTT); ch || r != 4_375_000 {
				t.Fatalf("at 70ms recovery boundary #%d: (%d, %v), want (4375000, false)", i, r, ch)
			}
		}
		_, _ = p.onProbe(69*time.Millisecond, minRTT)
		_, _ = p.onProbe(69*time.Millisecond, minRTT)
		if r, ch := p.onProbe(69*time.Millisecond, minRTT); !ch || r != 5_000_000 {
			t.Fatalf("3x 69ms recovery = (%d, %v), want (5000000, true)", r, ch)
		}
	})

	t.Run("286ms_baseline", func(t *testing.T) {
		const minRTT = 286 * time.Millisecond
		p := newRatePacer(6_250_000)

		for _, rtt := range []time.Duration{
			286 * time.Millisecond,
			320 * time.Millisecond,
			360 * time.Millisecond,
			400 * time.Millisecond,
			429 * time.Millisecond,
		} {
			for i := 0; i < 3; i++ {
				if r, ch := p.onProbe(rtt, minRTT); ch || r != 6_250_000 {
					t.Fatalf("healthy probe %v at 286ms baseline stepped down: (%d, %v)", rtt, r, ch)
				}
			}
		}

		_, _ = p.onProbe(430*time.Millisecond, minRTT)
		if r, ch := p.onProbe(430*time.Millisecond, minRTT); !ch || r != 4_375_000 {
			t.Fatalf("2x 430ms step-down = (%d, %v), want (4375000, true)", r, ch)
		}

		for i := 0; i < 3; i++ {
			if r, ch := p.onProbe(358*time.Millisecond, minRTT); ch || r != 4_375_000 {
				t.Fatalf("358ms (>357.5ms) unexpectedly recovered: (%d, %v)", r, ch)
			}
		}
		_, _ = p.onProbe(357*time.Millisecond, minRTT)
		_, _ = p.onProbe(357*time.Millisecond, minRTT)
		if r, ch := p.onProbe(357*time.Millisecond, minRTT); !ch || r != 5_000_000 {
			t.Fatalf("3x 357ms recovery = (%d, %v), want (5000000, true)", r, ch)
		}
	})
}

func TestRateGuard(t *testing.T) {
	var nilGuard *rateGuard
	nilGuard.apply(125_000)

	unconnected := newRateGuard(nil, 125_000)
	unconnected.apply(125_000)
	unconnected.apply(250_000)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	kcpConn, err := kcp.NewConn4(1, pc.LocalAddr(), nil, 0, 0, true, pc)
	if err != nil {
		t.Fatal(err)
	}
	defer kcpConn.Close()

	g := newRateGuard(kcpConn, 6_250_000)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			g.apply(6_250_000)
			g.apply(uint32(1_250_000 + id*100_000))
			g.apply(0)
		}(i)
	}
	wg.Wait()
}

func TestRateGuardCompactBurstSkipAndTokenPreservation(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	kcpConn, err := kcp.NewConn4(2, pc.LocalAddr(), nil, 0, 0, true, pc)
	if err != nil {
		t.Fatal(err)
	}
	defer kcpConn.Close()

	// 1. Compact burst capacities: max(bps/10, 16KiB), capped to bps when < 16KiB.
	g := newRateGuard(kcpConn, 250_000)
	if g.bucket == nil {
		t.Fatal("expected non-nil bucket for initialBps=250000")
	}
	if cap := g.bucket.Capacity(); cap != 25_000 {
		t.Fatalf("250000 B/s bucket capacity = %d, want 25000", cap)
	}

	// 2. Unchanged rate skips recreating/resetting bucket.
	origBucket := g.bucket
	origBucket.TakeAvailable(20_000)
	g.apply(250_000)
	if g.bucket != origBucket {
		t.Fatal("apply(250000) recreated bucket on unchanged rate")
	}
	if avail := g.bucket.Available(); avail > 8_000 {
		t.Fatalf("apply(250000) refilled drained bucket: avail=%d", avail)
	}

	// 3. Step change preserves min(prevAvail, burst) without granting a fresh burst.
	g.apply(175_000)
	if g.bucket == nil || g.bucket == origBucket {
		t.Fatal("apply(175000) did not install updated bucket")
	}
	if cap := g.bucket.Capacity(); cap != 17_500 {
		t.Fatalf("175000 B/s bucket capacity = %d, want 17500", cap)
	}
	if avail := g.bucket.Available(); avail > 9_000 {
		t.Fatalf("step-down granted fresh burst refill: avail=%d (want <= ~5000)", avail)
	}

	// 4. Lower rate floors burst at 16 KiB, and sub-16KiB rate caps burst to bps.
	g.apply(125_000)
	if cap := g.bucket.Capacity(); cap != 16*1024 {
		t.Fatalf("125000 B/s bucket capacity = %d, want %d", cap, 16*1024)
	}
	// Negative available tokens (waiting consumer) must clamp preserved tokens to 0.
	_ = g.bucket.Take(100_000)
	if g.bucket.Available() >= 0 {
		t.Fatalf("expected negative available tokens after large Take, got %d", g.bucket.Available())
	}
	g.apply(8_000)
	if cap := g.bucket.Capacity(); cap != 8_000 {
		t.Fatalf("8000 B/s bucket capacity = %d, want 8000", cap)
	}
	if avail := g.bucket.Available(); avail > 1_000 {
		t.Fatalf("step change from negative-avail bucket refilled burst: avail=%d", avail)
	}

	// 5. Zero rate disables limiting (SetBucket(nil)) and clears stored bucket.
	g.apply(0)
	if g.bucket != nil {
		t.Fatal("apply(0) did not clear stored bucket")
	}
	g.apply(0)
	if g.bucket != nil {
		t.Fatal("repeated apply(0) unexpectedly created bucket")
	}
}

func TestRatePacerSetCeiling(t *testing.T) {
	p := newRatePacer(6_250_000) // 50 Mbps

	// Lowering ceiling clamps active rate and recomputes floor.
	if rate := p.setCeiling(1_250_000); rate != 1_250_000 { // 10 Mbps
		t.Fatalf("setCeiling(10Mbps) = %d, want 1250000", rate)
	}
	r, ceil, cs, rs := p.stats()
	if r != 1_250_000 || ceil != 1_250_000 || cs != 0 || rs != 0 {
		t.Fatalf("stats = (%d, %d, %d, %d), want (1250000, 1250000, 0, 0)", r, ceil, cs, rs)
	}

	// Raising ceiling while healthy (not backed off) raises rate immediately.
	if rate := p.setCeiling(2_500_000); rate != 2_500_000 { // 20 Mbps
		t.Fatalf("setCeiling(20Mbps) = %d, want 2500000", rate)
	}

	// Step down once via congestion, then raise ceiling: preserves backed-off rate clamped to new floor.
	_, _ = p.onProbe(300*time.Millisecond, 0)
	backedOff, changed := p.onProbe(300*time.Millisecond, 0)
	if !changed || backedOff != 1_750_000 {
		t.Fatalf("backedOff = (%d, %v), want (1750000, true)", backedOff, changed)
	}
	if rate := p.setCeiling(12_500_000); rate != 2_500_000 { // floor of 100Mbps is 20Mbps (2,500,000)
		t.Fatalf("setCeiling(100Mbps) while backed off = %d, want 2500000 (new floor)", rate)
	}

	// Setting 0 disables ceiling and pacing rate.
	if rate := p.setCeiling(0); rate != 0 {
		t.Fatalf("setCeiling(0) = %d, want 0", rate)
	}
	// Setting >0 from unlimited activates immediately at new ceiling.
	if rate := p.setCeiling(625_000); rate != 625_000 {
		t.Fatalf("setCeiling(5Mbps from 0) = %d, want 625000", rate)
	}
}
