package transport

import (
	"math"
	"sync"
	"time"

	"github.com/juju/ratelimit"
	"github.com/xtaci/kcp-go/v5"
)

const (
	bytesPerMbps = 125_000
	minFloorBps  = bytesPerMbps // 1 Mbps

	congestionProbes = 2
	recoveryProbes   = 3
)

func congestionThreshold(minRTT time.Duration) time.Duration {
	if minRTT < 0 {
		minRTT = 0
	}
	return minRTT + max(80*time.Millisecond, minRTT/2)
}

func recoveryThreshold(minRTT time.Duration) time.Duration {
	if minRTT < 0 {
		minRTT = 0
	}
	return minRTT + max(40*time.Millisecond, minRTT/4)
}

func failoverThreshold(minRTT time.Duration) time.Duration {
	if minRTT < 0 {
		minRTT = 0
	}
	return max(600*time.Millisecond, minRTT*5/2+200*time.Millisecond)
}

func failoverRecoverThreshold(minRTT time.Duration) time.Duration {
	if minRTT < 0 {
		minRTT = 0
	}
	return max(400*time.Millisecond, minRTT*9/5+100*time.Millisecond)
}

func mbpsToBps(mbps int) uint32 {
	if mbps <= 0 {
		return 0
	}
	const maxMbps = math.MaxUint32 / bytesPerMbps
	if uint64(mbps) > maxMbps {
		return math.MaxUint32
	}
	return uint32(uint64(mbps) * bytesPerMbps)
}

func effectiveServerRate(serverCeilingBps, advisedRateBps uint32) uint32 {
	switch {
	case serverCeilingBps == 0:
		return advisedRateBps
	case advisedRateBps == 0:
		return serverCeilingBps
	case advisedRateBps < serverCeilingBps:
		return advisedRateBps
	default:
		return serverCeilingBps
	}
}

type ratePacer struct {
	mu               sync.Mutex
	ceiling          uint32
	floor            uint32
	rate             uint32
	congestionStreak int
	recoveryStreak   int
}

func computeRateFloor(ceilingBps uint32) uint32 {
	if ceilingBps == 0 {
		return 0
	}
	floor := ceilingBps / 5
	if floor < minFloorBps {
		floor = minFloorBps
	}
	if floor > ceilingBps {
		floor = ceilingBps
	}
	return floor
}

func newRatePacer(ceilingBps uint32) *ratePacer {
	return &ratePacer{
		ceiling: ceilingBps,
		floor:   computeRateFloor(ceilingBps),
		rate:    ceilingBps,
	}
}

func (p *ratePacer) currentRate() uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rate
}

func (p *ratePacer) stats() (rate, ceiling uint32, congestionStreak, recoveryStreak int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rate, p.ceiling, p.congestionStreak, p.recoveryStreak
}

func (p *ratePacer) setCeiling(ceilingBps uint32) uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	oldCeiling := p.ceiling
	p.ceiling = ceilingBps
	p.floor = computeRateFloor(ceilingBps)
	if ceilingBps == 0 {
		p.rate = 0
		p.congestionStreak = 0
		p.recoveryStreak = 0
		return 0
	}
	if oldCeiling == 0 || p.rate == 0 || p.rate >= oldCeiling || p.rate > ceilingBps {
		p.rate = ceilingBps
	} else if p.rate < p.floor {
		p.rate = p.floor
	}
	p.congestionStreak = 0
	p.recoveryStreak = 0
	return p.rate
}

func (p *ratePacer) resetStreaks() {
	p.mu.Lock()
	p.congestionStreak = 0
	p.recoveryStreak = 0
	p.mu.Unlock()
}

func (p *ratePacer) onProbe(rtt, minRTT time.Duration) (uint32, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ceiling == 0 {
		return 0, false
	}
	switch {
	case rtt > congestionThreshold(minRTT):
		p.recoveryStreak = 0
		p.congestionStreak++
		if p.congestionStreak < congestionProbes {
			return p.rate, false
		}
		p.congestionStreak = 0
		next := uint32(uint64(p.rate) * 7 / 10)
		if next < p.floor {
			next = p.floor
		}
		changed := next != p.rate
		p.rate = next
		return p.rate, changed

	case rtt < recoveryThreshold(minRTT):
		p.congestionStreak = 0
		p.recoveryStreak++
		if p.recoveryStreak < recoveryProbes {
			return p.rate, false
		}
		p.recoveryStreak = 0
		step := p.ceiling / 10
		if step < 1 {
			step = 1
		}
		next64 := uint64(p.rate) + uint64(step)
		if next64 > uint64(p.ceiling) {
			next64 = uint64(p.ceiling)
		}
		next := uint32(next64)
		changed := next != p.rate
		p.rate = next
		return p.rate, changed

	default:
		p.congestionStreak = 0
		p.recoveryStreak = 0
		return p.rate, false
	}
}

type rateGuard struct {
	mu          sync.Mutex
	kcpConn     *kcp.UDPSession
	bucket      *ratelimit.Bucket
	lastApplied uint32
}

func newRateGuard(kcpConn *kcp.UDPSession, initialBps uint32) *rateGuard {
	g := &rateGuard{
		kcpConn:     kcpConn,
		lastApplied: initialBps,
	}
	if kcpConn != nil && initialBps > 0 {
		g.setBucketLocked(initialBps)
	}
	return g
}

func (g *rateGuard) apply(bps uint32) {
	if g == nil || g.kcpConn == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if bps == g.lastApplied {
		return
	}
	g.setBucketLocked(bps)
}

func (g *rateGuard) setBucketLocked(bps uint32) {
	if bps == 0 {
		g.kcpConn.SetBucket(nil)
		g.bucket = nil
		g.lastApplied = 0
		return
	}

	burst := max(int64(bps)/10, 16*1024)
	if int64(bps) < burst {
		burst = int64(bps)
	}
	b := ratelimit.NewBucketWithRate(float64(bps), burst)
	if g.bucket != nil {
		targetAvail := g.bucket.Available()
		if targetAvail < 0 {
			targetAvail = 0
		}
		if targetAvail > burst {
			targetAvail = burst
		}
		if excess := burst - targetAvail; excess > 0 {
			b.TakeAvailable(excess)
		}
	}
	g.kcpConn.SetBucket(b)
	g.bucket = b
	g.lastApplied = bps
}
