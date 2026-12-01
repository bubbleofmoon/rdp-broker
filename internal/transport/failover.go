package transport

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"

	"github.com/xtaci/smux"
)

const (
	probeActiveMin     = 1500 * time.Millisecond
	probeActiveMax     = 4000 * time.Millisecond
	probeIdleMin       = 10 * time.Second
	probeIdleMax       = 30 * time.Second
	probeTCPMin        = 6 * time.Second
	probeTCPMax        = 14 * time.Second
	activeStreamWindow = 10 * time.Second

	probeTimeout     = 1200 * time.Millisecond
	proxyOpenTimeout = 15 * time.Second
)

type routeMode uint8

const (
	routeUDP routeMode = iota
	routeTCP
)

func (m routeMode) String() string {
	if m == routeTCP {
		return "TCP"
	}
	return "UDP"
}

type muxSession interface {
	OpenStream() (net.Conn, error)
	IsClosed() bool
	Close() error
}

type smuxAdapter struct {
	s *smux.Session
}

func newSmuxAdapter(s *smux.Session) muxSession {
	if s == nil {
		return nil
	}
	return &smuxAdapter{s: s}
}

func (a *smuxAdapter) OpenStream() (net.Conn, error) { return a.s.OpenStream() }
func (a *smuxAdapter) IsClosed() bool                { return a.s.IsClosed() }
func (a *smuxAdapter) Close() error                  { return a.s.Close() }

type failoverOptions struct {
	Prober             udpProber
	UDPStats           func() ClientUDPStats
	Logger             *log.Logger
	CeilingBps         uint32
	InitialMinRTT      time.Duration
	SessionID          uint32
	TCPRTT             time.Duration
	UDPCoverRTT        time.Duration
	FECData            uint8
	FECParity          uint8
	UDPPinned          bool
	UDPDisabledByGrant bool
	AutoStartReason    string
	StartOnTCP         bool
	AutoMaxUDPRTT      time.Duration
	OnRateChange       func(bps uint32)
	Now                func() time.Time
	Jitter             func(min, max time.Duration) time.Duration
}

// RouterTelemetry captures a thread-safe runtime snapshot of FailoverRouter.
type RouterTelemetry struct {
	SessionID            uint32
	ActivePlane          string
	TCPRTT               time.Duration
	UDPCoverRTT          time.Duration
	LatestUDPRTT         time.Duration
	LastProbeAt          time.Time
	MinRTT               time.Duration
	FailoverThreshold    time.Duration
	RecoverThreshold     time.Duration
	CongestionThreshold  time.Duration
	RateRecoverThreshold time.Duration
	AutoMaxUDPRTT        time.Duration
	ProbeFailStreak      int
	ProbeRecoverStreak   int
	PacerCongestStreak   int
	PacerRecoverStreak   int
	ActiveRateBps        uint32
	RateCeilingBps       uint32
	FECData              uint8
	FECParity            uint8
	UDPPinned            bool
	UDPDisabledByGrant   bool
	AutoStartReason      string
	FailoverReason       string
	FailoverCount        uint64
	UDPStats             ClientUDPStats
}

// FailoverRouter routes new proxy streams over the UDP data plane while it is
// healthy and transparently fails over to the warm TCP control channel when
// UDP is throttled, blocked, or degraded.
type FailoverRouter struct {
	tcpMux   muxSession
	udpMux   muxSession
	prober   udpProber
	udpStats func() ClientUDPStats

	useTCP  atomic.Bool
	udpDead atomic.Bool

	streamMu       sync.Mutex
	activeStreams  int
	hasOpened      bool
	lastStreamOpen time.Time

	sleepingIdle atomic.Bool
	idleWakeCh   chan struct{}

	pacer              *ratePacer
	telemetryMu        sync.RWMutex
	hasMinRTT          bool
	minRTT             time.Duration
	latestUDPRTT       time.Duration
	lastProbeAt        time.Time
	probeFailStreak    int
	probeRecoverStreak int
	failoverCount      uint64
	failoverReason     string

	sessionID          uint32
	tcpRTT             time.Duration
	udpCoverRTT        time.Duration
	fecData            uint8
	fecParity          uint8
	udpPinned          bool
	udpDisabledByGrant bool
	autoStartReason    string
	autoMaxUDPRTT      time.Duration
	onRateChange       func(bps uint32)
	now                func() time.Time
	jitter             func(min, max time.Duration) time.Duration

	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	logger    *log.Logger
}

func newFailoverRouter(tcpMux, udpMux muxSession, opts failoverOptions) *FailoverRouter {
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	jitter := opts.Jitter
	if jitter == nil {
		jitter = csprngDuration
	}
	fr := &FailoverRouter{
		tcpMux:             tcpMux,
		udpMux:             udpMux,
		prober:             opts.Prober,
		udpStats:           opts.UDPStats,
		idleWakeCh:         make(chan struct{}, 1),
		pacer:              newRatePacer(opts.CeilingBps),
		sessionID:          opts.SessionID,
		tcpRTT:             opts.TCPRTT,
		udpCoverRTT:        opts.UDPCoverRTT,
		fecData:            opts.FECData,
		fecParity:          opts.FECParity,
		udpPinned:          opts.UDPPinned,
		udpDisabledByGrant: opts.UDPDisabledByGrant,
		autoStartReason:    opts.AutoStartReason,
		autoMaxUDPRTT:      opts.AutoMaxUDPRTT,
		onRateChange:       opts.OnRateChange,
		now:                now,
		jitter:             jitter,
		done:               make(chan struct{}),
		logger:             logger,
	}
	if opts.InitialMinRTT > 0 {
		fr.hasMinRTT = true
		fr.minRTT = opts.InitialMinRTT
	}
	if udpMux == nil {
		fr.useTCP.Store(true)
		fr.udpDead.Store(true)
	} else if opts.StartOnTCP {
		fr.useTCP.Store(true)
	}
	fr.wg.Add(1)
	go func() {
		defer fr.wg.Done()
		fr.monitorLoop()
	}()
	return fr
}

func csprngDuration(min, max time.Duration) time.Duration {
	if max <= min {
		return min
	}
	span := max - min + 1
	n, err := rand.Int(rand.Reader, big.NewInt(int64(span)))
	if err != nil {
		return min + (max-min)/2
	}
	return min + time.Duration(n.Int64())
}

// Close shuts down the health monitor and closes both underlying mux sessions.
func (fr *FailoverRouter) Close() {
	fr.closeOnce.Do(func() {
		close(fr.done)
		if fr.udpMux != nil {
			_ = fr.udpMux.Close()
		}
		if fr.tcpMux != nil {
			_ = fr.tcpMux.Close()
		}
	})
	fr.wg.Wait()
}

// IsClosed reports whether the TCP control channel is gone (i.e. the whole
// tunnel must be re-established).
func (fr *FailoverRouter) IsClosed() bool {
	return fr.tcpMux == nil || fr.tcpMux.IsClosed()
}

// ActivePlane returns the router's currently selected stream transport plane
// ("UDP" or "TCP").
func (fr *FailoverRouter) ActivePlane() string {
	return fr.mode().String()
}

// SetMaxMbps updates the live ratePacer ceiling and rateGuard bucket in place
// without disturbing active streams.
func (fr *FailoverRouter) SetMaxMbps(mbps int) error {
	if mbps < 0 {
		return errors.New("negative max mbps")
	}
	newRate := fr.pacer.setCeiling(mbpsToBps(mbps))
	if fr.onRateChange != nil {
		fr.onRateChange(newRate)
	}
	fr.wakeIdleSleep()
	return nil
}

// TelemetrySnapshot returns a consistent point-in-time snapshot of router
// RTTs, thresholds, streaks, pacing rate, failover state, and UDP stats.
func (fr *FailoverRouter) TelemetrySnapshot() RouterTelemetry {
	fr.telemetryMu.RLock()
	minRTT := fr.minRTT
	latestUDPRTT := fr.latestUDPRTT
	lastProbeAt := fr.lastProbeAt
	failStreak := fr.probeFailStreak
	recoverStreak := fr.probeRecoverStreak
	failoverCount := fr.failoverCount
	failoverReason := fr.failoverReason
	fr.telemetryMu.RUnlock()

	activeRate, ceilingRate, pacerCongest, pacerRecover := fr.pacer.stats()
	var udpSt ClientUDPStats
	if fr.udpStats != nil {
		udpSt = fr.udpStats()
	}

	return RouterTelemetry{
		SessionID:            fr.sessionID,
		ActivePlane:          fr.ActivePlane(),
		TCPRTT:               fr.tcpRTT,
		UDPCoverRTT:          fr.udpCoverRTT,
		LatestUDPRTT:         latestUDPRTT,
		LastProbeAt:          lastProbeAt,
		MinRTT:               minRTT,
		FailoverThreshold:    failoverThreshold(minRTT),
		RecoverThreshold:     failoverRecoverThreshold(minRTT),
		CongestionThreshold:  congestionThreshold(minRTT),
		RateRecoverThreshold: recoveryThreshold(minRTT),
		AutoMaxUDPRTT:        fr.autoMaxUDPRTT,
		ProbeFailStreak:      failStreak,
		ProbeRecoverStreak:   recoverStreak,
		PacerCongestStreak:   pacerCongest,
		PacerRecoverStreak:   pacerRecover,
		ActiveRateBps:        activeRate,
		RateCeilingBps:       ceilingRate,
		FECData:              fr.fecData,
		FECParity:            fr.fecParity,
		UDPPinned:            fr.udpPinned,
		UDPDisabledByGrant:   fr.udpDisabledByGrant,
		AutoStartReason:      fr.autoStartReason,
		FailoverReason:       failoverReason,
		FailoverCount:        failoverCount,
		UDPStats:             udpSt,
	}
}

// OpenProxyStream opens a tunnel stream for rawAddr and waits for the server's
// dial status, transparently retrying over the TCP control channel if the UDP
// data plane turned out to be dead.
func (fr *FailoverRouter) OpenProxyStream(rawAddr []byte) (net.Conn, error) {
	attempt := func(s net.Conn) error {
		_ = s.SetDeadline(time.Now().Add(proxyOpenTimeout))
		defer s.SetDeadline(time.Time{})
		if err := proto.WriteProxyHeader(s, rawAddr); err != nil {
			return err
		}
		return proto.ReadProxyDialStatus(s)
	}

	s, mode, err := fr.openStream()
	if err == nil {
		aerr := attempt(s)
		if aerr == nil {
			return s, nil
		}
		_ = s.Close()
		if errors.Is(aerr, proto.ErrTargetUnreachable) {
			return nil, aerr
		}
		err = aerr
	}

	if mode != routeTCP {
		fr.logger.Printf("[client] UDP stream failed (%v); retrying over TCP", err)
		fr.forceTCPWithReason(fmt.Sprintf("UDP stream open failed (%v) -> TCP fallback", err))
		s2, err2 := fr.openStreamTCP()
		if err2 != nil {
			return nil, err2
		}
		if err3 := attempt(s2); err3 != nil {
			_ = s2.Close()
			return nil, err3
		}
		return s2, nil
	}
	if err == nil {
		err = errors.New("no route")
	}
	return nil, err
}

func (fr *FailoverRouter) mode() routeMode {
	if fr.useTCP.Load() || fr.udpDead.Load() || fr.udpMux == nil || fr.udpMux.IsClosed() {
		return routeTCP
	}
	return routeUDP
}

func (fr *FailoverRouter) activeRateBps() uint32 {
	return fr.pacer.currentRate()
}

func (fr *FailoverRouter) forceTCP() {
	fr.forceTCPWithReason("pinned to TCP fallback")
}

func (fr *FailoverRouter) forceTCPWithReason(reason string) {
	fr.pacer.resetStreaks()
	if fr.useTCP.CompareAndSwap(false, true) {
		fr.telemetryMu.Lock()
		fr.failoverCount++
		fr.failoverReason = reason
		fr.probeFailStreak = 0
		fr.probeRecoverStreak = 0
		fr.telemetryMu.Unlock()
		fr.logger.Printf("[failover] %s", reason)
		fr.wakeIdleSleep()
	}
}

func (fr *FailoverRouter) openStream() (net.Conn, routeMode, error) {
	if !fr.useTCP.Load() && !fr.udpDead.Load() && fr.udpMux != nil && !fr.udpMux.IsClosed() {
		if s, err := fr.udpMux.OpenStream(); err == nil {
			return fr.trackStream(s, routeUDP), routeUDP, nil
		}
		fr.udpDead.Store(true)
		fr.forceTCPWithReason("UDP mux unavailable -> TCP fallback")
	}
	s, err := fr.tcpMux.OpenStream()
	if err == nil {
		return fr.trackStream(s, routeTCP), routeTCP, nil
	}
	return nil, routeTCP, err
}

func (fr *FailoverRouter) openStreamTCP() (net.Conn, error) {
	s, err := fr.tcpMux.OpenStream()
	if err == nil {
		return fr.trackStream(s, routeTCP), nil
	}
	return nil, err
}

func (fr *FailoverRouter) trackStream(s net.Conn, plane routeMode) net.Conn {
	fr.streamMu.Lock()
	fr.activeStreams++
	fr.hasOpened = true
	fr.lastStreamOpen = fr.now()
	fr.streamMu.Unlock()
	fr.wakeIdleSleep()
	return &trackedStream{
		Conn:    s,
		plane:   plane,
		onClose: fr.releaseStream,
	}
}

func (fr *FailoverRouter) releaseStream() {
	fr.streamMu.Lock()
	if fr.activeStreams > 0 {
		fr.activeStreams--
	}
	fr.streamMu.Unlock()
}

func (fr *FailoverRouter) isActive() bool {
	fr.streamMu.Lock()
	defer fr.streamMu.Unlock()
	if fr.activeStreams > 0 {
		return true
	}
	return fr.hasOpened && fr.now().Sub(fr.lastStreamOpen) <= activeStreamWindow
}

func (fr *FailoverRouter) wakeIdleSleep() {
	if fr.sleepingIdle.CompareAndSwap(true, false) {
		select {
		case fr.idleWakeCh <- struct{}{}:
		default:
		}
	}
}

type trackedStream struct {
	net.Conn
	plane   routeMode
	once    sync.Once
	onClose func()
}

func (ts *trackedStream) Plane() string {
	return ts.plane.String()
}

func (ts *trackedStream) Close() error {
	ts.once.Do(ts.onClose)
	return ts.Conn.Close()
}

func (ts *trackedStream) CloseWrite() error {
	if cw, ok := ts.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (fr *FailoverRouter) nextProbeInterval() (interval time.Duration, isIdle bool) {
	if fr.mode() == routeTCP {
		return fr.jitter(probeTCPMin, probeTCPMax), false
	}
	fr.sleepingIdle.Store(true)
	if fr.isActive() {
		fr.sleepingIdle.Store(false)
		select {
		case <-fr.idleWakeCh:
		default:
		}
		return fr.jitter(probeActiveMin, probeActiveMax), false
	}
	return fr.jitter(probeIdleMin, probeIdleMax), true
}

func (fr *FailoverRouter) monitorLoop() {
	if fr.udpMux == nil {
		return
	}
	failCount := 0
	okCount := 0

	for {
		interval, isIdle := fr.nextProbeInterval()
		var wakeCh <-chan struct{}
		if isIdle {
			wakeCh = fr.idleWakeCh
		}

		timer := time.NewTimer(interval)
		wokeFromIdle := false
		select {
		case <-fr.done:
			timer.Stop()
			return
		case <-wakeCh:
			timer.Stop()
			wokeFromIdle = true
		case <-timer.C:
		}
		if isIdle {
			fr.sleepingIdle.Store(false)
		}
		if wokeFromIdle {
			continue
		}

		if fr.IsClosed() {
			return
		}
		if fr.udpDead.Load() || fr.udpMux == nil || fr.udpMux.IsClosed() {
			if fr.udpMux == nil || fr.udpMux.IsClosed() {
				fr.udpDead.Store(true)
				fr.forceTCPWithReason("UDP mux closed -> TCP fallback")
			}
			continue
		}
		if fr.prober == nil {
			continue
		}

		fr.telemetryMu.RLock()
		curMinRTT := fr.minRTT
		hasMinRTT := fr.hasMinRTT
		fr.telemetryMu.RUnlock()

		timeout := failoverThreshold(curMinRTT) + 300*time.Millisecond
		if timeout < probeTimeout {
			timeout = probeTimeout
		}
		rtt, err := fr.probeOnce(timeout)
		probeTime := fr.now()
		if err != nil || rtt > failoverThreshold(curMinRTT) {
			fr.pacer.resetStreaks()
			okCount = 0
			failCount++
			if fr.mode() == routeUDP && failCount >= 2 {
				fr.forceTCPWithReason(fmt.Sprintf("UDP degraded (err=%v rtt=%v) -> TCP fallback", err, rtt))
			}
			fr.telemetryMu.Lock()
			fr.lastProbeAt = probeTime
			if err == nil {
				fr.latestUDPRTT = rtt
			}
			fr.probeFailStreak = failCount
			fr.probeRecoverStreak = 0
			fr.telemetryMu.Unlock()
			continue
		}

		if !hasMinRTT || rtt < curMinRTT {
			curMinRTT = rtt
			hasMinRTT = true
		}
		failCount = 0
		fr.telemetryMu.Lock()
		fr.lastProbeAt = probeTime
		fr.latestUDPRTT = rtt
		fr.minRTT = curMinRTT
		fr.hasMinRTT = hasMinRTT
		fr.probeFailStreak = 0
		fr.telemetryMu.Unlock()

		if newRate, changed := fr.pacer.onProbe(rtt, curMinRTT); changed {
			fr.logger.Printf("[failover] UDP rate adjusted to %d B/s (rtt=%v)", newRate, rtt)
			if fr.onRateChange != nil {
				fr.onRateChange(newRate)
			}
		}
		okCount = fr.updateRecovery(rtt, curMinRTT, okCount)
	}
}

func (fr *FailoverRouter) setRecoverStreak(streak int) {
	fr.telemetryMu.Lock()
	fr.probeRecoverStreak = streak
	fr.telemetryMu.Unlock()
}

func (fr *FailoverRouter) updateRecovery(rtt, curMinRTT time.Duration, okCount int) int {
	if fr.mode() != routeTCP {
		fr.setRecoverStreak(0)
		return 0
	}
	recoverLimit := failoverRecoverThreshold(curMinRTT)
	needed := 2
	healthy := rtt < recoverLimit
	if fr.autoMaxUDPRTT > 0 {
		needed = 3
		healthy = healthy && rtt <= fr.autoMaxUDPRTT*85/100
	}
	if !healthy {
		fr.setRecoverStreak(0)
		return 0
	}
	okCount++
	if okCount < needed {
		fr.setRecoverStreak(okCount)
		return okCount
	}
	fr.useTCP.Store(false)
	fr.telemetryMu.Lock()
	fr.failoverReason = ""
	fr.probeRecoverStreak = 0
	fr.telemetryMu.Unlock()
	fr.logger.Printf("[failover] UDP healthy again (rtt=%v) -> back to UDP", rtt)
	return 0
}

func (fr *FailoverRouter) probeOnce(timeout time.Duration) (time.Duration, error) {
	if fr.prober == nil {
		return 0, io.ErrClosedPipe
	}
	start := fr.now()
	ts := uint64(start.UnixNano())
	advised := fr.activeRateBps()

	reply, err := fr.prober.Probe(fr.done, timeout, ts, advised)
	if err != nil {
		return 0, err
	}
	if reply.timestamp != ts || reply.advisedRateBps != advised {
		return 0, errors.New("udp probe echo mismatch")
	}
	return fr.now().Sub(start), nil
}
