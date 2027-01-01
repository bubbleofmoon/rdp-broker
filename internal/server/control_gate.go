package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const (
	defaultMaxPendingPerIP     = 16
	defaultMaxFallbackPerIP    = 16
	defaultFallbackMaxLifetime = 30 * time.Minute
)

type controlGateOptions struct {
	TLSConfig           *tls.Config
	Replay              *replayGuard
	DialDecoy           func(ctx context.Context) (net.Conn, error)
	MaxPendingConns     int
	MaxPendingPerIP     int
	MaxFallbackConns    int
	MaxFallbackPerIP    int
	PreAuthTimeout      time.Duration
	FallbackIdleTimeout time.Duration
	FallbackMaxLifetime time.Duration
	TrackConn           func(net.Conn) bool
	UntrackConn         func(net.Conn)
	Logger              *log.Logger
	Slog                *slog.Logger
}

// controlGate owns pre-authentication slowloris bounds, ADR-0004 decoy
// dialing and X.224 CR->CC proxying, ADR-0003 knock verification, probe
// splicing, and server TLS handshake completion.
type controlGate struct {
	tlsCfg              *tls.Config
	replay              *replayGuard
	dialDecoy           func(ctx context.Context) (net.Conn, error)
	pendingSem          chan struct{}
	fallbackSem         chan struct{}
	maxPendingPerIP     int
	maxFallbackPerIP    int
	preAuthTimeout      time.Duration
	fallbackIdleTimeout time.Duration
	fallbackMaxLifetime time.Duration
	trackConn           func(net.Conn) bool
	untrackConn         func(net.Conn)
	slog                *slog.Logger

	ipMu          sync.Mutex
	pendingPerIP  map[string]int
	fallbackPerIP map[string]int

	pendingInUse        atomic.Int64
	pending             sync.WaitGroup
	fallbackInUse       atomic.Int64
	decoyNonTLSX224     atomic.Uint64
	decoyMalformedHello atomic.Uint64
	decoyFailedKnock    atomic.Uint64
	knockOK             atomic.Uint64
	knockInvalidHMAC    atomic.Uint64
	knockClockSkew      atomic.Uint64
	knockReplay         atomic.Uint64
	knockPersistError   atomic.Uint64
}

func newControlGate(opts controlGateOptions) *controlGate {
	slogger := opts.Slog
	if slogger == nil {
		slogger = obs.ResolveLogStore(nil, "", opts.Logger).Logger("server")
	}
	preAuth := opts.PreAuthTimeout
	if preAuth <= 0 {
		preAuth = preAuthTimeout
	}
	fallbackIdle := opts.FallbackIdleTimeout
	if fallbackIdle <= 0 {
		fallbackIdle = DefaultFallbackIdleTimeout
	}
	fallbackMaxLife := opts.FallbackMaxLifetime
	if fallbackMaxLife <= 0 {
		fallbackMaxLife = defaultFallbackMaxLifetime
	}
	maxPending := opts.MaxPendingConns
	if maxPending <= 0 {
		maxPending = DefaultMaxPendingConns
	}
	maxPendingPerIP := opts.MaxPendingPerIP
	if maxPendingPerIP <= 0 {
		maxPendingPerIP = min(defaultMaxPendingPerIP, maxPending)
	}
	maxFallback := opts.MaxFallbackConns
	if maxFallback <= 0 {
		maxFallback = DefaultMaxFallbackConns
	}
	maxFallbackPerIP := opts.MaxFallbackPerIP
	if maxFallbackPerIP <= 0 {
		maxFallbackPerIP = min(defaultMaxFallbackPerIP, maxFallback)
	}
	track := opts.TrackConn
	if track == nil {
		track = func(net.Conn) bool { return true }
	}
	untrack := opts.UntrackConn
	if untrack == nil {
		untrack = func(net.Conn) {}
	}
	return &controlGate{
		tlsCfg:              opts.TLSConfig,
		replay:              opts.Replay,
		dialDecoy:           opts.DialDecoy,
		pendingSem:          make(chan struct{}, maxPending),
		fallbackSem:         make(chan struct{}, maxFallback),
		maxPendingPerIP:     maxPendingPerIP,
		maxFallbackPerIP:    maxFallbackPerIP,
		preAuthTimeout:      preAuth,
		fallbackIdleTimeout: fallbackIdle,
		fallbackMaxLifetime: fallbackMaxLife,
		trackConn:           track,
		untrackConn:         untrack,
		slog:                slogger,
		pendingPerIP:        make(map[string]int),
		fallbackPerIP:       make(map[string]int),
	}
}

func remoteIPKey(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	if ta, ok := addr.(*net.TCPAddr); ok && ta != nil {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			return ip.Unmap().WithZone("").String()
		}
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		if ip, perr := netip.ParseAddr(host); perr == nil {
			return ip.Unmap().WithZone("").String()
		}
	}
	return "unknown"
}

func (g *controlGate) tryAcquirePending(addrs ...net.Addr) bool {
	var addr net.Addr
	if len(addrs) > 0 {
		addr = addrs[0]
	}
	key := remoteIPKey(addr)
	select {
	case g.pendingSem <- struct{}{}:
	default:
		return false
	}
	g.ipMu.Lock()
	if g.pendingPerIP[key] >= g.maxPendingPerIP {
		g.ipMu.Unlock()
		<-g.pendingSem
		return false
	}
	g.pendingPerIP[key]++
	g.ipMu.Unlock()
	g.pendingInUse.Add(1)
	g.pending.Add(1)
	return true
}

func (g *controlGate) releasePending(addr net.Addr) {
	key := remoteIPKey(addr)
	g.ipMu.Lock()
	if n := g.pendingPerIP[key]; n <= 1 {
		delete(g.pendingPerIP, key)
	} else {
		g.pendingPerIP[key] = n - 1
	}
	g.ipMu.Unlock()
	g.pendingInUse.Add(-1)
	<-g.pendingSem
	g.pending.Done()
}

func (g *controlGate) tryAcquireFallback(addr net.Addr) bool {
	key := remoteIPKey(addr)
	select {
	case g.fallbackSem <- struct{}{}:
	default:
		return false
	}
	g.ipMu.Lock()
	if g.fallbackPerIP[key] >= g.maxFallbackPerIP {
		g.ipMu.Unlock()
		<-g.fallbackSem
		return false
	}
	g.fallbackPerIP[key]++
	g.ipMu.Unlock()
	g.fallbackInUse.Add(1)
	return true
}

func (g *controlGate) releaseFallback(addr net.Addr) {
	key := remoteIPKey(addr)
	g.ipMu.Lock()
	if n := g.fallbackPerIP[key]; n <= 1 {
		delete(g.fallbackPerIP, key)
	} else {
		g.fallbackPerIP[key] = n - 1
	}
	g.ipMu.Unlock()
	g.fallbackInUse.Add(-1)
	<-g.fallbackSem
}

func (g *controlGate) maxPending() int {
	return cap(g.pendingSem)
}

func (g *controlGate) pendingUsage() SemaphoreUsage {
	return SemaphoreUsage{
		InUse:    int(g.pendingInUse.Load()),
		Capacity: cap(g.pendingSem),
	}
}

func (g *controlGate) fallbackUsage() SemaphoreUsage {
	return SemaphoreUsage{
		InUse:    int(g.fallbackInUse.Load()),
		Capacity: cap(g.fallbackSem),
	}
}

func (g *controlGate) decoyStats() DecoySpliceStats {
	nonTLS := g.decoyNonTLSX224.Load()
	malformedHello := g.decoyMalformedHello.Load()
	failedKnock := g.decoyFailedKnock.Load()
	return DecoySpliceStats{
		NonTLSX224:     nonTLS,
		MalformedHello: malformedHello,
		FailedKnock:    failedKnock,
		Total:          nonTLS + malformedHello + failedKnock,
	}
}

func (g *controlGate) knockStats() KnockStats {
	return KnockStats{
		OK:           g.knockOK.Load(),
		InvalidHMAC:  g.knockInvalidHMAC.Load(),
		ClockSkew:    g.knockClockSkew.Load(),
		Replay:       g.knockReplay.Load(),
		PersistError: g.knockPersistError.Load(),
	}
}

func (g *controlGate) recordKnockOutcome(outcome knockOutcome) {
	switch outcome {
	case knockOK:
		g.knockOK.Add(1)
	case knockInvalidHMAC:
		g.knockInvalidHMAC.Add(1)
	case knockClockSkew:
		g.knockClockSkew.Add(1)
	case knockReplay:
		g.knockReplay.Add(1)
	case knockPersistError:
		g.knockPersistError.Add(1)
	}
}

func remoteAddrString(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	return c.RemoteAddr().String()
}

// accept authenticates an incoming TCP connection or splices unauthenticated /
// non-TLS probes to the decoy. On false, raw has been handled (dropped or
// spliced to completion) and the caller must close raw and return. The caller
// must hold one permit from tryAcquirePending().
func (g *controlGate) accept(raw net.Conn) (*tls.Conn, bool) {
	var released bool
	releasePending := func() {
		if !released {
			released = true
			g.releasePending(raw.RemoteAddr())
		}
	}
	defer releasePending()

	if !g.trackConn(raw) {
		return nil, false
	}

	remote := remoteAddrString(raw)
	deadline := time.Now().Add(g.preAuthTimeout)
	_ = raw.SetDeadline(deadline)

	// 1. Read initial client bytes (one TPKT X.224 Connection Request) BEFORE
	// dialing the decoy so unauthenticated connect-only floods cannot consume
	// decoy sockets.
	initial, isTLSX224 := readTLSX224ConnReq(raw)
	if !isTLSX224 {
		if g.dialDecoy != nil && len(initial) > 0 {
			if !g.tryAcquireFallback(raw.RemoteAddr()) {
				g.slog.Warn("[probe] fallback connection cap reached, dropping", "cap", cap(g.fallbackSem), "remote", remote)
				g.untrackConn(raw)
				return nil, false
			}
			g.slog.Warn("[probe] non-tunnel RDP connection -> fallback", "remote", remote)
			releasePending()
			hardDeadline := time.Now().Add(g.fallbackMaxLifetime)
			dialDeadline := deadline
			if hardDeadline.Before(dialDeadline) {
				dialDeadline = hardDeadline
			}
			backend, err := g.dialDecoyWithDeadline(dialDeadline)
			if err != nil {
				g.releaseFallback(raw.RemoteAddr())
				g.slog.Warn("[probe] fail-closed: decoy dial failed", "remote", remote, "err", err.Error())
				g.untrackConn(raw)
				return nil, false
			}
			ok := g.spliceTrackedBackend(raw, backend, initial, hardDeadline)
			g.releaseFallback(raw.RemoteAddr())
			if ok {
				g.decoyNonTLSX224.Add(1)
			}
		}
		g.untrackConn(raw)
		return nil, false
	}

	// 2. Dial the decoy (only after non-empty X.224 CR arrival) and proxy
	// X.224 CR -> CC, or synthesize local X.224 CC (PROTOCOL_SSL) when disabled.
	var backend net.Conn
	if g.dialDecoy != nil {
		var err error
		backend, err = g.dialDecoyWithDeadline(deadline)
		if err != nil {
			g.slog.Warn("[probe] fail-closed: decoy dial failed", "remote", remote, "err", err.Error())
			g.untrackConn(raw)
			return nil, false
		}
		defer backend.Close()
		if !g.trackConn(backend) {
			g.untrackConn(raw)
			return nil, false
		}
		defer g.untrackConn(backend)
		_ = backend.SetDeadline(deadline)
	}

	ccPDU := proto.X224ConnConfirm
	nonTLSConfirm := false
	negFailure := false
	if backend != nil {
		var err error
		ccPDU, err = exchangeDecoyX224(backend, initial)
		if err != nil {
			g.slog.Warn("[probe] fail-closed: decoy X.224 exchange failed", "remote", remote, "err", err.Error())
			g.untrackConn(raw)
			return nil, false
		}
		if _, err := proto.ParseX224ConnConfirm(ccPDU); errors.Is(err, proto.ErrDecoyProtocolRDP) {
			nonTLSConfirm = true
			g.slog.Warn("[server] WARNING: decoy returned non-TLS X.224 CC selectedProtocol=0x0 (PROTOCOL_RDP); check decoy TLS configuration (e.g. `usermod -a -G ssl-cert xrdp`)", "remote", remote)
		} else if errors.Is(err, proto.ErrDecoyNegFailure) {
			negFailure = true
			g.slog.Warn("[probe] decoy returned RDP_NEG_FAILURE, closing", "remote", remote, "err", err.Error())
		}
	}
	if _, err := raw.Write(ccPDU); err != nil {
		g.untrackConn(raw)
		return nil, false
	}
	if negFailure {
		g.untrackConn(raw)
		return nil, false
	}
	if nonTLSConfirm {
		g.handoffFallback(raw, backend, nil, releasePending, &g.decoyNonTLSX224, remote)
		g.untrackConn(raw)
		return nil, false
	}

	// 3. Peek TLS ClientHello and check the full-ClientHello-bound knock.
	helloRaw, helloBody, err := proto.ReadTLSClientHello(raw)
	if err != nil {
		g.slog.Warn("[probe] unauthenticated/replayed connection -> fallback", "remote", remote, "reason", "invalid_client_hello", "err", err.Error())
		if backend != nil && len(helloRaw) > 0 {
			g.handoffFallback(raw, backend, helloRaw, releasePending, &g.decoyMalformedHello, remote)
		}
		g.untrackConn(raw)
		return nil, false
	}
	outcome := g.replay.VerifyDetailed(helloBody)
	g.recordKnockOutcome(outcome)
	if outcome != knockOK {
		g.slog.Warn("[probe] unauthenticated/replayed connection -> fallback", "remote", remote, "reason", outcome.String())
		if backend != nil && len(helloRaw) > 0 {
			g.handoffFallback(raw, backend, helloRaw, releasePending, &g.decoyFailedKnock, remote)
		}
		g.untrackConn(raw)
		return nil, false
	}

	if backend != nil {
		g.untrackConn(backend)
		_ = backend.Close()
	}

	// 4. Complete a genuine TLS handshake using the buffered ClientHello while
	// keeping the pending slot and pre-auth deadline active until completion.
	tlsConn := tls.Server(proto.NewPrefixConn(raw, helloRaw), g.tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		g.slog.Warn("[server] TLS handshake failed", "remote", remote, "err", err.Error())
		g.untrackConn(raw)
		return nil, false
	}
	_ = raw.SetDeadline(time.Time{})
	releasePending()
	return tlsConn, true
}

func (g *controlGate) dialDecoyWithDeadline(deadline time.Time) (net.Conn, error) {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	return g.dialDecoy(ctx)
}

func readTLSX224ConnReq(r io.Reader) ([]byte, bool) {
	pdu, err := proto.ReadTPKT(r)
	if err != nil {
		return pdu, false
	}
	req, err := proto.ParseX224ConnReq(pdu)
	if err != nil || !req.HasNegReq ||
		req.RequestedProtocols&(proto.RDPProtocolSSL|proto.RDPProtocolHybrid|proto.RDPProtocolHybridEx) == 0 {
		return pdu, false
	}
	return pdu, true
}

func exchangeDecoyX224(backend net.Conn, cr []byte) ([]byte, error) {
	if _, err := backend.Write(cr); err != nil {
		return nil, err
	}
	cc, err := proto.ReadTPKT(backend)
	if err != nil {
		return nil, err
	}
	if !proto.IsX224ConnConfirm(cc) {
		return nil, fmt.Errorf("unexpected decoy X.224 CC response (len=%d)", len(cc))
	}
	return cc, nil
}

func (g *controlGate) handoffFallback(client, backend net.Conn, initial []byte, releasePending func(), counter *atomic.Uint64, remote string) {
	if !g.tryAcquireFallback(client.RemoteAddr()) {
		g.slog.Warn("[probe] fallback connection cap reached, dropping", "cap", cap(g.fallbackSem), "remote", remote)
		return
	}
	releasePending()
	if g.spliceDecoy(client, backend, initial, time.Now().Add(g.fallbackMaxLifetime)) {
		counter.Add(1)
	}
	g.releaseFallback(client.RemoteAddr())
}

func (g *controlGate) spliceTrackedBackend(client, backend net.Conn, initial []byte, hardDeadline time.Time) bool {
	defer backend.Close()
	if !g.trackConn(backend) {
		return false
	}
	defer g.untrackConn(backend)
	return g.spliceDecoy(client, backend, initial, hardDeadline)
}

func (g *controlGate) spliceDecoy(client, backend net.Conn, initial []byte, hardDeadline time.Time) bool {
	remaining := time.Until(hardDeadline)
	if remaining <= 0 {
		return true
	}
	lifeTimer := time.AfterFunc(remaining, func() {
		_ = client.Close()
		_ = backend.Close()
	})
	defer lifeTimer.Stop()

	if len(initial) > 0 {
		dl := time.Now().Add(g.fallbackIdleTimeout)
		if hardDeadline.Before(dl) {
			dl = hardDeadline
		}
		_ = client.SetDeadline(dl)
		_ = backend.SetDeadline(dl)
		if _, err := backend.Write(initial); err != nil {
			return true
		}
	}

	transport.RelayWithIdleTimeout(client, backend, g.fallbackIdleTimeout)
	return true
}
