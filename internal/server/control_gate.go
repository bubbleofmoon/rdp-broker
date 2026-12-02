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
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

type controlGateOptions struct {
	TLSConfig           *tls.Config
	Replay              *replayGuard
	DialDecoy           func(ctx context.Context) (net.Conn, error)
	MaxPendingConns     int
	MaxFallbackConns    int
	PreAuthTimeout      time.Duration
	FallbackIdleTimeout time.Duration
	TrackConn           func(net.Conn) bool
	UntrackConn         func(net.Conn)
	Logger              *log.Logger
	Slog                *slog.Logger
}

// controlGate owns pre-authentication slowloris bounds, ADR-0004 decoy
// pre-dialing and X.224 CR->CC proxying, ADR-0003 knock verification, probe
// splicing, and server TLS handshake completion.
type controlGate struct {
	tlsCfg              *tls.Config
	replay              *replayGuard
	dialDecoy           func(ctx context.Context) (net.Conn, error)
	pendingSem          chan struct{}
	fallbackSem         chan struct{}
	preAuthTimeout      time.Duration
	fallbackIdleTimeout time.Duration
	trackConn           func(net.Conn) bool
	untrackConn         func(net.Conn)
	slog                *slog.Logger

	pendingInUse        atomic.Int64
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
	maxPending := opts.MaxPendingConns
	if maxPending <= 0 {
		maxPending = DefaultMaxPendingConns
	}
	maxFallback := opts.MaxFallbackConns
	if maxFallback <= 0 {
		maxFallback = DefaultMaxFallbackConns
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
		preAuthTimeout:      preAuth,
		fallbackIdleTimeout: fallbackIdle,
		trackConn:           track,
		untrackConn:         untrack,
		slog:                slogger,
	}
}

func (g *controlGate) tryAcquirePending() bool {
	select {
	case g.pendingSem <- struct{}{}:
		g.pendingInUse.Add(1)
		return true
	default:
		return false
	}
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
			g.pendingInUse.Add(-1)
			<-g.pendingSem
		}
	}
	defer releasePending()

	if !g.trackConn(raw) {
		return nil, false
	}

	remote := remoteAddrString(raw)
	deadline := time.Now().Add(g.preAuthTimeout)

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

	_ = raw.SetDeadline(deadline)

	// 1. Read one TPKT PDU (the X.224 Connection Request).
	initial, isTLSX224 := readTLSX224ConnReq(raw)
	if !isTLSX224 {
		if backend != nil && len(initial) > 0 {
			g.slog.Warn("[probe] non-tunnel RDP connection -> fallback", "remote", remote)
			releasePending()
			if g.spliceDecoy(raw, backend, initial) {
				g.decoyNonTLSX224.Add(1)
			}
		}
		g.untrackConn(raw)
		return nil, false
	}

	// 2. Proxy X.224 CR -> CC through the pre-dialed decoy when configured, or
	// synthesize local X.224 CC (flags=0x01, PROTOCOL_SSL) when disabled.
	ccPDU := proto.X224ConnConfirm
	nonTLSConfirm := false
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
		}
	}
	if _, err := raw.Write(ccPDU); err != nil {
		g.untrackConn(raw)
		return nil, false
	}
	if nonTLSConfirm {
		releasePending()
		if g.spliceDecoy(raw, backend, nil) {
			g.decoyNonTLSX224.Add(1)
		}
		g.untrackConn(raw)
		return nil, false
	}

	// 3. Peek TLS ClientHello and check the full-ClientHello-bound knock.
	helloRaw, helloBody, err := proto.ReadTLSClientHello(raw)
	if err != nil {
		g.slog.Warn("[probe] unauthenticated/replayed connection -> fallback", "remote", remote, "reason", "invalid_client_hello", "err", err.Error())
		if backend != nil && len(helloRaw) > 0 {
			releasePending()
			if g.spliceDecoy(raw, backend, helloRaw) {
				g.decoyMalformedHello.Add(1)
			}
		}
		g.untrackConn(raw)
		return nil, false
	}
	outcome := g.replay.VerifyDetailed(helloBody)
	g.recordKnockOutcome(outcome)
	if outcome != knockOK {
		g.slog.Warn("[probe] unauthenticated/replayed connection -> fallback", "remote", remote, "reason", outcome.String())
		if backend != nil && len(helloRaw) > 0 {
			releasePending()
			if g.spliceDecoy(raw, backend, helloRaw) {
				g.decoyFailedKnock.Add(1)
			}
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

func (g *controlGate) spliceDecoy(client, backend net.Conn, initial []byte) bool {
	select {
	case g.fallbackSem <- struct{}{}:
		g.fallbackInUse.Add(1)
		defer func() {
			g.fallbackInUse.Add(-1)
			<-g.fallbackSem
		}()
	default:
		g.slog.Warn("[probe] fallback connection cap reached, dropping", "cap", cap(g.fallbackSem), "remote", remoteAddrString(client))
		return false
	}

	if len(initial) > 0 {
		dl := time.Now().Add(g.fallbackIdleTimeout)
		_ = client.SetDeadline(dl)
		_ = backend.SetDeadline(dl)
		if _, err := backend.Write(initial); err != nil {
			return true
		}
	}

	transport.RelayWithIdleTimeout(client, backend, g.fallbackIdleTimeout)
	return true
}
