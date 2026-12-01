package transport

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

func newSmuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 30 * time.Second
	cfg.MaxReceiveBuffer = 8 * 1024 * 1024
	cfg.MaxStreamBuffer = 2 * 1024 * 1024
	return cfg
}

// newUDPSmuxConfig returns a smux config for the UDP+KCP plane with smux
// keepalive disabled so prolonged UDP blackouts do not permanently close the
// mux session; FailoverRouter's out-of-band UDP health probes handle UDP health
// and recovery.
func newUDPSmuxConfig() *smux.Config {
	cfg := newSmuxConfig()
	cfg.KeepAliveDisabled = true
	cfg.KeepAliveInterval = 0
	cfg.KeepAliveTimeout = 0
	return cfg
}

func tuneKCP(sess *kcp.UDPSession) {
	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	// Bandwidth-efficient fast mode: nodelay=1, interval=10ms, fast-resend=2, nc=0 (congestion control enabled).
	sess.SetNoDelay(1, 10, 2, 0)
	sess.SetWindowSize(512, 512)
	sess.SetMtu(1240) // Leaves room for 20B header + 2B len + 16B bulk pad + 16B Poly1305 tag <= 1294B (<= 1302B with FEC).
	sess.SetACKNoDelay(true)
}

// ServerSession owns a server-side authenticated client's dual-plane mux
// sessions (UDP KCP+FEC data plane + TCP control-channel fallback), rate
// guarding, and health-ping echo handling.
type ServerSession struct {
	udpRouter     *ServerUDPRouter
	sid           uint32
	udpRegistered bool
	kcpConn       *kcp.UDPSession
	udpMux        *smux.Session
	tcpMux        *smux.Session
	rateGuard     *rateGuard
	ceilingBps    uint32
	logger        *log.Logger
	closeOnce     sync.Once
}

// OpenServerSession registers the UDP data plane (if enabled), brings up
// KCP+FEC+smux before announcing the grant so early client datagrams are not
// dropped, writes the SessionGrant on controlConn, and opens the control-channel
// fallback smux session.
func OpenServerSession(controlConn net.Conn, udpRouter *ServerUDPRouter, grant proto.SessionGrant, maxMbps int, logger *log.Logger) (*ServerSession, error) {
	if logger == nil {
		logger = log.Default()
	}
	ceilingBps := mbpsToBps(maxMbps)
	ss := &ServerSession{
		udpRouter:  udpRouter,
		sid:        grant.SessionID,
		ceilingBps: ceilingBps,
		logger:     logger,
	}

	if udpRouter != nil && grant.Flags&proto.GrantFlagUDP != 0 {
		vc, err := udpRouter.registerWithHop(grant.SessionID, grant.UDPKey, hopScheduleFromGrant(grant))
		if err != nil {
			_ = ss.Close()
			return nil, err
		}
		ss.udpRegistered = true

		kcpConn, kerr := kcp.NewConn4(grant.SessionID, vc.kcpAddr, nil, int(grant.FECData), int(grant.FECParity), true, vc)
		if kerr != nil {
			logger.Printf("[server] kcp init failed: %v", kerr)
			udpRouter.unregister(grant.SessionID)
			ss.udpRegistered = false
			grant.Flags &^= proto.GrantFlagUDP | proto.GrantFlagHop
		} else {
			tuneKCP(kcpConn)
			rg := newRateGuard(kcpConn, ceilingBps)
			udpMux, merr := smux.Server(kcpConn, newUDPSmuxConfig())
			if merr != nil {
				logger.Printf("[server] udp smux init failed: %v", merr)
				_ = kcpConn.Close()
				udpRouter.unregister(grant.SessionID)
				ss.udpRegistered = false
				grant.Flags &^= proto.GrantFlagUDP | proto.GrantFlagHop
			} else {
				vc.setOnProbeRate(func(advised uint32) {
					rg.apply(effectiveServerRate(ceilingBps, advised))
				})
				ss.kcpConn = kcpConn
				ss.rateGuard = rg
				ss.udpMux = udpMux
			}
		}
	}

	if err := proto.WriteSessionGrant(controlConn, grant); err != nil {
		_ = ss.Close()
		return nil, err
	}
	logger.Printf("[server] authenticated %s (sessionID=%08x fec=%d:%d hop=%d-%d/%ds)",
		controlConn.RemoteAddr(), grant.SessionID, grant.FECData, grant.FECParity, grant.PortMin, grant.PortMax, grant.HopSeconds)

	tcpMux, err := smux.Server(controlConn, newSmuxConfig())
	if err != nil {
		_ = ss.Close()
		return nil, err
	}
	ss.tcpMux = tcpMux
	return ss, nil
}

// Serve accepts mux streams on both the UDP data plane and TCP control channel
// until the control channel closes, handling health pings internally and
// dispatching proxy streams to handleProxy.
func (s *ServerSession) Serve(handleProxy func(stream net.Conn, target string)) {
	var wg sync.WaitGroup
	if s.udpMux != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serveMux(s.udpMux, true, handleProxy, &wg)
		}()
	}
	s.serveMux(s.tcpMux, false, handleProxy, &wg)
	_ = s.Close()
	wg.Wait()
}

func (s *ServerSession) serveMux(sess *smux.Session, isUDP bool, handleProxy func(stream net.Conn, target string), wg *sync.WaitGroup) {
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleStream(stream, isUDP, handleProxy)
		}()
	}
}

func (s *ServerSession) handleStream(stream net.Conn, isUDP bool, handleProxy func(stream net.Conn, target string)) {
	st, target, err := proto.ReadStreamHeader(stream)
	if err != nil {
		_ = stream.Close()
		return
	}
	if st == proto.StreamTypePing {
		defer stream.Close()
		for {
			ts, advised, err := proto.ReadPingFrame(stream)
			if err != nil {
				return
			}
			if isUDP && s.rateGuard != nil {
				s.rateGuard.apply(effectiveServerRate(s.ceilingBps, advised))
			}
			if err := proto.WritePingFrame(stream, ts, advised); err != nil {
				return
			}
		}
	}
	handleProxy(stream, target)
}

// Close tears down both mux sessions, the KCP connection, and the UDP router registration.
func (s *ServerSession) Close() error {
	s.closeOnce.Do(func() {
		if s.tcpMux != nil {
			_ = s.tcpMux.Close()
		}
		if s.udpMux != nil {
			_ = s.udpMux.Close()
		}
		if s.kcpConn != nil {
			_ = s.kcpConn.Close()
		}
		if s.udpRegistered && s.udpRouter != nil {
			s.udpRouter.unregister(s.sid)
		}
	})
	return nil
}

// ClientSessionOptions configures client-side data-plane bring-up and failover
// routing on top of an authenticated control connection and SessionGrant.
type ClientSessionOptions struct {
	ServerAddr          string
	UDPAddr             string
	UDPPinned           bool
	PSK                 []byte
	MaxMbps             int
	Transport           TransportMode
	TCPRTT              time.Duration
	UDPHandshakeTimeout time.Duration
	ProbeJitter         func(min, max time.Duration) time.Duration
	Logger              *log.Logger
}

// AutoSlowUDPThreshold returns the UDP RTT ceiling above which -transport auto
// prefers the TCP control channel: max(150ms, 2.5 * tcpRTT).
func AutoSlowUDPThreshold(tcpRTT time.Duration) time.Duration {
	if tcpRTT < 0 {
		tcpRTT = 0
	}
	return max(150*time.Millisecond, tcpRTT*5/2)
}

// UDPPreflightResult summarizes an isolated Stage 5 UDP cover handshake.
type UDPPreflightResult struct {
	TargetAddr    string
	RTT           time.Duration
	AutoThreshold time.Duration
	AutoSelects   TransportMode
}

// UDPPreflight owns a successfully handshaked isolated client UDP socket that
// can either be closed immediately or promoted into a FailoverRouter for
// opt-in Stage 6 target testing without repeating the UDP cover handshake.
type UDPPreflight struct {
	authUDP *clientUDPConn
	udpAddr *net.UDPAddr
	grant   proto.SessionGrant
	result  UDPPreflightResult
}

// Result returns the measured UDP handshake latency and auto-mode decision.
func (p *UDPPreflight) Result() UDPPreflightResult {
	return p.result
}

// Close closes the isolated UDP socket if it has not been promoted via DialRouter.
func (p *UDPPreflight) Close() error {
	if p == nil || p.authUDP == nil {
		return nil
	}
	err := p.authUDP.Close()
	p.authUDP = nil
	return err
}

// DialRouter promotes the preflight UDP socket and controlConn into an active
// FailoverRouter without running a second UDP cover handshake.
func (p *UDPPreflight) DialRouter(controlConn net.Conn, opts ClientSessionOptions) (*FailoverRouter, error) {
	if p == nil || p.authUDP == nil {
		return nil, net.ErrClosed
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	transportMode, err := ParseTransportMode(string(opts.Transport))
	if err != nil {
		return nil, err
	}
	authUDP := p.authUDP
	p.authUDP = nil

	udpMux, rateGuard, err := startClientUDPMux(authUDP, p.udpAddr, p.grant, opts.MaxMbps)
	if err != nil {
		return nil, err
	}
	udp := clientUDPSetup{
		udpMux:       udpMux,
		rateGuard:    rateGuard,
		prober:       authUDP,
		udpStats:     authUDP.Stats,
		handshakeRTT: p.result.RTT,
	}
	if transportMode == TransportAuto && p.result.RTT > p.result.AutoThreshold {
		udp.startOnTCP = true
		udp.autoMaxUDPRTT = p.result.AutoThreshold
		udp.autoStartReason = fmt.Sprintf("auto mode selected TCP (udp rtt=%v > threshold=%v, tcp=%v)", p.result.RTT, p.result.AutoThreshold, opts.TCPRTT)
	}
	return newClientRouterFromUDP(controlConn, p.grant, opts, udp, logger)
}

// RunUDPCoverHandshake runs an isolated UDP cover handshake (SYN -> SYN+ACK -> ACK)
// against the configured UDP endpoint and returns a UDPPreflight handle on success.
func RunUDPCoverHandshake(ctx context.Context, grant proto.SessionGrant, opts ClientSessionOptions) (*UDPPreflight, error) {
	authUDP, udpAddr, err := openClientUDPSocket(grant, opts)
	if err != nil {
		return nil, err
	}
	hsRTT, err := authUDP.Handshake(ctx, udpAddr)
	if err != nil {
		_ = authUDP.Close()
		return nil, err
	}
	threshold := AutoSlowUDPThreshold(opts.TCPRTT)
	autoSelects := TransportUDP
	if hsRTT > threshold {
		autoSelects = TransportTCP
	}
	return &UDPPreflight{
		authUDP: authUDP,
		udpAddr: udpAddr,
		grant:   grant,
		result: UDPPreflightResult{
			TargetAddr:    udpAddr.String(),
			RTT:           hsRTT,
			AutoThreshold: threshold,
			AutoSelects:   autoSelects,
		},
	}, nil
}

// DialClientSession brings up the control-channel smux fallback and (when
// permitted by grant and TransportMode) the UDP cover-handshake + KCP/FEC +
// smux data plane, returning a ready FailoverRouter.
func DialClientSession(ctx context.Context, controlConn net.Conn, grant proto.SessionGrant, opts ClientSessionOptions) (*FailoverRouter, error) {
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	transportMode, err := ParseTransportMode(string(opts.Transport))
	if err != nil {
		return nil, err
	}

	udp := setupClientUDPDataPlane(ctx, grant, opts, transportMode, logger)
	if ctx != nil && ctx.Err() != nil {
		if udp.udpMux != nil {
			_ = udp.udpMux.Close()
		}
		return nil, ctx.Err()
	}
	router, err := newClientRouterFromUDP(controlConn, grant, opts, udp, logger)
	if err != nil {
		return nil, err
	}
	hopDesc := "off"
	if !opts.UDPPinned && grant.Flags&proto.GrantFlagHop != 0 {
		hopDesc = fmt.Sprintf("%d-%d/%ds", grant.PortMin, grant.PortMax, grant.HopSeconds)
	} else if opts.UDPPinned {
		hopDesc = "pinned"
	}
	logger.Printf("[client] connected to %s (sessionID=%08x, primary=%s, fallback=TCP, fec=%d:%d, hop=%s)",
		opts.ServerAddr, grant.SessionID, udp.modeDesc, grant.FECData, grant.FECParity, hopDesc)
	return router, nil
}

func newClientRouterFromUDP(controlConn net.Conn, grant proto.SessionGrant, opts ClientSessionOptions, udp clientUDPSetup, logger *log.Logger) (*FailoverRouter, error) {
	tcpMux, err := smux.Client(controlConn, newSmuxConfig())
	if err != nil {
		if udp.udpMux != nil {
			_ = udp.udpMux.Close()
		}
		return nil, err
	}

	var udpAdapter muxSession
	if udp.udpMux != nil {
		udpAdapter = newSmuxAdapter(udp.udpMux)
	}
	var onRateChange func(uint32)
	if udp.rateGuard != nil {
		onRateChange = udp.rateGuard.apply
	}

	return newFailoverRouter(newSmuxAdapter(tcpMux), udpAdapter, failoverOptions{
		Prober:             udp.prober,
		UDPStats:           udp.udpStats,
		Logger:             logger,
		CeilingBps:         mbpsToBps(opts.MaxMbps),
		InitialMinRTT:      udp.handshakeRTT,
		SessionID:          grant.SessionID,
		TCPRTT:             opts.TCPRTT,
		UDPCoverRTT:        udp.handshakeRTT,
		FECData:            grant.FECData,
		FECParity:          grant.FECParity,
		UDPPinned:          opts.UDPPinned,
		UDPDisabledByGrant: grant.Flags&proto.GrantFlagUDP == 0,
		AutoStartReason:    udp.autoStartReason,
		StartOnTCP:         udp.startOnTCP,
		AutoMaxUDPRTT:      udp.autoMaxUDPRTT,
		OnRateChange:       onRateChange,
		Jitter:             opts.ProbeJitter,
	}), nil
}

type clientUDPSetup struct {
	udpMux          *smux.Session
	rateGuard       *rateGuard
	prober          udpProber
	udpStats        func() ClientUDPStats
	handshakeRTT    time.Duration
	startOnTCP      bool
	autoMaxUDPRTT   time.Duration
	autoStartReason string
	modeDesc        string
}

func setupClientUDPDataPlane(ctx context.Context, grant proto.SessionGrant, opts ClientSessionOptions, transportMode TransportMode, logger *log.Logger) clientUDPSetup {
	tcpOnly := func(reason error, detail string) clientUDPSetup {
		if reason != nil {
			logger.Printf("[client] UDP data plane unavailable (%v); TCP only", reason)
		}
		return clientUDPSetup{
			startOnTCP:      true,
			autoStartReason: detail,
			modeDesc:        "TCP only",
		}
	}

	if transportMode == TransportTCP {
		return tcpOnly(nil, "transport mode set to tcp")
	}
	if grant.Flags&proto.GrantFlagUDP == 0 {
		return tcpOnly(nil, "server session grant disabled UDP")
	}

	authUDP, udpAddr, err := openClientUDPSocket(grant, opts)
	if err != nil {
		return tcpOnly(err, fmt.Sprintf("UDP socket open failed (%v)", err))
	}

	hsRTT, hsErr := authUDP.Handshake(ctx, udpAddr)
	if hsErr != nil && !(transportMode == TransportAuto && (ctx == nil || ctx.Err() == nil)) {
		_ = authUDP.Close()
		return tcpOnly(hsErr, fmt.Sprintf("UDP cover handshake failed (%v)", hsErr))
	}

	udpMux, rateGuard, err := startClientUDPMux(authUDP, udpAddr, grant, opts.MaxMbps)
	if err != nil {
		return tcpOnly(err, fmt.Sprintf("UDP mux setup failed (%v)", err))
	}

	res := clientUDPSetup{
		udpMux:    udpMux,
		rateGuard: rateGuard,
		prober:    authUDP,
		udpStats:  authUDP.Stats,
		modeDesc:  "UDP",
	}
	if hsErr != nil {
		res.startOnTCP = true
		res.autoMaxUDPRTT = AutoSlowUDPThreshold(opts.TCPRTT)
		res.autoStartReason = fmt.Sprintf("auto mode started on TCP (udp cover handshake failed: %v)", hsErr)
		logger.Printf("[client] UDP cover handshake failed (%v); TCP only with background probes", hsErr)
		res.modeDesc = "TCP only (auto: udp cover handshake failed; background probes active)"
		return res
	}

	res.handshakeRTT = hsRTT
	if transportMode == TransportAuto {
		threshold := AutoSlowUDPThreshold(opts.TCPRTT)
		if hsRTT > threshold {
			res.startOnTCP = true
			res.autoMaxUDPRTT = threshold
			res.autoStartReason = fmt.Sprintf("auto mode selected TCP (udp rtt=%v > threshold=%v, tcp=%v)", hsRTT, threshold, opts.TCPRTT)
			res.modeDesc = fmt.Sprintf("TCP (auto: udp rtt=%v > threshold=%v, tcp=%v)", hsRTT, threshold, opts.TCPRTT)
		}
	}
	return res
}

func openClientUDPSocket(grant proto.SessionGrant, opts ClientSessionOptions) (*clientUDPConn, *net.UDPAddr, error) {
	udpTarget := opts.UDPAddr
	if udpTarget == "" {
		udpTarget = opts.ServerAddr
	}
	udpAddr, err := net.ResolveUDPAddr("udp", udpTarget)
	if err != nil {
		return nil, nil, err
	}
	bindAddr := ":0"
	if udpAddr.IP != nil && udpAddr.IP.IsLoopback() {
		if udpAddr.IP.To4() != nil {
			bindAddr = "127.0.0.1:0"
		} else {
			bindAddr = "[::1]:0"
		}
	}
	rawUDP, err := net.ListenPacket("udp", bindAddr)
	if err != nil {
		return nil, nil, err
	}
	configureUDPSocketBuffers(rawUDP, opts.Logger)
	var hop hopSchedule
	if !opts.UDPPinned {
		hop = hopScheduleFromGrant(grant)
	}
	udpOpts := clientUDPOptions{
		PSK:              opts.PSK,
		Hop:              hop,
		KCPAddr:          udpAddr,
		HandshakeTimeout: opts.UDPHandshakeTimeout,
	}
	authUDP, err := newClientUDPConn(rawUDP, grant.SessionID, grant.UDPKey, udpOpts)
	if err != nil {
		_ = rawUDP.Close()
		return nil, nil, err
	}
	return authUDP, udpAddr, nil
}

func startClientUDPMux(authUDP *clientUDPConn, udpAddr *net.UDPAddr, grant proto.SessionGrant, maxMbps int) (*smux.Session, *rateGuard, error) {
	kcpConn, err := kcp.NewConn4(grant.SessionID, udpAddr, nil, int(grant.FECData), int(grant.FECParity), true, authUDP)
	if err != nil {
		_ = authUDP.Close()
		return nil, nil, err
	}
	tuneKCP(kcpConn)
	rg := newRateGuard(kcpConn, mbpsToBps(maxMbps))

	udpMux, err := smux.Client(kcpConn, newUDPSmuxConfig())
	if err != nil {
		_ = kcpConn.Close()
		return nil, nil, err
	}
	return udpMux, rg, nil
}
