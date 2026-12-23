// Package server implements the rdp-broker server: an RDP-shaped TCP listener that
// transparently falls back to a real RDP daemon for unauthenticated probes.
package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
	"github.com/bubbleofmoon/rdp-broker/internal/usage"
)

const (
	// DefaultMaxPendingConns bounds concurrent pre-auth X.224/ClientHello connections.
	DefaultMaxPendingConns = 64
	// DefaultMaxFallbackConns bounds concurrent active spliced decoy connections.
	DefaultMaxFallbackConns = 128
	// DefaultMaxActiveSessions bounds concurrent authenticated client sessions.
	DefaultMaxActiveSessions = 64
	// DefaultFallbackIdleTimeout closes silent spliced decoy connections.
	DefaultFallbackIdleTimeout = 5 * time.Minute

	preAuthTimeout               = 8 * time.Second
	minRecommendedPSKBytes       = 16
	defaultProxyHalfCloseTimeout = 2 * time.Minute
	acceptRetryInitialDelay      = 5 * time.Millisecond
	acceptRetryMaxDelay          = time.Second
)

type Config struct {
	StreamIdle transport.StreamIdle
	BBR        bool
	// ListenAddr is the TCP listen address.
	ListenAddr string
	// ListenTCP optionally overrides net.Listen for the main TCP listener.
	ListenTCP func(network, address string) (net.Listener, error)
	// PublicHost optionally overrides the public host[:port] advertised in
	// status snapshots and generated rdpbroker:// connection links.
	PublicHost string
	// FallbackAddr is a real xrdp/RDP decoy endpoint used to answer active probes.
	// Empty disables the decoy (synthesizes local X.224 CC and drops probes).
	FallbackAddr string
	PSK          []byte
	CertFile     string
	KeyFile      string
	AutoCertFile string
	AutoKeyFile  string
	// MaxPendingConns caps concurrent pre-auth connections (0 defaults to 64).
	MaxPendingConns int
	// MaxFallbackConns caps active spliced decoy connections (0 defaults to 128).
	MaxFallbackConns int
	// MaxActiveSessions caps concurrent authenticated client sessions (0 defaults to 64).
	MaxActiveSessions int
	// FallbackIdleTimeout closes idle spliced decoy connections (0 defaults to 5m).
	FallbackIdleTimeout time.Duration
	// AllowPrivate permits proxy dialing to loopback, private, and link-local
	// IP targets (intended for local loopback testing only).
	AllowPrivate bool
	// ReplayFile optionally persists accepted knock nonces across server
	// restarts. Empty keeps replay tracking in memory only (for tests).
	ReplayFile string
	// TrafficFile stores aggregate counters and a reset calendar only.
	// An empty path keeps usage in memory for this server's lifetime.
	TrafficFile string
	Logger      *log.Logger
	// LogLevel configures structured log verbosity ("info" or "debug"; empty defaults to "info").
	LogLevel string
	// LogStore optionally provides a shared structured LogStore (created if nil).
	LogStore *obs.LogStore
	// AdminAddr optionally enables the HTTP admin endpoint (e.g. "127.0.0.1:9090").
	AdminAddr string
	// AdminToken optionally sets a Bearer secret for AdminAddr (required for non-loopback binds).
	AdminToken string
	// StateFile optionally specifies the 0600 runtime state file path written when
	// AdminAddr is enabled and removed on clean Close().
	StateFile string
	// Pprof enables /debug/pprof/ on AdminAddr when AdminAddr is also set.
	Pprof bool
	// Now optionally overrides the wall clock used for knock verification
	// (nil uses time.Now).
	Now func() time.Time
}

type Server struct {
	cfg                Config
	logStore           *obs.LogStore
	slog               *slog.Logger
	logger             *log.Logger
	certPin            proto.CertPin
	certNotAfter       time.Time
	replay             *replayGuard
	gate               *controlGate
	sessionSem         chan struct{}
	datagramSem        chan struct{}
	adminLoopback      bool
	adminToken         string
	lifecycleMu        sync.RWMutex
	started            bool
	tcpLn              net.Listener
	acceptDone         chan struct{}
	draining           atomic.Bool
	adminHost          *adminapi.Host
	startedAt          atomic.Pointer[time.Time]
	traffic            *usage.Meter
	bbrFailure         atomic.Pointer[BBRIssue]
	bbrActive          atomic.Int64
	egress             *egressDialer
	ifaceAddrs         func() ([]net.Addr, error)
	now                func() time.Time
	publicHostMu       sync.Mutex
	cachedPublicHost   string
	cachedPublicHostAt time.Time
	cachedPublicHostOK bool
	connMu             sync.Mutex
	conns              map[net.Conn]struct{}
	ctx                context.Context
	cancel             context.CancelFunc
	closeOne           sync.Once
	closed             chan struct{}
	doneCh             chan struct{}
	doneOnce           sync.Once
	fatalErr           error // guarded by connMu
	wg                 sync.WaitGroup
}

type validatedConfig struct {
	maxPendingConns     int
	maxFallbackConns    int
	maxActiveSessions   int
	fallbackIdleTimeout time.Duration
	adminLoopback       bool
}

// Validate checks server configuration parameters (PSK, cert/key pairs,
// admin config, and slowloris concurrency/idle bounds).
func (cfg Config) Validate() error {
	_, err := cfg.parseAndValidate()
	return err
}

func (cfg Config) parseAndValidate() (validatedConfig, error) {
	if _, err := cfg.StreamIdle.Duration(); err != nil {
		return validatedConfig{}, err
	}
	if len(cfg.PSK) == 0 {
		return validatedConfig{}, errors.New("empty PSK")
	}
	if (cfg.CertFile != "") != (cfg.KeyFile != "") {
		return validatedConfig{}, errors.New("both CertFile and KeyFile must be provided together")
	}
	if (cfg.AutoCertFile != "") != (cfg.AutoKeyFile != "") {
		return validatedConfig{}, errors.New("both AutoCertFile and AutoKeyFile must be provided together")
	}
	if err := validateCertPairPaths(cfg.AutoCertFile, cfg.AutoKeyFile); err != nil {
		return validatedConfig{}, err
	}
	if cfg.MaxPendingConns < 0 {
		return validatedConfig{}, errors.New("negative max pending conns")
	}
	if cfg.MaxFallbackConns < 0 {
		return validatedConfig{}, errors.New("negative max fallback conns")
	}
	if cfg.MaxActiveSessions < 0 {
		return validatedConfig{}, errors.New("negative max active sessions")
	}
	if cfg.FallbackIdleTimeout < 0 {
		return validatedConfig{}, errors.New("negative fallback idle timeout")
	}
	if cfg.LogLevel != "" {
		if _, err := obs.ParseLogLevel(cfg.LogLevel); err != nil {
			return validatedConfig{}, err
		}
	}
	if cfg.AdminToken != "" && strings.TrimSpace(cfg.AdminToken) == "" {
		return validatedConfig{}, errors.New("admin token must not be whitespace-only")
	}
	adminLoopback, err := validateAdminConfig(cfg.AdminAddr, cfg.AdminToken, cfg.Pprof)
	if err != nil {
		return validatedConfig{}, err
	}
	maxPending := cfg.MaxPendingConns
	if maxPending == 0 {
		maxPending = DefaultMaxPendingConns
	}
	maxFallback := cfg.MaxFallbackConns
	if maxFallback == 0 {
		maxFallback = DefaultMaxFallbackConns
	}
	maxSessions := cfg.MaxActiveSessions
	if maxSessions == 0 {
		maxSessions = DefaultMaxActiveSessions
	}
	fallbackIdle := cfg.FallbackIdleTimeout
	if fallbackIdle == 0 {
		fallbackIdle = DefaultFallbackIdleTimeout
	}
	return validatedConfig{
		maxPendingConns:     maxPending,
		maxFallbackConns:    maxFallback,
		maxActiveSessions:   maxSessions,
		fallbackIdleTimeout: fallbackIdle,
		adminLoopback:       adminLoopback,
	}, nil
}

func New(cfg Config) (*Server, error) {
	vc, err := cfg.parseAndValidate()
	if err != nil {
		return nil, err
	}
	store := obs.ResolveLogStore(cfg.LogStore, cfg.LogLevel, cfg.Logger)
	store.Redactor().RegisterSecret(cfg.PSK)
	adminToken := strings.TrimSpace(cfg.AdminToken)
	if strings.TrimSpace(cfg.AdminAddr) != "" && adminToken == "" {
		var gerr error
		adminToken, gerr = adminapi.GenerateToken()
		if gerr != nil {
			return nil, gerr
		}
	}
	store.Redactor().RegisterSecretString(adminToken)
	slogger := store.Logger("server")
	stdLogger := store.StdLogger("server")

	cert, certPin, err := resolveServerCert(cfg)
	if err != nil {
		return nil, err
	}
	var certNotAfter time.Time
	if cert.Leaf != nil {
		certNotAfter = cert.Leaf.NotAfter.UTC()
	}
	replay, err := newReplayGuard(cfg.PSK, replayGuardOptions{
		ReplayFile: cfg.ReplayFile,
		Now:        cfg.Now,
		Slog:       slogger,
	})
	if err != nil {
		return nil, err
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:           cfg,
		logStore:      store,
		slog:          slogger,
		logger:        stdLogger,
		certPin:       certPin,
		certNotAfter:  certNotAfter,
		replay:        replay,
		egress:        newEgressDialer(egressDialerOptions{AllowPrivate: cfg.AllowPrivate, Now: cfg.Now}),
		ifaceAddrs:    net.InterfaceAddrs,
		now:           nowFn,
		sessionSem:    make(chan struct{}, vc.maxActiveSessions),
		traffic:       usage.New(cfg.TrafficFile, nowFn),
		datagramSem:   make(chan struct{}, maxDatagramSockets),
		adminLoopback: vc.adminLoopback,
		adminToken:    adminToken,
		conns:         make(map[net.Conn]struct{}),
		ctx:           ctx,
		cancel:        cancel,
		closed:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}

	if cfg.BBR {
		s.checkCongestion(checkBBR())
	}
	var dialDecoy func(context.Context) (net.Conn, error)
	if cfg.FallbackAddr != "" {
		dialDecoy = func(ctx context.Context) (net.Conn, error) {
			dctx, dcancel := context.WithCancel(ctx)
			var dwg sync.WaitGroup
			dwg.Add(1)
			defer func() {
				dcancel()
				dwg.Wait()
			}()
			go func() {
				defer dwg.Done()
				select {
				case <-s.closed:
					dcancel()
				case <-dctx.Done():
				}
			}()
			return (&net.Dialer{}).DialContext(dctx, "tcp", s.cfg.FallbackAddr)
		}
	}

	s.gate = newControlGate(controlGateOptions{
		TLSConfig: &tls.Config{
			Certificates:           []tls.Certificate{cert},
			MinVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: true,
		},
		Replay:              replay,
		DialDecoy:           dialDecoy,
		MaxPendingConns:     vc.maxPendingConns,
		MaxFallbackConns:    vc.maxFallbackConns,
		PreAuthTimeout:      preAuthTimeout,
		FallbackIdleTimeout: vc.fallbackIdleTimeout,
		TrackConn:           s.trackConn,
		UntrackConn:         s.untrackConn,
		Slog:                slogger,
	})
	return s, nil
}

// LogStore returns the server's structured observability log store.
func (s *Server) LogStore() *obs.LogStore {
	return s.logStore
}

// CertPin returns the canonical SHA-256 leaf certificate pin ("sha256:<hex>").
func (s *Server) CertPin() string {
	return s.certPin.String()
}

// Start binds TCP and begins serving.
func (s *Server) Start() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	select {
	case <-s.closed:
		return net.ErrClosed
	default:
	}
	if s.started {
		return errors.New("server already started")
	}

	listen := s.cfg.ListenTCP
	if listen == nil {
		listen = net.Listen
	}
	tcpLn, err := listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	now := time.Now().UTC()

	var adminHost *adminapi.Host
	if strings.TrimSpace(s.cfg.AdminAddr) != "" {
		var aerr error
		adminHost, aerr = s.newAdminHost(s.adminLoopback, now)
		if aerr != nil {
			_ = tcpLn.Close()
			return aerr
		}
		if aerr := adminHost.Start(); aerr != nil {
			_ = tcpLn.Close()
			return aerr
		}
	}

	if err := s.traffic.Start(); err != nil {
		s.slog.Warn("[server] traffic totals unavailable on disk, keeping traffic in memory and retrying")
	}
	s.tcpLn = tcpLn
	s.acceptDone = make(chan struct{})
	s.adminHost = adminHost
	s.started = true
	s.startedAt.Store(&now)

	if adminHost != nil {
		s.slog.Info("[server] admin endpoint listening",
			"admin_addr", adminHost.Addr().String(),
			"loopback_only", s.adminLoopback,
			"tls", true,
			"token_auth", true,
			"pprof", s.cfg.Pprof,
		)
	}

	s.slog.Info(fmt.Sprintf("[server] listening on TCP %s (fallback=%q, cert_pin=%s, allow_private=%v)",
		tcpLn.Addr(), s.cfg.FallbackAddr, s.CertPin(), s.cfg.AllowPrivate))
	if len(s.cfg.PSK) < minRecommendedPSKBytes {
		s.slog.Warn("[server] configured PSK is shorter than recommended minimum; offline brute-force risk",
			"psk_bytes", len(s.cfg.PSK),
			"recommended_min_bytes", minRecommendedPSKBytes,
		)
	}
	s.slog.Debug("server configuration active",
		"listen_addr", tcpLn.Addr().String(),
		"cert_pin", s.CertPin(),
		"allow_private", s.cfg.AllowPrivate,
	)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(s.acceptDone)
		s.acceptLoop(tcpLn)
	}()
	return nil
}

// Addr is the bound TCP address (useful when ListenAddr used port 0).
func (s *Server) Addr() net.Addr {
	s.lifecycleMu.RLock()
	ln := s.tcpLn
	s.lifecycleMu.RUnlock()
	if ln == nil {
		return nil
	}
	return ln.Addr()
}

// AdminAddr returns the bound HTTP admin listen address, or nil if disabled.
func (s *Server) AdminAddr() net.Addr {
	s.lifecycleMu.RLock()
	ah := s.adminHost
	s.lifecycleMu.RUnlock()
	if ah == nil {
		return nil
	}
	return ah.Addr()
}

// Done closes when the server begins shutdown or detects a fatal error.
func (s *Server) Done() <-chan struct{} { return s.doneCh }

// Err returns the fatal error that caused shutdown, if any.
func (s *Server) Err() error {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	return s.fatalErr
}

func (s *Server) signalFatal(err error) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	select {
	case <-s.closed:
		return
	default:
	}
	if s.fatalErr == nil {
		s.fatalErr = err
		s.doneOnce.Do(func() { close(s.doneCh) })
		go func() { _ = s.Close() }()
	}
}

func (s *Server) Close() error {
	var err error
	s.closeOne.Do(func() {
		s.connMu.Lock()
		close(s.closed)
		s.doneOnce.Do(func() { close(s.doneCh) })
		s.connMu.Unlock()
		if s.cancel != nil {
			s.cancel()
		}
		s.lifecycleMu.Lock()
		ah := s.adminHost
		s.adminHost = nil
		ln := s.tcpLn
		s.lifecycleMu.Unlock()
		if ah != nil {
			_ = ah.Close()
		}
		if ln != nil && !s.draining.Load() {
			err = ln.Close()
		}
		s.replay.Close()

		s.connMu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.connMu.Unlock()
	})
	s.wg.Wait()
	return errors.Join(err, s.traffic.Close())
}

func (s *Server) trackConn(c net.Conn) bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	select {
	case <-s.closed:
		return false
	default:
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.connMu.Lock()
	delete(s.conns, c)
	s.connMu.Unlock()
}

func (s *Server) acceptLoop(tcpLn net.Listener) {
	var retryDelay time.Duration
	var consecutiveErrs int
	for {
		conn, err := tcpLn.Accept()
		if err != nil {
			if s.draining.Load() {
				return
			}
			select {
			case <-s.closed:
				return
			default:
			}
			if transport.IsTerminalAcceptError(err) {
				s.signalFatal(fmt.Errorf("TCP listener failed: %w", err))
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				retryDelay = 0
				consecutiveErrs = 0
				continue
			}
			consecutiveErrs++
			if retryDelay == 0 {
				retryDelay = acceptRetryInitialDelay
			} else {
				retryDelay = min(retryDelay*2, acceptRetryMaxDelay)
			}
			if retryDelay < acceptRetryMaxDelay || consecutiveErrs%10 == 0 {
				s.slog.Warn("[server] TCP Accept error; retrying", "retry_in", retryDelay.String(), "consecutive_errors", consecutiveErrs, "err", err.Error())
			}
			timer := time.NewTimer(retryDelay)
			select {
			case <-s.closed:
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		retryDelay = 0
		consecutiveErrs = 0
		if !s.gate.tryAcquirePending(conn.RemoteAddr()) {
			s.slog.Warn(fmt.Sprintf("[server] pending connection cap (%d) reached, rejecting %s", s.gate.maxPending(), conn.RemoteAddr()))
			_ = conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleTCP(conn)
		}()
	}
}

func (s *Server) handleTCP(raw net.Conn) {
	defer raw.Close()

	tlsConn, ok := s.gate.accept(raw)
	if !ok {
		return
	}
	defer s.untrackConn(raw)
	defer tlsConn.Close()

	select {
	case s.sessionSem <- struct{}{}:
	default:
		s.slog.Warn("[server] active session cap reached, rejecting", "cap", cap(s.sessionSem), "remote", remoteAddrString(raw))
		return
	}
	defer func() { <-s.sessionSem }()

	usingBBR := false
	if s.cfg.BBR && s.bbrFailure.Load() == nil {
		err := setCongestion(raw, "bbr")
		s.checkCongestion(err)
		usingBBR = err == nil
	}
	grant, err := s.newGrant()
	if err != nil {
		return
	}
	sess, err := transport.OpenServerSession(tlsConn, grant, s.slog)
	if err != nil {
		return
	}
	account := s.traffic.Open()
	defer account.Close()
	if usingBBR {
		s.bbrActive.Add(1)
		defer s.bbrActive.Add(-1)
	}
	defer sess.Close()

	sessCtx, cancelSess := context.WithCancel(s.ctx)
	doneWatch := make(chan struct{})
	defer func() {
		cancelSess()
		<-doneWatch
	}()
	sessDone := sess.Done()
	go func() {
		defer close(doneWatch)
		select {
		case <-sessDone:
			cancelSess()
		case <-sessCtx.Done():
		}
	}()

	sess.ServeStreams(func(stream net.Conn, target string) {
		s.handleProxyStream(sessCtx, stream, target, account)
	}, func(stream net.Conn, target string) {
		s.handleDatagrams(sessCtx, stream, target, account)
	}, account.Identify)
}

func (s *Server) newGrant() (proto.SessionGrant, error) {
	var g proto.SessionGrant
	var idBuf [4]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return g, err
	}
	g.Version = proto.GrantVersion
	g.Flags = proto.GrantUDP | proto.GrantClientInfo
	g.SessionID = binary.BigEndian.Uint32(idBuf[:])
	return g, nil
}

func (s *Server) handleProxyStream(sessCtx context.Context, stream net.Conn, target string, account *usage.Session) {
	defer stream.Close()

	dialCtx, cancel := context.WithTimeout(sessCtx, 10*time.Second)
	dst, err := s.egress.DialContext(dialCtx, target)
	cancel()
	if err != nil {
		s.slog.Warn(fmt.Sprintf("[server] proxy dial %q rejected/failed: %v", target, err))
		_ = proto.WriteProxyDialStatus(stream, false)
		return
	}
	defer dst.Close()
	stopAbort := context.AfterFunc(sessCtx, func() {
		_ = dst.Close()
	})
	defer stopAbort()

	if !s.trackConn(dst) {
		return
	}
	defer s.untrackConn(dst)
	if err := proto.WriteProxyDialStatus(stream, true); err != nil {
		return
	}
	idle, _ := s.cfg.StreamIdle.Duration()
	transport.RelayOptions{
		IdleTimeout:      idle,
		HalfCloseTimeout: defaultProxyHalfCloseTimeout,
		OnAToB:           account.Upload,
		OnBToA:           account.Download,
	}.Relay(stream, dst)
}
