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
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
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

	preAuthTimeout = 8 * time.Second
)

type Config struct {
	// ListenAddr is the TCP listen address.
	ListenAddr string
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
	Logger     *log.Logger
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
	cfg                       Config
	logStore                  *obs.LogStore
	slog                      *slog.Logger
	logger                    *log.Logger
	certPin                   proto.CertPin
	certNotAfter              time.Time
	replay                    *replayGuard
	gate                      *controlGate
	sessionSem                chan struct{}
	adminLoopback             bool
	adminToken                string
	adminRequireTokenForReads bool
	stateLease                *adminapi.StateLease
	tcpLn                     net.Listener
	adminLn                   net.Listener
	adminSrv                  *http.Server
	startedAt                 atomic.Pointer[time.Time]
	activeSessions            atomic.Int64
	egressBlocked             atomic.Uint64
	connMu                    sync.Mutex
	conns                     map[net.Conn]struct{}
	ctx                       context.Context
	cancel                    context.CancelFunc
	closeOne                  sync.Once
	closed                    chan struct{}
	wg                        sync.WaitGroup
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
	adminRequireTokenForReads := adminToken != ""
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
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:                       cfg,
		logStore:                  store,
		slog:                      slogger,
		logger:                    stdLogger,
		certPin:                   certPin,
		certNotAfter:              certNotAfter,
		replay:                    replay,
		sessionSem:                make(chan struct{}, vc.maxActiveSessions),
		adminLoopback:             vc.adminLoopback,
		adminToken:                adminToken,
		adminRequireTokenForReads: adminRequireTokenForReads,
		conns:                     make(map[net.Conn]struct{}),
		ctx:                       ctx,
		cancel:                    cancel,
		closed:                    make(chan struct{}),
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
		Logger:              stdLogger,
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
	tcpLn, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	s.tcpLn = tcpLn
	now := time.Now().UTC()
	s.startedAt.Store(&now)

	if s.cfg.AdminAddr != "" {
		adminLn, aerr := net.Listen("tcp", s.cfg.AdminAddr)
		if aerr != nil {
			_ = tcpLn.Close()
			s.tcpLn = nil
			return aerr
		}
		adminLn = s.wrapAdminListener(adminLn)
		adminSrv := s.newAdminHTTPServer(s.adminLoopback)
		if statePath := strings.TrimSpace(s.cfg.StateFile); statePath != "" {
			adminScheme := "http"
			certPin := ""
			if !s.adminLoopback {
				adminScheme = "https"
				certPin = s.CertPin()
			}
			lease, werr := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
				PID:         os.Getpid(),
				AdminAddr:   adminLn.Addr().String(),
				AdminScheme: adminScheme,
				CertPin:     certPin,
				Token:       s.adminToken,
				StartedAt:   now,
			})
			if werr != nil {
				_ = adminLn.Close()
				_ = tcpLn.Close()
				s.tcpLn = nil
				return werr
			}
			s.stateLease = lease
		}
		s.adminLn = adminLn
		s.adminSrv = adminSrv
		s.slog.Info("[server] admin endpoint listening",
			"admin_addr", adminLn.Addr().String(),
			"loopback_only", s.adminLoopback,
			"tls", !s.adminLoopback,
			"token_auth", s.adminRequireTokenForReads,
			"pprof", s.cfg.Pprof,
		)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if serr := s.adminSrv.Serve(adminLn); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
				s.slog.Warn("[server] admin HTTP server exited", "err", serr.Error())
			}
		}()
	}

	s.slog.Info(fmt.Sprintf("[server] listening on TCP %s (fallback=%q, cert_pin=%s, allow_private=%v)",
		tcpLn.Addr(), s.cfg.FallbackAddr, s.CertPin(), s.cfg.AllowPrivate))
	s.slog.Debug("server configuration active",
		"listen_addr", tcpLn.Addr().String(),
		"cert_pin", s.CertPin(),
		"allow_private", s.cfg.AllowPrivate,
	)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.acceptLoop()
	}()
	return nil
}

// Addr is the bound TCP address (useful when ListenAddr used port 0).
func (s *Server) Addr() net.Addr {
	if s.tcpLn == nil {
		return nil
	}
	return s.tcpLn.Addr()
}

// AdminAddr returns the bound HTTP admin listen address, or nil if disabled.
func (s *Server) AdminAddr() net.Addr {
	if s.adminLn == nil {
		return nil
	}
	return s.adminLn.Addr()
}

func (s *Server) Close() error {
	var err error
	s.closeOne.Do(func() {
		close(s.closed)
		if s.cancel != nil {
			s.cancel()
		}
		if s.adminSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if serr := s.adminSrv.Shutdown(shutCtx); serr != nil {
				_ = s.adminSrv.Close()
			}
			cancel()
		}
		if s.stateLease != nil {
			_ = s.stateLease.Release()
			s.stateLease = nil
		}
		if s.tcpLn != nil {
			err = s.tcpLn.Close()
		}
		s.replay.Close()

		s.connMu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.connMu.Unlock()
	})
	s.wg.Wait()
	return err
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

func (s *Server) acceptLoop() {
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		if !s.gate.tryAcquirePending() {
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

func (s *Server) wrapAdminListener(ln net.Listener) net.Listener {
	if s.adminLoopback {
		return ln
	}
	adminTLS := s.gate.tlsCfg.Clone()
	adminTLS.MinVersion = tls.VersionTLS12
	adminTLS.NextProtos = []string{"http/1.1"}
	return tls.NewListener(ln, adminTLS)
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
		s.slog.Warn("[server] active session cap reached, rejecting", "cap", cap(s.sessionSem), "remote", raw.RemoteAddr().String())
		return
	}
	defer func() { <-s.sessionSem }()

	grant, err := s.newGrant()
	if err != nil {
		return
	}
	sess, err := transport.OpenServerSession(tlsConn, grant, s.logger)
	if err != nil {
		return
	}
	s.activeSessions.Add(1)
	defer s.activeSessions.Add(-1)
	defer sess.Close()
	sess.Serve(s.handleProxyStream)
}

func (s *Server) newGrant() (proto.SessionGrant, error) {
	var g proto.SessionGrant
	var idBuf [4]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return g, err
	}
	g.Version = proto.GrantVersion
	g.SessionID = binary.BigEndian.Uint32(idBuf[:])
	return g, nil
}

func (s *Server) handleProxyStream(stream net.Conn, target string) {
	defer stream.Close()

	dialCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	dst, err := dialProxyTarget(dialCtx, target, s.cfg.AllowPrivate)
	cancel()
	if err != nil {
		if errors.Is(err, ErrEgressBlocked) {
			s.egressBlocked.Add(1)
		}
		s.slog.Warn(fmt.Sprintf("[server] proxy dial %q rejected/failed: %v", target, err))
		_ = proto.WriteProxyDialStatus(stream, false)
		return
	}
	defer dst.Close()
	if !s.trackConn(dst) {
		return
	}
	defer s.untrackConn(dst)
	if err := proto.WriteProxyDialStatus(stream, true); err != nil {
		return
	}
	transport.Relay(stream, dst)
}
