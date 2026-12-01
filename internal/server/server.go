// Package server implements the rdp-broker server: an RDP-shaped TCP listener that
// transparently falls back to a real RDP daemon for unauthenticated probes,
// plus the authenticated UDP data plane.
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const (
	// DefaultMaxPendingConns bounds concurrent pre-auth X.224/ClientHello connections.
	DefaultMaxPendingConns = 64
	// DefaultMaxFallbackConns bounds concurrent active spliced decoy connections.
	DefaultMaxFallbackConns = 128
	// DefaultFallbackIdleTimeout closes silent spliced decoy connections.
	DefaultFallbackIdleTimeout = 5 * time.Minute

	preAuthTimeout = 8 * time.Second
)

type Config struct {
	// ListenAddr is the TCP+UDP listen address. Port 0 picks a free port that
	// is then reused for UDP.
	ListenAddr string
	// FallbackAddr is a real xrdp/RDP decoy endpoint used to answer active probes.
	// Empty disables the decoy (synthesizes local X.224 CC and drops probes).
	FallbackAddr string
	PSK          []byte
	CertFile     string
	KeyFile      string
	AutoCertFile string
	AutoKeyFile  string
	// FEC configures Reed-Solomon data:parity shards (e.g. "10:3", "0:0" disables; empty defaults to "10:3").
	FEC string
	// UDPPorts optionally enables dynamic UDP port hopping across "<min>-<max>".
	// Empty disables hopping.
	UDPPorts string
	// HopInterval configures the UDP hop bucket duration (1s..3600s, whole
	// seconds; zero defaults to 180s when UDPPorts is non-empty).
	HopInterval time.Duration
	// MaxMbps bounds the per-session UDP KCP sending rate in Mbps (0 = unlimited).
	MaxMbps int
	// MaxPendingConns caps concurrent pre-auth connections (0 defaults to 64).
	MaxPendingConns int
	// MaxFallbackConns caps active spliced decoy connections (0 defaults to 128).
	MaxFallbackConns int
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
	// AdminAddr optionally enables the headless read-only HTTP admin endpoint (e.g. "127.0.0.1:9090").
	AdminAddr string
	// AdminToken optionally sets a Bearer secret for AdminAddr (required for non-loopback binds).
	AdminToken string
	// Pprof enables /debug/pprof/ on AdminAddr when AdminAddr is also set.
	Pprof bool
	// Now optionally overrides the wall clock used for knock verification
	// (nil uses time.Now).
	Now func() time.Time
}

type Server struct {
	cfg            Config
	logStore       *obs.LogStore
	slog           *slog.Logger
	logger         *log.Logger
	certPin        proto.CertPin
	certNotAfter   time.Time
	replay         *replayGuard
	gate           *controlGate
	fecData        uint8
	fecParity      uint8
	portMin        uint16
	portMax        uint16
	hopSeconds     uint16
	adminLoopback  bool
	tcpLn          net.Listener
	udpConn        net.PacketConn
	udp            *transport.ServerUDPRouter
	adminLn        net.Listener
	adminSrv       *http.Server
	startedAt      atomic.Pointer[time.Time]
	activeSessions atomic.Int64
	egressBlocked  atomic.Uint64
	connMu         sync.Mutex
	conns          map[net.Conn]struct{}
	ctx            context.Context
	cancel         context.CancelFunc
	closeOne       sync.Once
	closed         chan struct{}
	wg             sync.WaitGroup
}

type validatedConfig struct {
	fecData             uint8
	fecParity           uint8
	portMin             uint16
	portMax             uint16
	hopSeconds          uint16
	maxPendingConns     int
	maxFallbackConns    int
	fallbackIdleTimeout time.Duration
	adminLoopback       bool
}

// Validate checks server configuration parameters (PSK, cert/key pairs, FEC,
// MaxMbps, UDPPorts, HopInterval, and slowloris concurrency/idle bounds).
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
	if cfg.MaxMbps < 0 {
		return validatedConfig{}, errors.New("negative max mbps")
	}
	if cfg.MaxPendingConns < 0 {
		return validatedConfig{}, errors.New("negative max pending conns")
	}
	if cfg.MaxFallbackConns < 0 {
		return validatedConfig{}, errors.New("negative max fallback conns")
	}
	if cfg.FallbackIdleTimeout < 0 {
		return validatedConfig{}, errors.New("negative fallback idle timeout")
	}
	if cfg.LogLevel != "" {
		if _, err := obs.ParseLogLevel(cfg.LogLevel); err != nil {
			return validatedConfig{}, err
		}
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
	fallbackIdle := cfg.FallbackIdleTimeout
	if fallbackIdle == 0 {
		fallbackIdle = DefaultFallbackIdleTimeout
	}
	fecData, fecParity := proto.DefaultFECData, proto.DefaultFECParity
	if cfg.FEC != "" {
		var err error
		fecData, fecParity, err = proto.ParseFEC(cfg.FEC)
		if err != nil {
			return validatedConfig{}, fmt.Errorf("invalid FEC config: %w", err)
		}
	}
	portMin, portMax, err := proto.ParsePortRange(cfg.UDPPorts)
	if err != nil {
		return validatedConfig{}, fmt.Errorf("invalid UDPPorts config: %w", err)
	}
	var hopSeconds uint16
	if cfg.HopInterval != 0 {
		hopSeconds, err = proto.ValidateHopInterval(cfg.HopInterval)
		if err != nil {
			return validatedConfig{}, err
		}
	} else if portMin > 0 {
		hopSeconds = proto.DefaultHopSeconds
	}
	if portMin == 0 {
		hopSeconds = 0
	}
	return validatedConfig{
		fecData:             fecData,
		fecParity:           fecParity,
		portMin:             portMin,
		portMax:             portMax,
		hopSeconds:          hopSeconds,
		maxPendingConns:     maxPending,
		maxFallbackConns:    maxFallback,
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
	store.Redactor().RegisterSecretString(cfg.AdminToken)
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
	})
	if err != nil {
		return nil, err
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
		fecData:       vc.fecData,
		fecParity:     vc.fecParity,
		portMin:       vc.portMin,
		portMax:       vc.portMax,
		hopSeconds:    vc.hopSeconds,
		adminLoopback: vc.adminLoopback,
		conns:         make(map[net.Conn]struct{}),
		ctx:           ctx,
		cancel:        cancel,
		closed:        make(chan struct{}),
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

// listenServerSockets binds a matching TCP listener and UDP packet socket on
// addr. When addr specifies port 0, it binds UDP first so the OS skips any
// UDP-excluded ephemeral port ranges, then binds TCP on that same port.
func listenServerSockets(addr string) (net.Listener, net.PacketConn, error) {
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || port != "0" {
		tcpLn, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, nil, err
		}
		udpConn, err := net.ListenPacket("udp", tcpLn.Addr().String())
		if err != nil {
			_ = tcpLn.Close()
			return nil, nil, err
		}
		return tcpLn, udpConn, nil
	}

	var lastErr error
	for range 16 {
		udpConn, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, err
		}
		_, chosenPort, err := net.SplitHostPort(udpConn.LocalAddr().String())
		if err != nil {
			_ = udpConn.Close()
			return nil, nil, err
		}
		tcpLn, err := net.Listen("tcp", net.JoinHostPort(host, chosenPort))
		if err == nil {
			return tcpLn, udpConn, nil
		}
		_ = udpConn.Close()
		lastErr = err
	}
	return nil, nil, lastErr
}

// Start binds TCP and UDP and begins serving.
func (s *Server) Start() error {
	tcpLn, udpConn, err := listenServerSockets(s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	s.tcpLn = tcpLn
	s.udpConn = udpConn
	s.udp = transport.NewServerUDPRouter(udpConn, transport.ServerUDPRouterOptions{
		PSK:    s.cfg.PSK,
		Logger: s.logger,
	})
	now := time.Now().UTC()
	s.startedAt.Store(&now)

	if s.cfg.AdminAddr != "" {
		adminLn, aerr := net.Listen("tcp", s.cfg.AdminAddr)
		if aerr != nil {
			_ = s.udp.Close()
			_ = tcpLn.Close()
			return aerr
		}
		s.adminLn = adminLn
		s.adminSrv = s.newAdminHTTPServer(s.adminLoopback)
		s.slog.Info("[server] admin HTTP endpoint listening",
			"admin_addr", adminLn.Addr().String(),
			"loopback_only", s.adminLoopback,
			"token_auth", s.cfg.AdminToken != "",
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

	s.slog.Info(fmt.Sprintf("[server] listening on TCP+UDP %s (fallback=%q, cert_pin=%s, udp_ports=%q, hop_interval=%ds, allow_private=%v)",
		tcpLn.Addr(), s.cfg.FallbackAddr, s.CertPin(), s.cfg.UDPPorts, s.hopSeconds, s.cfg.AllowPrivate))
	s.slog.Debug("server configuration active",
		"listen_addr", tcpLn.Addr().String(),
		"cert_pin", s.CertPin(),
		"fec", fmt.Sprintf("%d:%d", s.fecData, s.fecParity),
		"max_mbps", s.cfg.MaxMbps,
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
		if s.tcpLn != nil {
			err = s.tcpLn.Close()
		}
		if s.udp != nil {
			_ = s.udp.Close()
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

func (s *Server) handleTCP(raw net.Conn) {
	defer raw.Close()

	tlsConn, ok := s.gate.accept(raw)
	if !ok {
		return
	}
	defer s.untrackConn(raw)
	defer tlsConn.Close()

	grant, err := s.newGrant()
	if err != nil {
		return
	}
	sess, err := transport.OpenServerSession(tlsConn, s.udp, grant, s.cfg.MaxMbps, s.logger)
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
	g.Flags = proto.GrantFlagUDP
	g.SessionID = binary.BigEndian.Uint32(idBuf[:])
	if _, err := rand.Read(g.UDPKey[:]); err != nil {
		return g, err
	}
	g.FECData = s.fecData
	g.FECParity = s.fecParity
	if s.portMin > 0 {
		g.Flags |= proto.GrantFlagHop
		g.PortMin = s.portMin
		g.PortMax = s.portMax
		g.HopSeconds = s.hopSeconds
	}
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
