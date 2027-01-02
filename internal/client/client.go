// Package client implements the rdp-broker client: the RDP-shaped control
// channel, the uTLS knock, the TCP smux session, and the local SOCKS5 listener.
package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/cpu"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/netchange"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const (
	// DefaultMaxSOCKSConns caps concurrent active SOCKS5 client connections
	// admitted by acceptLoop.
	DefaultMaxSOCKSConns = 256
)

type Config struct {
	History *history.Recorder // Optional protected client history, owned until Close.
	// ServerAddr is the TCP control-channel address (host:port).
	ServerAddr string
	// SOCKSAddr is the local SOCKS5 listen address.
	SOCKSAddr string
	// AllowNonLoopbackSOCKS permits binding SOCKSAddr on a non-loopback
	// interface without SOCKS5 authentication.
	AllowNonLoopbackSOCKS bool
	PSK                   []byte
	SNI                   string
	CertPins              []proto.CertPin
	Insecure              bool
	// MaxSOCKSConns caps concurrent SOCKS5 connections (<=0 uses DefaultMaxSOCKSConns).
	MaxSOCKSConns int
	// PoolSize sets the control-channel TCP connection pool size (0 defaults to
	// transport.DefaultPoolSize; valid range 1..16).
	PoolSize   int
	StreamIdle transport.StreamIdle
	Logger     *log.Logger
	// LogLevel configures structured log verbosity ("info" or "debug"; empty defaults to "info").
	LogLevel string
	// LogStore optionally provides a shared structured LogStore (created if nil).
	LogStore *obs.LogStore
	// AdminAddr optionally enables the loopback/authenticated HTTP Admin API
	// (e.g. "127.0.0.1:0" in -daemon mode).
	AdminAddr string
	// AdminToken optionally sets a Bearer secret for AdminAddr (auto-generated
	// 256-bit per-boot token when AdminAddr is set and AdminToken is empty).
	AdminToken string
	// StateFile optionally specifies the 0600 runtime state file path written
	// when AdminAddr is enabled and removed on clean Close().
	StateFile string
	// PublishState is the protected Windows service state store.
	PublishState func(adminapi.RuntimeState) error
	// ListenTCP optionally overrides net.Listen for the SOCKS5 listener.
	ListenTCP func(network, address string) (net.Listener, error)
}

// ValidateSOCKSAddr validates a SOCKS5 listen address (non-empty host:port) and
// enforces that non-loopback hosts require allowNonLoopback.
func ValidateSOCKSAddr(raw string, allowNonLoopback bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty -socks address")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid SOCKS5 listen address %q: %w", raw, err)
	}
	if strings.TrimSpace(portStr) == "" {
		return "", fmt.Errorf("invalid SOCKS5 listen address %q: empty port", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", fmt.Errorf("invalid SOCKS5 listen address %q: invalid port %q", raw, portStr)
	}
	if !allowNonLoopback && !adminapi.IsLoopbackHost(host) {
		return "", fmt.Errorf("non-loopback -socks %q requires -socks-allow-non-loopback (unauthenticated SOCKS5 proxy)", raw)
	}
	return trimmed, nil
}

// Validate checks client configuration constraints before dialing or listening
// (non-empty server address, PSK, explicit certificate verification, admin
// config, and log level).
func (c Config) Validate() error {
	if _, err := c.StreamIdle.Duration(); err != nil {
		return err
	}
	serverHost, serverPortStr, err := net.SplitHostPort(strings.TrimSpace(c.ServerAddr))
	if err != nil || strings.TrimSpace(serverHost) == "" {
		return fmt.Errorf("invalid ServerAddr %q", c.ServerAddr)
	}
	if sp, serr := strconv.Atoi(serverPortStr); serr != nil || sp < 1 || sp > 65535 {
		return fmt.Errorf("invalid ServerAddr port %q", serverPortStr)
	}
	if len(c.PSK) == 0 {
		return errors.New("empty PSK")
	}
	if !c.Insecure && len(c.CertPins) == 0 {
		return errors.New("refusing to connect without TLS certificate pin (specify -pin or -insecure)")
	}
	if c.MaxSOCKSConns < 0 {
		return errors.New("negative MaxSOCKSConns")
	}
	if c.PoolSize < 0 || c.PoolSize > transport.MaxPoolSize {
		return fmt.Errorf("pool size must be between %d and %d (got %d)", transport.MinPoolSize, transport.MaxPoolSize, c.PoolSize)
	}
	if _, err := ValidateSOCKSAddr(c.SOCKSAddr, c.AllowNonLoopbackSOCKS); err != nil {
		return err
	}
	if c.LogLevel != "" {
		if _, err := obs.ParseLogLevel(c.LogLevel); err != nil {
			return err
		}
	}
	if c.AdminToken != "" && strings.TrimSpace(c.AdminToken) == "" {
		return errors.New("admin token must not be whitespace-only")
	}
	if strings.TrimSpace(c.AdminAddr) != "" {
		if err := adminapi.ValidateLoopbackAdminConfig(c.AdminAddr); err != nil {
			return err
		}
	}
	return nil
}

// Client is the SOCKS5 front end.
type Client struct {
	history         *history.Recorder
	cfgMu           sync.Mutex
	cfg             Config
	logStore        *obs.LogStore
	slog            *slog.Logger
	logger          *log.Logger
	startedAt       time.Time
	tunnel          *transport.Tunnel
	lifecycleMu     sync.RWMutex
	running         bool
	ln              net.Listener
	socksSem        chan struct{}
	udpAssociations chan struct{}
	udpFlows        chan struct{}
	started         atomic.Bool
	connMu          sync.Mutex
	fatalErr        error // guarded by connMu
	conns           map[net.Conn]struct{}
	closed          chan struct{}
	once            sync.Once
	wg              sync.WaitGroup

	streamMu      sync.Mutex
	nextStreamID  uint64
	activeStreams map[uint64]*activeStream
	recentStreams []RecentStreamSnapshot
	totalStreams  atomic.Uint64

	_       cpu.CacheLinePad
	bytesTX atomic.Uint64
	_       cpu.CacheLinePad
	bytesRX atomic.Uint64
	_       cpu.CacheLinePad

	socksHandshakeErrs atomic.Uint64
	socksTargetErrs    atomic.Uint64
	socksTransportErrs atomic.Uint64

	adminLoopback    bool
	adminToken       string
	adminTokenErr    error
	adminHost        *adminapi.Host
	activeTest       atomic.Bool
	shutdownOnce     sync.Once
	restartRequested atomic.Bool
}

// RestartRequested reports whether a graceful Admin API shutdown requested a
// supervisor restart (causing -daemon to exit with RestartExitCode).
func (c *Client) RestartRequested() bool {
	return c.restartRequested.Load()
}

func New(cfg Config) *Client {
	cfg.ServerAddr = strings.TrimSpace(cfg.ServerAddr)
	cfg.SOCKSAddr = strings.TrimSpace(cfg.SOCKSAddr)
	store := obs.ResolveLogStore(cfg.LogStore, cfg.LogLevel, cfg.Logger)
	store.Redactor().RegisterSecret(cfg.PSK)
	adminLoopback := true
	adminToken := strings.TrimSpace(cfg.AdminToken)
	var adminTokenErr error
	if strings.TrimSpace(cfg.AdminAddr) != "" && adminToken == "" {
		adminToken, adminTokenErr = adminapi.GenerateToken()
	}
	store.Redactor().RegisterSecretString(adminToken)
	slogger := store.Logger("client")
	stdLogger := store.StdLogger("client")
	maxSOCKS := cfg.MaxSOCKSConns
	if maxSOCKS <= 0 {
		maxSOCKS = DefaultMaxSOCKSConns
	}
	poolSize := cfg.PoolSize
	if poolSize == 0 {
		poolSize = transport.DefaultPoolSize
	}
	return &Client{
		history:   cfg.History,
		cfg:       cfg,
		logStore:  store,
		slog:      slogger,
		logger:    stdLogger,
		startedAt: time.Now().UTC(),
		tunnel: transport.NewTunnel(transport.TunnelOptions{
			ClientInfo:     clientReport(cfg),
			ServerAddr:     cfg.ServerAddr,
			PSK:            cfg.PSK,
			SNI:            cfg.SNI,
			CertPins:       cfg.CertPins,
			Insecure:       cfg.Insecure,
			PoolSize:       poolSize,
			SchedulingMode: transport.SchedulingLatencyAware,
			Logger:         slogger,
			Redactor:       store.Redactor(),
			ValidateConfig: cfg.Validate,
			OnSession: func(connected bool) {
				event := history.ConnectFailed
				if connected {
					event = history.Connected
				}
				cfg.History.Record(event, transport.StreamSetup{})
			},
		}),
		socksSem:        make(chan struct{}, maxSOCKS),
		udpAssociations: make(chan struct{}, maxUDPAssociations),
		udpFlows:        make(chan struct{}, maxUDPFlows),
		conns:           make(map[net.Conn]struct{}),
		activeStreams:   make(map[uint64]*activeStream),
		closed:          make(chan struct{}),
		adminLoopback:   adminLoopback,
		adminToken:      adminToken,
		adminTokenErr:   adminTokenErr,
	}
}

// LogStore returns the client's structured observability log store.
func (c *Client) LogStore() *obs.LogStore {
	return c.logStore
}

// DialContext opens a multiplexed tunnel stream to address (host:port) over the
// active TCP session, connecting on demand if needed. It implements the
// net/http.Transport DialContext contract so in-process diagnostics and speed
// tests can traverse the tunnel directly without going through the SOCKS5 listener.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("unsupported tunnel network %q", network)
	}
	rawAddr, err := proto.EncodeSOCKS5Addr(address)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	stream, setup, err := c.tunnel.OpenMeasuredStream(ctx, rawAddr)
	if err != nil {
		outcome := "error"
		if errors.Is(err, proto.ErrTargetUnreachable) {
			outcome = "unreachable"
		}
		c.recordCompletedStream(address, start, outcome, err.Error(), setup)
		return nil, err
	}
	st := c.trackStream(address, setup)
	return &countingConn{Conn: stream, client: c, stream: st}, nil
}

type countingConn struct {
	net.Conn
	client    *Client
	stream    *activeStream
	closeOnce sync.Once
}

func (cc *countingConn) Read(p []byte) (int, error) {
	n, err := cc.Conn.Read(p)
	if n > 0 {
		u := uint64(n)
		cc.stream.bytesRX.Add(u)
		cc.client.bytesRX.Add(u)
	}
	return n, err
}

func (cc *countingConn) Write(p []byte) (int, error) {
	n, err := cc.Conn.Write(p)
	if n > 0 {
		u := uint64(n)
		cc.stream.bytesTX.Add(u)
		cc.client.bytesTX.Add(u)
	}
	return n, err
}

func (cc *countingConn) Close() error {
	var err error
	cc.closeOnce.Do(func() {
		err = cc.Conn.Close()
		cc.client.finishStream(cc.stream.id, "closed", "")
	})
	return err
}

// CheckLocalPort checks only the configured loopback listener. The
// definitive bind in Start reports the same guidance if a race occurs.
func CheckLocalPort(addr string) error {
	if _, err := ValidateSOCKSAddr(addr, false); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return listenerError(addr, err)
	}
	return ln.Close()
}

func listenerError(addr string, err error) error {
	_, port, _ := net.SplitHostPort(addr)
	return fmt.Errorf("local port %s is unavailable. Check for a running foreground client or another listener before starting a second instance: %w", port, err)
}

func (c *Client) Start() error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.isClosed() {
		return net.ErrClosed
	}
	if c.running {
		return errors.New("client already started")
	}
	c.cfgMu.Lock()
	cfg := c.cfg
	c.cfgMu.Unlock()
	if err := cfg.Validate(); err != nil {
		return err
	}
	if c.adminTokenErr != nil {
		return c.adminTokenErr
	}
	trimmedSOCKS := strings.TrimSpace(cfg.SOCKSAddr)
	listen := cfg.ListenTCP
	if listen == nil {
		listen = net.Listen
	}
	ln, err := listen("tcp", trimmedSOCKS)
	if err != nil {
		c.history.Record(history.Busy, transport.StreamSetup{})
		return listenerError(trimmedSOCKS, err)
	}
	if !cfg.AllowNonLoopbackSOCKS {
		if lerr := adminapi.VerifyLoopbackListenerAddr(ln.Addr()); lerr != nil {
			_ = ln.Close()
			return fmt.Errorf("SOCKS5 listener bound non-loopback address without -socks-allow-non-loopback: %w", lerr)
		}
	}
	var adminHost *adminapi.Host
	if strings.TrimSpace(cfg.AdminAddr) != "" {
		var aerr error
		adminHost, aerr = c.newAdminHost(ln.Addr().String())
		if aerr != nil {
			_ = ln.Close()
			return aerr
		}
		if aerr := adminHost.Start(); aerr != nil {
			_ = ln.Close()
			return aerr
		}
	}

	c.ln = ln
	c.adminHost = adminHost
	c.running = true
	c.started.Store(true)
	c.history.Record(history.Started, transport.StreamSetup{})
	if adminHost != nil {
		c.slog.Info("[client] admin HTTP endpoint listening",
			"admin_addr", adminHost.Addr().String(),
			"loopback_only", c.adminLoopback,
		)
	}
	c.slog.Info(fmt.Sprintf("[client] SOCKS5 proxy listening on %s", ln.Addr()))
	const minRecommendedPSKBytes = 16
	if len(cfg.PSK) < minRecommendedPSKBytes {
		c.slog.Warn("[client] configured PSK is shorter than recommended minimum; offline brute-force risk",
			"psk_bytes", len(cfg.PSK),
			"recommended_min_bytes", minRecommendedPSKBytes,
		)
	}
	c.slog.Debug("client configuration active",
		"server_addr", cfg.ServerAddr,
		"socks_addr", ln.Addr().String(),
		"insecure", cfg.Insecure,
	)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.acceptLoop(ln)
	}()

	// Eagerly establish the tunnel; mark connecting synchronously before Start
	// returns so immediate Snapshot()/TUI Init() callers see StateConnecting.
	c.tunnel.StartInitialDial()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		if err := netchange.Watch(c.closed, c.tunnel.NetworkChanged); err != nil && !c.isClosed() {
			c.slog.Warn("Network change notifications unavailable. Timed retries remain active.", "err", err)
		}
	}()
	return nil
}

// EnsureConnected reports whether the client has a live session and
// schedules one coalesced dial if necessary. It never retires a live session.
func (c *Client) EnsureConnected() bool {
	if !c.started.Load() || c.isClosed() {
		return false
	}
	if c.tunnel.Status().Connected {
		return true
	}
	c.tunnel.StartInitialDial()
	return false
}

func (c *Client) Addr() net.Addr {
	c.lifecycleMu.RLock()
	ln := c.ln
	c.lifecycleMu.RUnlock()
	if ln == nil {
		return nil
	}
	return ln.Addr()
}

// AdminAddr returns the bound HTTP Admin API listen address, or nil if disabled.
func (c *Client) AdminAddr() net.Addr {
	c.lifecycleMu.RLock()
	ah := c.adminHost
	c.lifecycleMu.RUnlock()
	if ah == nil {
		return nil
	}
	return ah.Addr()
}

// Done returns a channel that is closed when Close() begins tearing down the client.
func (c *Client) Done() <-chan struct{} {
	return c.closed
}

// Err returns the fatal error that caused shutdown, if any.
func (c *Client) Err() error {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	return c.fatalErr
}

func (c *Client) signalFatal(err error) {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if !c.isClosed() && c.fatalErr == nil {
		c.fatalErr = err
		go func() { _ = c.Close() }()
	}
}

func (c *Client) Close() error {
	var err error
	c.once.Do(func() {
		c.connMu.Lock()
		close(c.closed)
		c.connMu.Unlock()
		c.tunnel.Close()
		c.lifecycleMu.Lock()
		ln := c.ln
		ah := c.adminHost
		c.adminHost = nil
		c.lifecycleMu.Unlock()
		if ln != nil {
			err = ln.Close()
		}
		c.connMu.Lock()
		for conn := range c.conns {
			_ = conn.Close()
		}
		c.connMu.Unlock()
		if ah != nil {
			_ = ah.Close()
		}
		if c.started.Load() {
			c.history.Record(history.Stopped, transport.StreamSetup{})
		}
		c.history.Close()
	})
	c.wg.Wait()
	return err
}

func (c *Client) trackConn(conn net.Conn) bool {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	select {
	case <-c.closed:
		return false
	default:
	}
	c.conns[conn] = struct{}{}
	return true
}

func (c *Client) untrackConn(conn net.Conn) {
	c.connMu.Lock()
	delete(c.conns, conn)
	c.connMu.Unlock()
}

func (c *Client) acceptLoop(ln net.Listener) {
	const (
		acceptRetryInitialDelay = 5 * time.Millisecond
		acceptRetryMaxDelay     = time.Second
	)
	var retryDelay time.Duration
	var consecutiveErrs int
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-c.closed:
				return
			default:
			}
			if transport.IsTerminalAcceptError(err) {
				c.signalFatal(fmt.Errorf("SOCKS5 listener failed: %w", err))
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
				c.slog.Warn("[client] SOCKS5 Accept error; retrying", "retry_in", retryDelay.String(), "consecutive_errors", consecutiveErrs, "err", err.Error())
			}
			timer := time.NewTimer(retryDelay)
			select {
			case <-c.closed:
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		retryDelay = 0
		consecutiveErrs = 0
		select {
		case c.socksSem <- struct{}{}:
		default:
			c.slog.Warn("[client] SOCKS5 connection cap reached, rejecting", "cap", cap(c.socksSem), "remote", conn.RemoteAddr().String())
			_ = conn.Close()
			continue
		}
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			defer func() { <-c.socksSem }()
			c.handleSOCKS5(conn)
		}()
	}
}

func (c *Client) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

const maxRecentStreams = 16

func (c *Client) trackStream(target string, setup transport.StreamSetup) *activeStream {
	switch {
	case setup.Retry != "":
		c.history.Record(history.Retried, setup)
	case setup.Elapsed() >= time.Second:
		c.history.Record(history.Slow, setup)
	}
	c.streamMu.Lock()
	c.nextStreamID++
	st := &activeStream{
		setup:     setup,
		id:        c.nextStreamID,
		target:    target,
		startedAt: time.Now(),
	}
	c.activeStreams[st.id] = st
	c.streamMu.Unlock()
	c.totalStreams.Add(1)
	return st
}

func (c *Client) appendRecentStreamLocked(entry RecentStreamSnapshot) {
	if c.logStore != nil && entry.Error != "" {
		entry.Error = c.logStore.Redactor().StripSecrets(entry.Error)
	}
	c.recentStreams = append([]RecentStreamSnapshot{entry}, c.recentStreams...)
	if len(c.recentStreams) > maxRecentStreams {
		c.recentStreams = c.recentStreams[:maxRecentStreams]
	}
}

func (c *Client) finishStream(id uint64, outcome, errMsg string) {
	now := time.Now()
	c.streamMu.Lock()
	st, ok := c.activeStreams[id]
	delete(c.activeStreams, id)
	if ok {
		dur := now.Sub(st.startedAt)
		if dur < 0 {
			dur = 0
		}
		c.appendRecentStreamLocked(RecentStreamSnapshot{
			ID:        st.id,
			Setup:     st.setup,
			Target:    st.target,
			StartedAt: st.startedAt,
			ClosedAt:  now,
			Duration:  dur,
			BytesTX:   st.bytesTX.Load(),
			BytesRX:   st.bytesRX.Load(),
			Outcome:   outcome,
			Error:     errMsg,
		})
	}
	c.streamMu.Unlock()
}

func (c *Client) recordCompletedStream(target string, startedAt time.Time, outcome, errMsg string, setup transport.StreamSetup) {
	kind := history.Failed
	if outcome == "unreachable" {
		kind = history.Refused
	}
	c.history.Record(kind, setup)
	now := time.Now()
	dur := now.Sub(startedAt)
	if dur < 0 {
		dur = 0
	}
	c.streamMu.Lock()
	c.nextStreamID++
	id := c.nextStreamID
	c.appendRecentStreamLocked(RecentStreamSnapshot{
		ID:        id,
		Setup:     setup,
		Target:    target,
		StartedAt: startedAt,
		ClosedAt:  now,
		Duration:  dur,
		Outcome:   outcome,
		Error:     errMsg,
	})
	c.streamMu.Unlock()
}

func (c *Client) handleSOCKS5(conn net.Conn) {
	defer conn.Close()
	if !c.trackConn(conn) {
		return
	}
	defer c.untrackConn(conn)

	req, err := proto.AcceptSOCKS5(conn)
	if err != nil {
		if !c.isClosed() {
			c.socksHandshakeErrs.Add(1)
			c.history.Record(history.Handshake, transport.StreamSetup{})
			c.tunnel.RecordError(proto.ErrCatSOCKS5Handshake, err.Error())
			c.slog.Warn("SOCKS5 handshake failed", "remote", conn.RemoteAddr().String(), "err", err)
		}
		return
	}

	if req.Associate {
		c.handleAssociate(req)
		return
	}
	rawAddr, peer := req.Address, req.Peer
	target, fmtErr := proto.FormatSOCKS5Addr(rawAddr)
	if fmtErr != nil {
		target = "<unknown>"
	}
	streamStart := time.Now()

	stream, setup, err := c.tunnel.OpenMeasuredStreamWithClass(context.Background(), transport.AcquireDefault, rawAddr)
	if err != nil {
		logger := c.slog.With("stage", setup.Stage, "attempts", setup.Attempts, "sessionID", fmt.Sprintf("%08x", setup.SessionID),
			"pool_wait", setup.PoolWait, "open", setup.Open, "request", setup.Request, "status", setup.Status, "retry", setup.Retry)
		if errors.Is(err, transport.ErrTunnelUnavailable) {
			if !c.isClosed() && !errors.Is(err, net.ErrClosed) {
				c.socksTransportErrs.Add(1)
				c.recordCompletedStream(target, streamStart, "error", err.Error(), setup)
			}
			logger.Warn(fmt.Sprintf("[client] tunnel unavailable: %v", err))
			_ = proto.SendSOCKS5Reply(peer, 0x01)
			return
		}
		if errors.Is(err, proto.ErrTargetUnreachable) {
			c.socksTargetErrs.Add(1)
			c.tunnel.RecordError(proto.ErrCatTargetUnreachable, err.Error())
			c.recordCompletedStream(target, streamStart, "unreachable", err.Error(), setup)
			logger.Warn("SOCKS5 target unreachable", "target", target, "err", err)
		} else {
			c.socksTransportErrs.Add(1)
			c.tunnel.RecordError(proto.ErrCatTransport, err.Error())
			c.recordCompletedStream(target, streamStart, "error", err.Error(), setup)
			logger.Warn("SOCKS5 stream open failed", "target", target, "err", err)
		}
		_ = proto.SendSOCKS5Reply(peer, 0x05)
		return
	}
	defer stream.Close()

	if err := proto.SendSOCKS5Reply(peer, 0x00); err != nil {
		if !c.isClosed() {
			c.socksTransportErrs.Add(1)
			c.tunnel.RecordError(proto.ErrCatTransport, err.Error())
			c.recordCompletedStream(target, streamStart, "error", err.Error(), setup)
			c.slog.Warn("SOCKS5 reply write failed", "target", target, "err", err)
		}
		return
	}

	st := c.trackStream(target, setup)
	defer c.finishStream(st.id, "closed", "")

	idle, _ := c.cfg.StreamIdle.Duration()
	transport.RelayOptions{
		IdleTimeout: idle,
		OnAToB: func(n int64) {
			if n > 0 {
				u := uint64(n)
				st.bytesTX.Add(u)
				c.bytesTX.Add(u)
			}
		},
		OnBToA: func(n int64) {
			if n > 0 {
				u := uint64(n)
				st.bytesRX.Add(u)
				c.bytesRX.Add(u)
			}
		},
	}.Relay(peer, stream)
}
