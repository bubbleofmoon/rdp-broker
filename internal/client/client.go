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
	// DefaultMaxSOCKSConns caps concurrent active SOCKS5 client connections
	// admitted by acceptLoop.
	DefaultMaxSOCKSConns = 256
)

type Config struct {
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
	Logger        *log.Logger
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
}

// Validate checks client configuration constraints before dialing or listening
// (non-empty PSK, explicit certificate verification, admin config, and log level).
func (c Config) Validate() error {
	if len(c.PSK) == 0 {
		return errors.New("empty PSK")
	}
	if !c.Insecure && len(c.CertPins) == 0 {
		return errors.New("refusing to connect without TLS certificate pin (specify -pin or -insecure)")
	}
	if c.MaxSOCKSConns < 0 {
		return errors.New("negative MaxSOCKSConns")
	}
	trimmedSOCKS := strings.TrimSpace(c.SOCKSAddr)
	if trimmedSOCKS == "" {
		return errors.New("empty -socks address")
	}
	host, portStr, err := net.SplitHostPort(trimmedSOCKS)
	if err != nil {
		return fmt.Errorf("invalid SOCKS5 listen address %q: %w", c.SOCKSAddr, err)
	}
	if strings.TrimSpace(portStr) == "" {
		return fmt.Errorf("invalid SOCKS5 listen address %q: empty port", c.SOCKSAddr)
	}
	if !c.AllowNonLoopbackSOCKS && !adminapi.IsLoopbackHost(host) {
		return fmt.Errorf("non-loopback -socks %q requires -socks-allow-non-loopback (unauthenticated SOCKS5 proxy)", c.SOCKSAddr)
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

type dialAttempt struct {
	done chan struct{}
	ctx  context.Context
	sess *transport.ClientSession
	err  error
}

type tunnel struct {
	cfg       Config
	logger    *log.Logger
	slog      *slog.Logger
	redactor  *obs.Redactor
	connectFn func(context.Context, Config) (*transport.ClientSession, proto.ErrorCategory, error)
	ctx       context.Context
	cancel    context.CancelFunc

	wg             sync.WaitGroup
	mu             sync.Mutex
	closed         bool
	connecting     bool
	inFlight       *dialAttempt
	attemptCancel  context.CancelFunc
	sess           *transport.ClientSession
	connectedAt    time.Time
	reconnectCount uint64
	lastError      string
	lastErrorCat   proto.ErrorCategory
	lastErrorAt    time.Time
}

func newTunnel(cfg Config, stdLogger *log.Logger, slogger *slog.Logger, redactor *obs.Redactor) *tunnel {
	if stdLogger == nil {
		stdLogger = log.Default()
	}
	if slogger == nil {
		slogger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &tunnel{
		cfg:      cfg,
		logger:   stdLogger,
		slog:     slogger,
		redactor: redactor,
		ctx:      ctx,
		cancel:   cancel,
	}
}

func (t *tunnel) recordError(category proto.ErrorCategory, msg string) {
	if t.redactor != nil {
		msg = t.redactor.StripSecrets(msg)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.lastError = msg
	t.lastErrorCat = category
	t.lastErrorAt = time.Now()
}

func (t *tunnel) setLogLevel(level string) {
	t.mu.Lock()
	t.cfg.LogLevel = level
	t.mu.Unlock()
}

func (t *tunnel) retireSession(s *transport.ClientSession) {
	if s != nil {
		_ = s.Close()
	}
}

func (t *tunnel) beginReconnect() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return net.ErrClosed
	}
	cancelAttempt := t.attemptCancel
	stale := t.sess
	t.sess = nil
	t.inFlight = nil
	t.attemptCancel = nil
	t.connecting = true
	t.reconnectCount++
	t.mu.Unlock()

	if cancelAttempt != nil {
		cancelAttempt()
	}
	t.retireSession(stale)
	return nil
}

func (t *tunnel) startDialLocked() *dialAttempt {
	if t.inFlight != nil {
		return t.inFlight
	}
	attemptCtx, attemptCancel := context.WithCancel(t.ctx)
	attempt := &dialAttempt{done: make(chan struct{}), ctx: attemptCtx}
	t.inFlight = attempt
	t.attemptCancel = attemptCancel
	t.connecting = true
	cfg := t.cfg
	t.wg.Add(1)
	go t.runDialAttempt(attempt, attemptCtx, attemptCancel, cfg)
	return attempt
}

func (t *tunnel) startInitialDial() *dialAttempt {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || (t.sess != nil && !t.sess.IsClosed()) {
		return nil
	}
	return t.startDialLocked()
}

func (t *tunnel) ensureSession(ctx context.Context) (*transport.ClientSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	var stale *transport.ClientSession
	if t.sess != nil {
		if !t.sess.IsClosed() {
			s := t.sess
			t.mu.Unlock()
			return s, nil
		}
		stale = t.sess
		t.sess = nil
	}
	attempt := t.startDialLocked()
	t.mu.Unlock()

	t.retireSession(stale)

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-attempt.done:
		return attempt.sess, attempt.err
	}
}

func (t *tunnel) runDialAttempt(attempt *dialAttempt, attemptCtx context.Context, attemptCancel context.CancelFunc, cfg Config) {
	defer t.wg.Done()
	defer close(attempt.done)
	defer attemptCancel()

	connect := t.connect
	if t.connectFn != nil {
		connect = t.connectFn
	}
	s, errCat, err := connect(attemptCtx, cfg)

	t.mu.Lock()
	current := t.inFlight == attempt
	if current {
		t.inFlight = nil
		t.attemptCancel = nil
		t.connecting = false
	}
	closed := t.closed
	ctxErr := attemptCtx.Err()
	canceled := ctxErr != nil
	if err != nil || closed || canceled || !current {
		if err == nil {
			if ctxErr != nil && !closed {
				err = ctxErr
			} else {
				err = net.ErrClosed
			}
		} else if current && !canceled && !closed {
			msg := err.Error()
			if t.redactor != nil {
				msg = t.redactor.StripSecrets(msg)
			}
			t.lastError = msg
			t.lastErrorCat = errCat
			t.lastErrorAt = time.Now()
		}
		t.mu.Unlock()
		if s != nil {
			_ = s.Close()
		}
		attempt.err = err
		return
	}
	t.sess = s
	t.connectedAt = time.Now()
	t.lastError = ""
	t.lastErrorCat = ""
	t.lastErrorAt = time.Time{}
	t.mu.Unlock()

	attempt.sess = s
}

func (t *tunnel) close() {
	t.mu.Lock()
	t.closed = true
	t.connecting = false
	t.inFlight = nil
	cancel := t.cancel
	attemptCancel := t.attemptCancel
	t.attemptCancel = nil
	s := t.sess
	t.sess = nil
	t.mu.Unlock()

	if attemptCancel != nil {
		attemptCancel()
	}
	if cancel != nil {
		cancel()
	}
	t.retireSession(s)
	t.wg.Wait()
}

func classifyHandshakeError(err error) proto.ErrorCategory {
	var pinErr *proto.CertPinMismatchError
	if errors.As(err, &pinErr) {
		return proto.ErrCatCertPin
	}
	if errors.Is(err, proto.ErrDecoyProtocolRDP) {
		return proto.ErrCatX224
	}
	var hsErr *proto.HandshakeError
	if errors.As(err, &hsErr) && hsErr.Category != "" {
		return hsErr.Category
	}
	return proto.ErrCatTransport
}

func (t *tunnel) connect(ctx context.Context, cfg Config) (*transport.ClientSession, proto.ErrorCategory, error) {
	if err := cfg.Validate(); err != nil {
		return nil, proto.ErrCatConfig, err
	}
	dialStart := time.Now()
	t.slog.Debug("dialing control channel", "server_addr", cfg.ServerAddr)
	rawTCP, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", cfg.ServerAddr)
	if err != nil {
		return nil, proto.ErrCatTCPDial, fmt.Errorf("TCP dial: %w", err)
	}
	dialRTT := time.Since(dialStart)
	hsStart := time.Now()
	controlConn, grant, err := proto.ClientControlHandshake(ctx, rawTCP, proto.ControlClientOptions{
		PSK:      cfg.PSK,
		SNI:      cfg.SNI,
		CertPins: cfg.CertPins,
		Insecure: cfg.Insecure,
	})
	if err != nil {
		_ = rawTCP.Close()
		return nil, classifyHandshakeError(err), err
	}
	hsRTT := time.Since(hsStart) / 2
	tcpRTT := max(dialRTT, hsRTT)
	sess, err := transport.DialClientSession(controlConn, grant, transport.ClientSessionOptions{
		ServerAddr: cfg.ServerAddr,
		TCPRTT:     tcpRTT,
		Logger:     t.logger,
	})
	if err != nil {
		_ = controlConn.Close()
		return nil, proto.ErrCatTransport, err
	}
	return sess, "", nil
}

// Client is the SOCKS5 front end.
type Client struct {
	cfg      Config
	logStore *obs.LogStore
	slog     *slog.Logger
	logger   *log.Logger
	tunnel   *tunnel
	ln       net.Listener
	socksSem chan struct{}
	started  atomic.Bool
	connMu   sync.Mutex
	conns    map[net.Conn]struct{}
	closed   chan struct{}
	once     sync.Once
	wg       sync.WaitGroup

	streamMu      sync.Mutex
	nextStreamID  uint64
	activeStreams map[uint64]*activeStream
	recentStreams []RecentStreamSnapshot
	totalStreams  atomic.Uint64

	bytesTX atomic.Uint64
	bytesRX atomic.Uint64

	socksHandshakeErrs atomic.Uint64
	socksTargetErrs    atomic.Uint64
	socksTransportErrs atomic.Uint64

	adminLoopback    bool
	adminToken       string
	adminTokenErr    error
	stateLease       *adminapi.StateLease
	adminLn          net.Listener
	adminSrv         *http.Server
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
	return &Client{
		cfg:           cfg,
		logStore:      store,
		slog:          slogger,
		logger:        stdLogger,
		tunnel:        newTunnel(cfg, stdLogger, slogger, store.Redactor()),
		socksSem:      make(chan struct{}, maxSOCKS),
		conns:         make(map[net.Conn]struct{}),
		activeStreams: make(map[uint64]*activeStream),
		closed:        make(chan struct{}),
		adminLoopback: adminLoopback,
		adminToken:    adminToken,
		adminTokenErr: adminTokenErr,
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

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	sess, err := c.tunnel.ensureSession(dialCtx)
	if err != nil {
		return nil, err
	}

	stream, err := sess.OpenProxyStream(dialCtx, rawAddr)
	if err != nil {
		return nil, err
	}
	st := c.trackStream(address)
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

func (c *Client) Start() error {
	if err := c.cfg.Validate(); err != nil {
		return err
	}
	if c.adminTokenErr != nil {
		return c.adminTokenErr
	}
	ln, err := net.Listen("tcp", c.cfg.SOCKSAddr)
	if err != nil {
		return err
	}
	if strings.TrimSpace(c.cfg.AdminAddr) != "" {
		adminLn, aerr := net.Listen("tcp", c.cfg.AdminAddr)
		if aerr != nil {
			_ = ln.Close()
			return aerr
		}
		adminSrv := c.newAdminHTTPServer()
		if statePath := strings.TrimSpace(c.cfg.StateFile); statePath != "" {
			lease, werr := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
				PID:         os.Getpid(),
				AdminAddr:   adminLn.Addr().String(),
				AdminScheme: "http",
				Token:       c.adminToken,
				SOCKSAddr:   ln.Addr().String(),
				ExecID:      adminapi.CurrentExecID(),
				StartedAt:   time.Now().UTC(),
			})
			if werr != nil {
				_ = adminLn.Close()
				_ = ln.Close()
				return werr
			}
			c.stateLease = lease
		}
		c.adminLn = adminLn
		c.adminSrv = adminSrv
		c.slog.Info("[client] admin HTTP endpoint listening",
			"admin_addr", adminLn.Addr().String(),
			"loopback_only", c.adminLoopback,
		)
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			if serr := c.adminSrv.Serve(adminLn); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
				c.slog.Warn("[client] admin HTTP server exited", "err", serr.Error())
			}
		}()
	}

	c.ln = ln
	c.started.Store(true)
	c.slog.Info(fmt.Sprintf("[client] SOCKS5 proxy listening on %s", ln.Addr()))
	c.slog.Debug("client configuration active",
		"server_addr", c.cfg.ServerAddr,
		"socks_addr", ln.Addr().String(),
		"insecure", c.cfg.Insecure,
	)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.acceptLoop()
	}()

	// Eagerly establish the tunnel; mark connecting synchronously before Start
	// returns so immediate Snapshot()/TUI Init() callers see StateConnecting.
	if attempt := c.tunnel.startInitialDial(); attempt != nil {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			select {
			case <-c.tunnel.ctx.Done():
			case <-attempt.done:
				if attempt.err != nil && !errors.Is(attempt.err, net.ErrClosed) && !errors.Is(attempt.err, context.Canceled) {
					c.slog.Warn(fmt.Sprintf("[client] initial connect failed (will retry on traffic): %v", attempt.err))
				}
			}
		}()
	}
	return nil
}

func (c *Client) Addr() net.Addr {
	if c.ln == nil {
		return nil
	}
	return c.ln.Addr()
}

// AdminAddr returns the bound HTTP Admin API listen address, or nil if disabled.
func (c *Client) AdminAddr() net.Addr {
	if c.adminLn == nil {
		return nil
	}
	return c.adminLn.Addr()
}

// Done returns a channel that is closed when Close() begins tearing down the client.
func (c *Client) Done() <-chan struct{} {
	return c.closed
}

func (c *Client) Close() error {
	var err error
	c.once.Do(func() {
		close(c.closed)
		c.tunnel.close()
		if c.ln != nil {
			err = c.ln.Close()
		}
		c.connMu.Lock()
		for conn := range c.conns {
			_ = conn.Close()
		}
		c.connMu.Unlock()
		if c.adminSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if serr := c.adminSrv.Shutdown(shutCtx); serr != nil {
				_ = c.adminSrv.Close()
			}
			cancel()
		}
		if c.stateLease != nil {
			_ = c.stateLease.Release()
			c.stateLease = nil
		}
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

func (c *Client) acceptLoop() {
	for {
		conn, err := c.ln.Accept()
		if err != nil {
			select {
			case <-c.closed:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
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

func (c *Client) trackStream(target string) *activeStream {
	c.streamMu.Lock()
	c.nextStreamID++
	st := &activeStream{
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
	if c.tunnel != nil && c.tunnel.redactor != nil && entry.Error != "" {
		entry.Error = c.tunnel.redactor.StripSecrets(entry.Error)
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

func (c *Client) recordCompletedStream(target string, startedAt time.Time, outcome, errMsg string) {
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

	rawAddr, err := proto.AcceptSOCKS5(conn)
	if err != nil {
		if !c.isClosed() {
			c.socksHandshakeErrs.Add(1)
			c.tunnel.recordError(proto.ErrCatSOCKS5Handshake, err.Error())
			c.slog.Warn("SOCKS5 handshake failed", "remote", conn.RemoteAddr().String(), "err", err)
		}
		return
	}

	target, fmtErr := proto.FormatSOCKS5Addr(rawAddr)
	if fmtErr != nil {
		target = "<unknown>"
	}
	streamStart := time.Now()

	sess, err := c.tunnel.ensureSession(c.tunnel.ctx)
	if err != nil {
		if !c.isClosed() && !errors.Is(err, net.ErrClosed) {
			c.socksTransportErrs.Add(1)
			c.recordCompletedStream(target, streamStart, "error", err.Error())
		}
		c.slog.Warn(fmt.Sprintf("[client] tunnel unavailable: %v", err))
		_ = proto.SendSOCKS5Reply(conn, 0x01)
		return
	}

	dialCtx, cancel := context.WithTimeout(c.tunnel.ctx, 15*time.Second)
	stream, err := sess.OpenProxyStream(dialCtx, rawAddr)
	cancel()
	if err != nil {
		if errors.Is(err, proto.ErrTargetUnreachable) {
			c.socksTargetErrs.Add(1)
			c.tunnel.recordError(proto.ErrCatTargetUnreachable, err.Error())
			c.recordCompletedStream(target, streamStart, "unreachable", err.Error())
			c.slog.Warn("SOCKS5 target unreachable", "target", target, "err", err)
		} else {
			c.socksTransportErrs.Add(1)
			c.tunnel.recordError(proto.ErrCatTransport, err.Error())
			c.recordCompletedStream(target, streamStart, "error", err.Error())
			c.slog.Warn("SOCKS5 stream open failed", "target", target, "err", err)
		}
		_ = proto.SendSOCKS5Reply(conn, 0x05)
		return
	}
	defer stream.Close()

	if err := proto.SendSOCKS5Reply(conn, 0x00); err != nil {
		if !c.isClosed() {
			c.socksTransportErrs.Add(1)
			c.tunnel.recordError(proto.ErrCatTransport, err.Error())
			c.recordCompletedStream(target, streamStart, "error", err.Error())
			c.slog.Warn("SOCKS5 reply write failed", "target", target, "err", err)
		}
		return
	}

	st := c.trackStream(target)
	defer c.finishStream(st.id, "closed", "")

	transport.RelayOptions{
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
	}.Relay(conn, stream)
}
