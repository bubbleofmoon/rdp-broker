// Package client implements the rdp-broker client: the RDP-shaped control channel,
// the uTLS knock, the KCP/FEC UDP data plane, the failover router, and the
// local SOCKS5 listener.
package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

type Config struct {
	// ServerAddr is the TCP control-channel address (host:port).
	ServerAddr string
	// UDPAddr optionally overrides the UDP data-plane address. Empty means
	// "same host:port as ServerAddr".
	UDPAddr string
	// SOCKSAddr is the local SOCKS5 listen address.
	SOCKSAddr string
	PSK       []byte
	SNI       string
	CertPins  []proto.CertPin
	Insecure  bool
	// MaxMbps bounds the client UDP KCP sending rate and sets the adaptive
	// pacer ceiling in Mbps (0 = unlimited, adaptive pacing disabled).
	MaxMbps int
	// Transport selects adaptive ("auto", default), UDP-preferred ("udp"), or
	// TCP-only ("tcp") transport mode.
	Transport transport.TransportMode
	// ProbeJitter optionally overrides the CSPRNG health-probe interval jitter
	// function (for deterministic tests; nil uses crypto/rand defaults).
	ProbeJitter func(min, max time.Duration) time.Duration
	Logger      *log.Logger
	// LogLevel configures structured log verbosity ("info" or "debug"; empty defaults to "info").
	LogLevel string
	// LogStore optionally provides a shared structured LogStore (created if nil).
	LogStore *obs.LogStore
}

// Validate checks client configuration constraints before dialing or listening
// (explicit certificate verification, non-negative rate ceiling, and transport mode).
func (c Config) Validate() error {
	if len(c.PSK) == 0 {
		return errors.New("empty PSK")
	}
	if !c.Insecure && len(c.CertPins) == 0 {
		return errors.New("refusing to connect without TLS certificate pin (specify -pin or -insecure)")
	}
	if c.MaxMbps < 0 {
		return errors.New("negative max mbps")
	}
	if _, err := transport.ParseTransportMode(string(c.Transport)); err != nil {
		return err
	}
	if c.LogLevel != "" {
		if _, err := obs.ParseLogLevel(c.LogLevel); err != nil {
			return err
		}
	}
	return nil
}

type tunnel struct {
	cfg       Config
	udpPinned bool
	logger    *log.Logger
	slog      *slog.Logger
	redactor  *obs.Redactor
	ctx       context.Context
	cancel    context.CancelFunc

	mu             sync.Mutex
	connectMu      sync.Mutex
	closed         bool
	connecting     bool
	attemptCancel  context.CancelFunc
	router         *transport.FailoverRouter
	connectedAt    time.Time
	baseFailovers  uint64
	baseUDPDrops   transport.ClientUDPDropCounters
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
	udpPinned := cfg.UDPAddr != ""
	if cfg.UDPAddr == "" {
		cfg.UDPAddr = cfg.ServerAddr
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &tunnel{
		cfg:       cfg,
		udpPinned: udpPinned,
		logger:    stdLogger,
		slog:      slogger,
		redactor:  redactor,
		ctx:       ctx,
		cancel:    cancel,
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

func (t *tunnel) retireRouter(r *transport.FailoverRouter) {
	if r == nil {
		return
	}
	r.Close()
	rt := r.TelemetrySnapshot()
	t.mu.Lock()
	t.baseFailovers += rt.FailoverCount
	t.baseUDPDrops = t.baseUDPDrops.Add(rt.UDPStats.Drops)
	t.mu.Unlock()
}

func (t *tunnel) setMaxMbps(mbps int) error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return net.ErrClosed
	}
	t.cfg.MaxMbps = mbps
	r := t.router
	t.mu.Unlock()
	if r != nil && !r.IsClosed() {
		return r.SetMaxMbps(mbps)
	}
	return nil
}

func (t *tunnel) cycleSession(update func(*Config)) error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return net.ErrClosed
	}
	if update != nil {
		update(&t.cfg)
	}
	cancelAttempt := t.attemptCancel
	stale := t.router
	t.router = nil
	t.connecting = true
	t.reconnectCount++
	t.mu.Unlock()

	if cancelAttempt != nil {
		cancelAttempt()
	}
	t.retireRouter(stale)
	return nil
}

func (t *tunnel) setTransportMode(mode transport.TransportMode) error {
	return t.cycleSession(func(c *Config) {
		c.Transport = mode
	})
}

func (t *tunnel) beginReconnect() error {
	return t.cycleSession(nil)
}

func (t *tunnel) ensureRouter() (*transport.FailoverRouter, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	if t.router != nil && !t.router.IsClosed() {
		r := t.router
		t.mu.Unlock()
		return r, nil
	}
	t.mu.Unlock()

	t.connectMu.Lock()
	defer t.connectMu.Unlock()

	t.mu.Lock()
	if t.closed {
		t.connecting = false
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	var stale *transport.FailoverRouter
	if t.router != nil {
		if !t.router.IsClosed() {
			r := t.router
			t.connecting = false
			t.mu.Unlock()
			return r, nil
		}
		stale = t.router
		t.router = nil
	}
	attemptCtx, attemptCancel := context.WithCancel(t.ctx)
	t.attemptCancel = attemptCancel
	t.connecting = true
	cfg := t.cfg
	t.mu.Unlock()

	defer func() {
		attemptCancel()
		t.mu.Lock()
		t.attemptCancel = nil
		t.connecting = false
		t.mu.Unlock()
	}()

	t.retireRouter(stale)

	r, errCat, err := t.connect(attemptCtx, cfg)
	if err != nil {
		if attemptCtx.Err() == nil {
			t.recordError(errCat, err.Error())
		}
		return nil, err
	}
	t.mu.Lock()
	if t.closed || attemptCtx.Err() != nil {
		t.mu.Unlock()
		r.Close()
		return nil, net.ErrClosed
	}
	t.router = r
	t.connectedAt = time.Now()
	t.lastError = ""
	t.lastErrorCat = ""
	t.lastErrorAt = time.Time{}
	t.mu.Unlock()
	return r, nil
}

func (t *tunnel) close() {
	t.mu.Lock()
	t.closed = true
	t.connecting = false
	cancel := t.cancel
	attemptCancel := t.attemptCancel
	r := t.router
	t.router = nil
	t.mu.Unlock()

	if attemptCancel != nil {
		attemptCancel()
	}
	if cancel != nil {
		cancel()
	}
	t.retireRouter(r)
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

func buildClientSessionOptions(
	cfg Config,
	udpAddr string,
	udpPinned bool,
	mode transport.TransportMode,
	tcpRTT time.Duration,
	udpHandshakeTimeout time.Duration,
	logger *log.Logger,
) transport.ClientSessionOptions {
	return transport.ClientSessionOptions{
		ServerAddr:          cfg.ServerAddr,
		UDPAddr:             udpAddr,
		UDPPinned:           udpPinned,
		PSK:                 cfg.PSK,
		MaxMbps:             cfg.MaxMbps,
		Transport:           mode,
		TCPRTT:              tcpRTT,
		UDPHandshakeTimeout: udpHandshakeTimeout,
		ProbeJitter:         cfg.ProbeJitter,
		Logger:              logger,
	}
}

func (t *tunnel) connect(ctx context.Context, cfg Config) (*transport.FailoverRouter, proto.ErrorCategory, error) {
	if err := cfg.Validate(); err != nil {
		return nil, proto.ErrCatConfig, err
	}
	mode, err := transport.ParseTransportMode(string(cfg.Transport))
	if err != nil {
		return nil, proto.ErrCatConfig, err
	}
	dialStart := time.Now()
	t.slog.Debug("dialing control channel", "server_addr", cfg.ServerAddr, "udp_addr", cfg.UDPAddr, "transport", mode)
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
	if t.redactor != nil {
		t.redactor.RegisterSecret(grant.UDPKey[:])
	}
	hsRTT := time.Since(hsStart) / 2
	tcpRTT := max(dialRTT, hsRTT)
	router, err := transport.DialClientSession(ctx, controlConn, grant,
		buildClientSessionOptions(cfg, cfg.UDPAddr, t.udpPinned, mode, tcpRTT, 0, t.logger))
	if err != nil {
		_ = controlConn.Close()
		return nil, proto.ErrCatTransport, err
	}
	return router, "", nil
}

// Client is the SOCKS5 front end.
type Client struct {
	cfg      Config
	logStore *obs.LogStore
	slog     *slog.Logger
	logger   *log.Logger
	tunnel   *tunnel
	ln       net.Listener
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

	udpBytesTX atomic.Uint64
	udpBytesRX atomic.Uint64
	tcpBytesTX atomic.Uint64
	tcpBytesRX atomic.Uint64

	socksHandshakeErrs atomic.Uint64
	socksTargetErrs    atomic.Uint64
	socksTransportErrs atomic.Uint64
}

func New(cfg Config) *Client {
	if mode, err := transport.ParseTransportMode(string(cfg.Transport)); err == nil {
		cfg.Transport = mode
	}
	store := obs.ResolveLogStore(cfg.LogStore, cfg.LogLevel, cfg.Logger)
	store.Redactor().RegisterSecret(cfg.PSK)
	slogger := store.Logger("client")
	stdLogger := store.StdLogger("client")
	return &Client{
		cfg:           cfg,
		logStore:      store,
		slog:          slogger,
		logger:        stdLogger,
		tunnel:        newTunnel(cfg, stdLogger, slogger, store.Redactor()),
		conns:         make(map[net.Conn]struct{}),
		activeStreams: make(map[uint64]*activeStream),
		closed:        make(chan struct{}),
	}
}

// LogStore returns the client's structured observability log store.
func (c *Client) LogStore() *obs.LogStore {
	return c.logStore
}

func (c *Client) Start() error {
	if err := c.cfg.Validate(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", c.cfg.SOCKSAddr)
	if err != nil {
		return err
	}
	c.ln = ln
	c.started.Store(true)
	c.slog.Info(fmt.Sprintf("[client] SOCKS5 proxy listening on %s", ln.Addr()))
	c.slog.Debug("client configuration active",
		"server_addr", c.cfg.ServerAddr,
		"socks_addr", ln.Addr().String(),
		"transport", string(c.cfg.Transport),
		"max_mbps", c.cfg.MaxMbps,
		"insecure", c.cfg.Insecure,
	)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.acceptLoop()
	}()

	// Eagerly establish the tunnel; a failure is retried on first traffic.
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		if _, err := c.tunnel.ensureRouter(); err != nil && !errors.Is(err, net.ErrClosed) {
			c.slog.Warn(fmt.Sprintf("[client] initial connect failed (will retry on traffic): %v", err))
		}
	}()
	return nil
}

func (c *Client) Addr() net.Addr {
	if c.ln == nil {
		return nil
	}
	return c.ln.Addr()
}

func (c *Client) Close() error {
	var err error
	c.once.Do(func() {
		close(c.closed)
		if c.ln != nil {
			err = c.ln.Close()
		}
		c.connMu.Lock()
		for conn := range c.conns {
			_ = conn.Close()
		}
		c.connMu.Unlock()
		c.tunnel.close()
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
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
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

func (c *Client) trackStream(target, plane string) *activeStream {
	c.streamMu.Lock()
	c.nextStreamID++
	st := &activeStream{
		id:        c.nextStreamID,
		target:    target,
		plane:     plane,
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
			Plane:     st.plane,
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

func (c *Client) recordCompletedStream(target, plane string, startedAt time.Time, outcome, errMsg string) {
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
		Plane:     plane,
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

	router, err := c.tunnel.ensureRouter()
	if err != nil {
		if !c.isClosed() && !errors.Is(err, net.ErrClosed) {
			c.socksTransportErrs.Add(1)
			c.recordCompletedStream(target, "-", streamStart, "error", err.Error())
		}
		c.slog.Warn(fmt.Sprintf("[client] tunnel unavailable: %v", err))
		_ = proto.SendSOCKS5Reply(conn, 0x01)
		return
	}

	stream, err := router.OpenProxyStream(rawAddr)
	if err != nil {
		if errors.Is(err, proto.ErrTargetUnreachable) {
			c.socksTargetErrs.Add(1)
			c.tunnel.recordError(proto.ErrCatTargetUnreachable, err.Error())
			c.recordCompletedStream(target, router.ActivePlane(), streamStart, "unreachable", err.Error())
			c.slog.Warn("SOCKS5 target unreachable", "target", target, "err", err)
		} else {
			c.socksTransportErrs.Add(1)
			c.tunnel.recordError(proto.ErrCatTransport, err.Error())
			c.recordCompletedStream(target, router.ActivePlane(), streamStart, "error", err.Error())
			c.slog.Warn("SOCKS5 stream open failed", "target", target, "err", err)
		}
		_ = proto.SendSOCKS5Reply(conn, 0x05)
		return
	}
	defer stream.Close()

	plane := router.ActivePlane()
	if p, ok := stream.(interface{ Plane() string }); ok {
		plane = p.Plane()
	}

	if err := proto.SendSOCKS5Reply(conn, 0x00); err != nil {
		if !c.isClosed() {
			c.socksTransportErrs.Add(1)
			c.tunnel.recordError(proto.ErrCatTransport, err.Error())
			c.recordCompletedStream(target, plane, streamStart, "error", err.Error())
			c.slog.Warn("SOCKS5 reply write failed", "target", target, "err", err)
		}
		return
	}

	st := c.trackStream(target, plane)
	defer c.finishStream(st.id, "closed", "")

	var planeTX, planeRX *atomic.Uint64
	if plane == "UDP" {
		planeTX = &c.udpBytesTX
		planeRX = &c.udpBytesRX
	} else {
		planeTX = &c.tcpBytesTX
		planeRX = &c.tcpBytesRX
	}

	transport.RelayOptions{
		OnAToB: func(n int64) {
			if n > 0 {
				u := uint64(n)
				st.bytesTX.Add(u)
				planeTX.Add(u)
			}
		},
		OnBToA: func(n int64) {
			if n > 0 {
				u := uint64(n)
				st.bytesRX.Add(u)
				planeRX.Add(u)
			}
		},
	}.Relay(conn, stream)
}
