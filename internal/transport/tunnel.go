package transport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

const (
	defaultControlDialTimeout = 10 * time.Second
	defaultScaleUpWait        = 500 * time.Millisecond
	interactiveScaleUpWait    = 20 * time.Millisecond

	// DefaultPoolSize limits the number of concurrent TCP sessions per client.
	// The pool starts with one session and expands on demand.
	DefaultPoolSize = 8
	// MinPoolSize is the minimum valid Tunnel pool size.
	MinPoolSize = 1
	// MaxPoolSize is the maximum valid Tunnel pool size.
	MaxPoolSize = 16
)

type AcquireClass uint8

const (
	AcquireDefault AcquireClass = iota
	AcquireInteractive
	AcquireBulk
	AcquireDatagram
)

type SchedulingMode uint8

const (
	SchedulingLatencyAware SchedulingMode = iota
	SchedulingReference
)

// ErrTunnelUnavailable wraps errors encountered while acquiring or dialing the
// control-channel ClientSession (as distinct from post-session stream errors).
var ErrTunnelUnavailable = errors.New("tunnel unavailable")

// ClassifyHandshakeError maps control-channel handshake errors onto typed
// diagnostic ErrorCategory values.
func ClassifyHandshakeError(err error) proto.ErrorCategory {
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

func clampPositiveSubTick(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Microsecond
	}
	return d
}

// DialControlOptions configures a control-channel TCP dial and RDP-shaped
// handshake (X.224 -> uTLS + cert pin -> knock + SessionGrant).
type DialControlOptions struct {
	ServerAddr   string
	PSK          []byte
	SNI          string
	CertPins     []proto.CertPin
	Insecure     bool
	DialTimeout  time.Duration
	StageTimeout time.Duration
	OnTCPDial    func(dur time.Duration, err error)
	OnStage      func(proto.StageEvent)
	Now          func() time.Time
}

// DialControlResult holds the authenticated control connection, SessionGrant,
// and measured RTTs returned by DialControl.
type DialControlResult struct {
	Conn    net.Conn
	Grant   proto.SessionGrant
	DialRTT time.Duration
	TCPRTT  time.Duration
}

// DialControl performs the control-channel TCP dial, RDP X.224 exchange, uTLS
// knock + cert-pin verification, and v4 SessionGrant receipt with positive
// sub-tick RTT clamping and optional stage callbacks.
func DialControl(ctx context.Context, opts DialControlOptions) (DialControlResult, proto.ErrorCategory, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(opts.PSK) == 0 {
		return DialControlResult{}, proto.ErrCatConfig, errors.New("empty PSK")
	}
	if !opts.Insecure && len(opts.CertPins) == 0 {
		return DialControlResult{}, proto.ErrCatConfig, errors.New("refusing to connect without TLS certificate pin (specify -pin or -insecure)")
	}

	now := opts.Now
	if now == nil {
		now = time.Now
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultControlDialTimeout
	}

	dialStart := now()
	rawTCP, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", opts.ServerAddr)
	dialDur := now().Sub(dialStart)
	if err != nil {
		if dialDur < 0 {
			dialDur = 0
		}
		if opts.OnTCPDial != nil {
			opts.OnTCPDial(dialDur, err)
		}
		return DialControlResult{}, proto.ErrCatTCPDial, fmt.Errorf("TCP dial: %w", err)
	}
	dialRTT := clampPositiveSubTick(dialDur)
	if opts.OnTCPDial != nil {
		opts.OnTCPDial(dialRTT, nil)
	}

	hsStart := now()
	var x224RTT time.Duration
	controlConn, grant, err := proto.ClientControlHandshake(ctx, rawTCP, proto.ControlClientOptions{
		PSK:          opts.PSK,
		SNI:          opts.SNI,
		CertPins:     opts.CertPins,
		Insecure:     opts.Insecure,
		StageTimeout: opts.StageTimeout,
		OnStage: func(ev proto.StageEvent) {
			if ev.Err == nil && ev.Duration <= 0 {
				ev.Duration = time.Microsecond
			}
			if ev.Stage == proto.StageX224 && ev.Err == nil {
				x224RTT = ev.Duration
			}
			if opts.OnStage != nil {
				opts.OnStage(ev)
			}
		},
	})
	if err != nil {
		_ = rawTCP.Close()
		return DialControlResult{}, ClassifyHandshakeError(err), err
	}

	hsRTT := now().Sub(hsStart) / 2
	tcpRTT := clampPositiveSubTick(max(dialRTT, max(hsRTT, x224RTT)))
	return DialControlResult{
		Conn:    controlConn,
		Grant:   grant,
		DialRTT: dialRTT,
		TCPRTT:  tcpRTT,
	}, "", nil
}

// TunnelOptions configures a stateful control-channel Tunnel.
type TunnelOptions struct {
	ClientInfo     proto.ClientInfo
	ServerAddr     string
	PSK            []byte
	SNI            string
	CertPins       []proto.CertPin
	Insecure       bool
	PoolSize       int
	SchedulingMode SchedulingMode
	DialTimeout    time.Duration
	StageTimeout   time.Duration
	Logger         *slog.Logger
	Redactor       *obs.Redactor
	ValidateConfig func() error
	DialSession    func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error)
	OnSession      func(connected bool) // Invoked outside pool locks, carries no endpoint information.
}

// TunnelStatus summarizes the current lifecycle and error state of a Tunnel.
type TunnelStatus struct {
	PoolActive, PoolSize int
	SupportsUDP          bool
	Closed               bool
	Connecting           bool
	Connected            bool
	SessionID            uint32
	TCPRTT               time.Duration
	ConnectedAt          time.Time
	ReconnectCount       uint64
	LastError            string
	LastErrorCategory    proto.ErrorCategory
	LastErrorAt          time.Time
	DNSRetryAt           time.Time
	TCPRetryAt           time.Time
}

type dialOrigin uint8

const (
	dialOriginDemand dialOrigin = iota
	dialOriginInitial
	dialOriginReconnect
	dialOriginScale
	dialOriginRetry
)

// The result becomes immutable when done closes. A caller may be waiting
// on its own dial or on the next completion anywhere in the pool.
type dialResult struct {
	done        chan struct{}
	err         error
	ctxCanceled bool
}

type dialAttempt struct {
	dialResult
	origin      dialOrigin
	slotIdx     int
	cancel      context.CancelFunc
	tcpReady    bool // guarded by Tunnel.mu
	restart     bool // a route change superseded the outstanding TCP dial
	sharedRetry *dialResult
}

// Tunnel coalesces cold starts, owns a bounded pool of TCP sessions, and
// retires all outstanding dials and sessions on reconnect or shutdown.
type Tunnel struct {
	opts     TunnelOptions
	poolSize int
	slog     *slog.Logger
	redactor *obs.Redactor
	ctx      context.Context
	cancel   context.CancelFunc

	wg             sync.WaitGroup
	mu             sync.Mutex
	closed         bool
	connecting     bool
	slots          []*poolSlot
	nextDial       *dialResult
	maintenance    bool
	scaleRetryAt   time.Time
	rrCursor       int
	reconnectCount uint64
	lastError      string
	lastErrorCat   proto.ErrorCategory
	lastErrorAt    time.Time
	recovery       dialRecovery
	stopPathWatch  context.CancelFunc
}

// NewTunnel constructs a Tunnel ready for initial dialing or on-demand stream opening.
func NewTunnel(opts TunnelOptions) *Tunnel {
	slogger := opts.Logger
	if slogger == nil {
		slogger = slog.Default()
	}
	poolSize := opts.PoolSize
	if poolSize <= 0 {
		poolSize = DefaultPoolSize
	} else if poolSize > MaxPoolSize {
		poolSize = MaxPoolSize
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Tunnel{
		opts:     opts,
		poolSize: poolSize,
		slog:     slogger,
		redactor: opts.Redactor,
		ctx:      ctx,
		cancel:   cancel,
		slots:    make([]*poolSlot, poolSize),
	}
}

// StartInitialDial marks the tunnel connecting synchronously and launches an
// initial background dial attempt for pool slot 0 if not already connected or closed.
func (t *Tunnel) StartInitialDial() {
	t.mu.Lock()
	stale := t.evictClosedLocked()
	if !t.closed && !t.hasHealthySlotLocked() && !t.hasDialLocked() && t.recovery.tcpWait() == nil {
		t.startDialLocked(0, dialOriginInitial)
	}
	t.mu.Unlock()
	t.retireSessions(stale)
}

// OpenProxyStream ensures a healthy ClientSession (coalescing initial dials and
// lazily scaling pool slots under concurrent stream load) and opens a
// multiplexed proxy stream to rawAddr, failing over across remaining healthy
// pool sockets and re-dialing if all sockets died before stream setup.
func (t *Tunnel) OpenProxyStream(ctx context.Context, rawAddr []byte) (net.Conn, error) {
	conn, _, err := t.OpenMeasuredStream(ctx, rawAddr)
	return conn, err
}

// OpenMeasuredStream keeps the establishment record even when no stream
// is returned. Pool acquisition and every retry share a single deadline.
func (t *Tunnel) OpenMeasuredStream(ctx context.Context, rawAddr []byte) (net.Conn, StreamSetup, error) {
	return t.OpenMeasuredStreamWithClass(ctx, AcquireDefault, rawAddr)
}

// OpenMeasuredStreamWithClass opens a stream with explicit pool scheduling class.
func (t *Tunnel) OpenMeasuredStreamWithClass(ctx context.Context, class AcquireClass, rawAddr []byte) (net.Conn, StreamSetup, error) {
	kind := byte(proto.StreamTypeProxy)
	if class == AcquireDatagram {
		kind = proto.StreamTypeDatagram
	}
	return t.openMeasured(ctx, kind, class, rawAddr)
}

// OpenDatagramStream creates a dedicated framed stream to one destination.
// Never submit a datagram request on a TCP-only session, including during a rolling update.
func (t *Tunnel) OpenDatagramStream(ctx context.Context, rawAddr []byte) (net.Conn, StreamSetup, error) {
	return t.openMeasured(ctx, proto.StreamTypeDatagram, AcquireDatagram, rawAddr)
}

// CheckDatagrams coalesces initial dials with TCP callers and refuses old
// peers before allocating a local UDP socket or returning success.
func (t *Tunnel) CheckDatagrams(ctx context.Context) error {
	op, cancel := context.WithTimeout(ctx, defaultProxyStreamSetupTimeout)
	stop := context.AfterFunc(t.ctx, cancel)
	defer func() { stop(); cancel() }()
	slot, err := t.acquireSession(op, ctx, false, nil, proto.StreamTypeDatagram, AcquireDatagram)
	if err != nil {
		return err
	}
	t.release(slot)
	return nil
}

func (t *Tunnel) openMeasured(ctx context.Context, kind byte, class AcquireClass, rawAddr []byte) (net.Conn, StreamSetup, error) {
	var timing setupClock
	conn, err := t.openStream(ctx, kind, class, rawAddr, &timing)
	timing.enter(timing.Stage)
	return conn, timing.StreamSetup, err
}

func (t *Tunnel) openStream(ctx context.Context, kind byte, class AcquireClass, rawAddr []byte, timing *setupClock) (net.Conn, error) {
	timing.enter(SetupPool)
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTunnelUnavailable, err)
	}
	opCtx, cancel := context.WithTimeout(ctx, defaultProxyStreamSetupTimeout)
	stopClose := context.AfterFunc(t.ctx, cancel)
	defer func() {
		stopClose()
		cancel()
	}()

	var avoid *poolSlot
	for attempt := 0; ; attempt++ {
		timing.enter(SetupPool)
		slot, err := t.acquireSession(opCtx, ctx, attempt == 0 || avoid != nil, avoid, kind, class)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrTunnelUnavailable, err)
		}
		timing.Attempts++
		timing.SessionID = slot.session.SessionID()
		var queueLimit time.Duration
		if attempt == 0 && t.poolSize > 1 {
			deadline, _ := opCtx.Deadline()
			queueLimit = min(1500*time.Millisecond, time.Until(deadline)/2)
		}
		conn, err := slot.session.openStream(opCtx, kind, rawAddr, queueLimit, timing)
		if err == nil {
			return &pooledStream{Conn: conn, owner: t, slot: slot}, nil
		}
		t.release(slot)
		if errors.Is(err, errOpenQueued) && opCtx.Err() == nil {
			timing.Retry = RetryQueue
			timing.PreviousSessionID = timing.SessionID
			avoid = slot
			continue
		}
		avoid = nil
		// Only a lost session during establishment is safe to retry. Never
		// replay an established stream, target refusal, or cancelled request.
		if errors.Is(err, proto.ErrTargetUnreachable) || opCtx.Err() != nil || !slot.session.IsClosed() || attempt >= min(2, t.poolSize) {
			return nil, err
		}
		timing.Retry = RetryClosed
		timing.PreviousSessionID = timing.SessionID
	}
}

// Reconnect retires all pool sessions, supersedes any in-flight dial attempt,
// increments ReconnectCount, and starts a fresh slot-0 control-channel dial.
func (t *Tunnel) Reconnect() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return net.ErrClosed
	}
	stale := t.drainSlotsLocked()
	t.recovery.reset()
	t.rrCursor = 0
	t.scaleRetryAt = time.Time{}
	t.reconnectCount++
	t.startDialLocked(0, dialOriginReconnect)
	t.mu.Unlock()
	t.retireSessions(stale)
	t.slog.Info("reconnecting tunnel session")
	return nil
}

// RecordError stores a redacted error message and category in tunnel status.
func (t *Tunnel) RecordError(category proto.ErrorCategory, msg string) {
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

// Status returns a point-in-time snapshot of the tunnel's connection and error state.
func (t *Tunnel) Status() TunnelStatus {
	t.mu.Lock()
	closed := t.closed
	connecting := t.connecting
	var sess *ClientSession
	var connectedAt time.Time
	active := 0
	supportsUDP := false
	for _, slot := range t.slots {
		if slot != nil && slot.session != nil && !slot.session.IsClosed() {
			active++
			supportsUDP = supportsUDP || slot.session.supportsUDP
			if sess == nil {
				sess = slot.session
				connectedAt = slot.connectedAt
			}
		}
	}
	reconnectCount := t.reconnectCount
	lastErr := t.lastError
	lastErrCat := t.lastErrorCat
	lastErrAt := t.lastErrorAt
	var dnsRetryAt, tcpRetryAt time.Time
	switch t.recovery.kind {
	case proto.ErrCatServerDNS:
		dnsRetryAt = t.recovery.next
	case proto.ErrCatTCPDial:
		tcpRetryAt = t.recovery.next
	}
	t.mu.Unlock()

	st := TunnelStatus{
		PoolActive:        active,
		PoolSize:          t.poolSize,
		Closed:            closed,
		Connecting:        connecting,
		ReconnectCount:    reconnectCount,
		LastError:         lastErr,
		LastErrorCategory: lastErrCat,
		LastErrorAt:       lastErrAt,
		DNSRetryAt:        dnsRetryAt,
		TCPRetryAt:        tcpRetryAt,
	}
	if sess != nil && !sess.IsClosed() {
		st.Connected = true
		st.SupportsUDP = supportsUDP
		st.SessionID = sess.SessionID()
		st.TCPRTT = sess.TCPRTT()
		st.ConnectedAt = connectedAt
	}
	return st
}

// Close cancels in-flight dials, closes all active pool sessions, and joins
// all background dial goroutines.
func (t *Tunnel) Close() {
	t.mu.Lock()
	t.closed = true
	t.connecting = false
	t.cancelPathWatchLocked()
	t.recovery.reset()
	stale := t.drainSlotsLocked()
	t.mu.Unlock()
	t.cancel()
	t.retireSessions(stale)
	t.wg.Wait()
}

func (t *Tunnel) isClosed() bool {
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	return closed
}

func (t *Tunnel) drainSlotsLocked() []*ClientSession {
	t.notifyPoolLocked(net.ErrClosed, true)
	var stale []*ClientSession
	for i, slot := range t.slots {
		if slot == nil {
			continue
		}
		if slot.dial != nil {
			slot.dial.cancel()
		}
		if slot.session != nil {
			stale = append(stale, slot.session)
		}
		t.slots[i] = nil
	}
	return stale
}

func (t *Tunnel) evictClosedLocked() []*ClientSession {
	var stale []*ClientSession
	for i, slot := range t.slots {
		if slot != nil && slot.session != nil && slot.session.IsClosed() {
			stale = append(stale, slot.session)
			t.slots[i] = nil
		}
	}
	return stale
}

func (t *Tunnel) retireSessions(sessions []*ClientSession) {
	for _, s := range sessions {
		if s != nil {
			_ = s.Close()
		}
	}
}

func (t *Tunnel) hasHealthySlotLocked() bool {
	for _, slot := range t.slots {
		if slot != nil && slot.session != nil && !slot.session.IsClosed() {
			return true
		}
	}
	return false
}

func (t *Tunnel) startDialLocked(slotIdx int, origin dialOrigin) *dialAttempt {
	if origin != dialOriginScale {
		t.cancelPathWatchLocked()
	}
	ctx, cancel := context.WithCancel(t.ctx)
	attempt := &dialAttempt{
		dialResult: dialResult{done: make(chan struct{})},
		origin:     origin, slotIdx: slotIdx, cancel: cancel,
	}
	t.slots[slotIdx] = &poolSlot{dial: attempt}
	if origin != dialOriginScale {
		t.connecting = true
	} else if !t.maintenance {
		t.maintenance = true
		t.wg.Add(1)
		go t.runPoolMaintenance()
	}
	t.wg.Add(1)
	go t.runDialAttempt(attempt, ctx)
	return attempt
}

func (t *Tunnel) waitContextError(opCtx, callerCtx context.Context) error {
	if callerCtx != nil && callerCtx.Err() != nil {
		return callerCtx.Err()
	}
	if t.isClosed() {
		return net.ErrClosed
	}
	return opCtx.Err()
}

func (t *Tunnel) runDialAttempt(attempt *dialAttempt, attemptCtx context.Context) {
	defer t.wg.Done()
	defer close(attempt.done)
	defer attempt.cancel()

	dial := t.opts.DialSession
	if dial == nil {
		dial = func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
			return t.dialDefault(ctx, attempt)
		}
	}
	s, errCat, err := dial(attemptCtx)
	if err != nil && errCat == proto.ErrCatTCPDial {
		errCat = ClassifyServerDialError(err)
	}

	t.mu.Lock()
	slot := t.slots[attempt.slotIdx]
	current := slot != nil && slot.dial == attempt
	if current {
		slot.dial = nil
		if attempt.origin != dialOriginScale {
			t.connecting = false
		}
	}
	closed := t.closed
	ctxErr := attemptCtx.Err()
	canceled := ctxErr != nil
	if current && !closed && attempt.restart {
		// Only replace the socket after the old dial has returned. Wake its
		// callers with no error so they join the replacement within their
		// original deadlines. A manual reconnect still supersedes both.
		t.slots[attempt.slotIdx] = nil
		if !t.hasDialLocked() && !t.hasHealthySlotLocked() {
			t.recovery.reset()
			t.startDialLocked(0, dialOriginRetry)
		}
		if attempt.sharedRetry != nil {
			close(attempt.sharedRetry.done)
			attempt.sharedRetry = nil
		}
		t.notifyPoolLocked(nil, false)
		t.mu.Unlock()
		if s != nil {
			_ = s.Close()
		}
		return
	}
	if err == nil && (s == nil || s.IsClosed()) {
		err = net.ErrClosed
	}
	if err != nil || closed || canceled || !current {
		attempt.ctxCanceled = closed || canceled || !current
		if current {
			t.slots[attempt.slotIdx] = nil
			if attempt.origin == dialOriginScale {
				t.scaleRetryAt = time.Now().Add(time.Second)
			}
		}
		if err == nil {
			if ctxErr != nil && !closed {
				err = ctxErr
			} else {
				err = net.ErrClosed
			}
		} else if current && !canceled && !closed && (attempt.origin != dialOriginScale || !t.hasHealthySlotLocked()) {
			msg := err.Error()
			if t.redactor != nil {
				msg = t.redactor.StripSecrets(msg)
			}
			t.lastError = msg
			t.lastErrorCat = errCat
			t.lastErrorAt = time.Now()
			t.scheduleRecoveryLocked(errCat, err)
		}
		if attempt.sharedRetry != nil {
			attempt.sharedRetry.err = err
			attempt.sharedRetry.ctxCanceled = attempt.ctxCanceled
			close(attempt.sharedRetry.done)
			attempt.sharedRetry = nil
		}
		if current {
			t.notifyPoolLocked(err, attempt.ctxCanceled)
		}
		t.mu.Unlock()
		if s != nil {
			_ = s.Close()
		}
		attempt.err = err
		if current && !attempt.ctxCanceled && t.opts.OnSession != nil {
			t.opts.OnSession(false)
		}
		if !closed && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			switch attempt.origin {
			case dialOriginInitial:
				t.slog.Warn(fmt.Sprintf("[client] initial connect failed: %v", err))
			case dialOriginRetry:
				t.slog.Debug("server connection retry failed", "category", errCat)
			case dialOriginReconnect:
				t.slog.Warn(fmt.Sprintf("[client] reconnect failed: %v", err))
			case dialOriginScale:
				t.slog.Debug("pool scale-up dial failed; falling back to active session", "slot", attempt.slotIdx, "err", err)
			}
		}
		return
	}
	slot.session = s
	slot.connectedAt = time.Now()
	slot.idleSince = slot.connectedAt
	t.cancelPathWatchLocked()
	t.recovery.reset()
	// Maintenance may have removed all sockets before the next network
	// notification. Only a dial result can grant or revoke this eligibility.
	t.recovery.hadSession = true
	t.lastError = ""
	t.lastErrorCat = ""
	t.lastErrorAt = time.Time{}
	if attempt.sharedRetry != nil {
		close(attempt.sharedRetry.done)
		attempt.sharedRetry = nil
	}
	t.notifyPoolLocked(nil, false)
	t.mu.Unlock()
	if t.opts.OnSession != nil {
		t.opts.OnSession(true)
	}
}

func (t *Tunnel) dialDefault(ctx context.Context, attempt *dialAttempt) (*ClientSession, proto.ErrorCategory, error) {
	if t.opts.ValidateConfig != nil {
		if err := t.opts.ValidateConfig(); err != nil {
			return nil, proto.ErrCatConfig, err
		}
	}
	t.slog.Debug("dialing control channel", "server_addr", t.opts.ServerAddr)
	res, cat, err := DialControl(ctx, DialControlOptions{
		ServerAddr:   t.opts.ServerAddr,
		PSK:          t.opts.PSK,
		SNI:          t.opts.SNI,
		CertPins:     t.opts.CertPins,
		Insecure:     t.opts.Insecure,
		DialTimeout:  t.opts.DialTimeout,
		StageTimeout: t.opts.StageTimeout,
		OnTCPDial: func(_ time.Duration, err error) {
			if err == nil {
				t.mu.Lock()
				attempt.tcpReady = true
				t.mu.Unlock()
			}
		},
	})
	if err != nil {
		return nil, cat, err
	}
	sess, err := DialClientSession(res.Conn, res.Grant, ClientSessionOptions{
		ServerAddr: t.opts.ServerAddr,
		TCPRTT:     res.TCPRTT,
		Logger:     t.slog,
	})
	if err != nil {
		_ = res.Conn.Close()
		return nil, proto.ErrCatTransport, err
	}
	if res.Grant.Flags&proto.GrantClientInfo != 0 && !t.opts.Insecure && len(t.opts.CertPins) > 0 && t.opts.ClientInfo.Valid() {
		sess.reportClientAsync(t.opts.ClientInfo)
	}
	return sess, "", nil
}
