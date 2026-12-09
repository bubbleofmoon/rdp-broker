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

	// DefaultPoolSize is the default number of control-channel TCP connections
	// managed by a Tunnel pool.
	DefaultPoolSize = 2
	// MinPoolSize is the minimum valid Tunnel pool size.
	MinPoolSize = 1
	// MaxPoolSize is the maximum valid Tunnel pool size.
	MaxPoolSize = 8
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
	ServerAddr     string
	PSK            []byte
	SNI            string
	CertPins       []proto.CertPin
	Insecure       bool
	PoolSize       int
	DialTimeout    time.Duration
	StageTimeout   time.Duration
	Logger         *slog.Logger
	Redactor       *obs.Redactor
	ValidateConfig func() error
	DialSession    func(ctx context.Context) (*ClientSession, proto.ErrorCategory, error)
}

// TunnelStatus summarizes the current lifecycle and error state of a Tunnel.
type TunnelStatus struct {
	Closed            bool
	Connecting        bool
	Connected         bool
	SessionID         uint32
	TCPRTT            time.Duration
	ConnectedAt       time.Time
	ReconnectCount    uint64
	LastError         string
	LastErrorCategory proto.ErrorCategory
	LastErrorAt       time.Time
}

type dialOrigin uint8

const (
	dialOriginDemand dialOrigin = iota
	dialOriginInitial
	dialOriginReconnect
	dialOriginScale
)

type dialAttempt struct {
	done    chan struct{}
	origin  dialOrigin
	slotIdx int
	sess    *ClientSession
	err     error
}

// Tunnel manages single-flight control-channel dialing, lazy multi-TCP pool
// scaling/striping, reconnect coalescing, superseded-attempt protection, and
// ClientSession lifecycle.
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
	inFlight       *dialAttempt
	attemptCancel  context.CancelFunc
	slots          []*ClientSession
	slotConnAt     []time.Time
	rrCursor       int
	reconnectCount uint64
	lastError      string
	lastErrorCat   proto.ErrorCategory
	lastErrorAt    time.Time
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
		opts:       opts,
		poolSize:   poolSize,
		slog:       slogger,
		redactor:   opts.Redactor,
		ctx:        ctx,
		cancel:     cancel,
		slots:      make([]*ClientSession, poolSize),
		slotConnAt: make([]time.Time, poolSize),
	}
}

// StartInitialDial marks the tunnel connecting synchronously and launches an
// initial background dial attempt for pool slot 0 if not already connected or closed.
func (t *Tunnel) StartInitialDial() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || (t.slots[0] != nil && !t.slots[0].IsClosed()) || t.inFlight != nil {
		return
	}
	t.startDialLocked(0, dialOriginInitial)
}

// OpenProxyStream ensures a healthy ClientSession (coalescing initial dials and
// lazily scaling pool slots under concurrent stream load) and opens a
// multiplexed proxy stream to rawAddr, failing over across remaining healthy
// pool sockets and re-dialing if all sockets died before stream setup.
func (t *Tunnel) OpenProxyStream(ctx context.Context, rawAddr []byte) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTunnelUnavailable, err)
	}
	opCtx, cancel := context.WithCancel(ctx)
	stopClose := context.AfterFunc(t.ctx, cancel)
	defer func() {
		stopClose()
		cancel()
	}()

	maxAttempts := len(t.slots) + 1
	sess, slotIdx, err := t.acquireSession(opCtx, ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTunnelUnavailable, err)
	}
	for attempt := 0; ; attempt++ {
		conn, err := sess.OpenProxyStream(opCtx, rawAddr)
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, proto.ErrTargetUnreachable) || opCtx.Err() != nil || !sess.IsClosed() || attempt+1 >= maxAttempts {
			if sess.IsClosed() {
				_, _ = t.evictAndPickFallback(sess, slotIdx)
			}
			return nil, err
		}

		sess, slotIdx = t.evictAndPickFallback(sess, slotIdx)
		if sess == nil {
			var dialErr error
			sess, slotIdx, dialErr = t.acquireSession(opCtx, ctx)
			if dialErr != nil {
				return nil, fmt.Errorf("%w: %w", ErrTunnelUnavailable, dialErr)
			}
		}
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
	cancelAttempt := t.attemptCancel
	stale := t.drainSlotsLocked()
	t.inFlight = nil
	t.attemptCancel = nil
	t.connecting = true
	t.rrCursor = 0
	t.reconnectCount++
	t.mu.Unlock()

	if cancelAttempt != nil {
		cancelAttempt()
	}
	t.retireSessions(stale)
	t.slog.Info("reconnecting tunnel session")

	t.mu.Lock()
	if !t.closed && t.slots[0] == nil && t.inFlight == nil {
		t.startDialLocked(0, dialOriginReconnect)
	}
	t.mu.Unlock()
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
	for i, s := range t.slots {
		if s != nil && !s.IsClosed() {
			sess = s
			connectedAt = t.slotConnAt[i]
			break
		}
	}
	reconnectCount := t.reconnectCount
	lastErr := t.lastError
	lastErrCat := t.lastErrorCat
	lastErrAt := t.lastErrorAt
	t.mu.Unlock()

	st := TunnelStatus{
		Closed:            closed,
		Connecting:        connecting,
		ReconnectCount:    reconnectCount,
		LastError:         lastErr,
		LastErrorCategory: lastErrCat,
		LastErrorAt:       lastErrAt,
	}
	if sess != nil && !sess.IsClosed() {
		st.Connected = true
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
	t.inFlight = nil
	cancel := t.cancel
	attemptCancel := t.attemptCancel
	t.attemptCancel = nil
	stale := t.drainSlotsLocked()
	t.mu.Unlock()

	if attemptCancel != nil {
		attemptCancel()
	}
	if cancel != nil {
		cancel()
	}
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
	var stale []*ClientSession
	for i, s := range t.slots {
		if s != nil {
			stale = append(stale, s)
			t.slots[i] = nil
		}
		t.slotConnAt[i] = time.Time{}
	}
	return stale
}

func (t *Tunnel) evictClosedLocked() []*ClientSession {
	var stale []*ClientSession
	for i, s := range t.slots {
		if s != nil && s.IsClosed() {
			stale = append(stale, s)
			t.slots[i] = nil
			t.slotConnAt[i] = time.Time{}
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

type poolChoice struct {
	sess         *ClientSession
	slotIdx      int
	minStreams   int
	healthyCount int
	firstFree    int
}

func (t *Tunnel) inspectPoolLocked() poolChoice {
	n := len(t.slots)
	choice := poolChoice{
		slotIdx:    -1,
		minStreams: -1,
		firstFree:  -1,
	}
	for i := 0; i < n; i++ {
		if t.slots[i] == nil {
			choice.firstFree = i
			break
		}
	}
	for offset := 0; offset < n; offset++ {
		idx := (t.rrCursor + offset) % n
		s := t.slots[idx]
		if s == nil {
			continue
		}
		choice.healthyCount++
		ns := s.numStreams()
		if choice.sess == nil || ns < choice.minStreams {
			choice.sess = s
			choice.slotIdx = idx
			choice.minStreams = ns
		}
	}
	return choice
}

func (t *Tunnel) hasHealthySlotLocked() bool {
	for _, s := range t.slots {
		if s != nil && !s.IsClosed() {
			return true
		}
	}
	return false
}

func (t *Tunnel) startDialLocked(slotIdx int, origin dialOrigin) *dialAttempt {
	if t.inFlight != nil {
		if origin != dialOriginScale {
			t.connecting = true
		}
		return t.inFlight
	}
	attemptCtx, attemptCancel := context.WithCancel(t.ctx)
	attempt := &dialAttempt{
		done:    make(chan struct{}),
		origin:  origin,
		slotIdx: slotIdx,
	}
	t.inFlight = attempt
	t.attemptCancel = attemptCancel
	if origin != dialOriginScale {
		t.connecting = true
	}
	t.wg.Add(1)
	go t.runDialAttempt(attempt, attemptCtx, attemptCancel)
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

func (t *Tunnel) waitDialAttempt(opCtx, callerCtx context.Context, attempt *dialAttempt) (*ClientSession, int, error) {
	select {
	case <-opCtx.Done():
		return nil, -1, t.waitContextError(opCtx, callerCtx)
	case <-attempt.done:
		if attempt.err != nil {
			return nil, -1, attempt.err
		}
		if attempt.sess == nil || attempt.sess.IsClosed() {
			return nil, -1, net.ErrClosed
		}
		t.mu.Lock()
		if !t.closed {
			t.rrCursor = (attempt.slotIdx + 1) % len(t.slots)
		}
		t.mu.Unlock()
		return attempt.sess, attempt.slotIdx, nil
	}
}

func (t *Tunnel) fallbackToHealthy() (*ClientSession, int, bool) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, -1, false
	}
	stale := t.evictClosedLocked()
	fb := t.inspectPoolLocked()
	if fb.sess != nil {
		t.rrCursor = (fb.slotIdx + 1) % len(t.slots)
		t.mu.Unlock()
		t.retireSessions(stale)
		return fb.sess, fb.slotIdx, true
	}
	t.mu.Unlock()
	t.retireSessions(stale)
	return nil, -1, false
}

func (t *Tunnel) acquireSession(opCtx, callerCtx context.Context) (*ClientSession, int, error) {
	if err := opCtx.Err(); err != nil {
		return nil, -1, t.waitContextError(opCtx, callerCtx)
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, -1, net.ErrClosed
	}
	stale := t.evictClosedLocked()
	choice := t.inspectPoolLocked()

	if choice.healthyCount == 0 {
		attempt := t.startDialLocked(0, dialOriginDemand)
		t.mu.Unlock()
		t.retireSessions(stale)
		return t.waitDialAttempt(opCtx, callerCtx, attempt)
	}

	if t.poolSize > 1 && choice.firstFree >= 0 && t.inFlight == nil && choice.minStreams >= 1 {
		attempt := t.startDialLocked(choice.firstFree, dialOriginScale)
		t.mu.Unlock()
		t.retireSessions(stale)

		scaleWait := defaultScaleUpWait
		if deadline, ok := opCtx.Deadline(); ok {
			rem := time.Until(deadline)
			if rem <= 0 {
				if fbSess, fbIdx, ok := t.fallbackToHealthy(); ok {
					return fbSess, fbIdx, nil
				}
				return nil, -1, t.waitContextError(opCtx, callerCtx)
			}
			if rem < scaleWait {
				scaleWait = max(rem/2, time.Millisecond)
			}
		}
		timer := time.NewTimer(scaleWait)
		defer timer.Stop()

		select {
		case <-opCtx.Done():
			return nil, -1, t.waitContextError(opCtx, callerCtx)
		case <-attempt.done:
			if attempt.err == nil && attempt.sess != nil && !attempt.sess.IsClosed() {
				t.mu.Lock()
				if !t.closed {
					t.rrCursor = (attempt.slotIdx + 1) % len(t.slots)
				}
				t.mu.Unlock()
				return attempt.sess, attempt.slotIdx, nil
			}
			if t.isClosed() {
				return nil, -1, net.ErrClosed
			}
			// Scale-up dial failed: fall back immediately to least-loaded healthy slot.
			if fbSess, fbIdx, ok := t.fallbackToHealthy(); ok {
				return fbSess, fbIdx, nil
			}
			if t.isClosed() {
				return nil, -1, net.ErrClosed
			}
			if attempt.err != nil {
				return nil, -1, attempt.err
			}
			return nil, -1, net.ErrClosed
		case <-timer.C:
			// Speculative scale-up exceeded scaleWait; fall back to healthy slot while
			// letting the background attempt finish and populate the free slot.
			if fbSess, fbIdx, ok := t.fallbackToHealthy(); ok {
				return fbSess, fbIdx, nil
			}
			if t.isClosed() {
				return nil, -1, net.ErrClosed
			}
			return t.waitDialAttempt(opCtx, callerCtx, attempt)
		}
	}

	t.rrCursor = (choice.slotIdx + 1) % len(t.slots)
	t.mu.Unlock()
	t.retireSessions(stale)
	return choice.sess, choice.slotIdx, nil
}

func (t *Tunnel) evictAndPickFallback(deadSess *ClientSession, slotIdx int) (*ClientSession, int) {
	t.mu.Lock()
	var stale []*ClientSession
	if slotIdx >= 0 && slotIdx < len(t.slots) && t.slots[slotIdx] == deadSess {
		t.slots[slotIdx] = nil
		t.slotConnAt[slotIdx] = time.Time{}
		stale = append(stale, deadSess)
	}
	stale = append(stale, t.evictClosedLocked()...)
	if t.closed {
		t.mu.Unlock()
		t.retireSessions(stale)
		return nil, -1
	}
	choice := t.inspectPoolLocked()
	if choice.sess != nil {
		t.rrCursor = (choice.slotIdx + 1) % len(t.slots)
	}
	t.mu.Unlock()
	t.retireSessions(stale)
	return choice.sess, choice.slotIdx
}

func (t *Tunnel) runDialAttempt(attempt *dialAttempt, attemptCtx context.Context, attemptCancel context.CancelFunc) {
	defer t.wg.Done()
	defer close(attempt.done)
	defer attemptCancel()

	dial := t.dialDefault
	if t.opts.DialSession != nil {
		dial = t.opts.DialSession
	}
	s, errCat, err := dial(attemptCtx)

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
		} else if current && !canceled && !closed && (attempt.origin != dialOriginScale || !t.hasHealthySlotLocked()) {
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
		if !closed && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			switch attempt.origin {
			case dialOriginInitial:
				t.slog.Warn(fmt.Sprintf("[client] initial connect failed (will retry on traffic): %v", err))
			case dialOriginReconnect:
				t.slog.Warn(fmt.Sprintf("[client] reconnect failed: %v", err))
			case dialOriginScale:
				t.slog.Debug("pool scale-up dial failed; falling back to active session", "slot", attempt.slotIdx, "err", err)
			}
		}
		return
	}
	var replaced *ClientSession
	if prev := t.slots[attempt.slotIdx]; prev != nil && prev != s {
		replaced = prev
	}
	t.slots[attempt.slotIdx] = s
	t.slotConnAt[attempt.slotIdx] = time.Now()
	t.lastError = ""
	t.lastErrorCat = ""
	t.lastErrorAt = time.Time{}
	t.mu.Unlock()

	if replaced != nil {
		_ = replaced.Close()
	}
	attempt.sess = s
}

func (t *Tunnel) dialDefault(ctx context.Context) (*ClientSession, proto.ErrorCategory, error) {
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
	return sess, "", nil
}
