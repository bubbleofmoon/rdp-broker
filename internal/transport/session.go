package transport

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"

	"github.com/xtaci/smux"
)

var errUnexpectedStreamType = errors.New("unexpected stream type")
var errOpenQueued = errors.New("stream open is waiting on a busy session")

const (
	// DefaultMaxConcurrentStreams caps concurrent active mux streams accepted per ServerSession.
	DefaultMaxConcurrentStreams = 256

	streamHeaderReadTimeout        = 10 * time.Second
	defaultProxyStreamSetupTimeout = 15 * time.Second
	sessionKeepAliveTimeout        = 30 * time.Second
)

func newSmuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = sessionKeepAliveTimeout
	cfg.MaxReceiveBuffer = 16 * 1024 * 1024
	cfg.MaxStreamBuffer = 4 * 1024 * 1024
	return cfg
}

// ServerSession owns a server-side authenticated client's smux session over
// the TLS control channel.
type ServerSession struct {
	tcpMux    *smux.Session
	datagrams bool
	reports   bool
	streamSem chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// OpenServerSession writes the SessionGrant on controlConn, logs the
// authenticated session, and opens the smux server session.
func OpenServerSession(controlConn net.Conn, grant proto.SessionGrant, logger *slog.Logger) (*ServerSession, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := proto.WriteSessionGrant(controlConn, grant); err != nil {
		return nil, err
	}
	remote := ""
	if addr := controlConn.RemoteAddr(); addr != nil {
		remote = addr.String()
	}
	logger.Info("authenticated session",
		"remote", remote,
		"sessionID", fmt.Sprintf("%08x", grant.SessionID),
	)

	tcpMux, err := smux.Server(controlConn, newSmuxConfig())
	if err != nil {
		return nil, err
	}
	return &ServerSession{
		tcpMux:    tcpMux,
		datagrams: grant.Flags&proto.GrantUDP != 0,
		reports:   grant.Flags&proto.GrantClientInfo != 0,
		streamSem: make(chan struct{}, DefaultMaxConcurrentStreams),
		done:      make(chan struct{}),
	}, nil
}

// Serve accepts mux streams on the TCP control channel until it closes,
// dispatching proxy streams to handleProxy and joining active stream handlers.
func (s *ServerSession) Serve(handleProxy func(stream net.Conn, target string)) {
	s.ServeStreams(handleProxy, nil, nil)
}

type StreamHandler func(stream net.Conn, target string)

// ServeStreams dispatches only commands advertised in the session grant.
// Both protocols share the session's existing admission and shutdown limits.
func (s *ServerSession) ServeStreams(handleProxy, handleDatagram StreamHandler, report func(proto.ClientInfo)) {
	var reported atomic.Bool
	streamSem := s.streamSem
	if streamSem == nil {
		streamSem = make(chan struct{}, DefaultMaxConcurrentStreams)
	}
	var wg sync.WaitGroup
	for {
		stream, err := s.tcpMux.AcceptStream()
		if err != nil {
			break
		}
		select {
		case streamSem <- struct{}{}:
		default:
			_ = stream.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-streamSem }()
			var target string
			var handler StreamHandler
			proxyConn, err := proto.ReadWithBufferedConn(stream, streamHeaderReadTimeout, func(br *bufio.Reader) error {
				if s.reports && report != nil {
					if prefix, err := br.Peek(1); err == nil && prefix[0] == proto.StreamTypeClientInfo {
						if !reported.CompareAndSwap(false, true) {
							return errUnexpectedStreamType
						}
						info, err := proto.ReadClientInfo(br)
						if err == nil {
							report(info)
						}
						return err
					}
				}
				st, t, rerr := proto.ReadStreamHeader(br)
				if rerr != nil {
					return rerr
				}
				switch st {
				case proto.StreamTypeProxy:
					handler = handleProxy
				case proto.StreamTypeDatagram:
					if s.datagrams {
						handler = handleDatagram
					}
				}
				if handler == nil {
					return errUnexpectedStreamType
				}
				target = t
				return nil
			})
			if err != nil || handler == nil {
				_ = stream.Close()
				return
			}
			handler(proxyConn, target)
		}()
	}
	_ = s.Close()
	wg.Wait()
}

// Done returns a channel that is closed when Close begins tearing down the session.
func (s *ServerSession) Done() <-chan struct{} {
	return s.done
}

// Close tears down the server mux session.
func (s *ServerSession) Close() error {
	s.closeOnce.Do(func() {
		if s.done != nil {
			close(s.done)
		}
		if s.tcpMux != nil {
			_ = s.tcpMux.Close()
		}
	})
	return nil
}

// ClientSessionOptions configures client-side TCP smux bring-up on top of an
// authenticated control connection and SessionGrant.
type ClientSessionOptions struct {
	ServerAddr string
	TCPRTT     time.Duration
	Logger     *slog.Logger
}

// ClientSession owns a client-side smux session over the TLS control channel.
type ClientSession struct {
	tcpMux      *smux.Session
	sessionID   uint32
	supportsUDP bool
	tcpRTT      time.Duration
	socket      *connDeathTracker
	ctx         context.Context
	cancel      context.CancelFunc
	closeOnce   sync.Once
	closed      chan struct{}
	openCh      chan *openReq
	openWG      sync.WaitGroup
	abortMu     sync.Mutex
	abortClosed bool
	abortWG     sync.WaitGroup
}

type connDeathTracker struct {
	net.Conn
	dead atomic.Bool
	done chan struct{}
}

func (d *connDeathTracker) markDead() {
	if !d.dead.Swap(true) {
		close(d.done)
	}
}

func (d *connDeathTracker) markIfFatal(err error) {
	if err == nil {
		return
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return
	}
	d.markDead()
}

func (d *connDeathTracker) Read(p []byte) (int, error) {
	n, err := d.Conn.Read(p)
	d.markIfFatal(err)
	return n, err
}

func (d *connDeathTracker) Write(p []byte) (int, error) {
	n, err := d.Conn.Write(p)
	d.markIfFatal(err)
	return n, err
}

type openStreamResult struct {
	stream *smux.Stream
	err    error
}

const (
	openReqPending uint32 = iota
	openReqSent
	openReqAbandoned
)

type openReq struct {
	done  chan openStreamResult
	state atomic.Uint32
}

var openReqPool = sync.Pool{
	New: func() any {
		return &openReq{
			done: make(chan openStreamResult, 1),
		}
	},
}

// DialClientSession opens the TCP control-channel smux session and returns a
// ready ClientSession.
func DialClientSession(controlConn net.Conn, grant proto.SessionGrant, opts ClientSessionOptions) (*ClientSession, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	trackedConn := &connDeathTracker{Conn: controlConn, done: make(chan struct{})}
	tcpMux, err := smux.Client(trackedConn, newSmuxConfig())
	if err != nil {
		return nil, err
	}
	logger.Info("connected to server",
		"server_addr", opts.ServerAddr,
		"sessionID", fmt.Sprintf("%08x", grant.SessionID),
		"transport", "TCP",
	)
	ctx, cancel := context.WithCancel(context.Background())
	cs := &ClientSession{
		tcpMux:      tcpMux,
		sessionID:   grant.SessionID,
		supportsUDP: grant.Flags&proto.GrantUDP != 0,
		tcpRTT:      opts.TCPRTT,
		socket:      trackedConn,
		ctx:         ctx,
		cancel:      cancel,
		closed:      make(chan struct{}),
		openCh:      make(chan *openReq),
	}
	cs.openWG.Add(1)
	go cs.openLoop()
	return cs, nil
}

func (c *ClientSession) openLoop() {
	defer c.openWG.Done()
	for {
		select {
		case <-c.closed:
			return
		case req := <-c.openCh:
			s, err := c.tcpMux.OpenStream()
			if err != nil {
				c.socket.markDead()
			}
			if req.state.CompareAndSwap(openReqPending, openReqSent) {
				req.done <- openStreamResult{stream: s, err: err}
			} else if s != nil {
				c.spawnAbort(func() { _ = s.Close() })
			}
		}
	}
}

func (c *ClientSession) spawnAbort(fn func()) {
	c.abortMu.Lock()
	if c.abortClosed {
		c.abortMu.Unlock()
		fn()
		return
	}
	c.abortWG.Add(1)
	c.abortMu.Unlock()
	go func() {
		defer c.abortWG.Done()
		fn()
	}()
}

func (c *ClientSession) abandonOpenReq(req *openReq) {
	if !req.state.CompareAndSwap(openReqPending, openReqAbandoned) {
		res := <-req.done
		if res.stream != nil {
			c.spawnAbort(func() { _ = res.stream.Close() })
		}
		openReqPool.Put(req)
	}
}

// OpenProxyStream opens a muxed proxy stream to the target encoded in rawAddr
// and waits for the server's dial-status byte within ctx or a 15s setup bound.
func (c *ClientSession) OpenProxyStream(ctx context.Context, rawAddr []byte) (net.Conn, error) {
	return c.openStream(ctx, proto.StreamTypeProxy, rawAddr, 0, &setupClock{})
}

func (c *ClientSession) openMuxStream(dialCtx context.Context, queueLimit time.Duration) (*smux.Stream, error) {
	if err := dialCtx.Err(); err != nil {
		return nil, err
	}

	var busy <-chan time.Time
	if queueLimit > 0 {
		timer := time.NewTimer(queueLimit)
		defer timer.Stop()
		busy = timer.C
	}
	req := openReqPool.Get().(*openReq)
	select {
	case <-req.done:
	default:
	}
	req.state.Store(openReqPending)

	select {
	case c.openCh <- req:
	case <-busy:
		openReqPool.Put(req)
		return nil, errOpenQueued
	case <-dialCtx.Done():
		openReqPool.Put(req)
		return nil, dialCtx.Err()
	case <-c.closed:
		openReqPool.Put(req)
		return nil, net.ErrClosed
	}

	var stream *smux.Stream
	select {
	case res := <-req.done:
		openReqPool.Put(req)
		if res.err != nil {
			return nil, res.err
		}
		stream = res.stream
	case <-busy:
		c.abandonOpenReq(req)
		return nil, errOpenQueued
	case <-dialCtx.Done():
		c.abandonOpenReq(req)
		return nil, dialCtx.Err()
	case <-c.closed:
		c.abandonOpenReq(req)
		return nil, net.ErrClosed
	}

	return stream, nil
}

// The one-way report is optional. Launch asynchronously so dialDefault never
// waits on an extra stream open, while abortWG joins it on session Close.
func (c *ClientSession) reportClientAsync(info proto.ClientInfo) {
	c.spawnAbort(func() {
		base := c.ctx
		if base == nil {
			base = context.Background()
		}
		send, cancel := context.WithTimeout(base, 2*time.Second)
		defer cancel()
		if c.closed != nil {
			select {
			case <-c.closed:
				return
			default:
			}
		}
		stream, err := c.openMuxStream(send, 0)
		if err != nil {
			return
		}
		deadline, _ := send.Deadline()
		_ = stream.SetWriteDeadline(deadline)
		stop := context.AfterFunc(send, func() { _ = stream.SetWriteDeadline(time.Now()) })
		_ = proto.WriteClientInfo(stream, info)
		stop()
		_ = stream.Close()
	})
}

// Only the queue before WriteProxyHeader is eligible for early failover.
// Once a destination is submitted, wait for its status on the original stream.
func (c *ClientSession) openStream(ctx context.Context, kind byte, rawAddr []byte, queueLimit time.Duration, timing *setupClock) (net.Conn, error) {
	timing.enter(SetupOpen)
	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(ctx, defaultProxyStreamSetupTimeout)
	defer cancel()
	stream, err := c.openMuxStream(dialCtx, queueLimit)
	if err != nil {
		return nil, err
	}

	var closeOnce sync.Once
	closeDone := make(chan struct{})
	abortStream := func() {
		_ = stream.SetDeadline(time.Now())
		closeOnce.Do(func() {
			c.spawnAbort(func() {
				defer close(closeDone)
				_ = stream.Close()
			})
		})
	}
	closeStreamBounded := func() {
		abortStream()
		select {
		case <-closeDone:
		case <-dialCtx.Done():
		}
	}

	stop := context.AfterFunc(dialCtx, abortStream)
	defer stop()

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}

	timing.enter(SetupRequest)
	var writeErr error
	if kind == proto.StreamTypeDatagram {
		_, writeErr = stream.Write(append([]byte{kind}, rawAddr...))
	} else {
		writeErr = proto.WriteProxyHeader(stream, rawAddr)
	}
	if writeErr != nil {
		stop()
		closeStreamBounded()
		return nil, writeErr
	}
	timing.enter(SetupStatus)
	if err := proto.ReadProxyDialStatus(stream); err != nil {
		stop()
		closeStreamBounded()
		if errors.Is(err, proto.ErrTargetUnreachable) {
			return nil, proto.ErrTargetUnreachable
		}
		return nil, err
	}

	if !stop() {
		closeStreamBounded()
		return nil, dialCtx.Err()
	}
	if err := dialCtx.Err(); err != nil {
		closeStreamBounded()
		return nil, err
	}
	_ = stream.SetDeadline(time.Time{})
	timing.enter(SetupReady)
	return stream, nil
}

// SessionID returns the server-assigned ephemeral session identifier.
func (c *ClientSession) SessionID() uint32 {
	return c.sessionID
}

// TCPRTT returns the measured control-channel handshake RTT.
func (c *ClientSession) TCPRTT() time.Duration {
	return c.tcpRTT
}

// IsClosed reports whether the underlying mux session has closed or failed.
func (c *ClientSession) IsClosed() bool {
	if c == nil || c.tcpMux == nil {
		return true
	}
	if c.socket != nil && c.socket.dead.Load() {
		return true
	}
	return c.tcpMux.IsClosed()
}

func (c *ClientSession) numStreams() int {
	if c.IsClosed() {
		return 0
	}
	return c.tcpMux.NumStreams()
}

// Close closes the client mux session and joins background open/abort helpers.
func (c *ClientSession) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		if c.closed != nil {
			close(c.closed)
		}
		if c.tcpMux != nil {
			err = c.tcpMux.Close()
		}
		c.openWG.Wait()
		c.abortMu.Lock()
		c.abortClosed = true
		c.abortMu.Unlock()
		c.abortWG.Wait()
	})
	return err
}
