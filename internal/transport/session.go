package transport

import (
	"context"
	"errors"
	"log"
	"net"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"

	"github.com/xtaci/smux"
)

const (
	// DefaultMaxConcurrentStreams caps concurrent active mux streams accepted per ServerSession.
	DefaultMaxConcurrentStreams = 256

	streamHeaderReadTimeout        = 10 * time.Second
	defaultProxyStreamSetupTimeout = 15 * time.Second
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

// ServerSession owns a server-side authenticated client's smux session over
// the TLS control channel.
type ServerSession struct {
	tcpMux    *smux.Session
	streamSem chan struct{}
	closeOnce sync.Once
}

// OpenServerSession writes the SessionGrant on controlConn, logs the
// authenticated session, and opens the smux server session.
func OpenServerSession(controlConn net.Conn, grant proto.SessionGrant, logger *log.Logger) (*ServerSession, error) {
	if logger == nil {
		logger = log.Default()
	}
	if err := proto.WriteSessionGrant(controlConn, grant); err != nil {
		return nil, err
	}
	logger.Printf("[server] authenticated %s (sessionID=%08x)", controlConn.RemoteAddr(), grant.SessionID)

	tcpMux, err := smux.Server(controlConn, newSmuxConfig())
	if err != nil {
		return nil, err
	}
	return &ServerSession{
		tcpMux:    tcpMux,
		streamSem: make(chan struct{}, DefaultMaxConcurrentStreams),
	}, nil
}

// Serve accepts mux streams on the TCP control channel until it closes,
// dispatching proxy streams to handleProxy and joining active stream handlers.
func (s *ServerSession) Serve(handleProxy func(stream net.Conn, target string)) {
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
			_ = stream.SetReadDeadline(time.Now().Add(streamHeaderReadTimeout))
			st, target, err := proto.ReadStreamHeader(stream)
			_ = stream.SetReadDeadline(time.Time{})
			if err != nil || st != proto.StreamTypeProxy {
				_ = stream.Close()
				return
			}
			handleProxy(stream, target)
		}()
	}
	_ = s.Close()
	wg.Wait()
}

// Close tears down the server mux session.
func (s *ServerSession) Close() error {
	s.closeOnce.Do(func() {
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
	Logger     *log.Logger
}

// ClientSession owns a client-side smux session over the TLS control channel.
type ClientSession struct {
	tcpMux    *smux.Session
	sessionID uint32
	tcpRTT    time.Duration
	closeOnce sync.Once
}

// DialClientSession opens the TCP control-channel smux session and returns a
// ready ClientSession.
func DialClientSession(controlConn net.Conn, grant proto.SessionGrant, opts ClientSessionOptions) (*ClientSession, error) {
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	tcpMux, err := smux.Client(controlConn, newSmuxConfig())
	if err != nil {
		return nil, err
	}
	logger.Printf("[client] connected to %s (sessionID=%08x, transport=TCP)", opts.ServerAddr, grant.SessionID)
	return &ClientSession{
		tcpMux:    tcpMux,
		sessionID: grant.SessionID,
		tcpRTT:    opts.TCPRTT,
	}, nil
}

// OpenProxyStream opens a muxed proxy stream to the target encoded in rawAddr
// and waits for the server's dial-status byte within ctx or a 15s setup bound.
func (c *ClientSession) OpenProxyStream(ctx context.Context, rawAddr []byte) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(ctx, defaultProxyStreamSetupTimeout)
	defer cancel()
	if err := dialCtx.Err(); err != nil {
		return nil, err
	}

	type openStreamResult struct {
		stream *smux.Stream
		err    error
	}
	openCh := make(chan openStreamResult)
	abandoned := make(chan struct{})
	go func() {
		s, oerr := c.tcpMux.OpenStream()
		select {
		case openCh <- openStreamResult{stream: s, err: oerr}:
		case <-abandoned:
			if s != nil {
				_ = s.Close()
			}
		}
	}()

	var stream *smux.Stream
	select {
	case <-dialCtx.Done():
		close(abandoned)
		return nil, dialCtx.Err()
	case res := <-openCh:
		if res.err != nil {
			return nil, res.err
		}
		stream = res.stream
	}

	var closeOnce sync.Once
	closeDone := make(chan struct{})
	abortStream := func() {
		_ = stream.SetDeadline(time.Now())
		closeOnce.Do(func() {
			go func() {
				defer close(closeDone)
				_ = stream.Close()
			}()
		})
	}
	closeStreamBounded := func() {
		abortStream()
		select {
		case <-closeDone:
		case <-dialCtx.Done():
		}
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	var stopOnce sync.Once
	stopWatcher := func() {
		stopOnce.Do(func() {
			close(done)
			wg.Wait()
		})
	}
	wg.Add(1)
	defer stopWatcher()
	go func() {
		defer wg.Done()
		select {
		case <-dialCtx.Done():
			abortStream()
		case <-done:
		}
	}()

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}

	if err := proto.WriteProxyHeader(stream, rawAddr); err != nil {
		closeStreamBounded()
		return nil, err
	}
	if err := proto.ReadProxyDialStatus(stream); err != nil {
		closeStreamBounded()
		if errors.Is(err, proto.ErrTargetUnreachable) {
			return nil, proto.ErrTargetUnreachable
		}
		return nil, err
	}

	stopWatcher()
	if err := dialCtx.Err(); err != nil {
		closeStreamBounded()
		return nil, err
	}
	_ = stream.SetDeadline(time.Time{})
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

// IsClosed reports whether the underlying mux session has closed.
func (c *ClientSession) IsClosed() bool {
	if c == nil || c.tcpMux == nil {
		return true
	}
	return c.tcpMux.IsClosed()
}

// Close closes the client mux session.
func (c *ClientSession) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.tcpMux != nil {
			err = c.tcpMux.Close()
		}
	})
	return err
}
