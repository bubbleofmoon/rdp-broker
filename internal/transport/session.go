package transport

import (
	"errors"
	"log"
	"net"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"

	"github.com/xtaci/smux"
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
	return &ServerSession{tcpMux: tcpMux}, nil
}

// Serve accepts mux streams on the TCP control channel until it closes,
// dispatching proxy streams to handleProxy and joining active stream handlers.
func (s *ServerSession) Serve(handleProxy func(stream net.Conn, target string)) {
	var wg sync.WaitGroup
	for {
		stream, err := s.tcpMux.AcceptStream()
		if err != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, target, err := proto.ReadStreamHeader(stream)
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
// and waits for the server's dial-status byte.
func (c *ClientSession) OpenProxyStream(rawAddr []byte) (net.Conn, error) {
	stream, err := c.tcpMux.OpenStream()
	if err != nil {
		return nil, err
	}
	if err := proto.WriteProxyHeader(stream, rawAddr); err != nil {
		_ = stream.Close()
		return nil, err
	}
	if err := proto.ReadProxyDialStatus(stream); err != nil {
		_ = stream.Close()
		if errors.Is(err, proto.ErrTargetUnreachable) {
			return nil, proto.ErrTargetUnreachable
		}
		return nil, err
	}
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
