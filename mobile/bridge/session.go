// Package bridge is the small gomobile surface shared by the two VPN providers.
// The platforms own consent, the TUN interface, credentials and connection intent.
package bridge

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

var (
	errLink     = errors.New("invalid pinned connection link")
	errClosed   = errors.New("connection closed")
	errPlatform = errors.New("platform network unavailable")
	errConnect  = errors.New("could not authenticate the server")
	errOld      = errors.New("server upgrade required for UDP")
)

// Platform is needed only on Android. The outer socket must be protected
// before connect. Resolve uses the underlying network, never the TUN itself.
type Platform interface {
	Protect(fd int32) bool
	Resolve(host string) string
}

func parse(raw string) (proto.ConnectionLink, error) {
	if len(raw) > proto.MaxLinkFileBytes {
		return proto.ConnectionLink{}, errLink
	}
	link, err := proto.ParseConnectionLink(raw)
	if err != nil || strings.TrimSpace(string(link.PSK)) == "" || len(link.CertPins) == 0 {
		return proto.ConnectionLink{}, errLink
	}
	return link, nil
}

// PreviewLink deliberately returns only the remote host and port.
func PreviewLink(raw string) (string, error) {
	link, err := parse(raw)
	return link.ServerAddr, err
}

func protectedDial(p Platform) func(context.Context, string) (net.Conn, error) {
	if p == nil {
		return nil
	}
	return func(ctx context.Context, endpoint string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			return nil, errPlatform
		}
		if _, e := netip.ParseAddr(host); e != nil {
			// Only the broker's bootstrap name is sent to the platform resolver.
			host = p.Resolve(host)
			if _, err := netip.ParseAddr(host); err != nil {
				return nil, errPlatform
			}
		}
		d := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
			allowed := false
			err := raw.Control(func(fd uintptr) { allowed = p.Protect(int32(fd)) })
			if err != nil || !allowed {
				return errPlatform
			}
			return nil
		}}
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
}

// Session owns one authenticated tunnel and an in-process dual-stack IP endpoint.
type Session struct {
	context context.Context
	cancel  context.CancelFunc
	remote  *transport.Tunnel
	ip      *packetStack
	once    sync.Once
}

// NewSession does not start the system VPN or modify OS routes.
func NewSession(raw string, platform Platform) (*Session, error) {
	link, err := parse(raw)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "android" && platform == nil {
		return nil, errPlatform
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{context: ctx, cancel: cancel}
	s.remote = transport.NewTunnel(transport.TunnelOptions{
		ServerAddr: link.ServerAddr, PSK: link.PSK, CertPins: link.CertPins, SNI: link.SNI,
		PoolSize: 4, Logger: slog.New(slog.DiscardHandler), DialTCP: protectedDial(platform),
	})
	s.ip, err = newPacketStack(ctx, s.remote)
	if err != nil {
		cancel()
		s.remote.Close()
		return nil, err
	}
	return s, nil
}

// Connect waits for authenticated readiness. A TCP-only server cannot
// satisfy an IP VPN's DNS and datagram contract.
func (s *Session) Connect() error {
	if s.context.Err() != nil {
		return errClosed
	}
	ctx, cancel := context.WithTimeout(s.context, 16*time.Second)
	defer cancel()
	if err := s.remote.CheckDatagrams(ctx); err != nil {
		if s.context.Err() != nil {
			return errClosed
		}
		if errors.Is(err, transport.ErrDatagramsUnsupported) {
			return errOld
		}
		return errConnect
	}
	return nil
}

// NetworkChanged is invoked by native code only when recovery is permitted.
func (s *Session) NetworkChanged() error {
	if s.context.Err() != nil || s.remote.Reconnect() != nil {
		return errClosed
	}
	return s.Connect()
}

func (s *Session) State() string {
	if s.context.Err() != nil {
		return "stopped"
	}
	x := s.remote.Status()
	switch {
	case x.Connected && x.SupportsUDP:
		return "connected"
	case x.Connected:
		return "tcp_only"
	case x.Connecting:
		return "connecting"
	default:
		return "disconnected"
	}
}

func (s *Session) Inject(packet []byte) { s.ip.inject(packet) }
func (s *Session) Next() []byte         { return s.ip.next() }

func (s *Session) Close() {
	s.once.Do(func() {
		s.cancel()
		s.ip.close()
		s.remote.Close()
		s.ip.wait()
	})
}
