package server

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/usage"
)

const (
	maxDatagramSockets   = 512
	datagramWriteTimeout = 10 * time.Second
)

func (s *Server) handleDatagrams(ctx context.Context, stream net.Conn, target string, account *usage.Session) {
	defer stream.Close()
	reply := func(ok bool) error {
		// Resolution can use the entire dial budget. Bound the status write
		// separately so a resolver timeout remains a destination refusal.
		_ = stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
		return proto.WriteProxyDialStatus(stream, ok)
	}
	select {
	case s.datagramSem <- struct{}{}:
		defer func() { <-s.datagramSem }()
	default:
		_ = reply(false)
		return
	}
	dial, cancel := context.WithTimeout(ctx, datagramWriteTimeout)
	dst, err := s.egress.dialTarget(dial, "udp", target)
	cancel()
	if err != nil {
		_ = reply(false)
		return
	}
	defer dst.Close()
	if !s.trackConn(dst) {
		return
	}
	defer s.untrackConn(dst)
	if err = reply(true); err != nil {
		return
	}
	relayDatagrams(ctx, stream, dst, s.cfg.StreamIdle.DatagramIdle(), account)
}

// Both directions may be active independently. Traffic in either direction
// keeps the channel alive. A blocked write has its own finite deadline.
func relayDatagrams(ctx context.Context, stream, dst net.Conn, idle time.Duration, account *usage.Session) {
	abort := func() {
		_ = dst.Close()
		_ = stream.Close()
	}
	stop := context.AfterFunc(ctx, abort)
	defer stop()
	var deadlineMu sync.Mutex
	var maxDeadline time.Time
	touch := func() {
		deadlineMu.Lock()
		defer deadlineMu.Unlock()
		until := time.Now().Add(idle)
		if !until.After(maxDeadline) {
			return
		}
		maxDeadline = until
		_ = stream.SetReadDeadline(until)
		_ = dst.SetReadDeadline(until)
	}
	touch()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer abort()
		buf := make([]byte, proto.MaxDatagram+1)
		for {
			n, err := dst.Read(buf)
			if err != nil {
				return
			}
			if n > proto.MaxDatagram {
				continue
			}
			touch()
			_ = stream.SetWriteDeadline(time.Now().Add(datagramWriteTimeout))
			if proto.WriteDatagram(stream, buf[:n]) != nil {
				return
			}
			account.Download(int64(n))
		}
	}()
	buf := make([]byte, proto.MaxDatagram)
	for {
		n, err := proto.ReadDatagram(stream, buf)
		if err != nil {
			break
		}
		touch()
		_ = dst.SetWriteDeadline(time.Now().Add(datagramWriteTimeout))
		written, err := dst.Write(buf[:n])
		if err != nil || written != n {
			break
		}
		account.Upload(int64(n))
	}
	abort()
	<-done
}
