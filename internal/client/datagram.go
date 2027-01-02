package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const (
	maxUDPAssociations  = 64
	maxUDPFlows         = 128
	maxUDPDestinations  = 32
	udpQueueDepth       = 16
	maxQueueBytes       = 64 << 10
	udpWriteTimeout     = 10 * time.Second
	maxDatagramQueueAge = 2 * time.Second
)

// One local relay per control socket. Only the authenticated server can
// send to a target. No local resolution or fallback is performed here.
type udpAssociation struct {
	client  *Client
	socket  *net.UDPConn
	source  netip.AddrPort
	ctx     context.Context
	mu      sync.Mutex
	idle    time.Duration
	queues  map[string]*datagramQueue
	workers sync.WaitGroup
}

func (c *Client) handleAssociate(req proto.SOCKSRequest) {
	peer := req.Peer
	fail := func(code byte) {
		_ = peer.SetWriteDeadline(time.Now().Add(udpWriteTimeout))
		_ = proto.SendSOCKS5Reply(peer, code)
	}
	local, ok := peer.LocalAddr().(*net.TCPAddr)
	remote, rok := peer.RemoteAddr().(*net.TCPAddr)
	hint, err := proto.ParseUDPSource(req.Address)
	if !ok || !rok || !local.IP.IsLoopback() || !remote.IP.IsLoopback() || err != nil ||
		(!hint.Addr().IsUnspecified() && hint.Addr() != remote.AddrPort().Addr().Unmap()) {
		fail(2)
		return
	}
	select {
	case c.udpAssociations <- struct{}{}:
		defer func() { <-c.udpAssociations }()
	default:
		fail(1)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	// The control socket owns the whole association, including time spent
	// waiting for the first session. Cancel only this waiter on disconnect.
	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [1]byte
		_, _ = peer.Read(b[:])
		cancel()
	}()
	defer func() {
		cancel()
		_ = peer.Close()
		<-done
	}()
	if err := c.tunnel.CheckDatagrams(ctx); err != nil {
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, transport.ErrDatagramsUnsupported) {
			fail(7)
		} else {
			fail(1)
		}
		return
	}
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		fail(1)
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = sock.Close() })
	defer stop()
	defer sock.Close()
	address, err := proto.EncodeSOCKS5Addr(sock.LocalAddr().String())
	if err != nil {
		fail(1)
		return
	}
	_ = peer.SetWriteDeadline(time.Now().Add(udpWriteTimeout))
	if _, err = peer.Write(append([]byte{5, 0, 0}, address...)); err != nil {
		return
	}
	a := udpAssociation{client: c, socket: sock, ctx: ctx, source: netip.AddrPortFrom(remote.AddrPort().Addr().Unmap(), hint.Port()), idle: c.cfg.StreamIdle.DatagramIdle(), queues: make(map[string]*datagramQueue)}
	a.serve()
	cancel()
	a.workers.Wait()
}

func (a *udpAssociation) touch() {
	_ = a.socket.SetReadDeadline(time.Now().Add(a.idle))
}

func (a *udpAssociation) serve() {
	buf := make([]byte, proto.MaxDatagram+1)
	a.touch()
	for {
		n, src, err := a.socket.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		if src.Addr() != a.source.Addr() || (a.source.Port() != 0 && src.Port() != a.source.Port()) {
			continue
		}
		addr, payload, err := proto.SplitSOCKSDatagram(buf[:n])
		if err != nil {
			continue
		}
		if a.source.Port() == 0 {
			a.source = src
		}
		a.touch()
		a.enqueue(addr, payload)
	}
}

type queuedDatagram struct {
	payload    []byte
	enqueuedAt time.Time
}

type datagramQueue struct {
	packets chan queuedDatagram
	bytes   atomic.Int64
}

// One writer per destination preserves packet order without letting a slow
// setup or receiver block unrelated flows. Drop excess datagrams under load.
func (a *udpAssociation) enqueue(addr, payload []byte) {
	key := string(addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	q := a.queues[key]
	if q == nil {
		if len(a.queues) >= maxUDPDestinations {
			return
		}
		select {
		case a.client.udpFlows <- struct{}{}:
		default:
			return
		}
		q = &datagramQueue{packets: make(chan queuedDatagram, udpQueueDepth)}
		a.queues[key] = q
		a.workers.Add(1)
		go func() {
			defer a.workers.Done()
			a.forward([]byte(key), q)
			a.mu.Lock()
			delete(a.queues, key)
			a.mu.Unlock()
			<-a.client.udpFlows
		}()
	}
	// The association's reader is the only sender. Bound both packet
	// count and retained bytes so bursts cannot fill the router's memory.
	size := int64(len(payload))
	if len(q.packets) == cap(q.packets) || q.bytes.Load()+size > maxQueueBytes {
		return
	}
	q.bytes.Add(size)
	q.packets <- queuedDatagram{
		payload:    append([]byte(nil), payload...),
		enqueuedAt: time.Now(),
	}
}

func (a *udpAssociation) forward(raw []byte, q *datagramQueue) {
	c := a.client
	target, err := proto.FormatSOCKS5Addr(raw)
	if err != nil {
		return
	}
	started := time.Now()
	stream, setup, err := c.tunnel.OpenDatagramStream(a.ctx, raw)
	if err != nil {
		if a.ctx.Err() == nil && !c.isClosed() {
			if errors.Is(err, proto.ErrTargetUnreachable) {
				c.socksTargetErrs.Add(1)
				c.recordCompletedStream(target, started, "unreachable", "UDP destination refused", setup)
			} else {
				c.socksTransportErrs.Add(1)
				c.recordCompletedStream(target, started, "error", "UDP setup failed", setup)
			}
		}
		return
	}
	defer stream.Close()
	st := c.trackStream(target, setup)
	defer c.finishStream(st.id, "closed", "")
	ctx, cancel := context.WithCancel(a.ctx)
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				return
			case item := <-q.packets:
				q.bytes.Add(-int64(len(item.payload)))
				if ctx.Err() != nil {
					return
				}
				if !item.enqueuedAt.IsZero() && time.Since(item.enqueuedAt) > maxDatagramQueueAge {
					continue
				}
				_ = stream.SetWriteDeadline(time.Now().Add(udpWriteTimeout))
				if err := proto.WriteDatagram(stream, item.payload); err != nil {
					return
				}
				st.bytesTX.Add(uint64(len(item.payload)))
				c.bytesTX.Add(uint64(len(item.payload)))
				_ = stream.SetReadDeadline(time.Now().Add(a.idle))
			}
		}
	}()
	// Include the original SOCKS address in every reply, including host names.
	buf := make([]byte, 3+len(raw)+proto.MaxDatagram)
	copy(buf[3:], raw)
	offset := 3 + len(raw)
	for {
		_ = stream.SetReadDeadline(time.Now().Add(a.idle))
		n, err := proto.ReadDatagram(stream, buf[offset:])
		if err != nil || ctx.Err() != nil {
			break
		}
		if offset+n > proto.MaxDatagram {
			continue
		}
		a.touch()
		_ = a.socket.SetWriteDeadline(time.Now().Add(udpWriteTimeout))
		if _, err := a.socket.WriteToUDPAddrPort(buf[:offset+n], a.source); err != nil {
			break
		}
		st.bytesRX.Add(uint64(n))
		c.bytesRX.Add(uint64(n))
	}
	cancel()
	<-sent
}
