package bridge

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	MTU    = 1400
	maxTCP = 96
	maxUDP = 48
	nic    = 1
)

type packetStack struct {
	ctx                context.Context
	remote             *transport.Tunnel
	net                *stack.Stack
	link               *channel.Endpoint
	mu                 sync.Mutex
	closing            bool
	workers            sync.WaitGroup
	tcpSlots, udpSlots chan struct{}
}

func newPacketStack(ctx context.Context, t *transport.Tunnel) (*packetStack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	p := &packetStack{ctx: ctx, remote: t, net: s, link: channel.New(256, MTU, ""),
		tcpSlots: make(chan struct{}, maxTCP), udpSlots: make(chan struct{}, maxUDP)}
	if s.CreateNIC(nic, p.link) != nil || s.SetPromiscuousMode(nic, true) != nil || s.SetSpoofing(nic, true) != nil {
		p.link.Close()
		s.Destroy()
		return nil, errors.New("virtual interface unavailable")
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}, {Destination: header.IPv6EmptySubnet, NIC: nic}})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 64<<10, maxTCP, p.forwardTCP).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, p.forwardUDP).HandlePacket)
	return p, nil
}

// The native side can reuse its buffer immediately after Inject returns.
func (p *packetStack) inject(data []byte) {
	if len(data) < header.IPv4MinimumSize || len(data) > MTU {
		return
	}
	var protoNum tcpip.NetworkProtocolNumber
	switch data[0] >> 4 {
	case 4:
		if !header.IPv4(data).IsValid(len(data)) {
			return
		}
		protoNum = ipv4.ProtocolNumber
	case 6:
		if len(data) < header.IPv6MinimumSize || !header.IPv6(data).IsValid(len(data)) {
			return
		}
		protoNum = ipv6.ProtocolNumber
	default:
		return
	}
	if !p.enter(nil) {
		return
	}
	defer p.leave(nil)
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), data...))})
	defer packet.DecRef()
	p.link.InjectInbound(protoNum, packet)
}
func (p *packetStack) next() []byte {
	packet := p.link.ReadContext(p.ctx)
	if packet == nil {
		return nil
	}
	defer packet.DecRef()
	if p.ctx.Err() != nil {
		return nil
	}
	b := packet.ToView()
	defer b.Release()
	return append([]byte(nil), b.AsSlice()...)
}

func (p *packetStack) enter(slots chan struct{}) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing || p.ctx.Err() != nil {
		return false
	}
	if slots != nil {
		select {
		case slots <- struct{}{}:
		default:
			return false
		}
	}
	p.workers.Add(1)
	return true
}

func (p *packetStack) leave(slots chan struct{}) {
	if slots != nil {
		<-slots
	}
	p.workers.Done()
}
func (p *packetStack) close() {
	p.mu.Lock()
	p.closing = true
	p.mu.Unlock()
	p.net.Close()
	p.link.Close()
}
func (p *packetStack) wait() { p.workers.Wait(); p.net.Wait() }

func (p *packetStack) forwardTCP(r *tcp.ForwarderRequest) {
	if !p.enter(p.tcpSlots) {
		r.Complete(true)
		return
	}
	defer p.leave(p.tcpSlots)
	dst := r.ID().Local
	raw, err := proto.EncodeSOCKS5Addr(dst.String())
	if err != nil || !p.remote.Status().Connected {
		r.Complete(true)
		return
	}
	remote, err := p.remote.OpenProxyStream(p.ctx, raw)
	if err != nil {
		r.Complete(true)
		return
	}
	defer remote.Close()
	var queue waiter.Queue
	ep, problem := r.CreateEndpoint(&queue)
	r.Complete(problem != nil)
	if problem != nil {
		return
	}
	app := gonet.NewTCPConn(&queue, ep)
	defer app.Close()
	cancel := context.AfterFunc(p.ctx, func() { _ = app.Close(); _ = remote.Close() })
	defer cancel()
	transport.RelayOptions{IdleTimeout: 30 * time.Minute, HalfCloseTimeout: 2 * time.Minute}.Relay(app, remote)
}

func (p *packetStack) forwardUDP(r *udp.ForwarderRequest) bool {
	raw, err := proto.EncodeSOCKS5Addr(r.ID().Local.String())
	if err != nil || !p.remote.Status().SupportsUDP || !p.enter(p.udpSlots) {
		return false
	}
	var queue waiter.Queue
	ep, problem := r.CreateEndpoint(&queue)
	if problem != nil {
		p.leave(p.udpSlots)
		return false
	}
	app := gonet.NewUDPConn(&queue, ep)
	go func() {
		defer p.leave(p.udpSlots)
		defer app.Close()
		remote, _, err := p.remote.OpenDatagramStream(p.ctx, raw)
		if err != nil {
			return
		}
		defer remote.Close()
		relayPackets(p.ctx, app, remote)
	}()
	return true
}

func relayPackets(ctx context.Context, app, remote net.Conn) {
	stop := func() { _ = app.Close(); _ = remote.Close() }
	onDone := context.AfterFunc(ctx, stop)
	defer onDone()
	touch := func() {
		until := time.Now().Add(2 * time.Minute)
		_ = app.SetReadDeadline(until)
		_ = remote.SetReadDeadline(until)
	}
	touch()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer stop()
		b := make([]byte, proto.MaxDatagram+1)
		for {
			n, err := app.Read(b)
			if err != nil || n > proto.MaxDatagram {
				return
			}
			touch()
			_ = remote.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := proto.WriteDatagram(remote, b[:n]); err != nil {
				return
			}
		}
	}()
	b := make([]byte, proto.MaxDatagram)
	for {
		n, err := proto.ReadDatagram(remote, b)
		if err != nil {
			break
		}
		touch()
		_ = app.SetWriteDeadline(time.Now().Add(10 * time.Second))
		wrote, err := app.Write(b[:n])
		if err != nil || wrote != n {
			break
		}
	}
	stop()
	<-done
}
