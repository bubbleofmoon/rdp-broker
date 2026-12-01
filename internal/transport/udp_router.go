package transport

import (
	"crypto/cipher"
	"errors"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// ServerUDPRouterOptions configures PSK header masking and optional logging
// for ServerUDPRouter.
type ServerUDPRouterOptions struct {
	PSK    []byte
	Logger *log.Logger
}

type serverUDPRouterInternalOpts struct {
	ServerUDPRouterOptions
	Now          func() time.Time
	ListenPacket packetListener
	TickInterval time.Duration
}

// ServerUDPDropStats holds atomic-backed packet drop counters for ServerUDPRouter.
type ServerUDPDropStats struct {
	BadHeader   uint64 `json:"bad_header"`
	UnknownSID  uint64 `json:"unknown_sid"`
	BadAEAD     uint64 `json:"bad_aead"`
	BadInner    uint64 `json:"bad_inner"`
	RXQueueFull uint64 `json:"rx_queue_full"`
	WriteError  uint64 `json:"write_error"`
}

type serverUDPDropCounters struct {
	badHeader   atomic.Uint64
	unknownSID  atomic.Uint64
	badAEAD     atomic.Uint64
	badInner    atomic.Uint64
	rxQueueFull atomic.Uint64
	writeError  atomic.Uint64
}

// ServerUDPRouter owns the base listening UDP socket plus any dynamically bound
// port-hopping sockets and demultiplexes datagrams by SessionID. Unknown
// SessionIDs and bad AEAD tags are dropped without a reply, so the sockets
// can never be used as reflectors.
type ServerUDPRouter struct {
	raw       net.PacketConn
	psk       []byte
	logger    *log.Logger
	mu        sync.RWMutex
	sessions  map[uint32]*virtualSessionConn
	hops      *hopPool
	drops     serverUDPDropCounters
	closed    atomic.Bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func NewServerUDPRouter(raw net.PacketConn, opts ServerUDPRouterOptions) *ServerUDPRouter {
	return newServerUDPRouter(raw, serverUDPRouterInternalOpts{
		ServerUDPRouterOptions: opts,
	})
}

func newServerUDPRouter(raw net.PacketConn, opts serverUDPRouterInternalOpts) *ServerUDPRouter {
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	configureUDPSocketBuffers(raw, logger)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	network, baseHost, basePort := extractListenBase(raw.LocalAddr())
	r := &ServerUDPRouter{
		raw:      raw,
		psk:      append([]byte(nil), opts.PSK...),
		logger:   logger,
		sessions: make(map[uint32]*virtualSessionConn),
	}
	r.hops = newHopPool(hopPoolOptions{
		Network:      network,
		BaseHost:     baseHost,
		BasePort:     basePort,
		ListenPacket: opts.ListenPacket,
		OnBind: func(conn net.PacketConn) {
			r.wg.Add(1)
			go r.readLoop(conn)
		},
		Logger:       logger,
		Now:          nowFn,
		TickInterval: opts.TickInterval,
	})
	r.wg.Add(1)
	go r.readLoop(raw)
	return r
}

func extractListenBase(addr net.Addr) (network, host string, port uint16) {
	if addr == nil {
		return "udp", "", 0
	}
	network = addr.Network()
	if network == "" {
		network = "udp"
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		if ua.Port > 0 && ua.Port <= 65535 {
			port = uint16(ua.Port)
		}
		if len(ua.IP) > 0 {
			host = ua.IP.String()
			if ua.Zone != "" {
				host += "%" + ua.Zone
			}
		}
		return network, host, port
	}
	h, pStr, err := net.SplitHostPort(addr.String())
	if err == nil {
		host = h
		if p, perr := strconv.Atoi(pStr); perr == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
	}
	return network, host, port
}

func (r *ServerUDPRouter) registerWithHop(sid uint32, key [32]byte, hop hopSchedule) (*virtualSessionConn, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	vc := &virtualSessionConn{
		router: r,
		sid:    sid,
		aead:   aead,
		rxCh:   make(chan []byte, 2048),
		done:   make(chan struct{}),
		// kcp-go refuses packets whose source address differs from the raddr
		// given at session creation. The real client address is only known
		// after the first authenticated datagram, so we hand kcp a synthetic
		// address and always report exactly that address on read.
		kcpAddr: &net.UDPAddr{IP: net.IPv4zero, Port: 0},
	}

	r.mu.Lock()
	if r.closed.Load() {
		r.mu.Unlock()
		return nil, net.ErrClosed
	}
	if _, dup := r.sessions[sid]; dup {
		r.mu.Unlock()
		return nil, errors.New("duplicate session id")
	}
	r.sessions[sid] = vc
	r.mu.Unlock()

	if hop.Enabled() && !r.hops.addSession(sid, hop) {
		r.mu.Lock()
		delete(r.sessions, sid)
		r.mu.Unlock()
		_ = vc.Close()
		return nil, net.ErrClosed
	}
	return vc, nil
}

func (r *ServerUDPRouter) unregister(sid uint32) {
	r.mu.Lock()
	vc, ok := r.sessions[sid]
	delete(r.sessions, sid)
	r.mu.Unlock()
	if !ok {
		return
	}
	r.hops.removeSession(sid)
	_ = vc.Close()
}

func (r *ServerUDPRouter) Close() error {
	var closeErr error
	r.closeOnce.Do(func() {
		r.closed.Store(true)

		r.mu.Lock()
		for sid, vc := range r.sessions {
			_ = vc.Close()
			delete(r.sessions, sid)
		}
		r.mu.Unlock()

		r.hops.close()
		closeErr = r.raw.Close()
		r.wg.Wait()
	})
	return closeErr
}

// DropStats returns a snapshot of server UDP packet drop counters.
func (r *ServerUDPRouter) DropStats() ServerUDPDropStats {
	if r == nil {
		return ServerUDPDropStats{}
	}
	return ServerUDPDropStats{
		BadHeader:   r.drops.badHeader.Load(),
		UnknownSID:  r.drops.unknownSID.Load(),
		BadAEAD:     r.drops.badAEAD.Load(),
		BadInner:    r.drops.badInner.Load(),
		RXQueueFull: r.drops.rxQueueFull.Load(),
		WriteError:  r.drops.writeError.Load(),
	}
}

// ActiveHopPorts returns the sorted list of dynamically bound UDP hop-bucket ports.
func (r *ServerUDPRouter) ActiveHopPorts() []uint16 {
	if r == nil || r.hops == nil {
		return nil
	}
	return r.hops.activePorts()
}

func (r *ServerUDPRouter) readLoop(sock net.PacketConn) {
	defer r.wg.Done()
	buf := make([]byte, maxUDPPacket)
	for {
		n, addr, err := sock.ReadFrom(buf)
		if err != nil {
			return
		}
		sid, _, ok := unmaskUDPHeader(r.psk, buf[:n], chacha20poly1305.Overhead)
		if !ok {
			r.drops.badHeader.Add(1)
			continue // Silently drop scanners (zero amplification).
		}
		r.mu.RLock()
		vc := r.sessions[sid]
		r.mu.RUnlock()
		if vc == nil {
			r.drops.unknownSID.Add(1)
			continue // Unknown SessionID -> drop silently.
		}
		gotFlags, plain, err := openUDP(vc.aead, buf[:n], dirClientToSv)
		if err != nil {
			r.drops.badAEAD.Add(1)
			continue // Invalid Poly1305 tag -> drop silently.
		}
		switch gotFlags {
		case udpFlagSYN:
			vc.setReplyTarget(sock, addr)
			reply := sealUDP(vc.aead, r.psk, vc.sid, udpFlagSYNACK, dirSvToClient, randomCoverPayload())
			if _, werr := sock.WriteTo(reply, addr); werr != nil {
				r.drops.writeError.Add(1)
			}
		case udpFlagACK:
			vc.setReplyTarget(sock, addr)
		case udpFlagDATA:
			innerType, body, ok := decodeUDPDataInner(plain)
			if !ok {
				r.drops.badInner.Add(1)
				continue
			}
			switch innerType {
			case udpInnerData:
				vc.setReplyTarget(sock, addr)
				select {
				case vc.rxCh <- body:
				default: // Queue full -> drop; KCP/FEC recovers.
					r.drops.rxQueueFull.Add(1)
				}
			case udpInnerProbe:
				msg, ok := decodeUDPProbeBody(body)
				if !ok {
					r.drops.badInner.Add(1)
					continue
				}
				vc.setReplyTarget(sock, addr)
				vc.notifyProbeRate(msg.advisedRateBps)
				reply := sealUDP(vc.aead, r.psk, vc.sid, udpFlagDATA, dirSvToClient, encodeUDPProbePayload(msg.timestamp, msg.advisedRateBps))
				if _, werr := sock.WriteTo(reply, addr); werr != nil {
					r.drops.writeError.Add(1)
				}
			default:
				r.drops.badInner.Add(1) // Unknown inner tag -> drop silently.
			}
		default:
			r.drops.badHeader.Add(1)
		}
	}
}

type virtualSessionConn struct {
	router      *ServerUDPRouter
	sid         uint32
	aead        cipher.AEAD
	rxCh        chan []byte
	done        chan struct{}
	closeOnce   sync.Once
	addrMu      sync.RWMutex
	replyConn   net.PacketConn
	remote      net.Addr
	kcpAddr     *net.UDPAddr
	probeMu     sync.RWMutex
	onProbeRate func(uint32)
}

func (v *virtualSessionConn) setOnProbeRate(fn func(uint32)) {
	v.probeMu.Lock()
	v.onProbeRate = fn
	v.probeMu.Unlock()
}

func (v *virtualSessionConn) notifyProbeRate(bps uint32) {
	v.probeMu.RLock()
	fn := v.onProbeRate
	v.probeMu.RUnlock()
	if fn != nil {
		fn(bps)
	}
}

func (v *virtualSessionConn) setReplyTarget(conn net.PacketConn, a net.Addr) {
	v.addrMu.Lock()
	v.replyConn = conn
	v.remote = a
	v.addrMu.Unlock()
}

func (v *virtualSessionConn) replyTarget() (net.PacketConn, net.Addr) {
	v.addrMu.RLock()
	defer v.addrMu.RUnlock()
	return v.replyConn, v.remote
}

func (v *virtualSessionConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-v.rxCh:
		return copy(p, pkt), v.kcpAddr, nil
	case <-v.done:
		return 0, nil, net.ErrClosed
	}
}

func (v *virtualSessionConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	replyConn, addr := v.replyTarget()
	if addr == nil || replyConn == nil {
		return len(p), nil // Wait for the client's first authenticated datagram.
	}
	pkt := sealUDP(v.aead, v.router.psk, v.sid, udpFlagDATA, dirSvToClient, encodeUDPDataPayload(p))
	if _, err := replyConn.WriteTo(pkt, addr); err != nil {
		v.router.drops.writeError.Add(1)
		return 0, err
	}
	return len(p), nil
}

func (v *virtualSessionConn) Close() error {
	v.closeOnce.Do(func() { close(v.done) })
	return nil
}

func (v *virtualSessionConn) LocalAddr() net.Addr                { return v.router.raw.LocalAddr() }
func (v *virtualSessionConn) SetDeadline(t time.Time) error      { return nil }
func (v *virtualSessionConn) SetReadDeadline(t time.Time) error  { return nil }
func (v *virtualSessionConn) SetWriteDeadline(t time.Time) error { return nil }
