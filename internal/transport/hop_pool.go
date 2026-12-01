package transport

import (
	"log"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"
)

const defaultHopRotatorTick = 200 * time.Millisecond

type packetListener func(network, addr string) (net.PacketConn, error)

type hopSocket struct {
	conn net.PacketConn
	refs int
}

type hopSession struct {
	schedule hopSchedule
	held     map[uint16]struct{}
	failed   map[uint16]struct{}
}

type hopPoolOptions struct {
	Network      string
	BaseHost     string
	BasePort     uint16
	ListenPacket packetListener
	OnBind       func(net.PacketConn)
	Logger       *log.Logger
	Now          func() time.Time
	TickInterval time.Duration
}

// hopPool manages refcounted dynamic UDP hop-bucket sockets behind a
// packetListener seam. Socket binding and closing run outside p.mu so OS
// syscalls never block concurrent session registration or lookups.
type hopPool struct {
	network      string
	baseHost     string
	basePort     uint16
	listenPacket packetListener
	onBind       func(net.PacketConn)
	logger       *log.Logger
	now          func() time.Time
	tickInterval time.Duration

	mu          sync.Mutex
	sockets     map[uint16]*hopSocket
	binding     map[uint16]struct{}
	sessions    map[uint32]*hopSession
	rotatorOnce sync.Once
	done        chan struct{}
	closed      bool
	wg          sync.WaitGroup
}

func newHopPool(opts hopPoolOptions) *hopPool {
	listenFn := opts.ListenPacket
	if listenFn == nil {
		listenFn = net.ListenPacket
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	tick := opts.TickInterval
	if tick <= 0 {
		tick = defaultHopRotatorTick
	}
	return &hopPool{
		network:      opts.Network,
		baseHost:     opts.BaseHost,
		basePort:     opts.BasePort,
		listenPacket: listenFn,
		onBind:       opts.OnBind,
		logger:       logger,
		now:          nowFn,
		tickInterval: tick,
		sockets:      make(map[uint16]*hopSocket),
		binding:      make(map[uint16]struct{}),
		sessions:     make(map[uint32]*hopSession),
		done:         make(chan struct{}),
	}
}

func (p *hopPool) listenAddrForPort(port uint16) string {
	return net.JoinHostPort(p.baseHost, strconv.Itoa(int(port)))
}

func (p *hopPool) addSession(sid uint32, sched hopSchedule) bool {
	if !sched.Enabled() {
		return true
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return false
	}
	p.rotatorOnce.Do(func() {
		p.wg.Add(1)
		go p.rotatorLoop()
	})
	p.sessions[sid] = &hopSession{
		schedule: sched,
		held:     make(map[uint16]struct{}),
		failed:   make(map[uint16]struct{}),
	}
	p.mu.Unlock()

	p.reconcile(p.now())
	return true
}

func (p *hopPool) removeSession(sid uint32) {
	p.mu.Lock()
	hs, ok := p.sessions[sid]
	if !ok {
		p.mu.Unlock()
		return
	}
	delete(p.sessions, sid)
	var toClose []net.PacketConn
	for port := range hs.held {
		delete(hs.held, port)
		if c := p.releasePortLocked(port); c != nil {
			toClose = append(toClose, c)
		}
	}
	p.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
}

func (p *hopPool) releasePortLocked(port uint16) net.PacketConn {
	sock, ok := p.sockets[port]
	if !ok {
		return nil
	}
	sock.refs--
	if sock.refs <= 0 {
		delete(p.sockets, port)
		return sock.conn
	}
	return nil
}

func (p *hopPool) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.wg.Wait()
		return
	}
	p.closed = true
	close(p.done)
	for sid, hs := range p.sessions {
		clear(hs.held)
		delete(p.sessions, sid)
	}
	toClose := make([]net.PacketConn, 0, len(p.sockets))
	for port, sock := range p.sockets {
		toClose = append(toClose, sock.conn)
		delete(p.sockets, port)
	}
	p.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	p.wg.Wait()
}

func (p *hopPool) rotatorLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(p.tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-ticker.C:
			p.reconcile(p.now())
		}
	}
}

type bindAttempt struct {
	port uint16
	conn net.PacketConn
	err  error
}

func (p *hopPool) reconcile(now time.Time) {
	// 1. Collect desired ports that are not yet bound under p.mu.
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	needBind := make(map[uint16]struct{})
	var bindOrder []uint16
	for _, hs := range p.sessions {
		desired, _ := p.desiredForSession(hs, now)
		for port := range hs.failed {
			if _, keep := desired[port]; !keep {
				delete(hs.failed, port)
			}
		}
		for port := range desired {
			if _, ok := p.sockets[port]; ok {
				continue
			}
			if _, inFlight := p.binding[port]; inFlight {
				continue
			}
			if _, bad := hs.failed[port]; bad {
				continue
			}
			if _, queued := needBind[port]; !queued {
				needBind[port] = struct{}{}
				p.binding[port] = struct{}{}
				bindOrder = append(bindOrder, port)
			}
		}
	}
	p.mu.Unlock()

	// 2. Bind new sockets outside p.mu so OS syscalls never stall readers/sessions.
	var attempts []bindAttempt
	if len(bindOrder) > 0 {
		attempts = make([]bindAttempt, 0, len(bindOrder))
		for _, port := range bindOrder {
			conn, err := p.listenPacket(p.network, p.listenAddrForPort(port))
			if err == nil && conn != nil {
				configureUDPSocketBuffers(conn, p.logger)
			}
			attempts = append(attempts, bindAttempt{port: port, conn: conn, err: err})
		}
	}

	// 3. Reconcile refcounts, newly bound sockets, and expired sockets under p.mu.
	p.mu.Lock()
	for _, port := range bindOrder {
		delete(p.binding, port)
	}
	if p.closed {
		p.mu.Unlock()
		for _, a := range attempts {
			if a.conn != nil {
				_ = a.conn.Close()
			}
		}
		return
	}

	newlyBound := make(map[uint16]net.PacketConn, len(attempts))
	var toClose []net.PacketConn
	failedNow := make(map[uint16]bool)

	for _, a := range attempts {
		if a.err != nil {
			if _, exists := p.sockets[a.port]; !exists {
				p.logger.Printf("[udp-hop] bind %s failed (continuing on schedule): %v", p.listenAddrForPort(a.port), a.err)
				failedNow[a.port] = true
			}
			continue
		}
		if _, exists := p.sockets[a.port]; exists {
			toClose = append(toClose, a.conn)
			continue
		}
		p.sockets[a.port] = &hopSocket{conn: a.conn, refs: 0}
		newlyBound[a.port] = a.conn
	}

	// Reconcile held ports/refcounts across all active sessions.
	for _, hs := range p.sessions {
		desired, desiredOrder := p.desiredForSession(hs, now)
		for port := range hs.failed {
			if _, keep := desired[port]; !keep {
				delete(hs.failed, port)
			}
		}
		for _, port := range desiredOrder {
			if _, ok := hs.held[port]; ok {
				continue
			}
			if sock, ok := p.sockets[port]; ok {
				sock.refs++
				hs.held[port] = struct{}{}
				continue
			}
			if failedNow[port] {
				hs.failed[port] = struct{}{}
			}
		}
		for port := range hs.held {
			if _, keep := desired[port]; keep {
				continue
			}
			delete(hs.held, port)
			if c := p.releasePortLocked(port); c != nil {
				toClose = append(toClose, c)
			}
		}
	}

	// Any socket bound in step 2 whose wanting session unregistered mid-bind
	// has refs == 0 and must be dropped now rather than started.
	for port, sock := range p.sockets {
		if sock.refs <= 0 {
			delete(p.sockets, port)
			delete(newlyBound, port)
			toClose = append(toClose, sock.conn)
		}
	}
	var toStart []net.PacketConn
	if len(newlyBound) > 0 {
		toStart = make([]net.PacketConn, 0, len(newlyBound))
		for _, a := range attempts {
			if conn, ok := newlyBound[a.port]; ok {
				toStart = append(toStart, conn)
			}
		}
	}
	p.mu.Unlock()

	for _, c := range toStart {
		if p.onBind != nil {
			p.onBind(c)
		}
	}
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (p *hopPool) desiredForSession(hs *hopSession, now time.Time) (map[uint16]struct{}, []uint16) {
	win := hs.schedule.WindowPorts(now)
	desired := make(map[uint16]struct{}, 3)
	order := make([]uint16, 0, 3)
	for _, port := range win {
		if port == 0 || port == p.basePort {
			continue
		}
		if _, dup := desired[port]; dup {
			continue
		}
		desired[port] = struct{}{}
		order = append(order, port)
	}
	return desired, order
}

func (p *hopPool) activePorts() []uint16 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.sockets) == 0 {
		return nil
	}
	ports := make([]uint16, 0, len(p.sockets))
	for port := range p.sockets {
		ports = append(ports, port)
	}
	slices.Sort(ports)
	return ports
}
