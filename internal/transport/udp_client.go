package transport

import (
	"context"
	"crypto/cipher"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// ClientUDPDropCounters records packet-level drops and write errors observed
// by the client UDP data-plane socket.
type ClientUDPDropCounters struct {
	BadHeader      uint64 `json:"bad_header"`
	UnknownSID     uint64 `json:"unknown_sid"`
	BadAEAD        uint64 `json:"bad_aead"`
	BadFlags       uint64 `json:"bad_flags"`
	BadInner       uint64 `json:"bad_inner"`
	ProbeQueueDrop uint64 `json:"probe_queue_drop"`
	WriteError     uint64 `json:"write_error"`
}

// Add returns the sum of c and other for cumulative cross-reconnect counters.
func (c ClientUDPDropCounters) Add(other ClientUDPDropCounters) ClientUDPDropCounters {
	return ClientUDPDropCounters{
		BadHeader:      c.BadHeader + other.BadHeader,
		UnknownSID:     c.UnknownSID + other.UnknownSID,
		BadAEAD:        c.BadAEAD + other.BadAEAD,
		BadFlags:       c.BadFlags + other.BadFlags,
		BadInner:       c.BadInner + other.BadInner,
		ProbeQueueDrop: c.ProbeQueueDrop + other.ProbeQueueDrop,
		WriteError:     c.WriteError + other.WriteError,
	}
}

// ClientUDPStats captures the client UDP socket's drop counters and current
// port-hopping bucket state.
type ClientUDPStats struct {
	Drops         ClientUDPDropCounters
	HopEnabled    bool
	HopPortMin    uint16
	HopPortMax    uint16
	HopSeconds    uint16
	CurrentBucket uint64
	CurrentPort   uint16
}

type clientUDPDrops struct {
	badHeader      atomic.Uint64
	unknownSID     atomic.Uint64
	badAEAD        atomic.Uint64
	badFlags       atomic.Uint64
	badInner       atomic.Uint64
	probeQueueDrop atomic.Uint64
	writeError     atomic.Uint64
}

func (d *clientUDPDrops) snapshot() ClientUDPDropCounters {
	return ClientUDPDropCounters{
		BadHeader:      d.badHeader.Load(),
		UnknownSID:     d.unknownSID.Load(),
		BadAEAD:        d.badAEAD.Load(),
		BadFlags:       d.badFlags.Load(),
		BadInner:       d.badInner.Load(),
		ProbeQueueDrop: d.probeQueueDrop.Load(),
		WriteError:     d.writeError.Load(),
	}
}

type udpProber interface {
	Probe(done <-chan struct{}, timeout time.Duration, ts uint64, advised uint32) (udpProbeMsg, error)
}

type clientUDPOptions struct {
	PSK              []byte
	Hop              hopSchedule
	KCPAddr          *net.UDPAddr
	Now              func() time.Time
	HandshakeRetry   time.Duration
	HandshakeTimeout time.Duration
}

type clientUDPConn struct {
	raw              net.PacketConn
	psk              []byte
	sid              uint32
	aead             cipher.AEAD
	buf              []byte
	hop              hopSchedule
	kcpAddr          *net.UDPAddr
	now              func() time.Time
	handshakeRetry   time.Duration
	handshakeTimeout time.Duration
	probeCh          chan udpProbeMsg
	drops            clientUDPDrops
	done             chan struct{}
	closeOnce        sync.Once
}

func newClientUDPConn(raw net.PacketConn, sid uint32, key [32]byte, opts clientUDPOptions) (*clientUDPConn, error) {
	if opts.Hop.Enabled() && opts.KCPAddr == nil {
		return nil, errors.New("port hopping requires a non-nil kcpAddr")
	}
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	retry := opts.HandshakeRetry
	if retry <= 0 {
		retry = defaultUDPHandshakeRetry
	}
	timeout := opts.HandshakeTimeout
	if timeout <= 0 {
		timeout = defaultUDPHandshakeTimeout
	}
	var kcpAddr *net.UDPAddr
	if opts.KCPAddr != nil {
		kcpAddr = &net.UDPAddr{
			IP:   append(net.IP(nil), opts.KCPAddr.IP...),
			Port: opts.KCPAddr.Port,
			Zone: opts.KCPAddr.Zone,
		}
	}
	return &clientUDPConn{
		raw:              raw,
		psk:              append([]byte(nil), opts.PSK...),
		sid:              sid,
		aead:             aead,
		buf:              make([]byte, maxUDPPacket),
		hop:              opts.Hop,
		kcpAddr:          kcpAddr,
		now:              nowFn,
		handshakeRetry:   retry,
		handshakeTimeout: timeout,
		probeCh:          make(chan udpProbeMsg, 16),
		done:             make(chan struct{}),
	}, nil
}

func (c *clientUDPConn) targetAddr(addr net.Addr) net.Addr {
	if c.hop.Enabled() {
		port := c.hop.PortForBucket(c.hop.Bucket(c.now()))
		return &net.UDPAddr{
			IP:   c.kcpAddr.IP,
			Port: int(port),
			Zone: c.kcpAddr.Zone,
		}
	}
	if addr == nil && c.kcpAddr != nil {
		return c.kcpAddr
	}
	return addr
}

// Handshake executes the 1-RTT authenticated MS-RDPEUDP-shaped SYN -> SYN+ACK -> ACK
// cover handshake before KCP starts, returning the measured SYN -> SYN+ACK RTT
// (or 0 if SYN had to be retried, since SYN/SYN+ACK carry no attempt ID).
func (c *clientUDPConn) Handshake(ctx context.Context, addr net.Addr) (time.Duration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.targetAddr(addr) == nil {
		return 0, errors.New("nil UDP target address")
	}

	done := make(chan struct{})
	var dlMu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(1)
	defer func() {
		close(done)
		wg.Wait()
	}()
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			dlMu.Lock()
			_ = c.raw.SetReadDeadline(time.Now())
			dlMu.Unlock()
		case <-done:
		}
	}()
	defer func() { _ = c.raw.SetReadDeadline(time.Time{}) }()

	var sendTime time.Time
	sendSYN := func() error {
		sendTime = c.now()
		pkt := sealUDP(c.aead, c.psk, c.sid, udpFlagSYN, dirClientToSv, randomCoverPayload())
		if _, err := c.raw.WriteTo(pkt, c.targetAddr(addr)); err != nil {
			c.drops.writeError.Add(1)
			return err
		}
		return nil
	}

	if err := sendSYN(); err != nil {
		return 0, err
	}

	buf := make([]byte, maxUDPPacket)
	start := sendTime
	totalDeadline := start.Add(c.handshakeTimeout)
	retryAt := start.Add(c.handshakeRetry)
	retried := false
	onTimeout := func() error {
		if !retried {
			retried = true
			return sendSYN()
		}
		return fmt.Errorf("udp cover handshake timeout after %v", c.handshakeTimeout)
	}

	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		nextStop := totalDeadline
		if !retried && retryAt.Before(nextStop) {
			nextStop = retryAt
		}
		now := c.now()
		if !now.Before(nextStop) {
			if err := onTimeout(); err != nil {
				return 0, err
			}
			continue
		}

		dlMu.Lock()
		if err := ctx.Err(); err != nil {
			dlMu.Unlock()
			return 0, err
		}
		_ = c.raw.SetReadDeadline(time.Now().Add(nextStop.Sub(now)))
		dlMu.Unlock()
		n, _, err := c.raw.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			if errors.Is(err, net.ErrClosed) {
				return 0, err
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if terr := onTimeout(); terr != nil {
					return 0, terr
				}
				continue
			}
			if errors.Is(err, syscall.ECONNRESET) {
				// Windows delivers ICMP Port Unreachable on the next ReadFrom; keep
				// waiting for the retry/timeout window without spinning.
				t := time.NewTimer(10 * time.Millisecond)
				select {
				case <-ctx.Done():
					t.Stop()
					return 0, ctx.Err()
				case <-t.C:
				}
				continue
			}
			return 0, err
		}

		sid, _, ok := unmaskUDPHeader(c.psk, buf[:n], c.aead.Overhead())
		if !ok {
			c.drops.badHeader.Add(1)
			continue
		}
		if sid != c.sid {
			c.drops.unknownSID.Add(1)
			continue
		}
		gotFlags, _, err := openUDP(c.aead, buf[:n], dirSvToClient)
		if err != nil {
			c.drops.badAEAD.Add(1)
			continue
		}
		if gotFlags != udpFlagSYNACK {
			c.drops.badFlags.Add(1)
			continue
		}

		rtt := time.Duration(0)
		if !retried {
			rtt = c.now().Sub(sendTime)
			if rtt <= 0 {
				// Coarse OS clocks (e.g. Windows loopback) can observe a zero delta;
				// keep non-retried RTT > 0 so FailoverRouter seeds minRTT rather than
				// treating it as unmeasured (0 is reserved for retried handshakes).
				rtt = time.Microsecond
			}
		}
		ackPkt := sealUDP(c.aead, c.psk, c.sid, udpFlagACK, dirClientToSv, randomCoverPayload())
		if _, err := c.raw.WriteTo(ackPkt, c.targetAddr(addr)); err != nil {
			c.drops.writeError.Add(1)
			return 0, err
		}
		return rtt, nil
	}
}

func (c *clientUDPConn) pushProbe(msg udpProbeMsg) {
	select {
	case c.probeCh <- msg:
	default:
		select {
		case <-c.probeCh:
			c.drops.probeQueueDrop.Add(1)
		default:
		}
		select {
		case c.probeCh <- msg:
		default:
			c.drops.probeQueueDrop.Add(1)
		}
	}
}

// Probe sends an out-of-band encrypted health probe and waits for the matching
// echoed response on probeCh without interfering with KCP's ReadFrom loop.
func (c *clientUDPConn) Probe(done <-chan struct{}, timeout time.Duration, ts uint64, advised uint32) (udpProbeMsg, error) {
	dst := c.targetAddr(c.kcpAddr)
	if dst == nil {
		return udpProbeMsg{}, errors.New("nil UDP target address")
	}
	pkt := sealUDP(c.aead, c.psk, c.sid, udpFlagDATA, dirClientToSv, encodeUDPProbePayload(ts, advised))
	if _, err := c.raw.WriteTo(pkt, dst); err != nil {
		c.drops.writeError.Add(1)
		return udpProbeMsg{}, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return udpProbeMsg{}, net.ErrClosed
		case <-c.done:
			return udpProbeMsg{}, net.ErrClosed
		case <-timer.C:
			return udpProbeMsg{}, fmt.Errorf("udp probe timeout after %v", timeout)
		case msg := <-c.probeCh:
			if msg.timestamp == ts && msg.advisedRateBps == advised {
				return msg, nil
			}
		}
	}
}

func (c *clientUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.raw.ReadFrom(c.buf)
		if err != nil {
			return 0, nil, err
		}
		sid, _, ok := unmaskUDPHeader(c.psk, c.buf[:n], c.aead.Overhead())
		if !ok {
			c.drops.badHeader.Add(1)
			continue
		}
		if sid != c.sid {
			c.drops.unknownSID.Add(1)
			continue
		}
		gotFlags, plain, err := openUDP(c.aead, c.buf[:n], dirSvToClient)
		if err != nil {
			c.drops.badAEAD.Add(1)
			continue
		}
		if gotFlags != udpFlagDATA {
			c.drops.badFlags.Add(1)
			continue
		}
		innerType, body, ok := decodeUDPDataInner(plain)
		if !ok {
			c.drops.badInner.Add(1)
			continue
		}
		switch innerType {
		case udpInnerProbe:
			if msg, ok := decodeUDPProbeBody(body); ok {
				c.pushProbe(msg)
			} else {
				c.drops.badInner.Add(1)
			}
			continue
		case udpInnerData:
			if c.hop.Enabled() {
				addr = c.kcpAddr
			}
			return copy(p, body), addr, nil
		default:
			c.drops.badInner.Add(1)
			continue
		}
	}
}

func (c *clientUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	addr = c.targetAddr(addr)
	pkt := sealUDP(c.aead, c.psk, c.sid, udpFlagDATA, dirClientToSv, encodeUDPDataPayload(p))
	if _, err := c.raw.WriteTo(pkt, addr); err != nil {
		c.drops.writeError.Add(1)
		return 0, err
	}
	return len(p), nil
}

// Stats returns the client UDP socket's drop counters and current hop bucket state.
func (c *clientUDPConn) Stats() ClientUDPStats {
	if c == nil {
		return ClientUDPStats{}
	}
	st := ClientUDPStats{
		Drops:      c.drops.snapshot(),
		HopEnabled: c.hop.Enabled(),
		HopPortMin: c.hop.PortMin,
		HopPortMax: c.hop.PortMax,
		HopSeconds: c.hop.HopSeconds,
	}
	if st.HopEnabled {
		bucket := c.hop.Bucket(c.now())
		st.CurrentBucket = bucket
		st.CurrentPort = c.hop.PortForBucket(bucket)
	}
	return st
}

func (c *clientUDPConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return c.raw.Close()
}
func (c *clientUDPConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *clientUDPConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *clientUDPConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *clientUDPConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
