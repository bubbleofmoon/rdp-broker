//go:build nativeudp

package nativeudp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeAddr string

func (a fakeAddr) Network() string { return "udp" }
func (a fakeAddr) String() string  { return string(a) }

type incomingPacket struct {
	data []byte
	src  net.Addr
}

type faultPacketConn struct {
	local       net.Addr
	in          chan incomingPacket
	peer        *faultPacketConn
	drop        atomic.Bool
	errOut      atomic.Bool
	errDeadline atomic.Bool

	mu       sync.Mutex
	deadline time.Time
	notify   chan struct{}
	closed   bool
}

func newFaultPair() (*faultPacketConn, *faultPacketConn) {
	a := &faultPacketConn{local: fakeAddr("client"), in: make(chan incomingPacket, 128), notify: make(chan struct{})}
	b := &faultPacketConn{local: fakeAddr("server"), in: make(chan incomingPacket, 128), notify: make(chan struct{})}
	a.peer = b
	b.peer = a
	return a, b
}

func (c *faultPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		closed := c.closed
		dl := c.deadline
		notify := c.notify
		c.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}
		var timer *time.Timer
		var timeoutCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, osTimeoutErr{}
			}
			timer = time.NewTimer(rem)
			timeoutCh = timer.C
		}
		select {
		case pkt := <-c.in:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, pkt.src, nil
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
		case <-timeoutCh:
			return 0, nil, osTimeoutErr{}
		}
	}
}

func (c *faultPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.errOut.Load() {
		return 0, errors.New("injected write error")
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if c.drop.Load() {
		return len(p), nil
	}
	cp := append([]byte(nil), p...)
	select {
	case c.peer.in <- incomingPacket{data: cp, src: c.local}:
	default:
	}
	return len(p), nil
}

func (c *faultPacketConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.notify)
		c.notify = make(chan struct{})
	}
	c.mu.Unlock()
	return nil
}

func (c *faultPacketConn) LocalAddr() net.Addr           { return c.local }
func (c *faultPacketConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *faultPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	close(c.notify)
	c.notify = make(chan struct{})
	c.mu.Unlock()
	return nil
}
func (c *faultPacketConn) SetWriteDeadline(time.Time) error {
	if c.errDeadline.Load() {
		return errors.New("deadline failed")
	}
	return nil
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)}
}

func (fc *fakeClock) Now() time.Time {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return fc.now
}

func (fc *fakeClock) Advance(d time.Duration) {
	fc.mu.Lock()
	fc.now = fc.now.Add(d)
	fc.mu.Unlock()
}

func makeTLSExportPair(t *testing.T) (ExportKeyingMaterialFunc, ExportKeyingMaterialFunc) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()
	cConn := tls.Client(cRaw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	sConn := tls.Server(sRaw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	errCh := make(chan error, 2)
	go func() { errCh <- sConn.Handshake() }()
	go func() { errCh <- cConn.Handshake() }()
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
	cs := cConn.ConnectionState()
	scs := sConn.ConnectionState()
	return cs.ExportKeyingMaterial, scs.ExportKeyingMaterial
}

func makeEKMPair(t *testing.T, sessionID uint32) (*Codec, *Codec) {
	t.Helper()
	cExp, sExp := makeTLSExportPair(t)
	cs, err := NewSessionKeySource(cExp, sessionID, false)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := NewSessionKeySource(sExp, sessionID, true)
	if err != nil {
		t.Fatal(err)
	}
	cc, _, err := cs.NextCodec()
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := ss.NextCodec()
	if err != nil {
		t.Fatal(err)
	}
	return cc, sc
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("timed out waiting for condition")
}

func TestCodecReorderReplayTamperEpochAndExhaustion(t *testing.T) {
	cExp, sExp := makeTLSExportPair(t)
	cs, err := NewSessionKeySource(cExp, 42, false)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := NewSessionKeySource(sExp, 42, true)
	if err != nil {
		t.Fatal(err)
	}
	cc, e1, err := cs.NextCodec()
	if err != nil || e1 != 1 {
		t.Fatalf("epoch1: %d %v", e1, err)
	}
	sc, _, err := ss.NextCodec()
	if err != nil {
		t.Fatal(err)
	}
	epoch2C, e2, err := cs.NextCodec()
	if err != nil || e2 != 2 {
		t.Fatalf("epoch2: %d %v", e2, err)
	}
	wrongC, _ := makeEKMPair(t, 99)

	f1, _, err := cc.Seal(nil, 7, []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	f2, _, err := cc.Seal(nil, 7, []byte("two"))
	if err != nil {
		t.Fatal(err)
	}

	flow, seq, plain, err := sc.Open(nil, f2)
	if err != nil || flow != 7 || seq != 2 || string(plain) != "two" {
		t.Fatalf("open f2: flow=%d seq=%d plain=%q err=%v", flow, seq, plain, err)
	}

	tampered := append([]byte(nil), f1...)
	tampered[len(tampered)-1] ^= 0xff
	if _, _, _, err := sc.Open(nil, tampered); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed, got %v", err)
	}
	flow, seq, plain, err = sc.Open(nil, f1)
	if err != nil || flow != 7 || seq != 1 || string(plain) != "one" {
		t.Fatalf("real f1 after tamper failed: flow=%d seq=%d plain=%q err=%v", flow, seq, plain, err)
	}

	if _, _, _, err := sc.Open(nil, f1); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay, got %v", err)
	}

	e2Frame, _, err := epoch2C.Seal(nil, 7, []byte("epoch2"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := sc.Open(nil, e2Frame); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected epoch mismatch auth failure, got %v", err)
	}

	badFrame, _, err := wrongC.Seal(nil, 7, []byte("bad"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := sc.Open(nil, badFrame); !errors.Is(err, ErrSessionMismatch) {
		t.Fatalf("expected ErrSessionMismatch, got %v", err)
	}

	var latest []byte
	for i := 0; i < 66; i++ {
		latest, _, err = cc.Seal(nil, 7, []byte("fwd"))
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := sc.Open(nil, latest); err != nil {
		t.Fatalf("open latest failed: %v", err)
	}
	if _, _, _, err := sc.Open(nil, f2); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected stale f2 rejected, got %v", err)
	}

	cc.sendSeq.Store(math.MaxUint64 - 1)
	if _, seq, err := cc.Seal(nil, 7, []byte("last")); err != nil || seq != math.MaxUint64 {
		t.Fatalf("expected MaxUint64 seal, seq=%d err=%v", seq, err)
	}
	for i := 0; i < 2; i++ {
		if _, _, err := cc.Seal(nil, 7, []byte("over")); !errors.Is(err, ErrSeqExhausted) {
			t.Fatalf("iter %d expected permanent ErrSeqExhausted, got %v", i, err)
		}
	}

	cs.nextEpoch.Store(math.MaxUint32)
	if _, _, err := cs.NextCodec(); !errors.Is(err, ErrEpochExhausted) {
		t.Fatalf("expected ErrEpochExhausted, got %v", err)
	}
}

func TestPathBidirectionalQualifyProbeGuardsAndBlackhole(t *testing.T) {
	cc, sc := makeEKMPair(t, 1234)
	cConn, sConn := newFaultPair()
	fc := newFakeClock()
	cfg := Config{MaxPayload: 1200, Cooldown: 10 * time.Second, WriteTimeout: time.Second, Now: fc.Now}

	cp, err := NewPath(cConn, sConn.local, cc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := NewPath(sConn, cConn.local, sc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	defer sp.Close()

	if got := cp.TrySend(1, []byte("early")); got != RejectedBeforeSubmit {
		t.Fatalf("before qualify got %v, want RejectedBeforeSubmit", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvRecv := make(chan Datagram, 4)
	cliRecv := make(chan Datagram, 4)
	go func() {
		for {
			dg, err := sp.Receive(ctx)
			if err != nil {
				return
			}
			srvRecv <- dg
		}
	}()
	go func() {
		for {
			dg, err := cp.Receive(ctx)
			if err != nil {
				return
			}
			cliRecv <- dg
		}
	}()

	cGen, ok := cp.Controller().StartQualifying()
	if !ok {
		t.Fatal("client StartQualifying failed")
	}
	if err := cp.SendProbe(); err != nil {
		t.Fatal(err)
	}
	if err := cp.SendProbe(); !errors.Is(err, ErrProbePending) {
		t.Fatalf("expected ErrProbePending while probe active, got %v", err)
	}
	fc.Advance(cp.Controller().BlackholeBudget() + time.Millisecond)
	if !cp.Controller().CheckBlackhole() {
		t.Fatal("expected unready peer in StateTCP not to answer probe")
	}
	fc.Advance(10 * time.Second)
	if !cp.Controller().TryEndCooldown() {
		t.Fatal("expected cooldown expiry")
	}

	sGen, ok := sp.Controller().StartQualifying()
	if !ok {
		t.Fatal("server StartQualifying failed")
	}
	cGen, ok = cp.Controller().StartQualifying()
	if !ok {
		t.Fatal("client second StartQualifying failed")
	}
	if err := cp.SendProbe(); err != nil {
		t.Fatal(err)
	}
	fc.Advance(180 * time.Millisecond)
	waitUntil(t, func() bool { return cp.Controller().State() == StateNative })
	if cp.Controller().OnProbeAck(cGen, 999999) {
		t.Fatal("wrong probe token accepted")
	}

	if err := sp.SendProbe(); err != nil {
		t.Fatal(err)
	}
	fc.Advance(180 * time.Millisecond)
	waitUntil(t, func() bool { return sp.Controller().State() == StateNative })
	if sGen == 0 {
		t.Fatal("unexpected zero server generation")
	}

	if got := cp.TrySend(1, []byte("hello")); got != Submitted {
		t.Fatalf("client send got %v, want Submitted", got)
	}
	if got := sp.TrySend(1, []byte("world")); got != Submitted {
		t.Fatalf("server send got %v, want Submitted", got)
	}
	if dg := <-srvRecv; dg.Flow != 1 || !bytes.Equal(dg.Payload, []byte("hello")) {
		t.Fatalf("unexpected server datagram: %+v", dg)
	}
	if dg := <-cliRecv; dg.Flow != 1 || !bytes.Equal(dg.Payload, []byte("world")) {
		t.Fatalf("unexpected client datagram: %+v", dg)
	}

	cConn.drop.Store(true)
	if err := cp.SendProbe(); err != nil {
		t.Fatal(err)
	}
	if got := sp.TrySend(2, []byte("inbound-still-works")); got != Submitted {
		t.Fatalf("server inbound send got %v", got)
	}
	<-cliRecv
	fc.Advance(cp.Controller().BlackholeBudget())
	if !cp.Controller().CheckBlackhole() {
		t.Fatal("asymmetric outbound blackhole was masked by inbound app datagram")
	}
	if cp.Controller().State() != StateCooldown {
		t.Fatalf("expected StateCooldown, got %v", cp.Controller().State())
	}

	fc.Advance(10 * time.Second)
	if !cp.Controller().TryEndCooldown() || cp.Controller().State() != StateTCP {
		t.Fatal("expected cooldown to end into StateTCP")
	}
	oldGen := cp.Controller().Generation()
	newGen, _ := cp.Controller().StartQualifying()
	_, tok, _ := cp.Controller().BeginProbe()
	if !cp.Controller().OnProbeAck(newGen, tok) {
		t.Fatal("new generation probe ack failed")
	}
	if cp.Controller().DegradeIfGeneration(oldGen) {
		t.Fatal("stale generation degraded active generation")
	}

	cConn.drop.Store(false)
	cConn.errDeadline.Store(true)
	if got := cp.TrySend(1, []byte("dl")); got != RejectedBeforeSubmit {
		t.Fatalf("deadline error got %v, want RejectedBeforeSubmit", got)
	}
	cConn.errDeadline.Store(false)

	newGen, _ = func() (uint64, bool) {
		fc.Advance(10 * time.Second)
		cp.Controller().TryEndCooldown()
		return cp.Controller().StartQualifying()
	}()
	_, tok, _ = cp.Controller().BeginProbe()
	cp.Controller().OnProbeAck(newGen, tok)

	cConn.errOut.Store(true)
	if got := cp.TrySend(1, []byte("err")); got != Uncertain {
		t.Fatalf("write error got %v, want Uncertain", got)
	}
	if cp.Controller().State() != StateCooldown {
		t.Fatalf("expected StateCooldown after Uncertain, got %v", cp.Controller().State())
	}
	cConn.errOut.Store(false)

	fc.Advance(10 * time.Second)
	cp.Controller().TryEndCooldown()
	newGen, _ = cp.Controller().StartQualifying()
	_, tok, _ = cp.Controller().BeginProbe()
	cp.Controller().OnProbeAck(newGen, tok)
	cc.sendSeq.Store(math.MaxUint64)
	if got := cp.TrySend(1, []byte("exhaust")); got != RejectedBeforeSubmit {
		t.Fatalf("exhausted send got %v, want RejectedBeforeSubmit", got)
	}
	if cp.Controller().State() != StateClosed {
		t.Fatalf("expected StateClosed after exhaustion, got %v", cp.Controller().State())
	}
}

func TestPathReceiveGuardsCancellationAndValidation(t *testing.T) {
	cc, sc := makeEKMPair(t, 777)
	cConn, sConn := newFaultPair()

	if _, err := NewPath(cConn, sConn.local, cc, Config{MaxPayload: MinPayload - 1}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for tiny MaxPayload, got %v", err)
	}
	if _, err := NewPath(cConn, sConn.local, cc, Config{MaxPayload: MaxPayloadLimit + 1}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for huge MaxPayload, got %v", err)
	}
	if _, err := NewPath(cConn, sConn.local, cc, Config{Cooldown: -time.Second}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for negative Cooldown, got %v", err)
	}

	sp, err := NewPath(sConn, cConn.local, sc, Config{MaxPayload: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()

	blocked := make(chan struct{})
	rCtx, rCancel := context.WithCancel(context.Background())
	go func() {
		defer close(blocked)
		_, _ = sp.Receive(rCtx)
	}()
	time.Sleep(15 * time.Millisecond)
	if _, err := sp.Receive(context.Background()); !errors.Is(err, ErrConcurrentReceive) {
		t.Fatalf("expected ErrConcurrentReceive, got %v", err)
	}
	rCancel()
	<-blocked

	spoof, _, err := cc.Seal(nil, 5, []byte("spoof"))
	if err != nil {
		t.Fatal(err)
	}
	sConn.in <- incomingPacket{data: spoof, src: fakeAddr("attacker")}

	big, _, err := cc.Seal(nil, 5, make([]byte, 65))
	if err != nil {
		t.Fatal(err)
	}
	sConn.in <- incomingPacket{data: big, src: cConn.local}

	early, _, err := cc.Seal(nil, 5, []byte("early"))
	if err != nil {
		t.Fatal(err)
	}
	sConn.in <- incomingPacket{data: early, src: cConn.local}
	dropCtx, dropCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	_, err = sp.Receive(dropCtx)
	dropCancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected early/spoof/oversized packets dropped before native, got %v", err)
	}

	valid, _, err := cc.Seal(nil, 5, []byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	gen, _ := sp.Controller().StartQualifying()
	_, tok, _ := sp.Controller().BeginProbe()
	if !sp.Controller().OnProbeAck(gen, tok) {
		t.Fatal("OnProbeAck failed")
	}
	sConn.in <- incomingPacket{data: valid, src: cConn.local}

	reuseCtx, reuseCancel := context.WithTimeout(context.Background(), time.Second)
	defer reuseCancel()
	dg, err := sp.Receive(reuseCtx)
	if err != nil {
		t.Fatalf("receive after prior cancel failed: %v", err)
	}
	if dg.Flow != 5 || string(dg.Payload) != "ok" {
		t.Fatalf("unexpected datagram: %+v", dg)
	}
}

func TestPathRunLivenessAndConcurrentRace(t *testing.T) {
	cc, sc := makeEKMPair(t, 555)
	cConn, sConn := newFaultPair()
	cp, err := NewPath(cConn, sConn.local, cc, Config{Cooldown: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	sp, err := NewPath(sConn, cConn.local, sc, Config{Cooldown: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	sp.Controller().StartQualifying()

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		cp.RunLiveness(ctx, 10*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		for {
			if _, err := sp.Receive(ctx); err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			if _, err := cp.Receive(ctx); err != nil {
				return
			}
		}
	}()

	waitUntil(t, func() bool { return cp.Controller().State() == StateNative })
	for i := 0; i < 64; i++ {
		_ = cp.TrySend(3, []byte("payload"))
	}
	cancel()
	_ = cp.Close()
	_ = sp.Close()
	wg.Wait()
}
