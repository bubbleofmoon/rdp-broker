package transport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

// memPacketHub is an in-memory PacketConn registry adapter implementing
// packetListener so hop_pool and hop-routing tests run deterministically
// without scanning or colliding on real OS UDP ports.
type memPacketHub struct {
	mu       sync.Mutex
	conns    map[uint16]*memPacketConn
	nextPort uint16
}

func newMemPacketHub() *memPacketHub {
	return &memPacketHub{
		conns:    make(map[uint16]*memPacketConn),
		nextPort: 10000,
	}
}

func (h *memPacketHub) ListenPacket(_, addr string) (net.PacketConn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ip = net.ParseIP("127.0.0.1")
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	port := uint16(p)
	if port == 0 {
		for {
			cand := h.nextPort
			h.nextPort++
			if h.nextPort < 10000 {
				h.nextPort = 10000
			}
			if _, used := h.conns[cand]; !used {
				port = cand
				break
			}
		}
	} else if _, used := h.conns[port]; used {
		return nil, fmt.Errorf("bind %s: address already in use", addr)
	}
	c := &memPacketConn{
		hub:   h,
		port:  port,
		local: &net.UDPAddr{IP: ip, Port: int(port)},
		rxCh:  make(chan memDatagram, 512),
		done:  make(chan struct{}),
	}
	h.conns[port] = c
	return c, nil
}

func (h *memPacketHub) BoundPortsInRange(minPort, maxPort uint16, exclude ...uint16) []uint16 {
	skip := make(map[uint16]bool, len(exclude))
	for _, p := range exclude {
		skip[p] = true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []uint16
	for p := range h.conns {
		if p >= minPort && p <= maxPort && !skip[p] {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (h *memPacketHub) IsBound(port uint16) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.conns[port]
	return ok
}

type memDatagram struct {
	data []byte
	from net.Addr
}

type memPacketConn struct {
	hub      *memPacketHub
	port     uint16
	local    *net.UDPAddr
	rxCh     chan memDatagram
	done     chan struct{}
	once     sync.Once
	dlMu     sync.Mutex
	readDL   time.Time
	dlNotify chan struct{}
}

func (c *memPacketConn) LocalAddr() net.Addr { return c.local }

func (c *memPacketConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.hub.mu.Lock()
		if cur, ok := c.hub.conns[c.port]; ok && cur == c {
			delete(c.hub.conns, c.port)
		}
		c.hub.mu.Unlock()
	})
	return nil
}

func (c *memPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

func (c *memPacketConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDL = t
	if c.dlNotify != nil {
		close(c.dlNotify)
		c.dlNotify = nil
	}
	c.dlMu.Unlock()
	return nil
}

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.dlMu.Lock()
		dl := c.readDL
		if c.dlNotify == nil {
			c.dlNotify = make(chan struct{})
		}
		notify := c.dlNotify
		c.dlMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, timeoutNetErr{}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case d := <-c.rxCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, d.data)
			return n, d.from, nil
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return 0, nil, timeoutNetErr{}
		}
	}
}

func (c *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok || ua == nil {
		return 0, errors.New("memPacketConn requires *net.UDPAddr")
	}
	c.hub.mu.Lock()
	dst := c.hub.conns[uint16(ua.Port)]
	c.hub.mu.Unlock()
	if dst == nil {
		return len(p), nil
	}
	select {
	case <-dst.done:
	case dst.rxCh <- memDatagram{data: append([]byte(nil), p...), from: c.local}:
	default:
	}
	return len(p), nil
}

func specHopPort(key [32]byte, portMin, portMax uint16, bucket uint64) uint16 {
	var msg [15]byte
	copy(msg[:7], "udp-hop")
	binary.BigEndian.PutUint64(msg[7:], bucket)
	m := hmac.New(sha256.New, key[:])
	m.Write(msg[:])
	digest := m.Sum(nil)
	span := uint64(portMax-portMin) + 1
	return portMin + uint16(binary.BigEndian.Uint64(digest[0:8])%span)
}

func TestHopSchedule(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 0x10)
	}

	disabled := []hopSchedule{
		{},
		{Key: key, PortMin: 0, PortMax: 42199, HopSeconds: 180},
		{Key: key, PortMin: 42100, PortMax: 42100, HopSeconds: 180},
		{Key: key, PortMin: 42199, PortMax: 42100, HopSeconds: 180},
		{Key: key, PortMin: 42100, PortMax: 42199, HopSeconds: 0},
	}
	for i, s := range disabled {
		if s.Enabled() {
			t.Fatalf("case %d: Enabled() = true, want false (%+v)", i, s)
		}
		if p := s.PortForBucket(42); p != 0 {
			t.Fatalf("case %d: disabled PortForBucket = %d, want 0", i, p)
		}
		if w := s.WindowPorts(time.Unix(1_700_000_000, 0)); w != ([3]uint16{}) {
			t.Fatalf("case %d: disabled WindowPorts = %v, want [0 0 0]", i, w)
		}
	}

	sched := hopSchedule{
		Key:        key,
		PortMin:    42100,
		PortMax:    42199,
		HopSeconds: 180,
	}
	if !sched.Enabled() {
		t.Fatal("Enabled() = false, want true")
	}

	tBefore := time.Unix(180*1000-1, 999_999_999).In(time.FixedZone("UTC+8", 8*3600))
	tExact := time.Unix(180*1000, 0).In(time.FixedZone("UTC-5", -5*3600))
	if got := sched.Bucket(tBefore); got != 999 {
		t.Fatalf("Bucket(tBefore) = %d, want 999", got)
	}
	if got := sched.Bucket(tExact); got != 1000 {
		t.Fatalf("Bucket(tExact) = %d, want 1000", got)
	}

	seen := make(map[uint16]bool)
	for b := uint64(0); b < 200; b++ {
		got := sched.PortForBucket(b)
		want := specHopPort(key, 42100, 42199, b)
		if got != want {
			t.Fatalf("PortForBucket(%d) = %d, want %d", b, got, want)
		}
		if got < 42100 || got > 42199 {
			t.Fatalf("PortForBucket(%d) = %d out of range [42100, 42199]", b, got)
		}
		seen[got] = true
	}
	if len(seen) < 20 {
		t.Fatalf("expected broad distribution across 200 buckets, got only %d distinct ports", len(seen))
	}

	wantWin := [3]uint16{
		specHopPort(key, 42100, 42199, 999),
		specHopPort(key, 42100, 42199, 1000),
		specHopPort(key, 42100, 42199, 1001),
	}
	if got := sched.WindowPorts(tExact); got != wantWin {
		t.Fatalf("WindowPorts(1000) = %v, want %v", got, wantWin)
	}

	wantZero := [3]uint16{
		specHopPort(key, 42100, 42199, 0),
		specHopPort(key, 42100, 42199, 0),
		specHopPort(key, 42100, 42199, 1),
	}
	if got := sched.WindowPorts(time.Unix(0, 0)); got != wantZero {
		t.Fatalf("WindowPorts(0) = %v, want %v", got, wantZero)
	}
}

func TestHopScheduleFromGrant(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(0x30 + i)
	}

	disabled := proto.SessionGrant{
		Version:    proto.GrantVersion,
		Flags:      proto.GrantFlagUDP,
		SessionID:  0x11223344,
		UDPKey:     key,
		PortMin:    42100,
		PortMax:    42199,
		HopSeconds: 180,
	}
	if got := hopScheduleFromGrant(disabled); got != (hopSchedule{}) || got.Enabled() {
		t.Fatalf("hopScheduleFromGrant(disabled) = %+v, want zero value", got)
	}

	enabled := proto.SessionGrant{
		Version:    proto.GrantVersion,
		Flags:      proto.GrantFlagUDP | proto.GrantFlagHop,
		SessionID:  0x11223344,
		UDPKey:     key,
		PortMin:    42100,
		PortMax:    42199,
		HopSeconds: 60,
	}
	want := hopSchedule{
		Key:        key,
		PortMin:    42100,
		PortMax:    42199,
		HopSeconds: 60,
	}
	if got := hopScheduleFromGrant(enabled); got != want || !got.Enabled() {
		t.Fatalf("hopScheduleFromGrant(enabled) = %+v, want %+v", got, want)
	}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{t: t}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func sortedUniquePorts(win [3]uint16) []uint16 {
	m := make(map[uint16]bool, 3)
	var out []uint16
	for _, p := range win {
		if p != 0 && !m[p] {
			m[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func unionPorts(wins ...[3]uint16) []uint16 {
	m := make(map[uint16]bool)
	var out []uint16
	for _, w := range wins {
		for _, p := range w {
			if p != 0 && !m[p] {
				m[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func waitHubPorts(t *testing.T, hub *memPacketHub, minPort, maxPort uint16, want []uint16, exclude ...uint16) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		got := hub.BoundPortsInRange(minPort, maxPort, exclude...)
		if slices.Equal(got, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("hub bound ports in %d..%d (excl %v) = %v, want %v", minPort, maxPort, exclude, got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestServerUDPRouterHopWindowAndPerSocketReply(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	srvRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	var logBuf syncLogBuf
	router := newServerUDPRouter(srvRaw, serverUDPRouterInternalOpts{
		ServerUDPRouterOptions: ServerUDPRouterOptions{
			Logger: log.New(&logBuf, "", 0),
		},
		Now:          clk.Now,
		ListenPacket: hub.ListenPacket,
		TickInterval: 10 * time.Millisecond,
	})
	defer router.Close()

	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	sched := hopSchedule{
		Key:        key,
		PortMin:    42100,
		PortMax:    42199,
		HopSeconds: 10,
	}
	sid := uint32(0x22334455)
	vc, err := router.registerWithHop(sid, key, sched)
	if err != nil {
		t.Fatalf("registerWithHop: %v", err)
	}

	win := sched.WindowPorts(clk.Now())
	wantPorts := sortedUniquePorts(win)
	if len(wantPorts) < 2 {
		t.Fatalf("test expected distinct window ports, got %v", win)
	}
	if got := hub.BoundPortsInRange(42100, 42199); !slices.Equal(got, wantPorts) {
		t.Fatalf("bound ports = %v, want %v (logs=%s)", got, wantPorts, logBuf.String())
	}

	cliRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	cli, err := newClientUDPConn(cliRaw, sid, key, clientUDPOptions{})
	if err != nil {
		t.Fatal(err)
	}

	for i, targetPort := range win {
		dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(targetPort)}
		msg := fmt.Sprintf("hop-msg-%d", i)
		if _, err := cli.WriteTo([]byte(msg), dst); err != nil {
			t.Fatalf("WriteTo port %d: %v", targetPort, err)
		}
		if got := readWithTimeout(t, vc); string(got) != msg {
			t.Fatalf("server got %q, want %q", got, msg)
		}

		// Inject unauthenticated/reflected/unknown packets on another bound port.
		otherPort := win[(i+1)%3]
		otherDst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(otherPort)}
		var badKey [32]byte
		_, _ = rand.Read(badKey[:])
		badRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		badCli, _ := newClientUDPConn(badRaw, sid, badKey, clientUDPOptions{})
		_, _ = badCli.WriteTo([]byte("forged"), otherDst)
		_, _ = badRaw.WriteTo(sealUDP(cli.aead, cli.psk, sid, udpFlagDATA, dirSvToClient, []byte("reflected")), otherDst)
		unknownCli, _ := newClientUDPConn(badRaw, 0xdeadc0de, badKey, clientUDPOptions{})
		_, _ = unknownCli.WriteTo([]byte("unknown-sid"), otherDst)

		_ = badRaw.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var probeBuf [64]byte
		if n, _, rerr := badRaw.ReadFrom(probeBuf[:]); rerr == nil {
			_ = badRaw.Close()
			t.Fatalf("hop port %d amplified %d bytes on bad packet", otherPort, n)
		}
		_ = badRaw.Close()

		replyMsg := fmt.Sprintf("reply-%d", i)
		if _, err := vc.WriteTo([]byte(replyMsg), nil); err != nil {
			t.Fatalf("vc.WriteTo: %v", err)
		}
		buf := make([]byte, 128)
		_ = cli.SetReadDeadline(time.Now().Add(time.Second))
		n, srcAddr, err := cli.ReadFrom(buf)
		if err != nil {
			t.Fatalf("cli.ReadFrom for port %d: %v", targetPort, err)
		}
		if string(buf[:n]) != replyMsg {
			t.Fatalf("client got %q, want %q", buf[:n], replyMsg)
		}
		udpSrc, ok := srcAddr.(*net.UDPAddr)
		if !ok || udpSrc.Port != int(targetPort) {
			t.Fatalf("reply came from %v, want port %d", srcAddr, targetPort)
		}
	}
}

func TestServerUDPRouterRefCountingAndRotation(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	srvRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0)
	clk := newFakeClock(t0)
	router := newServerUDPRouter(srvRaw, serverUDPRouterInternalOpts{
		Now:          clk.Now,
		ListenPacket: hub.ListenPacket,
		TickInterval: 10 * time.Millisecond,
	})
	defer router.Close()

	var key1 [32]byte
	key1[0] = 1
	sched1 := hopSchedule{Key: key1, PortMin: 42100, PortMax: 42109, HopSeconds: 10}
	win1 := sched1.WindowPorts(t0)

	var key2 [32]byte
	var sched2 hopSchedule
	var win2 [3]uint16
	var sharedPort, excl1Port uint16
	for cand := byte(2); cand < 255; cand++ {
		key2[0] = cand
		sched2 = hopSchedule{Key: key2, PortMin: 42100, PortMax: 42109, HopSeconds: 10}
		win2 = sched2.WindowPorts(t0)
		in1, in2 := map[uint16]bool{}, map[uint16]bool{}
		for _, p := range win1 {
			in1[p] = true
		}
		for _, p := range win2 {
			in2[p] = true
		}
		sharedPort, excl1Port = 0, 0
		for p := range in1 {
			if in2[p] {
				sharedPort = p
			} else {
				excl1Port = p
			}
		}
		hasExcl2 := false
		for p := range in2 {
			if !in1[p] {
				hasExcl2 = true
			}
		}
		if sharedPort != 0 && excl1Port != 0 && hasExcl2 {
			break
		}
	}
	if sharedPort == 0 || excl1Port == 0 {
		t.Fatal("failed to construct overlapping schedules")
	}

	if _, err := router.registerWithHop(0x10000001, key1, sched1); err != nil {
		t.Fatal(err)
	}
	vc2, err := router.registerWithHop(0x10000002, key2, sched2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := router.registerWithHop(0x10000002, key2, sched2); err == nil {
		t.Fatal("duplicate registerWithHop succeeded, want error")
	}

	wantBoth := unionPorts(win1, win2)
	waitHubPorts(t, hub, 42100, 42109, wantBoth)

	router.unregister(0x10000001)
	wantOnly2 := sortedUniquePorts(win2)
	waitHubPorts(t, hub, 42100, 42109, wantOnly2)
	if hub.IsBound(excl1Port) {
		t.Fatalf("exclusive port %d stayed bound after unregister", excl1Port)
	}
	if !hub.IsBound(sharedPort) {
		t.Fatalf("shared port %d closed prematurely", sharedPort)
	}

	cliRaw, _ := hub.ListenPacket("udp", "127.0.0.1:0")
	defer cliRaw.Close()
	cli2, _ := newClientUDPConn(cliRaw, 0x10000002, key2, clientUDPOptions{})
	if _, err := cli2.WriteTo([]byte("still-alive"), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(sharedPort)}); err != nil {
		t.Fatal(err)
	}
	if got := readWithTimeout(t, vc2); string(got) != "still-alive" {
		t.Fatalf("vc2 got %q", got)
	}

	clk.Advance(10 * time.Second)
	waitHubPorts(t, hub, 42100, 42109, sortedUniquePorts(sched2.WindowPorts(clk.Now())))

	clk.Advance(30 * time.Second)
	wantLater := sortedUniquePorts(sched2.WindowPorts(clk.Now()))
	waitHubPorts(t, hub, 42100, 42109, wantLater)

	if err := router.Close(); err != nil {
		t.Fatalf("router.Close: %v", err)
	}
	if got := hub.BoundPortsInRange(42100, 42109); len(got) != 0 {
		t.Fatalf("bound ports after Close = %v, want empty", got)
	}
}

func TestServerUDPRouterDuplicateWindowAndBasePortSkip(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	t0 := time.Unix(1_700_000_000, 0)
	var key [32]byte
	key[0] = 7
	sched := hopSchedule{Key: key, PortMin: 42120, PortMax: 42121, HopSeconds: 10}
	win := sched.WindowPorts(t0)
	basePort := win[1]

	srvRaw, err := hub.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", basePort))
	if err != nil {
		t.Fatal(err)
	}
	router := newServerUDPRouter(srvRaw, serverUDPRouterInternalOpts{
		Now:          func() time.Time { return t0 },
		ListenPacket: hub.ListenPacket,
		TickInterval: 10 * time.Millisecond,
	})
	defer router.Close()

	var plainKey [32]byte
	plainKey[0] = 9
	plainVC, err := router.registerWithHop(0x20000001, plainKey, hopSchedule{})
	if err != nil {
		t.Fatal(err)
	}
	hopVC, err := router.registerWithHop(0x20000002, key, sched)
	if err != nil {
		t.Fatal(err)
	}

	otherPort := uint16(42120)
	if basePort == 42120 {
		otherPort = 42121
	}
	if win[0] != otherPort && win[1] != otherPort && win[2] != otherPort {
		if got := hub.BoundPortsInRange(42120, 42121, basePort); len(got) != 0 {
			t.Fatalf("bound non-base ports = %v, want empty", got)
		}
	} else {
		waitHubPorts(t, hub, 42120, 42121, []uint16{otherPort}, basePort)
	}

	cliRaw, _ := hub.ListenPacket("udp", "127.0.0.1:0")
	defer cliRaw.Close()
	cliHop, _ := newClientUDPConn(cliRaw, 0x20000002, key, clientUDPOptions{})
	_, _ = cliHop.WriteTo([]byte("on-base"), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(basePort)})
	if got := readWithTimeout(t, hopVC); string(got) != "on-base" {
		t.Fatalf("hopVC got %q", got)
	}
	_, _ = hopVC.WriteTo([]byte("reply-base"), nil)
	buf := make([]byte, 64)
	_ = cliHop.SetReadDeadline(time.Now().Add(time.Second))
	n, src, err := cliHop.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "reply-base" {
		t.Fatalf("cliHop got %q err=%v", buf[:n], err)
	}
	if ua, ok := src.(*net.UDPAddr); !ok || ua.Port != int(basePort) {
		t.Fatalf("reply source = %v, want port %d", src, basePort)
	}

	router.unregister(0x20000002)
	if !hub.IsBound(basePort) {
		t.Fatalf("basePort %d closed on unregister", basePort)
	}
	waitHubPorts(t, hub, 42120, 42121, nil, basePort)

	cliPlain, _ := newClientUDPConn(cliRaw, 0x20000001, plainKey, clientUDPOptions{})
	_, _ = cliPlain.WriteTo([]byte("plain-ok"), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(basePort)})
	if got := readWithTimeout(t, plainVC); string(got) != "plain-ok" {
		t.Fatalf("plainVC got %q", got)
	}
}

func TestServerUDPRouterBindCollisionLoggedGracefully(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	t0 := time.Unix(1_700_000_000, 0)
	var key [32]byte
	key[0] = 11
	sched := hopSchedule{Key: key, PortMin: 42130, PortMax: 42199, HopSeconds: 10}
	win := sched.WindowPorts(t0)
	if win[1] == win[0] || win[1] == win[2] {
		t.Fatalf("expected distinct ports in window, got %v", win)
	}

	blocker, err := hub.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", win[1]))
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()

	srvRaw, _ := hub.ListenPacket("udp", "127.0.0.1:0")
	var logBuf syncLogBuf
	router := newServerUDPRouter(srvRaw, serverUDPRouterInternalOpts{
		ServerUDPRouterOptions: ServerUDPRouterOptions{
			Logger: log.New(&logBuf, "", 0),
		},
		Now:          func() time.Time { return t0 },
		ListenPacket: hub.ListenPacket,
		TickInterval: 10 * time.Millisecond,
	})
	defer router.Close()

	vc, err := router.registerWithHop(0x30000001, key, sched)
	if err != nil {
		t.Fatalf("registerWithHop should survive bind collision, got: %v", err)
	}

	if !bytes.Contains([]byte(logBuf.String()), []byte(fmt.Sprintf("%d", win[1]))) {
		t.Fatalf("expected bind failure on port %d to be logged, logs=%q", win[1], logBuf.String())
	}

	wantActive := sortedUniquePorts([3]uint16{win[0], 0, win[2]})
	waitHubPorts(t, hub, 42130, 42199, wantActive, win[1])

	cliRaw, _ := hub.ListenPacket("udp", "127.0.0.1:0")
	defer cliRaw.Close()
	cli, _ := newClientUDPConn(cliRaw, 0x30000001, key, clientUDPOptions{})
	_, _ = cli.WriteTo([]byte("adjacent-ok"), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(win[2])})
	if got := readWithTimeout(t, vc); string(got) != "adjacent-ok" {
		t.Fatalf("vc got %q", got)
	}
	_, _ = vc.WriteTo([]byte("adjacent-reply"), nil)
	buf := make([]byte, 64)
	_ = cli.SetReadDeadline(time.Now().Add(time.Second))
	n, src, err := cli.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "adjacent-reply" {
		t.Fatalf("cli got %q err=%v", buf[:n], err)
	}
	if ua, ok := src.(*net.UDPAddr); !ok || ua.Port != int(win[2]) {
		t.Fatalf("reply source = %v, want port %d", src, win[2])
	}
}

type syncLogBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncLogBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncLogBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestClientUDPConnHoppingAndKCPNormalization(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	var key [32]byte
	for i := range key {
		key[i] = byte(0x50 + i)
	}
	sched := hopSchedule{Key: key, PortMin: 42150, PortMax: 42199, HopSeconds: 10}
	if _, err := newClientUDPConn(nil, 1, key, clientUDPOptions{Hop: sched}); err == nil {
		t.Fatal("newClientUDPConn(kcpAddr=nil) succeeded, want error")
	}

	t0 := time.Unix(1_700_000_000, 0)
	for i := 0; i < 20; i++ {
		p0 := sched.PortForBucket(sched.Bucket(t0))
		p1 := sched.PortForBucket(sched.Bucket(t0.Add(10 * time.Second)))
		p2 := sched.PortForBucket(sched.Bucket(t0.Add(20 * time.Second)))
		if p0 != p1 && p1 != p2 && p0 != p2 {
			break
		}
		t0 = t0.Add(10 * time.Second)
	}
	clk := newFakeClock(t0)

	ports := []uint16{
		sched.PortForBucket(sched.Bucket(t0)),
		sched.PortForBucket(sched.Bucket(t0.Add(10 * time.Second))),
		sched.PortForBucket(sched.Bucket(t0.Add(20 * time.Second))),
	}

	listeners := make([]net.PacketConn, len(ports))
	for i, p := range ports {
		pc, err := hub.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		listeners[i] = pc
	}

	cliRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	localPort := cliRaw.LocalAddr().(*net.UDPAddr).Port

	kcpAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 3389}
	cli, err := newClientUDPConn(cliRaw, 0x44556677, key, clientUDPOptions{
		Hop:     sched,
		KCPAddr: kcpAddr,
		Now:     clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	for i, wantPort := range ports {
		msg := fmt.Sprintf("bucket-%d", i)
		if _, err := cli.WriteTo([]byte(msg), kcpAddr); err != nil {
			t.Fatalf("WriteTo bucket %d: %v", i, err)
		}

		buf := make([]byte, maxUDPPacket)
		_ = listeners[i].SetReadDeadline(time.Now().Add(time.Second))
		n, src, err := listeners[i].ReadFrom(buf)
		if err != nil {
			t.Fatalf("listener[%d] (port %d) ReadFrom: %v", i, wantPort, err)
		}
		srcUDP := src.(*net.UDPAddr)
		if srcUDP.Port != localPort {
			t.Fatalf("client local socket port changed from %d to %d", localPort, srcUDP.Port)
		}
		_, plain, err := openUDP(cli.aead, buf[:n], dirClientToSv)
		tag, body, ok := decodeUDPDataInner(plain)
		if err != nil || !ok || tag != udpInnerData || string(body) != msg {
			t.Fatalf("listener[%d] openUDP err=%v ok=%v tag=%#x msg=%q", i, err, ok, tag, body)
		}

		badPkt := sealUDP(cli.aead, cli.psk, 0x44556677, udpFlagDATA, dirClientToSv, encodeUDPDataPayload([]byte("reflected")))
		_, _ = listeners[i].WriteTo(badPkt, src)

		replyPkt := sealUDP(cli.aead, cli.psk, 0x44556677, udpFlagDATA, dirSvToClient, encodeUDPDataPayload([]byte("ok-"+msg)))
		if _, err := listeners[i].WriteTo(replyPkt, src); err != nil {
			t.Fatal(err)
		}

		_ = cli.SetReadDeadline(time.Now().Add(time.Second))
		rn, raddr, err := cli.ReadFrom(buf)
		if err != nil {
			t.Fatalf("cli.ReadFrom bucket %d: %v", i, err)
		}
		if string(buf[:rn]) != "ok-"+msg {
			t.Fatalf("cli got %q, want %q", buf[:rn], "ok-"+msg)
		}
		rUDP, ok := raddr.(*net.UDPAddr)
		if !ok || !rUDP.IP.Equal(kcpAddr.IP) || rUDP.Port != kcpAddr.Port {
			t.Fatalf("ReadFrom addr = %v, want normalized kcpAddr %v", raddr, kcpAddr)
		}

		clk.Advance(10 * time.Second)
	}
}

type recordingPacketConn struct {
	net.PacketConn
	mu       sync.Mutex
	dstPorts map[uint16]bool
	srcPorts map[uint16]bool
}

func newRecordingPacketConn(pc net.PacketConn) *recordingPacketConn {
	return &recordingPacketConn{
		PacketConn: pc,
		dstPorts:   make(map[uint16]bool),
		srcPorts:   make(map[uint16]bool),
	}
}

func (r *recordingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if ua, ok := addr.(*net.UDPAddr); ok && ua.Port > 0 {
		r.mu.Lock()
		r.dstPorts[uint16(ua.Port)] = true
		r.mu.Unlock()
	}
	return r.PacketConn.WriteTo(p, addr)
}

func (r *recordingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := r.PacketConn.ReadFrom(p)
	if err == nil {
		if ua, ok := addr.(*net.UDPAddr); ok && ua.Port > 0 {
			r.mu.Lock()
			r.srcPorts[uint16(ua.Port)] = true
			r.mu.Unlock()
		}
	}
	return n, addr, err
}

func (r *recordingPacketConn) Reset() {
	r.mu.Lock()
	clear(r.dstPorts)
	clear(r.srcPorts)
	r.mu.Unlock()
}

func (r *recordingPacketConn) Snapshot() (dst, src []uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for p := range r.dstPorts {
		dst = append(dst, p)
	}
	for p := range r.srcPorts {
		src = append(src, p)
	}
	sort.Slice(dst, func(i, j int) bool { return dst[i] < dst[j] })
	sort.Slice(src, func(i, j int) bool { return src[i] < src[j] })
	return dst, src
}

func TestKCPAndSmuxSurvivePortHopping(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	t0 := time.Unix(1_700_000_000, 0)
	clk := newFakeClock(t0)

	srvRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	router := newServerUDPRouter(srvRaw, serverUDPRouterInternalOpts{
		Now:          clk.Now,
		ListenPacket: hub.ListenPacket,
		TickInterval: 10 * time.Millisecond,
	})
	defer router.Close()

	var key [32]byte
	for i := range key {
		key[i] = byte(i + 0x20)
	}
	const sid = uint32(0x55667788)
	sched := hopSchedule{Key: key, PortMin: 42150, PortMax: 42199, HopSeconds: 10}

	vc, err := router.registerWithHop(sid, key, sched)
	if err != nil {
		t.Fatal(err)
	}
	srvKCP, err := kcp.NewConn4(sid, vc.kcpAddr, nil, 4, 1, true, vc)
	if err != nil {
		t.Fatal(err)
	}
	tuneKCP(srvKCP)
	defer srvKCP.Close()
	srvMux, err := smux.Server(srvKCP, newUDPSmuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer srvMux.Close()

	go func() {
		s, err := srvMux.AcceptStream()
		if err != nil {
			return
		}
		defer s.Close()
		_, _ = io.Copy(s, s)
	}()

	cliRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	recConn := newRecordingPacketConn(cliRaw)
	kcpAddr := srvRaw.LocalAddr().(*net.UDPAddr)
	cliUDP, err := newClientUDPConn(recConn, sid, key, clientUDPOptions{
		Hop:     sched,
		KCPAddr: kcpAddr,
		Now:     clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	cliKCP, err := kcp.NewConn4(sid, kcpAddr, nil, 4, 1, true, cliUDP)
	if err != nil {
		t.Fatal(err)
	}
	tuneKCP(cliKCP)
	defer cliKCP.Close()
	cliMux, err := smux.Client(cliKCP, newUDPSmuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer cliMux.Close()

	stream, err := cliMux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	observedTargets := make(map[uint16]bool)
	for step := 0; step < 4; step++ {
		wantPorts := sortedUniquePorts(sched.WindowPorts(clk.Now()))
		waitHubPorts(t, hub, 42150, 42199, wantPorts)

		wantTarget := sched.PortForBucket(sched.Bucket(clk.Now()))
		recConn.Reset()

		payload := fmt.Sprintf("stream-chunk-bucket-%02d-payload", step)
		_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := stream.Write([]byte(payload)); err != nil {
			t.Fatalf("step %d Write: %v", step, err)
		}
		reply := make([]byte, len(payload))
		if _, err := io.ReadFull(stream, reply); err != nil {
			t.Fatalf("step %d ReadFull: %v", step, err)
		}
		if string(reply) != payload {
			t.Fatalf("step %d got %q, want %q", step, reply, payload)
		}
		dstPorts, srcPorts := recConn.Snapshot()
		if !slices.Contains(dstPorts, wantTarget) || !slices.Contains(srcPorts, wantTarget) {
			t.Fatalf("step %d expected traffic via bucket port %d, got dst=%v src=%v", step, wantTarget, dstPorts, srcPorts)
		}
		observedTargets[wantTarget] = true

		clk.Advance(10 * time.Second)
	}
	if len(observedTargets) < 2 {
		t.Fatalf("expected >= 2 distinct bucket ports across 4 steps, got %v", observedTargets)
	}
}

func TestCoverHandshakeWithHopBuckets(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	t0 := time.Unix(1_700_000_000, 0)
	clk := newFakeClock(t0)

	srvRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	psk := []byte("hop-cover-psk")
	router := newServerUDPRouter(srvRaw, serverUDPRouterInternalOpts{
		ServerUDPRouterOptions: ServerUDPRouterOptions{PSK: psk},
		Now:                    clk.Now,
		ListenPacket:           hub.ListenPacket,
		TickInterval:           10 * time.Millisecond,
	})
	defer router.Close()

	var key [32]byte
	for i := range key {
		key[i] = byte(i + 0x40)
	}
	const sid = uint32(0x66778899)
	sched := hopSchedule{Key: key, PortMin: 42150, PortMax: 42199, HopSeconds: 10}
	wantPort := sched.PortForBucket(sched.Bucket(t0))

	vc, err := router.registerWithHop(sid, key, sched)
	if err != nil {
		t.Fatal(err)
	}

	cliRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	recConn := newRecordingPacketConn(cliRaw)
	kcpAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 3389}
	cliUDP, err := newClientUDPConn(recConn, sid, key, clientUDPOptions{
		PSK:     psk,
		Hop:     sched,
		KCPAddr: kcpAddr,
		Now:     clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cliUDP.Handshake(context.Background(), kcpAddr); err != nil {
		t.Fatalf("Handshake with hop buckets failed: %v", err)
	}

	dstPorts, srcPorts := recConn.Snapshot()
	if !slices.Equal(dstPorts, []uint16{wantPort}) || !slices.Equal(srcPorts, []uint16{wantPort}) {
		t.Fatalf("handshake routed via dst=%v src=%v, want [%d]", dstPorts, srcPorts, wantPort)
	}

	srvKCP, err := kcp.NewConn4(sid, vc.kcpAddr, nil, 4, 1, true, vc)
	if err != nil {
		t.Fatal(err)
	}
	tuneKCP(srvKCP)
	defer srvKCP.Close()
	srvMux, err := smux.Server(srvKCP, newUDPSmuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer srvMux.Close()
	go func() {
		s, err := srvMux.AcceptStream()
		if err != nil {
			return
		}
		defer s.Close()
		_, _ = io.Copy(s, s)
	}()

	cliKCP, err := kcp.NewConn4(sid, kcpAddr, nil, 4, 1, true, cliUDP)
	if err != nil {
		t.Fatal(err)
	}
	tuneKCP(cliKCP)
	defer cliKCP.Close()
	cliMux, err := smux.Client(cliKCP, newUDPSmuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer cliMux.Close()

	s, err := cliMux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.Write([]byte("hop-handshake-ok")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hop-handshake-ok"))
	if _, err := io.ReadFull(s, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "hop-handshake-ok" {
		t.Fatalf("got %q, want %q", got, "hop-handshake-ok")
	}
}

func TestHopPoolBindFailureDoesNotBlockConcurrentAdd(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	gateCh := make(chan struct{})
	releaseCh := make(chan struct{})
	hub := newMemPacketHub()

	pool := newHopPool(hopPoolOptions{
		Network:  "udp",
		BaseHost: "127.0.0.1",
		ListenPacket: func(network, addr string) (net.PacketConn, error) {
			if calls.Add(1) == 1 {
				close(gateCh)
				<-releaseCh
			}
			return hub.ListenPacket(network, addr)
		},
	})
	defer pool.close()

	var k1 [32]byte
	k1[0] = 1
	sched1 := hopSchedule{Key: k1, PortMin: 42100, PortMax: 42199, HopSeconds: 10}
	done1 := make(chan struct{})
	go func() {
		pool.addSession(1, sched1)
		close(done1)
	}()

	<-gateCh
	// While session 1 is blocked inside listenPacket, pool.mu must NOT be held.
	locked := make(chan struct{})
	go func() {
		pool.mu.Lock()
		pool.mu.Unlock()
		close(locked)
	}()
	select {
	case <-locked:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("hopPool.mu was held during ListenPacket syscall")
	}
	close(releaseCh)
	<-done1
}

type failRebindPacketHub struct {
	*memPacketHub
	firstEntered chan struct{}
	firstRelease chan struct{}
	secondDone   chan struct{}
	calls        atomic.Int32
}

func (f *failRebindPacketHub) ListenPacket(network, addr string) (net.PacketConn, error) {
	if n := f.calls.Add(1); n == 1 {
		c, err := f.memPacketHub.ListenPacket(network, addr)
		close(f.firstEntered)
		<-f.firstRelease
		return c, err
	}
	c, err := f.memPacketHub.ListenPacket(network, addr)
	return c, err
}

func TestHopPoolConcurrentReconcileAndUnregisterMidBind(t *testing.T) {
	t.Parallel()

	t.Run("concurrent_reconcile_does_not_mark_bound_port_failed", func(t *testing.T) {
		hub := newMemPacketHub()
		var calls atomic.Int32
		var started atomic.Int32
		gateCh := make(chan struct{})
		releaseCh := make(chan struct{})

		pool := newHopPool(hopPoolOptions{
			Network:  "udp",
			BaseHost: "127.0.0.1",
			ListenPacket: func(network, addr string) (net.PacketConn, error) {
				if calls.Add(1) == 1 {
					close(gateCh)
					<-releaseCh
				}
				return hub.ListenPacket(network, addr)
			},
			OnBind: func(net.PacketConn) {
				started.Add(1)
			},
			TickInterval: time.Hour,
		})
		defer pool.close()

		var k1 [32]byte
		k1[0] = 7
		sched := hopSchedule{Key: k1, PortMin: 42200, PortMax: 42250, HopSeconds: 10}
		now := time.Unix(1_700_000_000, 0)
		pool.mu.Lock()
		pool.sessions[1] = &hopSession{
			schedule: sched,
			held:     make(map[uint16]struct{}),
			failed:   make(map[uint16]struct{}),
		}
		pool.mu.Unlock()

		done1 := make(chan struct{})
		go func() {
			pool.reconcile(now)
			close(done1)
		}()

		<-gateCh
		// Concurrent reconcile must skip ports currently in-flight inside p.binding
		// rather than racing ListenPacket and spuriously flagging EADDRINUSE.
		pool.reconcile(now)
		close(releaseCh)
		<-done1

		if calls.Load() != 3 {
			t.Fatalf("ListenPacket calls = %d, want 3 (no duplicate bind on same port)", calls.Load())
		}
		if started.Load() != 3 {
			t.Fatalf("OnBind calls = %d, want 3", started.Load())
		}
		pool.mu.Lock()
		failedCount := len(pool.sessions[1].failed)
		heldCount := len(pool.sessions[1].held)
		bindingCount := len(pool.binding)
		pool.mu.Unlock()
		if failedCount != 0 || heldCount != 3 || bindingCount != 0 {
			t.Fatalf("state after concurrent reconcile: failed=%d held=%d binding=%d, want (0, 3, 0)", failedCount, heldCount, bindingCount)
		}
	})

	t.Run("unregister_mid_bind_does_not_start_closed_socket", func(t *testing.T) {
		hub := newMemPacketHub()
		var started atomic.Int32
		var calls atomic.Int32
		gateCh := make(chan struct{})
		releaseCh := make(chan struct{})

		pool := newHopPool(hopPoolOptions{
			Network:  "udp",
			BaseHost: "127.0.0.1",
			ListenPacket: func(network, addr string) (net.PacketConn, error) {
				if calls.Add(1) == 1 {
					close(gateCh)
					<-releaseCh
				}
				return hub.ListenPacket(network, addr)
			},
			OnBind: func(net.PacketConn) {
				started.Add(1)
			},
			TickInterval: time.Hour,
		})
		defer pool.close()

		var k1 [32]byte
		k1[0] = 9
		sched := hopSchedule{Key: k1, PortMin: 42260, PortMax: 42290, HopSeconds: 10}
		now := time.Unix(1_700_000_000, 0)
		pool.mu.Lock()
		pool.sessions[2] = &hopSession{
			schedule: sched,
			held:     make(map[uint16]struct{}),
			failed:   make(map[uint16]struct{}),
		}
		pool.mu.Unlock()

		done := make(chan struct{})
		go func() {
			pool.reconcile(now)
			close(done)
		}()
		<-gateCh
		pool.removeSession(2)
		close(releaseCh)
		<-done

		if started.Load() != 0 {
			t.Fatalf("OnBind called %d times for session unregistered mid-bind, want 0", started.Load())
		}
		pool.mu.Lock()
		sockCount := len(pool.sockets)
		pool.mu.Unlock()
		if sockCount != 0 {
			t.Fatalf("leaked %d sockets after unregister mid-bind", sockCount)
		}
	})
}

func TestHopBucketsOOBProbeMuxDemux(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	t0 := time.Unix(1_700_000_000, 0)
	clk := newFakeClock(t0)

	srvRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	psk := []byte("hop-oob-psk")
	router := newServerUDPRouter(srvRaw, serverUDPRouterInternalOpts{
		ServerUDPRouterOptions: ServerUDPRouterOptions{PSK: psk},
		Now:                    clk.Now,
		ListenPacket:           hub.ListenPacket,
		TickInterval:           10 * time.Millisecond,
	})
	defer router.Close()

	var key [32]byte
	for i := range key {
		key[i] = byte(i + 0x60)
	}
	const sid = uint32(0x778899aa)
	sched := hopSchedule{Key: key, PortMin: 42300, PortMax: 42349, HopSeconds: 10}

	vc, err := router.registerWithHop(sid, key, sched)
	if err != nil {
		t.Fatal(err)
	}
	rateCh := make(chan uint32, 16)
	vc.setOnProbeRate(func(bps uint32) {
		rateCh <- bps
	})

	cliRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	recConn := newRecordingPacketConn(cliRaw)
	kcpAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 3389}
	cli, err := newClientUDPConn(recConn, sid, key, clientUDPOptions{
		PSK:     psk,
		Hop:     sched,
		KCPAddr: kcpAddr,
		Now:     clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	cliDataCh := make(chan string, 16)
	go func() {
		buf := make([]byte, maxUDPPacket)
		for {
			n, raddr, err := cli.ReadFrom(buf)
			if err != nil {
				return
			}
			rUDP, ok := raddr.(*net.UDPAddr)
			if !ok || !rUDP.IP.Equal(kcpAddr.IP) || rUDP.Port != kcpAddr.Port {
				t.Errorf("ReadFrom addr = %v, want normalized kcpAddr %v", raddr, kcpAddr)
				return
			}
			cliDataCh <- string(buf[:n])
		}
	}()

	done := make(chan struct{})
	defer close(done)

	observedPorts := make(map[uint16]bool)
	for step := 0; step < 3; step++ {
		wantPorts := sortedUniquePorts(sched.WindowPorts(clk.Now()))
		waitHubPorts(t, hub, 42300, 42349, wantPorts)
		if gotActive := router.ActiveHopPorts(); !slices.Equal(gotActive, wantPorts) {
			t.Fatalf("step %d router.ActiveHopPorts() = %v, want %v", step, gotActive, wantPorts)
		}

		wantTarget := sched.PortForBucket(sched.Bucket(clk.Now()))
		observedPorts[wantTarget] = true
		recConn.Reset()

		ts := uint64(1000 + step)
		advised := uint32(500_000 - step*50_000)
		gotProbe, err := cli.Probe(done, time.Second, ts, advised)
		if err != nil {
			t.Fatalf("step %d cli.Probe: %v", step, err)
		}
		if gotProbe.timestamp != ts || gotProbe.advisedRateBps != advised {
			t.Fatalf("step %d Probe = %+v, want (%d, %d)", step, gotProbe, ts, advised)
		}
		select {
		case gotRate := <-rateCh:
			if gotRate != advised {
				t.Fatalf("step %d onProbeRate = %d, want %d", step, gotRate, advised)
			}
		case <-time.After(time.Second):
			t.Fatalf("step %d timed out waiting for onProbeRate", step)
		}

		dstPorts, srcPorts := recConn.Snapshot()
		if !slices.Equal(dstPorts, []uint16{wantTarget}) || !slices.Equal(srcPorts, []uint16{wantTarget}) {
			t.Fatalf("step %d probe routed via dst=%v src=%v, want [%d]", step, dstPorts, srcPorts, wantTarget)
		}

		// Ensure 0x00 data still muxes cleanly on the same bucket without any probe leakage.
		msg := fmt.Sprintf("hop-data-%d", step)
		if _, err := cli.WriteTo([]byte(msg), kcpAddr); err != nil {
			t.Fatalf("step %d cli.WriteTo: %v", step, err)
		}
		if got := readWithTimeout(t, vc); string(got) != msg {
			t.Fatalf("step %d vc got %q, want %q", step, got, msg)
		}
		reply := fmt.Sprintf("hop-reply-%d", step)
		if _, err := vc.WriteTo([]byte(reply), nil); err != nil {
			t.Fatalf("step %d vc.WriteTo: %v", step, err)
		}
		select {
		case got := <-cliDataCh:
			if got != reply {
				t.Fatalf("step %d cli got %q, want %q", step, got, reply)
			}
		case <-time.After(time.Second):
			t.Fatalf("step %d timed out waiting for cliDataCh", step)
		}

		clk.Advance(10 * time.Second)
	}
	if len(observedPorts) < 2 {
		t.Fatalf("expected >= 2 distinct bucket ports across 3 steps, got %v", observedPorts)
	}
}
