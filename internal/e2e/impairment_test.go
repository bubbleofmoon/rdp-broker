package e2e

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

type udpImpairmentConfig struct {
	DropPercent   int
	ReorderEveryN int
	ReorderHold   time.Duration
	OneWayDelay   time.Duration
	Blocked       bool
}

type udpImpairmentStats struct {
	DroppedC2S       int64
	DroppedS2C       int64
	ReorderedC2S     int64
	ReorderedS2C     int64
	ForwardedC2S     int64
	ForwardedS2C     int64
	DataForwardedC2S int64
	DataForwardedS2C int64
}

type impairedPacket struct {
	raw    []byte
	gen    uint64
	sendAt time.Time
}

type impairDirection struct {
	isC2S     bool
	stageInCh chan impairedPacket
	outCh     chan impairedPacket
	dropped   atomic.Int64
	reordered atomic.Int64
	forwarded atomic.Int64
	dataFwd   atomic.Int64
}

// udpImpairmentProxy is a deterministic in-process UDP middlebox for e2e tests
// supporting packet loss, packet reordering, one-way RTT spikes, full
// blackholes, and mid-stream client NAT source-port rebinding.
type udpImpairmentProxy struct {
	cliConn net.PacketConn
	srvAddr *net.UDPAddr

	dropPercent   atomic.Int64
	reorderEveryN atomic.Int64
	reorderHoldNs atomic.Int64
	delayNs       atomic.Int64
	blocked       atomic.Bool

	cliMu   sync.RWMutex
	cliAddr net.Addr

	srvMu   sync.RWMutex
	srvConn net.PacketConn
	srvGen  uint64

	genMu    sync.Mutex
	s2cByGen map[uint64]int64

	c2s impairDirection
	s2c impairDirection

	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func startUDPImpairmentProxy(t *testing.T, serverAddr string, cfg udpImpairmentConfig) *udpImpairmentProxy {
	t.Helper()
	srvUDP, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		t.Fatalf("resolve server UDP addr: %v", err)
	}
	cliConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client-facing UDP proxy: %v", err)
	}
	srvConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = cliConn.Close()
		t.Fatalf("listen server-facing UDP proxy: %v", err)
	}

	hold := cfg.ReorderHold
	if hold <= 0 {
		hold = 25 * time.Millisecond
	}

	p := &udpImpairmentProxy{
		cliConn:  cliConn,
		srvAddr:  srvUDP,
		srvConn:  srvConn,
		s2cByGen: make(map[uint64]int64),
		c2s: impairDirection{
			isC2S:     true,
			stageInCh: make(chan impairedPacket, 4096),
			outCh:     make(chan impairedPacket, 4096),
		},
		s2c: impairDirection{
			isC2S:     false,
			stageInCh: make(chan impairedPacket, 4096),
			outCh:     make(chan impairedPacket, 4096),
		},
		done: make(chan struct{}),
	}
	p.dropPercent.Store(int64(cfg.DropPercent))
	p.reorderEveryN.Store(int64(cfg.ReorderEveryN))
	p.reorderHoldNs.Store(int64(hold))
	p.delayNs.Store(int64(cfg.OneWayDelay))
	p.blocked.Store(cfg.Blocked)

	t.Cleanup(p.Close)

	p.wg.Add(6)
	go p.readClientLoop()
	go p.readServerLoop(srvConn, 0)
	go p.stageLoop(&p.c2s)
	go p.stageLoop(&p.s2c)
	go p.writeLoop(&p.c2s)
	go p.writeLoop(&p.s2c)
	return p
}

func (p *udpImpairmentProxy) Addr() string { return p.cliConn.LocalAddr().String() }

func (p *udpImpairmentProxy) SetDropPercent(pct int) { p.dropPercent.Store(int64(pct)) }

func (p *udpImpairmentProxy) SetReorderEveryN(n int, hold time.Duration) {
	if hold > 0 {
		p.reorderHoldNs.Store(int64(hold))
	}
	p.reorderEveryN.Store(int64(n))
}

func (p *udpImpairmentProxy) SetOneWayDelay(d time.Duration) { p.delayNs.Store(int64(d)) }

func (p *udpImpairmentProxy) SetBlocked(v bool) { p.blocked.Store(v) }

func (p *udpImpairmentProxy) CurrentNATGen() uint64 {
	p.srvMu.RLock()
	defer p.srvMu.RUnlock()
	return p.srvGen
}

func (p *udpImpairmentProxy) GenS2CCount(gen uint64) int64 {
	p.genMu.Lock()
	defer p.genMu.Unlock()
	return p.s2cByGen[gen]
}

// RebindClientNATPort simulates a mid-stream client NAT source-port rebinding by
// switching the proxy's server-facing UDP socket to a fresh ephemeral port and
// closing the previous server-facing socket.
func (p *udpImpairmentProxy) RebindClientNATPort() (oldPort, newPort int, err error) {
	p.srvMu.RLock()
	cur := p.srvConn
	p.srvMu.RUnlock()
	if cur != nil {
		if ua, ok := cur.LocalAddr().(*net.UDPAddr); ok {
			oldPort = ua.Port
		}
	}

	var nextConn net.PacketConn
	var spare net.PacketConn
	for attempt := 0; attempt < 4; attempt++ {
		c, lerr := net.ListenPacket("udp", "127.0.0.1:0")
		if lerr != nil {
			if spare != nil {
				_ = spare.Close()
			}
			return 0, 0, lerr
		}
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
			newPort = ua.Port
		}
		if newPort != oldPort {
			nextConn = c
			break
		}
		if spare != nil {
			_ = spare.Close()
		}
		spare = c
	}
	if spare != nil {
		_ = spare.Close()
	}
	if nextConn == nil {
		return oldPort, newPort, fmt.Errorf("failed to allocate distinct NAT port (stuck at %d)", oldPort)
	}

	p.srvMu.Lock()
	select {
	case <-p.done:
		p.srvMu.Unlock()
		_ = nextConn.Close()
		return oldPort, 0, net.ErrClosed
	default:
	}
	oldConn := p.srvConn
	p.srvConn = nextConn
	p.srvGen++
	gen := p.srvGen
	p.srvMu.Unlock()

	p.wg.Add(1)
	go p.readServerLoop(nextConn, gen)
	if oldConn != nil {
		_ = oldConn.Close()
	}
	return oldPort, newPort, nil
}

func (p *udpImpairmentProxy) Stats() udpImpairmentStats {
	return udpImpairmentStats{
		DroppedC2S:       p.c2s.dropped.Load(),
		DroppedS2C:       p.s2c.dropped.Load(),
		ReorderedC2S:     p.c2s.reordered.Load(),
		ReorderedS2C:     p.s2c.reordered.Load(),
		ForwardedC2S:     p.c2s.forwarded.Load(),
		ForwardedS2C:     p.s2c.forwarded.Load(),
		DataForwardedC2S: p.c2s.dataFwd.Load(),
		DataForwardedS2C: p.s2c.dataFwd.Load(),
	}
}

func (p *udpImpairmentProxy) Close() {
	p.closeOnce.Do(func() {
		close(p.done)
		_ = p.cliConn.Close()
		p.srvMu.Lock()
		if p.srvConn != nil {
			_ = p.srvConn.Close()
		}
		p.srvMu.Unlock()
	})
	p.wg.Wait()
}

func (p *udpImpairmentProxy) currentSrvConn() net.PacketConn {
	p.srvMu.RLock()
	defer p.srvMu.RUnlock()
	return p.srvConn
}

func (p *udpImpairmentProxy) getClientAddr() net.Addr {
	p.cliMu.RLock()
	defer p.cliMu.RUnlock()
	return p.cliAddr
}

func (p *udpImpairmentProxy) readClientLoop() {
	defer p.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, addr, err := p.cliConn.ReadFrom(buf)
		if err != nil {
			return
		}
		p.cliMu.Lock()
		p.cliAddr = addr
		p.cliMu.Unlock()

		if p.blocked.Load() {
			p.c2s.dropped.Add(1)
			continue
		}
		pkt := impairedPacket{raw: append([]byte(nil), buf[:n]...)}
		select {
		case p.c2s.stageInCh <- pkt:
		case <-p.done:
			return
		}
	}
}

func (p *udpImpairmentProxy) readServerLoop(conn net.PacketConn, gen uint64) {
	defer p.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if p.blocked.Load() {
			p.s2c.dropped.Add(1)
			continue
		}
		pkt := impairedPacket{
			raw: append([]byte(nil), buf[:n]...),
			gen: gen,
		}
		select {
		case p.s2c.stageInCh <- pkt:
		case <-p.done:
			return
		}
	}
}

func (p *udpImpairmentProxy) stageLoop(dir *impairDirection) {
	defer p.wg.Done()
	var seq int64
	var dropAcc int64
	var held *impairedPacket
	var heldTimer *time.Timer
	var heldCh <-chan time.Time

	stopTimer := func() {
		if heldTimer != nil {
			if !heldTimer.Stop() {
				select {
				case <-heldTimer.C:
				default:
				}
			}
			heldTimer = nil
			heldCh = nil
		}
	}
	defer stopTimer()

	emit := func(pkt impairedPacket) bool {
		if p.blocked.Load() {
			dir.dropped.Add(1)
			return true
		}
		pkt.sendAt = time.Now().Add(time.Duration(p.delayNs.Load()))
		select {
		case dir.outCh <- pkt:
			return true
		case <-p.done:
			return false
		}
	}

	for {
		select {
		case <-p.done:
			return
		case <-heldCh:
			heldTimer = nil
			heldCh = nil
			if held != nil {
				h := *held
				held = nil
				if !emit(h) {
					return
				}
			}
		case pkt := <-dir.stageInCh:
			if p.blocked.Load() {
				dir.dropped.Add(1)
				continue
			}
			seq++
			dropPct := p.dropPercent.Load()
			if dropPct > 0 {
				dropAcc += dropPct
				if dropAcc >= 100 {
					dropAcc -= 100
					dir.dropped.Add(1)
					continue
				}
			} else {
				dropAcc = 0
			}

			reorderN := p.reorderEveryN.Load()
			if held != nil {
				stopTimer()
				h := *held
				held = nil
				if !emit(pkt) {
					return
				}
				if !emit(h) {
					return
				}
				dir.reordered.Add(1)
				continue
			}
			if reorderN > 0 && seq%reorderN == 0 {
				copyPkt := pkt
				held = &copyPkt
				hold := time.Duration(p.reorderHoldNs.Load())
				if hold <= 0 {
					hold = 25 * time.Millisecond
				}
				heldTimer = time.NewTimer(hold)
				heldCh = heldTimer.C
				continue
			}
			if !emit(pkt) {
				return
			}
		}
	}
}

func (p *udpImpairmentProxy) writeLoop(dir *impairDirection) {
	defer p.wg.Done()
	for {
		select {
		case <-p.done:
			return
		case pkt := <-dir.outCh:
			if wait := time.Until(pkt.sendAt); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-p.done:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			if p.blocked.Load() {
				dir.dropped.Add(1)
				continue
			}
			var err error
			if dir.isC2S {
				dstConn := p.currentSrvConn()
				if dstConn == nil {
					continue
				}
				_, err = dstConn.WriteTo(pkt.raw, p.srvAddr)
			} else {
				cliAddr := p.getClientAddr()
				if cliAddr == nil {
					continue
				}
				_, err = p.cliConn.WriteTo(pkt.raw, cliAddr)
			}
			if err != nil {
				continue
			}
			dir.forwarded.Add(1)
			if len(pkt.raw) >= 8 && binary.BigEndian.Uint16(pkt.raw[6:8]) == 0x0008 {
				dir.dataFwd.Add(1)
			}
			if !dir.isC2S {
				p.genMu.Lock()
				p.s2cByGen[pkt.gen]++
				p.genMu.Unlock()
			}
		}
	}
}

func startTrackedHTTPTarget(t *testing.T, payload string) (string, func()) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/payload":
			_, _ = io.WriteString(w, payload)
		case "/upload":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			sum := sha256.Sum256(body)
			_, _ = fmt.Fprintf(w, "%x", sum)
		default:
			_, _ = fmt.Fprintf(w, "ok %s", r.URL.Path)
		}
	}))
	return ts.Listener.Addr().String(), ts.Close
}

func startTrackedEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var connMu sync.Mutex
	conns := make(map[net.Conn]struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connMu.Lock()
			conns[c] = struct{}{}
			connMu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() {
					connMu.Lock()
					delete(conns, c)
					connMu.Unlock()
					_ = c.Close()
				}()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	closeFn := func() {
		_ = ln.Close()
		connMu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		connMu.Unlock()
		wg.Wait()
	}
	return ln.Addr().String(), closeFn
}

func socksHTTPPost(t *testing.T, socksAddr, target, path string, body []byte) string {
	t.Helper()
	conn := socksConnect(t, socksAddr, target)
	defer conn.Close()

	req, err := http.NewRequest(http.MethodPost, "http://test"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "test"
	req.Header.Set("Connection", "close")
	if err := req.Write(conn); err != nil {
		t.Fatalf("write HTTP POST: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read HTTP POST response: %v", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read HTTP POST body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST status = %d body=%q", resp.StatusCode, respBody)
	}
	return strings.TrimSpace(string(respBody))
}

var impairmentWarmupOnce sync.Once

func ensureImpairmentBaseline(t *testing.T) int {
	t.Helper()
	impairmentWarmupOnce.Do(func() {
		logger, _ := newLogger(t)
		targetAddr, closeTarget := startTrackedHTTPTarget(t, "warmup")
		srv := startServer(t, logger, "")
		cl := startClientWithProbeJitter(t, logger, srv.Addr().String(), "", fastTestProbeJitter)
		if got := socksHTTPGet(t, cl.Addr().String(), targetAddr, "/warmup"); got != "ok /warmup" {
			t.Fatalf("warmup GET = %q", got)
		}
		_ = cl.Close()
		_ = srv.Close()
		closeTarget()
	})
	deadline := time.Now().Add(2 * time.Second)
	for {
		n, _ := leakedTunnelGoroutines()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return runtime.NumGoroutine()
}

type impairmentRig struct {
	baseline    int
	logBuf      *syncBuf
	targetAddr  string
	closeTarget func()
	srv         *server.Server
	proxy       *udpImpairmentProxy
	cl          *client.Client
}

func startImpairmentRig(t *testing.T, payload string, cfg udpImpairmentConfig) *impairmentRig {
	t.Helper()
	baseline := ensureImpairmentBaseline(t)
	logger, logBuf := newLogger(t)
	targetAddr, closeTarget := startTrackedHTTPTarget(t, payload)
	t.Cleanup(closeTarget)

	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		AllowPrivate: true,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	proxy := startUDPImpairmentProxy(t, srv.Addr().String(), cfg)
	cl := client.New(client.Config{
		ServerAddr:  srv.Addr().String(),
		UDPAddr:     proxy.Addr(),
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		Insecure:    true,
		Transport:   transport.TransportAuto,
		ProbeJitter: fastTestProbeJitter,
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	return &impairmentRig{
		baseline:    baseline,
		logBuf:      logBuf,
		targetAddr:  targetAddr,
		closeTarget: closeTarget,
		srv:         srv,
		proxy:       proxy,
		cl:          cl,
	}
}

func (r *impairmentRig) closeAndAssertNoLeak(t *testing.T, extraCloses ...func()) {
	t.Helper()
	if err := r.cl.Close(); err != nil {
		t.Fatalf("cl.Close: %v", err)
	}
	r.proxy.Close()
	if err := r.srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	for _, fn := range extraCloses {
		fn()
	}
	r.closeTarget()
	assertNoGoroutineLeak(t, r.baseline)
}

func TestImpairmentFECTransferUnderLossAndReordering(t *testing.T) {
	const payloadSize = 256 * 1024
	var raw bytes.Buffer
	for i := 0; raw.Len() < payloadSize; i++ {
		fmt.Fprintf(&raw, "rdp-broker-fec-impair-%06d-", i)
	}
	payload := raw.String()[:payloadSize]
	wantSum := sha256.Sum256([]byte(payload))

	rig := startImpairmentRig(t, payload, udpImpairmentConfig{
		DropPercent:   10,
		ReorderEveryN: 4,
		ReorderHold:   20 * time.Millisecond,
	})

	got := socksHTTPGet(t, rig.cl.Addr().String(), rig.targetAddr, "/payload")
	gotSum := sha256.Sum256([]byte(got))
	if gotSum != wantSum || len(got) != len(payload) {
		t.Fatalf("download transfer mismatch: len=%d want=%d sha256=%x want=%x", len(got), len(payload), gotSum, wantSum)
	}

	uploadPayload := []byte(payload[:128*1024])
	wantUploadHex := fmt.Sprintf("%x", sha256.Sum256(uploadPayload))
	if gotUploadHex := socksHTTPPost(t, rig.cl.Addr().String(), rig.targetAddr, "/upload", uploadPayload); gotUploadHex != wantUploadHex {
		t.Fatalf("upload sha256 = %q, want %q", gotUploadHex, wantUploadHex)
	}

	waitLogContains(t, rig.logBuf, "primary=UDP", 5*time.Second)
	waitLogContains(t, rig.logBuf, "fec=10:3", 5*time.Second)
	if strings.Contains(rig.logBuf.String(), "TCP fallback") || strings.Contains(rig.logBuf.String(), "TCP only") {
		t.Fatalf("unexpected TCP failover under moderate loss/reordering:\n%s", rig.logBuf.String())
	}

	stats := rig.proxy.Stats()
	if stats.DroppedC2S == 0 || stats.DroppedS2C == 0 {
		t.Fatalf("expected deterministic drops in both directions, got %+v", stats)
	}
	if stats.ReorderedC2S == 0 || stats.ReorderedS2C == 0 {
		t.Fatalf("expected packet reordering in both directions, got %+v", stats)
	}
	if stats.DataForwardedC2S == 0 || stats.DataForwardedS2C == 0 {
		t.Fatalf("expected UDP DATA packets forwarded, got %+v", stats)
	}

	rig.closeAndAssertNoLeak(t)
}

func TestImpairmentClientNATRebindMidStream(t *testing.T) {
	const payloadSize = 128 * 1024
	payload := strings.Repeat("nat-rebind-payload-", payloadSize/len("nat-rebind-payload-"))
	echoAddr, closeEcho := startTrackedEchoServer(t)
	t.Cleanup(closeEcho)

	rig := startImpairmentRig(t, payload, udpImpairmentConfig{})
	waitLogContains(t, rig.logBuf, "primary=UDP", 5*time.Second)

	// Keep a live SOCKS5 stream open across a client NAT source-port rebind.
	echoConn := socksConnect(t, rig.cl.Addr().String(), echoAddr)
	defer echoConn.Close()
	echoReader := bufio.NewReader(echoConn)
	_ = echoConn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(echoConn, "before-rebind\n"); err != nil {
		t.Fatalf("write pre-rebind: %v", err)
	}
	line, err := echoReader.ReadString('\n')
	if err != nil || line != "before-rebind\n" {
		t.Fatalf("pre-rebind echo = %q (err=%v)", line, err)
	}
	if rig.proxy.GenS2CCount(0) == 0 {
		t.Fatalf("expected server-to-client packets on initial NAT port (gen 0)")
	}

	// Rebind client NAT source port mid-stream and also mid-download.
	downloadErrCh := make(chan error, 1)
	go func() {
		got := socksHTTPGet(t, rig.cl.Addr().String(), rig.targetAddr, "/payload")
		if got != payload {
			downloadErrCh <- fmt.Errorf("download mismatch len=%d want=%d", len(got), len(payload))
			return
		}
		downloadErrCh <- nil
	}()
	time.Sleep(10 * time.Millisecond)

	oldPort, newPort, err := rig.proxy.RebindClientNATPort()
	if err != nil {
		t.Fatalf("RebindClientNATPort: %v", err)
	}
	if oldPort == 0 || newPort == 0 || oldPort == newPort {
		t.Fatalf("unexpected NAT port transition %d -> %d", oldPort, newPort)
	}

	if err := <-downloadErrCh; err != nil {
		t.Fatalf("mid-rebind download failed: %v", err)
	}

	if _, err := io.WriteString(echoConn, "after-rebind\n"); err != nil {
		t.Fatalf("write post-rebind: %v", err)
	}
	line, err = echoReader.ReadString('\n')
	_ = echoConn.Close()
	if err != nil || line != "after-rebind\n" {
		t.Fatalf("post-rebind echo = %q (err=%v)", line, err)
	}

	if rig.proxy.CurrentNATGen() != 1 || rig.proxy.GenS2CCount(1) == 0 {
		t.Fatalf("expected server-to-client traffic on rebound NAT port (gen=1, count=%d)", rig.proxy.GenS2CCount(1))
	}
	if strings.Contains(rig.logBuf.String(), "TCP fallback") || strings.Contains(rig.logBuf.String(), "TCP only") {
		t.Fatalf("unexpected TCP failover during NAT rebind:\n%s", rig.logBuf.String())
	}

	rig.closeAndAssertNoLeak(t, closeEcho)
}

func TestImpairmentSevereRTTSpikeFailoverAndNonFlappingRecovery(t *testing.T) {
	rig := startImpairmentRig(t, "rtt-spike", udpImpairmentConfig{})

	waitLogContains(t, rig.logBuf, "primary=UDP", 5*time.Second)
	if got := socksHTTPGet(t, rig.cl.Addr().String(), rig.targetAddr, "/pre-spike"); got != "ok /pre-spike" {
		t.Fatalf("pre-spike GET = %q", got)
	}

	// Inject a severe RTT spike (~900ms RTT > 600ms failoverThreshold).
	rig.proxy.SetOneWayDelay(450 * time.Millisecond)
	waitLogContains(t, rig.logBuf, "TCP fallback", 10*time.Second)

	if got := socksHTTPGet(t, rig.cl.Addr().String(), rig.targetAddr, "/during-spike"); got != "ok /during-spike" {
		t.Fatalf("during-spike TCP GET = %q", got)
	}

	// Partial relief (~500ms RTT) remains above the 400ms failoverRecoverThreshold
	// (inside the [400ms, 600ms] hysteresis band) and must NOT flap back to UDP.
	rig.proxy.SetOneWayDelay(250 * time.Millisecond)
	time.Sleep(1800 * time.Millisecond)
	if strings.Contains(rig.logBuf.String(), "back to UDP") {
		t.Fatalf("flapped back to UDP prematurely while RTT ~500ms:\n%s", rig.logBuf.String())
	}

	// Clear the RTT impairment completely and verify clean single recovery to UDP.
	rig.proxy.SetOneWayDelay(0)
	waitLogContains(t, rig.logBuf, "back to UDP", 10*time.Second)

	if got := strings.Count(rig.logBuf.String(), "TCP fallback"); got != 1 {
		t.Fatalf("TCP fallback count = %d, want 1 (non-flapping):\n%s", got, rig.logBuf.String())
	}
	if got := strings.Count(rig.logBuf.String(), "back to UDP"); got != 1 {
		t.Fatalf("back to UDP count = %d, want 1 (non-flapping):\n%s", got, rig.logBuf.String())
	}

	dataBefore := rig.proxy.Stats().DataForwardedS2C
	if got := socksHTTPGet(t, rig.cl.Addr().String(), rig.targetAddr, "/post-spike"); got != "ok /post-spike" {
		t.Fatalf("post-spike GET = %q", got)
	}
	if dataAfter := rig.proxy.Stats().DataForwardedS2C; dataAfter <= dataBefore {
		t.Fatalf("post-spike GET did not resume over UDP (s2c data %d -> %d)", dataBefore, dataAfter)
	}

	rig.closeAndAssertNoLeak(t)
}

func TestImpairmentUDPBlackholeFailoverAndRecovery(t *testing.T) {
	rig := startImpairmentRig(t, "blackhole", udpImpairmentConfig{})

	waitLogContains(t, rig.logBuf, "primary=UDP", 5*time.Second)
	if got := socksHTTPGet(t, rig.cl.Addr().String(), rig.targetAddr, "/before-blackhole"); got != "ok /before-blackhole" {
		t.Fatalf("pre-blackhole GET = %q", got)
	}

	// Induce full UDP blackhole and verify clean failover to the TCP control channel.
	rig.proxy.SetBlocked(true)
	waitLogContains(t, rig.logBuf, "TCP fallback", 10*time.Second)

	fwdBefore := rig.proxy.Stats().ForwardedS2C
	for _, path := range []string{"/blackhole-1", "/blackhole-2"} {
		if got := socksHTTPGet(t, rig.cl.Addr().String(), rig.targetAddr, path); got != "ok "+path {
			t.Fatalf("blackhole GET %s = %q", path, got)
		}
	}
	if fwdAfter := rig.proxy.Stats().ForwardedS2C; fwdAfter != fwdBefore {
		t.Fatalf("unexpected s2c UDP packets forwarded during blackhole: %d -> %d", fwdBefore, fwdAfter)
	}
	if rig.proxy.Stats().DroppedC2S == 0 {
		t.Fatalf("expected c2s UDP packets dropped during blackhole")
	}

	// Clear the blackhole and verify automatic, non-flapping recovery back to UDP.
	rig.proxy.SetBlocked(false)
	waitLogContains(t, rig.logBuf, "back to UDP", 10*time.Second)

	if got := strings.Count(rig.logBuf.String(), "TCP fallback"); got != 1 {
		t.Fatalf("TCP fallback count = %d, want 1:\n%s", got, rig.logBuf.String())
	}
	if got := strings.Count(rig.logBuf.String(), "back to UDP"); got != 1 {
		t.Fatalf("back to UDP count = %d, want 1:\n%s", got, rig.logBuf.String())
	}

	dataBefore := rig.proxy.Stats().DataForwardedS2C
	if got := socksHTTPGet(t, rig.cl.Addr().String(), rig.targetAddr, "/after-blackhole"); got != "ok /after-blackhole" {
		t.Fatalf("post-blackhole GET = %q", got)
	}
	if dataAfter := rig.proxy.Stats().DataForwardedS2C; dataAfter <= dataBefore {
		t.Fatalf("post-blackhole GET did not resume over UDP (s2c data %d -> %d)", dataBefore, dataAfter)
	}

	rig.closeAndAssertNoLeak(t)
}
