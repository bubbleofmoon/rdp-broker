package e2e

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func startBulkTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		chunk := bytes.Repeat([]byte{0xab}, 32*1024)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				var hdr [5]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				n := int64(binary.BigEndian.Uint32(hdr[1:5]))
				switch hdr[0] {
				case 'D':
					for rem := n; rem > 0; {
						w := int64(len(chunk))
						if w > rem {
							w = rem
						}
						written, err := c.Write(chunk[:w])
						if err != nil {
							return
						}
						rem -= int64(written)
					}
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				case 'U':
					if _, err := io.CopyN(io.Discard, c, n); err != nil {
						return
					}
					_, _ = c.Write([]byte{'K'})
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

// socksBulkDownload downloads totalBytes (splitting measurement after warmupBytes
// if warmupBytes > 0) and returns total duration and post-warmup duration.
func socksBulkDownload(t *testing.T, socksAddr, targetAddr string, warmupBytes, steadyBytes int) (totalDur, steadyDur time.Duration) {
	t.Helper()
	conn := socksConnect(t, socksAddr, targetAddr)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	total := warmupBytes + steadyBytes
	var req [5]byte
	req[0] = 'D'
	binary.BigEndian.PutUint32(req[1:5], uint32(total))

	start := time.Now()
	if _, err := conn.Write(req[:]); err != nil {
		t.Fatalf("write download cmd: %v", err)
	}
	if warmupBytes > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(warmupBytes)); err != nil {
			t.Fatalf("read warmup bytes: %v", err)
		}
	}
	steadyStart := time.Now()
	if _, err := io.CopyN(io.Discard, conn, int64(steadyBytes)); err != nil {
		t.Fatalf("read steady bytes: %v", err)
	}
	return time.Since(start), time.Since(steadyStart)
}

func socksBulkUpload(t *testing.T, socksAddr, targetAddr string, totalBytes int) time.Duration {
	t.Helper()
	conn := socksConnect(t, socksAddr, targetAddr)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	var req [5]byte
	req[0] = 'U'
	binary.BigEndian.PutUint32(req[1:5], uint32(totalBytes))
	payload := bytes.Repeat([]byte{0xcd}, totalBytes)

	start := time.Now()
	if _, err := conn.Write(req[:]); err != nil {
		t.Fatalf("write upload cmd: %v", err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write upload payload: %v", err)
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		t.Fatalf("read upload ack: %v", err)
	}
	if ack[0] != 'K' {
		t.Fatalf("unexpected upload ack %q", ack[0])
	}
	return time.Since(start)
}

type udpDelayProxy struct {
	cliConn net.PacketConn
	srvConn net.PacketConn
	srvAddr *net.UDPAddr

	delayNs      atomic.Int64
	c2sDataCount atomic.Int64
	s2cDataCount atomic.Int64
	cliMu        sync.RWMutex
	cliAddr      net.Addr

	done      chan struct{}
	closeOnce sync.Once
}

type delayedPacket struct {
	data   []byte
	sendAt time.Time
}

func startUDPDelayProxy(t *testing.T, serverAddr string) *udpDelayProxy {
	t.Helper()
	srvUDP, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	cliConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = cliConn.Close()
		t.Fatal(err)
	}
	p := &udpDelayProxy{
		cliConn: cliConn,
		srvConn: srvConn,
		srvAddr: srvUDP,
		done:    make(chan struct{}),
	}
	t.Cleanup(p.Close)

	c2s := make(chan delayedPacket, 1024)
	s2c := make(chan delayedPacket, 1024)

	go p.readLoop(cliConn, c2s, true)
	go p.readLoop(srvConn, s2c, false)
	go p.writeLoop(c2s, srvConn, func() net.Addr { return p.srvAddr })
	go p.writeLoop(s2c, cliConn, p.getClientAddr)
	return p
}

func (p *udpDelayProxy) Addr() string { return p.cliConn.LocalAddr().String() }

func (p *udpDelayProxy) SetOneWayDelay(d time.Duration) { p.delayNs.Store(int64(d)) }

func (p *udpDelayProxy) DataCounts() (c2s, s2c int64) {
	return p.c2sDataCount.Load(), p.s2cDataCount.Load()
}

func (p *udpDelayProxy) getClientAddr() net.Addr {
	p.cliMu.RLock()
	defer p.cliMu.RUnlock()
	return p.cliAddr
}

func (p *udpDelayProxy) readLoop(src net.PacketConn, out chan<- delayedPacket, learnClient bool) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := src.ReadFrom(buf)
		if err != nil {
			return
		}
		if learnClient {
			p.cliMu.Lock()
			p.cliAddr = addr
			p.cliMu.Unlock()
		}
		if n >= 8 && binary.BigEndian.Uint16(buf[6:8]) == 0x0008 {
			if learnClient {
				p.c2sDataCount.Add(1)
			} else {
				p.s2cDataCount.Add(1)
			}
		}
		pkt := delayedPacket{
			data:   append([]byte(nil), buf[:n]...),
			sendAt: time.Now().Add(time.Duration(p.delayNs.Load())),
		}
		select {
		case out <- pkt:
		case <-p.done:
			return
		}
	}
}

func (p *udpDelayProxy) writeLoop(in <-chan delayedPacket, dst net.PacketConn, targetFn func() net.Addr) {
	for {
		select {
		case <-p.done:
			return
		case pkt := <-in:
			if wait := time.Until(pkt.sendAt); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-p.done:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			if addr := targetFn(); addr != nil {
				_, _ = dst.WriteTo(pkt.data, addr)
			}
		}
	}
}

func (p *udpDelayProxy) Close() {
	p.closeOnce.Do(func() {
		close(p.done)
		_ = p.cliConn.Close()
		_ = p.srvConn.Close()
	})
}

func TestE2ERateCeilingUploadAndDownload(t *testing.T) {
	t.Parallel()
	t.Run("server_ceiling_clamps_download", func(t *testing.T) {
		t.Parallel()
		logger, logBuf := newLogger(t)
		bulkAddr := startBulkTarget(t)

		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			PSK:          testPSK,
			MaxMbps:      1, // 125,000 B/s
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

		// Client has a higher ceiling (50 Mbps); server must clamp to its own 1 Mbps.
		cl := client.New(client.Config{
			ServerAddr:  srv.Addr().String(),
			SOCKSAddr:   "127.0.0.1:0",
			PSK:         testPSK,
			Insecure:    true,
			MaxMbps:     50,
			ProbeJitter: fastTestProbeJitter,
			Logger:      logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("client.Start: %v", err)
		}
		t.Cleanup(func() { _ = cl.Close() })

		waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)
		// Wait past first 1s ping so server has received client's 50 Mbps advice
		// and verified it still clamps to 1 Mbps.
		time.Sleep(1200 * time.Millisecond)

		// First 150 KB drains any initial burst bucket; remaining 300 KB
		// measures steady-state pacing (~2.4s at 125,000 B/s).
		totalDur, steadyDur := socksBulkDownload(t, cl.Addr().String(), bulkAddr, 150_000, 300_000)
		steadyBps := float64(300_000) / steadyDur.Seconds()
		if totalDur < 2200*time.Millisecond || steadyBps > 180_000 {
			t.Fatalf("download bypassed 1 Mbps ceiling: total=%v steady=%v (%.0f B/s)", totalDur, steadyDur, steadyBps)
		}
		if strings.Contains(logBuf.String(), "TCP fallback") {
			t.Fatalf("unexpected TCP failover during paced download:\n%s", logBuf.String())
		}
	})

	t.Run("client_ceiling_bounds_upload", func(t *testing.T) {
		t.Parallel()
		logger, logBuf := newLogger(t)
		bulkAddr := startBulkTarget(t)

		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			PSK:          testPSK,
			MaxMbps:      0, // Unlimited on server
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

		cl := client.New(client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
			MaxMbps:    1, // 125,000 B/s
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("client.Start: %v", err)
		}
		t.Cleanup(func() { _ = cl.Close() })

		waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)

		// 450 KB at 125,000 B/s with 125,000 initial bucket >= 2.6s.
		dur := socksBulkUpload(t, cl.Addr().String(), bulkAddr, 450_000)
		if dur < 2200*time.Millisecond {
			t.Fatalf("upload bypassed 1 Mbps ceiling: elapsed=%v", dur)
		}
		if strings.Contains(logBuf.String(), "TCP fallback") {
			t.Fatalf("unexpected TCP failover during paced upload:\n%s", logBuf.String())
		}
	})
}

func TestE2EBidirectionalRTTBackoffAndRecovery(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	bulkAddr := startBulkTarget(t)

	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		MaxMbps:      2, // 250,000 B/s -> floor 125,000 B/s (1 Mbps)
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

	proxy := startUDPDelayProxy(t, srv.Addr().String())
	cl := client.New(client.Config{
		ServerAddr:  srv.Addr().String(),
		UDPAddr:     proxy.Addr(),
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		Insecure:    true,
		MaxMbps:     2, // 250,000 B/s
		ProbeJitter: fastTestProbeJitter,
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)

	// Inject ~320ms RTT (>250ms congestion threshold, <600ms TCP failover cliff).
	proxy.SetOneWayDelay(160 * time.Millisecond)

	waitLogContains(t, logBuf, "UDP rate adjusted to 125000 B/s", 15*time.Second)
	if strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("false TCP failover during 320ms RTT backoff:\n%s", logBuf.String())
	}

	// Allow one ping interval so the server receives advisedRateBps=125,000.
	time.Sleep(1400 * time.Millisecond)
	backedOffDown, _ := socksBulkDownload(t, cl.Addr().String(), bulkAddr, 0, 500_000)
	if backedOffDown < 2400*time.Millisecond {
		t.Fatalf("server download did not back off to 1 Mbps via ping: 500KB took %v", backedOffDown)
	}
	backedOffUp := socksBulkUpload(t, cl.Addr().String(), bulkAddr, 500_000)
	if backedOffUp < 2400*time.Millisecond {
		t.Fatalf("client upload did not back off to 1 Mbps via OnRateChange: 500KB took %v", backedOffUp)
	}
	if strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("false TCP failover after backed-off transfers:\n%s", logBuf.String())
	}

	// Clear injected delay -> 3-probe recovery steps rate back up to 250,000 B/s.
	proxy.SetOneWayDelay(0)
	waitLogContains(t, logBuf, "UDP rate adjusted to 250000 B/s", 25*time.Second)
	time.Sleep(1200 * time.Millisecond)

	recoveredDown, _ := socksBulkDownload(t, cl.Addr().String(), bulkAddr, 0, 500_000)
	if recoveredDown > 2500*time.Millisecond || recoveredDown >= backedOffDown*3/4 {
		t.Fatalf("server download did not recover to 2 Mbps: 500KB took %v (backedOff=%v)", recoveredDown, backedOffDown)
	}
	recoveredUp := socksBulkUpload(t, cl.Addr().String(), bulkAddr, 500_000)
	if recoveredUp > 2500*time.Millisecond || recoveredUp >= backedOffUp*3/4 {
		t.Fatalf("client upload did not recover to 2 Mbps: 500KB took %v (backedOff=%v)", recoveredUp, backedOffUp)
	}
	if strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("unexpected TCP failover during recovery:\n%s", logBuf.String())
	}
}

func TestE2EUnlimitedCeilingStaysInactiveUnderElevatedRTT(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	target := startTarget(t)

	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		MaxMbps:      0,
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

	proxy := startUDPDelayProxy(t, srv.Addr().String())
	cl := client.New(client.Config{
		ServerAddr:  srv.Addr().String(),
		UDPAddr:     proxy.Addr(),
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		Insecure:    true,
		MaxMbps:     0,
		ProbeJitter: fastTestProbeJitter,
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)

	proxy.SetOneWayDelay(160 * time.Millisecond)
	time.Sleep(3500 * time.Millisecond)

	if strings.Contains(logBuf.String(), "UDP rate adjusted") {
		t.Fatalf("unlimited client activated pacing:\n%s", logBuf.String())
	}
	if strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("false TCP failover under 320ms RTT:\n%s", logBuf.String())
	}
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/unlimited"); got != "hello /unlimited" {
		t.Fatalf("HTTP get = %q", got)
	}
}

func TestE2EJitteredVariableLengthPings(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)

	// Quiet echo target: holds a proxy stream open so the monitor stays in
	// active UDP cadence (1.5s-4.0s) without generating background proxy data.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		FEC:          "0:0",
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

	proxy := startUDPObserverProxy(t, srv.Addr().String())
	// Use default CSPRNG ProbeJitter (nil).
	cl := startClient(t, logger, srv.Addr().String(), proxy.Addr())
	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)

	sock := socksConnect(t, cl.Addr().String(), ln.Addr().String())
	defer sock.Close()
	if _, err := sock.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	var ack [2]byte
	if _, err := io.ReadFull(sock, ack[:]); err != nil {
		t.Fatal(err)
	}
	// Let any trailing KCP ACK settle before snapshotting ping-only traffic.
	time.Sleep(100 * time.Millisecond)
	baseC2S, baseS2C := proxy.Samples()

	// Collapse per-probe round-trip bursts: under v4 obfuscated UDP framing, an
	// out-of-band health probe is 51..179B (20B header + 2B len + 13B inner +
	// 0..128B pad + 16B tag), and a 24B KCP ACK (63..191B) can also arrive
	// within a few ms (<< 1.5s min probe interval).
	collapsePingBursts := func(samples []udpPacketSample) []udpPacketSample {
		var out []udpPacketSample
		for _, s := range samples {
			if s.len < 51 {
				continue
			}
			if len(out) > 0 && s.at.Sub(out[len(out)-1].at) < 500*time.Millisecond {
				if s.len > out[len(out)-1].len {
					out[len(out)-1].len = s.len
				}
				continue
			}
			out = append(out, s)
		}
		return out
	}

	var c2sPings, s2cPings []udpPacketSample
	deadline := time.Now().Add(22 * time.Second)
	for {
		curC2S, curS2C := proxy.Samples()
		c2sPings = collapsePingBursts(curC2S[len(baseC2S):])
		s2cPings = collapsePingBursts(curS2C[len(baseS2C):])
		if len(c2sPings) >= 4 && len(s2cPings) >= 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 4 active jittered pings (c2s=%d s2c=%d)", len(c2sPings), len(s2cPings))
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Verify active UDP inter-arrival times are in [1.5s, 4.0s] (with scheduling slack).
	for i := 1; i < len(c2sPings); i++ {
		gap := c2sPings[i].at.Sub(c2sPings[i-1].at)
		if gap < 1200*time.Millisecond || gap > 4600*time.Millisecond {
			t.Fatalf("active ping gap #%d = %v, want in [1.5s, 4.0s] (+slack)", i, gap)
		}
	}

	// Verify variable request and echo wire lengths.
	c2sDistinct := make(map[int]bool)
	for _, p := range c2sPings {
		c2sDistinct[p.len] = true
	}
	s2cDistinct := make(map[int]bool)
	for _, p := range s2cPings {
		s2cDistinct[p.len] = true
	}
	if len(c2sDistinct) < 2 {
		t.Fatalf("client ping UDP lengths did not vary: %v", c2sPings)
	}
	if len(s2cDistinct) < 2 {
		t.Fatalf("server echo UDP lengths did not vary: %v", s2cPings)
	}
	if strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("unexpected TCP failover during jittered pings:\n%s", logBuf.String())
	}
}

func TestE2EOOBProbesResponsiveDuringSaturatedBulkDownload(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	bulkAddr := startBulkTarget(t)

	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		MaxMbps:      16, // 2 MB/s saturated transfer (~2.5-3s for 6 MB)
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

	tap := startUDPObserverProxy(t, srv.Addr().String())
	cl := client.New(client.Config{
		ServerAddr:  srv.Addr().String(),
		UDPAddr:     tap.Addr(),
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		Insecure:    true,
		MaxMbps:     16,
		ProbeJitter: func(_, _ time.Duration) time.Duration { return 200 * time.Millisecond },
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)

	dlStart := time.Now()
	totalDur, _ := socksBulkDownload(t, cl.Addr().String(), bulkAddr, 2_000_000, 4_000_000)
	dlEnd := time.Now()
	if totalDur < 1500*time.Millisecond {
		t.Fatalf("download finished too quickly (%v) to saturate probe window", totalDur)
	}

	logs := logBuf.String()
	if strings.Contains(logs, "TCP fallback") || strings.Contains(logs, "TCP only") {
		t.Fatalf("false TCP failover during saturated bulk download:\n%s", logs)
	}
	if strings.Contains(logs, "UDP rate adjusted") {
		t.Fatalf("saturated bulk download starved OOB probes and triggered rate step-down:\n%s", logs)
	}

	pkts := tap.Packets()
	if len(pkts) < 100 {
		t.Fatalf("expected >= 100 UDP packets during bulk download, got %d", len(pkts))
	}
	var s2cProbesInWindow int
	var lastProbeAt time.Time
	for i, p := range pkts {
		if i < 3 {
			continue // 3-packet cover handshake (SYN, SYN|ACK, ACK)
		}
		if p.uFlags != 0x0008 {
			t.Fatalf("post-handshake packet[%d] uFlags = %#04x, want 0x0008", i, p.uFlags)
		}
		if p.dir == "s2c" && len(p.raw) >= 51 && len(p.raw) <= 179 &&
			!p.at.Before(dlStart) && !p.at.After(dlEnd) {
			if lastProbeAt.IsZero() || p.at.Sub(lastProbeAt) >= 120*time.Millisecond {
				s2cProbesInWindow++
				lastProbeAt = p.at
			}
		}
	}
	if s2cProbesInWindow < 4 {
		t.Fatalf("expected >= 4 responsive OOB probe echoes during saturated bulk download (%v), got %d", totalDur, s2cProbesInWindow)
	}
}
