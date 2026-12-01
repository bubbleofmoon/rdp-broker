package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

func TestOpenServerAndDialClientSessionWithRelay(t *testing.T) {
	t.Parallel()
	psk := []byte("session-test-psk")
	udpRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	router := NewServerUDPRouter(udpRaw, ServerUDPRouterOptions{
		PSK:    psk,
		Logger: log.New(io.Discard, "", 0),
	})
	defer router.Close()

	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	grant := proto.SessionGrant{
		Version:   proto.GrantVersion,
		Flags:     proto.GrantFlagUDP,
		SessionID: 0x11223344,
		FECData:   4,
		FECParity: 1,
	}
	for i := range grant.UDPKey {
		grant.UDPKey[i] = byte(i + 1)
	}

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, router, grant, 50, log.New(io.Discard, "", 0))
		if err != nil {
			t.Errorf("OpenServerSession: %v", err)
			return
		}
		defer ss.Close()
		ss.Serve(func(stream net.Conn, target string) {
			defer stream.Close()
			if target != "10.0.0.1:80" {
				_ = proto.WriteProxyDialStatus(stream, false)
				return
			}
			_ = proto.WriteProxyDialStatus(stream, true)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Errorf("listen: %v", err)
				return
			}
			defer ln.Close()
			go func() {
				b, err := ln.Accept()
				if err != nil {
					return
				}
				defer b.Close()
				buf, _ := io.ReadAll(b)
				_, _ = b.Write(bytes.ToUpper(buf))
			}()
			a, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Errorf("dial: %v", err)
				return
			}
			defer a.Close()
			Relay(stream, a)
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	fr, err := DialClientSession(context.Background(), cSide, gotGrant, ClientSessionOptions{
		ServerAddr:  "127.0.0.1:3389",
		UDPAddr:     udpRaw.LocalAddr().String(),
		UDPPinned:   true,
		PSK:         psk,
		MaxMbps:     50,
		ProbeJitter: fixedJitter(time.Hour),
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer fr.Close()

	// 1. Target unreachable returns ErrTargetUnreachable without failing over to TCP.
	if _, err := fr.OpenProxyStream([]byte{0x01, 10, 0, 0, 2, 0x00, 0x50}); err != proto.ErrTargetUnreachable {
		t.Fatalf("unreachable err = %v, want ErrTargetUnreachable", err)
	}
	if fr.mode() != routeUDP {
		t.Fatalf("mode = %s, want UDP", fr.mode())
	}

	// 2. Reachable target relays with half-close propagation over UDP.
	s, err := fr.OpenProxyStream([]byte{0x01, 10, 0, 0, 1, 0x00, 0x50})
	if err != nil {
		t.Fatalf("OpenProxyStream: %v", err)
	}
	_, _ = s.Write([]byte("hello"))
	if cw, ok := s.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(s)
	_ = s.Close()
	if err != nil || string(got) != "HELLO" {
		t.Fatalf("relay got %q err=%v, want HELLO", got, err)
	}

	fr.Close()
	_ = cSide.Close()
	_ = sSide.Close()
	<-srvDone
}

type maxWriteLenConn struct {
	net.PacketConn
	mu     sync.Mutex
	maxLen int
}

func (m *maxWriteLenConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	m.mu.Lock()
	if len(p) > m.maxLen {
		m.maxLen = len(p)
	}
	m.mu.Unlock()
	return m.PacketConn.WriteTo(p, addr)
}

func (m *maxWriteLenConn) MaxLen() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.maxLen
}

func TestTuneKCPUsesMTU1240(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	rawSrv, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawSrv.Close()
	rawCli, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawCli.Close()

	rec := &maxWriteLenConn{PacketConn: rawCli}
	dst := rawSrv.LocalAddr()
	srvKCP, err := kcp.NewConn4(0x11223344, rawCli.LocalAddr(), nil, 0, 0, true, rawSrv)
	if err != nil {
		t.Fatal(err)
	}
	tuneKCP(srvKCP)
	defer srvKCP.Close()

	cliKCP, err := kcp.NewConn4(0x11223344, dst, nil, 0, 0, true, rec)
	if err != nil {
		t.Fatal(err)
	}
	tuneKCP(cliKCP)
	defer cliKCP.Close()

	payload := bytes.Repeat([]byte("k"), 16*1024)
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, len(payload))
		_, rerr := io.ReadFull(srvKCP, buf)
		done <- rerr
	}()
	if _, err := cliKCP.Write(payload); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for KCP payload")
	}

	if got := rec.MaxLen(); got != 1240 {
		t.Fatalf("max KCP segment len = %d, want 1240", got)
	}
}

func TestAutoSlowUDPThreshold(t *testing.T) {
	t.Parallel()
	cases := []struct {
		tcpRTT time.Duration
		want   time.Duration
	}{
		{-5 * time.Millisecond, 150 * time.Millisecond},
		{0, 150 * time.Millisecond},
		{20 * time.Millisecond, 150 * time.Millisecond},
		{60 * time.Millisecond, 150 * time.Millisecond},
		{62 * time.Millisecond, 155 * time.Millisecond},
		{100 * time.Millisecond, 250 * time.Millisecond},
	}
	for _, tc := range cases {
		if got := AutoSlowUDPThreshold(tc.tcpRTT); got != tc.want {
			t.Fatalf("AutoSlowUDPThreshold(%v) = %v, want %v", tc.tcpRTT, got, tc.want)
		}
	}
}

type writeCountingPacketConn struct {
	net.PacketConn
	writes atomic.Int32
	flags  sync.Mutex
	uFlags []uint16
}

func (c *writeCountingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writes.Add(1)
	if len(p) >= 8 {
		c.flags.Lock()
		c.uFlags = append(c.uFlags, binary.BigEndian.Uint16(p[6:8]))
		c.flags.Unlock()
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestClientUDPMuxEmitsZeroPacketsBeforeOpenStream(t *testing.T) {
	t.Parallel()
	hub := newMemPacketHub()
	rawCli, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawCli.Close()

	counter := &writeCountingPacketConn{PacketConn: rawCli}
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 3389}
	var key [32]byte
	authUDP, err := newClientUDPConn(counter, 0x11223344, key, clientUDPOptions{
		PSK:     []byte("psk"),
		KCPAddr: dst,
	})
	if err != nil {
		t.Fatal(err)
	}
	kcpConn, err := kcp.NewConn4(0x11223344, dst, nil, 4, 1, true, authUDP)
	if err != nil {
		t.Fatal(err)
	}
	tuneKCP(kcpConn)
	udpMux, err := smux.Client(kcpConn, newUDPSmuxConfig())
	if err != nil {
		_ = kcpConn.Close()
		t.Fatal(err)
	}
	defer udpMux.Close()

	time.Sleep(120 * time.Millisecond)
	if got := counter.writes.Load(); got != 0 {
		t.Fatalf("kcp.NewConn4 + smux.Client emitted %d packet(s) before OpenStream(), want 0", got)
	}
}

type testUDPPacketTap struct {
	cli     net.PacketConn
	srv     net.PacketConn
	dst     *net.UDPAddr
	delayNs atomic.Int64
	dropAll atomic.Bool

	mu      sync.Mutex
	cliAddr net.Addr
	c2sPkts [][]byte
	done    chan struct{}
	once    sync.Once
}

func startTestUDPPacketTap(t *testing.T, target string) *testUDPPacketTap {
	t.Helper()
	dst, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = cli.Close()
		t.Fatal(err)
	}
	tap := &testUDPPacketTap{
		cli:  cli,
		srv:  srv,
		dst:  dst,
		done: make(chan struct{}),
	}
	t.Cleanup(tap.Close)

	forward := func(src, out net.PacketConn, toSrv bool) {
		buf := make([]byte, 4096)
		for {
			n, addr, err := src.ReadFrom(buf)
			if err != nil {
				return
			}
			if tap.dropAll.Load() {
				continue
			}
			pkt := append([]byte(nil), buf[:n]...)
			if toSrv {
				tap.mu.Lock()
				tap.cliAddr = addr
				tap.c2sPkts = append(tap.c2sPkts, pkt)
				tap.mu.Unlock()
			}
			delay := time.Duration(tap.delayNs.Load())
			go func(data []byte, d time.Duration) {
				if d > 0 {
					timer := time.NewTimer(d)
					select {
					case <-tap.done:
						timer.Stop()
						return
					case <-timer.C:
					}
				}
				var targetAddr net.Addr
				if toSrv {
					targetAddr = tap.dst
				} else {
					tap.mu.Lock()
					targetAddr = tap.cliAddr
					tap.mu.Unlock()
				}
				if targetAddr != nil {
					_, _ = out.WriteTo(data, targetAddr)
				}
			}(pkt, delay)
		}
	}
	go forward(cli, srv, true)
	go forward(srv, cli, false)
	return tap
}

func (tap *testUDPPacketTap) Addr() string { return tap.cli.LocalAddr().String() }

func (tap *testUDPPacketTap) C2SPacketCount() int {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	return len(tap.c2sPkts)
}

func (tap *testUDPPacketTap) C2SDataCount() int {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	count := 0
	for _, p := range tap.c2sPkts {
		if len(p) >= 8 && binary.BigEndian.Uint16(p[6:8]) == udpFlagDATA {
			count++
		}
	}
	return count
}

func (tap *testUDPPacketTap) Close() {
	tap.once.Do(func() {
		close(tap.done)
		_ = tap.cli.Close()
		_ = tap.srv.Close()
	})
}

func TestDialClientSessionTransportModes(t *testing.T) {
	t.Parallel()

	setupPairWithJitter := func(t *testing.T, mode TransportMode, tcpRTT time.Duration, initialDelay time.Duration, dropAll bool, jitter func(min, max time.Duration) time.Duration) (*FailoverRouter, *testUDPPacketTap, *bytes.Buffer, *sync.Mutex) {
		t.Helper()
		if jitter == nil {
			jitter = fixedJitter(50 * time.Millisecond)
		}
		psk := []byte("session-mode-test-psk")
		udpRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		router := NewServerUDPRouter(udpRaw, ServerUDPRouterOptions{
			PSK:    psk,
			Logger: log.New(io.Discard, "", 0),
		})
		t.Cleanup(func() { _ = router.Close() })

		tap := startTestUDPPacketTap(t, udpRaw.LocalAddr().String())
		tap.delayNs.Store(int64(initialDelay))
		tap.dropAll.Store(dropAll)

		cSide, sSide := net.Pipe()
		t.Cleanup(func() {
			_ = cSide.Close()
			_ = sSide.Close()
		})

		grant := proto.SessionGrant{
			Version:   proto.GrantVersion,
			Flags:     proto.GrantFlagUDP,
			SessionID: 0x22334455,
			FECData:   4,
			FECParity: 1,
		}
		for i := range grant.UDPKey {
			grant.UDPKey[i] = byte(i + 10)
		}

		srvDone := make(chan struct{})
		t.Cleanup(func() {
			_ = cSide.Close()
			_ = sSide.Close()
			<-srvDone
		})
		go func() {
			defer close(srvDone)
			ss, err := OpenServerSession(sSide, router, grant, 50, log.New(io.Discard, "", 0))
			if err != nil {
				return
			}
			defer ss.Close()
			ss.Serve(func(stream net.Conn, target string) {
				defer stream.Close()
				_ = proto.WriteProxyDialStatus(stream, true)
				buf, _ := io.ReadAll(stream)
				_, _ = stream.Write(bytes.ToUpper(buf))
			})
		}()

		gotGrant, err := proto.ReadSessionGrant(cSide)
		if err != nil {
			t.Fatalf("ReadSessionGrant: %v", err)
		}

		var logMu sync.Mutex
		var logBuf bytes.Buffer
		logger := log.New(syncWriter{mu: &logMu, buf: &logBuf}, "", 0)

		fr, err := DialClientSession(context.Background(), cSide, gotGrant, ClientSessionOptions{
			ServerAddr:  "127.0.0.1:3389",
			UDPAddr:     tap.Addr(),
			UDPPinned:   true,
			PSK:         psk,
			MaxMbps:     50,
			Transport:   mode,
			TCPRTT:      tcpRTT,
			ProbeJitter: jitter,
			Logger:      logger,
		})
		if err != nil {
			t.Fatalf("DialClientSession(%s): %v", mode, err)
		}
		t.Cleanup(fr.Close)
		return fr, tap, &logBuf, &logMu
	}
	setupPair := func(t *testing.T, mode TransportMode, tcpRTT time.Duration, initialDelay time.Duration, dropAll bool) (*FailoverRouter, *testUDPPacketTap, *bytes.Buffer, *sync.Mutex) {
		t.Helper()
		return setupPairWithJitter(t, mode, tcpRTT, initialDelay, dropAll, nil)
	}

	relayEcho := func(t *testing.T, fr *FailoverRouter, msg string) string {
		t.Helper()
		s, err := fr.OpenProxyStream([]byte{0x01, 10, 0, 0, 1, 0x00, 0x50})
		if err != nil {
			t.Fatalf("OpenProxyStream: %v", err)
		}
		if _, err := s.Write([]byte(msg)); err != nil {
			_ = s.Close()
			t.Fatal(err)
		}
		if cw, ok := s.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		got, err := io.ReadAll(s)
		_ = s.Close()
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}

	t.Run("tcp_skips_udp_completely", func(t *testing.T) {
		fr, tap, logBuf, logMu := setupPair(t, TransportTCP, 1*time.Millisecond, 0, false)
		if fr.mode() != routeTCP {
			t.Fatalf("mode = %s, want TCP", fr.mode())
		}
		if got := relayEcho(t, fr, "tcp-only"); got != "TCP-ONLY" {
			t.Fatalf("relay got %q, want TCP-ONLY", got)
		}
		time.Sleep(120 * time.Millisecond)
		if n := tap.C2SPacketCount(); n != 0 {
			t.Fatalf("TransportTCP sent %d UDP packet(s), want 0", n)
		}
		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(logs, "primary=TCP only") {
			t.Fatalf("logs missing primary=TCP only:\n%s", logs)
		}
	})

	t.Run("udp_forces_udp_despite_high_rtt", func(t *testing.T) {
		// 100ms one-way delay = 200ms RTT > 150ms auto threshold.
		fr, tap, logBuf, logMu := setupPair(t, TransportUDP, 1*time.Millisecond, 100*time.Millisecond, false)
		if fr.mode() != routeUDP {
			t.Fatalf("mode = %s, want UDP", fr.mode())
		}
		if got := relayEcho(t, fr, "force-udp"); got != "FORCE-UDP" {
			t.Fatalf("relay got %q, want FORCE-UDP", got)
		}
		if tap.C2SDataCount() == 0 {
			t.Fatal("expected UDP DATA packets under TransportUDP")
		}
		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(logs, "primary=UDP") {
			t.Fatalf("logs missing primary=UDP:\n%s", logs)
		}
	})

	t.Run("auto_slow_udp_starts_tcp_and_upgrades_when_fast", func(t *testing.T) {
		// 100ms one-way delay = 200ms RTT > autoSlowUDPThreshold(1ms) = 150ms.
		fr, tap, logBuf, logMu := setupPair(t, TransportAuto, 1*time.Millisecond, 100*time.Millisecond, false)
		if fr.mode() != routeTCP {
			t.Fatalf("mode = %s, want TCP when initial UDP RTT is ~200ms", fr.mode())
		}
		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(logs, "primary=TCP (auto:") {
			t.Fatalf("logs missing primary=TCP (auto: ...):\n%s", logs)
		}

		dataBefore := tap.C2SDataCount()
		if got := relayEcho(t, fr, "via-tcp"); got != "VIA-TCP" {
			t.Fatalf("relay got %q, want VIA-TCP", got)
		}

		// Drop UDP delay to 0 and wait for 3 consecutive probes to upgrade to UDP.
		tap.delayNs.Store(0)
		deadline := time.Now().Add(5 * time.Second)
		for fr.mode() != routeUDP {
			if time.Now().After(deadline) {
				t.Fatalf("auto mode did not upgrade to UDP after delay cleared (mode=%s)", fr.mode())
			}
			time.Sleep(15 * time.Millisecond)
		}

		dataBeforeUpgradeStream := tap.C2SDataCount()
		if got := relayEcho(t, fr, "via-udp"); got != "VIA-UDP" {
			t.Fatalf("relay got %q, want VIA-UDP", got)
		}
		if tap.C2SDataCount() <= dataBeforeUpgradeStream || dataBeforeUpgradeStream < dataBefore {
			t.Fatalf("expected UDP DATA traffic after upgrade: before=%d preStream=%d post=%d",
				dataBefore, dataBeforeUpgradeStream, tap.C2SDataCount())
		}
	})

	t.Run("auto_cover_handshake_timeout_starts_tcp_with_probes_and_upgrades", func(t *testing.T) {
		fr, tap, logBuf, logMu := setupPair(t, TransportAuto, 1*time.Millisecond, 0, true)
		if fr.mode() != routeTCP {
			t.Fatalf("mode = %s, want TCP after cover handshake timeout", fr.mode())
		}
		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(logs, "primary=TCP only (auto: udp cover handshake failed; background probes active)") {
			t.Fatalf("unexpected log message:\n%s", logs)
		}
		// Zero KCP/smux packets must be emitted during Handshake failure bring-up.
		if dataPkts := tap.C2SDataCount(); dataPkts != 0 {
			t.Fatalf("expected 0 DATA packets before probes/streams, got %d", dataPkts)
		}
		if got := relayEcho(t, fr, "tcp-fallback"); got != "TCP-FALLBACK" {
			t.Fatalf("relay got %q, want TCP-FALLBACK", got)
		}

		// Unblock UDP -> OOB probes detect recovery -> upgrades to UDP.
		tap.dropAll.Store(false)
		deadline := time.Now().Add(5 * time.Second)
		for fr.mode() != routeUDP {
			if time.Now().After(deadline) {
				t.Fatalf("did not upgrade to UDP after unblocking (mode=%s)", fr.mode())
			}
			time.Sleep(15 * time.Millisecond)
		}
		before := tap.C2SDataCount()
		if got := relayEcho(t, fr, "udp-recovered"); got != "UDP-RECOVERED" {
			t.Fatalf("relay got %q, want UDP-RECOVERED", got)
		}
		if tap.C2SDataCount() <= before {
			t.Fatal("expected UDP DATA packets after recovery")
		}
	})

	t.Run("auto_fast_udp_recovers_in_2_probes_without_auto_hysteresis", func(t *testing.T) {
		stepGate := make(chan struct{})
		fr, tap, _, _ := setupPairWithJitter(t, TransportAuto, 1*time.Millisecond, 0, false, func(_, _ time.Duration) time.Duration {
			<-stepGate
			return time.Millisecond
		})
		t.Cleanup(func() {
			close(stepGate)
			fr.Close()
		})

		if fr.mode() != routeUDP {
			t.Fatalf("initial mode = %s, want UDP", fr.mode())
		}

		// Trigger UDP -> TCP failover via two timed-out OOB health probes.
		tap.dropAll.Store(true)
		for i := 0; i < 2; i++ {
			select {
			case stepGate <- struct{}{}:
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out triggering failover probe #%d", i+1)
			}
		}
		deadline := time.Now().Add(4 * time.Second)
		for fr.mode() != routeTCP {
			if time.Now().After(deadline) {
				t.Fatalf("did not fail over to TCP (mode=%s)", fr.mode())
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Restore UDP with ~150ms RTT (> 85% of 150ms auto threshold = 127.5ms,
		// < 400ms failoverRecoverThreshold). Because auto started on UDP,
		// AutoMaxUDPRTT must remain 0 and recovery must succeed in 2 probes.
		tap.delayNs.Store(int64(75 * time.Millisecond))
		tap.dropAll.Store(false)
		before := tap.C2SDataCount()

		select {
		case stepGate <- struct{}{}:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out triggering recovery probe #1")
		}
		select {
		case stepGate <- struct{}{}:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out triggering recovery probe #2")
		}
		if fr.mode() != routeTCP {
			t.Fatalf("recovered after only 1 healthy probe (mode=%s)", fr.mode())
		}

		recDeadline := time.Now().Add(2 * time.Second)
		for fr.mode() != routeUDP {
			if time.Now().After(recDeadline) {
				t.Fatalf("did not recover to UDP in 2 probes at ~150ms RTT (mode=%s, probes=%d)",
					fr.mode(), tap.C2SDataCount()-before)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := tap.C2SDataCount() - before; got != 2 {
			t.Fatalf("recovery probe count = %d, want 2", got)
		}
	})
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestRunUDPCoverHandshakeAndDialRouter(t *testing.T) {
	t.Parallel()
	psk := []byte("preflight-udp-psk")

	t.Run("auto_threshold_math", func(t *testing.T) {
		if got := AutoSlowUDPThreshold(10 * time.Millisecond); got != 150*time.Millisecond {
			t.Fatalf("AutoSlowUDPThreshold(10ms) = %v, want 150ms", got)
		}
		if got := AutoSlowUDPThreshold(100 * time.Millisecond); got != 250*time.Millisecond {
			t.Fatalf("AutoSlowUDPThreshold(100ms) = %v, want 250ms", got)
		}
	})

	t.Run("healthy_udp_reuses_socket_for_router", func(t *testing.T) {
		udpRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srvRouter := NewServerUDPRouter(udpRaw, ServerUDPRouterOptions{
			PSK:    psk,
			Logger: log.New(io.Discard, "", 0),
		})
		defer srvRouter.Close()

		grant := proto.SessionGrant{
			Version:   proto.GrantVersion,
			Flags:     proto.GrantFlagUDP,
			SessionID: 0x55667788,
			FECData:   4,
			FECParity: 1,
		}
		for i := range grant.UDPKey {
			grant.UDPKey[i] = byte(0xa0 + i)
		}

		cSide, sSide := net.Pipe()
		defer cSide.Close()
		defer sSide.Close()
		go func() {
			ss, err := OpenServerSession(sSide, srvRouter, grant, 50, log.New(io.Discard, "", 0))
			if err != nil {
				return
			}
			defer ss.Close()
			ss.Serve(func(stream net.Conn, target string) {
				defer stream.Close()
				_ = proto.WriteProxyDialStatus(stream, target == "10.0.0.1:80")
			})
		}()

		gotGrant, err := proto.ReadSessionGrant(cSide)
		if err != nil {
			t.Fatalf("ReadSessionGrant: %v", err)
		}

		opts := ClientSessionOptions{
			ServerAddr:  "127.0.0.1:3389",
			UDPAddr:     udpRaw.LocalAddr().String(),
			UDPPinned:   true,
			PSK:         psk,
			MaxMbps:     50,
			Transport:   TransportAuto,
			TCPRTT:      10 * time.Millisecond,
			ProbeJitter: fixedJitter(time.Hour),
			Logger:      log.New(io.Discard, "", 0),
		}
		pf, err := RunUDPCoverHandshake(context.Background(), gotGrant, opts)
		if err != nil {
			t.Fatalf("RunUDPCoverHandshake: %v", err)
		}
		res := pf.Result()
		if res.AutoThreshold != 150*time.Millisecond {
			_ = pf.Close()
			t.Fatalf("AutoThreshold = %v, want 150ms", res.AutoThreshold)
		}
		if res.AutoSelects != TransportUDP {
			_ = pf.Close()
			t.Fatalf("AutoSelects = %q, want %q", res.AutoSelects, TransportUDP)
		}

		fr, err := pf.DialRouter(cSide, opts)
		if err != nil {
			_ = pf.Close()
			t.Fatalf("pf.DialRouter: %v", err)
		}
		defer fr.Close()
		if plane := fr.ActivePlane(); plane != "UDP" {
			t.Fatalf("ActivePlane() = %q, want UDP", plane)
		}
		s, err := fr.OpenProxyStream([]byte{0x01, 10, 0, 0, 1, 0x00, 0x50})
		if err != nil {
			t.Fatalf("OpenProxyStream over preflight router: %v", err)
		}
		_ = s.Close()
	})

	t.Run("blocked_udp_returns_error", func(t *testing.T) {
		grant := proto.SessionGrant{
			Version:   proto.GrantVersion,
			Flags:     proto.GrantFlagUDP,
			SessionID: 0x11112222,
			FECData:   4,
			FECParity: 1,
		}
		_, err := RunUDPCoverHandshake(context.Background(), grant, ClientSessionOptions{
			ServerAddr:          "127.0.0.1:1",
			UDPAddr:             "127.0.0.1:1",
			UDPPinned:           true,
			PSK:                 psk,
			Transport:           TransportAuto,
			TCPRTT:              5 * time.Millisecond,
			UDPHandshakeTimeout: 80 * time.Millisecond,
			Logger:              log.New(io.Discard, "", 0),
		})
		if err == nil {
			t.Fatal("RunUDPCoverHandshake succeeded against dead UDP port, want error")
		}
	})
}

func TestOpenClientUDPSocketBindsLoopbackForLoopbackTarget(t *testing.T) {
	t.Parallel()
	grant := proto.SessionGrant{
		Version:   proto.GrantVersion,
		Flags:     proto.GrantFlagUDP,
		SessionID: 0x33445566,
		FECData:   4,
		FECParity: 1,
	}
	authUDP, _, err := openClientUDPSocket(grant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		UDPAddr:    "127.0.0.1:3389",
		UDPPinned:  true,
		PSK:        []byte("loopback-bind-psk"),
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("openClientUDPSocket: %v", err)
	}
	defer authUDP.Close()

	ua, ok := authUDP.LocalAddr().(*net.UDPAddr)
	if !ok || ua.IP == nil || !ua.IP.IsLoopback() {
		t.Fatalf("LocalAddr = %v, want loopback UDP address", authUDP.LocalAddr())
	}
}
