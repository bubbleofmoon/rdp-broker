package e2e

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func TestE2EUDPObfuscatedFramingAndCoverHandshake(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	srv := startServer(t, logger, "")

	bulkPayload := strings.Repeat("rdp-broker-v3-udp-framing-", 1500) // ~33 KB
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, bulkPayload)
	}))
	t.Cleanup(ts.Close)

	tap := startUDPObserverProxy(t, srv.Addr().String())
	cl := startClient(t, logger, srv.Addr().String(), tap.Addr())

	if got := socksHTTPGet(t, cl.Addr().String(), ts.Listener.Addr().String(), "/v3-udp"); got != bulkPayload {
		t.Fatalf("bulk body len = %d, want %d", len(got), len(bulkPayload))
	}

	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)
	if strings.Contains(logBuf.String(), "TCP fallback") || strings.Contains(logBuf.String(), "TCP only") {
		t.Fatalf("unexpected TCP fallback:\n%s", logBuf.String())
	}

	pkts := tap.Packets()
	if len(pkts) < 6 {
		t.Fatalf("captured only %d UDP packets, want cover handshake + DATA", len(pkts))
	}

	// Opening 1-RTT cover handshake: SYN (0x0001) -> SYN|ACK (0x0003) -> ACK (0x0002).
	wantHandshake := []struct {
		dir   string
		flags uint16
	}{
		{"c2s", 0x0001},
		{"s2c", 0x0003},
		{"c2s", 0x0002},
	}
	for i, w := range wantHandshake {
		if pkts[i].dir != w.dir || pkts[i].uFlags != w.flags {
			t.Fatalf("packet[%d] = (%s, %#04x), want (%s, %#04x)", i, pkts[i].dir, pkts[i].uFlags, w.dir, w.flags)
		}
	}

	maskedSIDs := make(map[uint32]bool)
	nonces := make(map[[12]byte]bool)
	dataLens := make(map[int]bool)
	dataCount := 0

	for i, p := range pkts {
		if len(p.raw) < 38 || len(p.raw) > 1346 {
			t.Fatalf("packet[%d] len = %d, want in [38, 1346]", i, len(p.raw))
		}
		if binary.BigEndian.Uint16(p.raw[4:6]) == 0 {
			t.Fatalf("packet[%d] has zero ReceiveWindowSize", i)
		}
		maskedSIDs[binary.BigEndian.Uint32(p.raw[0:4])] = true
		var nonce [12]byte
		copy(nonce[:], p.raw[8:20])
		nonces[nonce] = true
		if i >= 3 {
			if p.uFlags != 0x0008 {
				t.Fatalf("post-handshake packet[%d] has flags %#04x, want 0x0008 (DATA)", i, p.uFlags)
			}
			dataCount++
			dataLens[len(p.raw)] = true
		}
	}

	if len(nonces) != len(pkts) {
		t.Fatalf("duplicate 12B nonces detected: %d unique out of %d packets", len(nonces), len(pkts))
	}
	if len(maskedSIDs) < len(pkts)-1 {
		t.Fatalf("maskedSnSourceAck repeated excessively: %d unique out of %d packets", len(maskedSIDs), len(pkts))
	}
	if dataCount < 10 || len(dataLens) < 4 {
		t.Fatalf("expected variable padded DATA packet sizes, count=%d distinct_sizes=%d", dataCount, len(dataLens))
	}
}

func TestE2EUDPUnauthenticatedProbesSilentDrop(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	target := startTarget(t)
	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		UDPPorts:     "42400-42419",
		HopInterval:  10 * time.Second,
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

	// Connect a real client first so hop ports are active alongside base port.
	cl := startClient(t, logger, srv.Addr().String(), "")
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/before-probe"); got != "hello /before-probe" {
		t.Fatalf("body = %q", got)
	}

	probeTargets := []*net.UDPAddr{{IP: net.ParseIP("127.0.0.1"), Port: srv.Addr().(*net.TCPAddr).Port}}
	for _, hp := range boundHopPorts1to3(t, 42400, 42419) {
		probeTargets = append(probeTargets, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(hp)})
	}

	probeRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer probeRaw.Close()

	// Build a fake MS-RDPEUDP SYN packet (uFlags = 0x0001) and random junk.
	fakeSYN := make([]byte, 64)
	_, _ = rand.Read(fakeSYN)
	binary.BigEndian.PutUint16(fakeSYN[4:6], 0x0400)
	binary.BigEndian.PutUint16(fakeSYN[6:8], 0x0001)

	for _, dst := range probeTargets {
		_, _ = probeRaw.WriteTo(fakeSYN, dst)
		_, _ = probeRaw.WriteTo([]byte("junk-udp-probe"), dst)
	}

	_ = probeRaw.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	var resp [128]byte
	if n, src, err := probeRaw.ReadFrom(resp[:]); err == nil {
		t.Fatalf("server responded with %d bytes from %v to unauthenticated UDP probe", n, src)
	}

	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/after-probe"); got != "hello /after-probe" {
		t.Fatalf("post-probe body = %q", got)
	}
}

func TestE2EUDPCoverHandshakeTimeoutFallsBackToTCP(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")

	// Silent UDP sink simulating blocked UDP (drops SYN packets without reply).
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	start := time.Now()
	cl := startClient(t, logger, srv.Addr().String(), sink.LocalAddr().String())
	waitLogContains(t, logBuf, "primary=TCP only", 5*time.Second)
	elapsed := time.Since(start)
	if elapsed < 1000*time.Millisecond {
		t.Fatalf("connect finished too quickly (%v), expected ~1.2s SYN timeout", elapsed)
	}

	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/tcp-fallback"); got != "hello /tcp-fallback" {
		t.Fatalf("TCP fallback body = %q", got)
	}
}

func TestE2EUDPObfuscatedFramingWithHopBuckets(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	echoAddr := startStreamEchoServer(t)

	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		UDPPorts:     "42420-42439",
		HopInterval:  1 * time.Second,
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

	cl := startClient(t, logger, srv.Addr().String(), "")
	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)

	conn := socksConnect(t, cl.Addr().String(), echoAddr)
	defer conn.Close()
	rd := bufio.NewReader(conn)

	start := time.Now()
	for i := 0; time.Since(start) < 2500*time.Millisecond; i++ {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		line := fmt.Sprintf("v3-hop-%04d\n", i)
		if _, err := io.WriteString(conn, line); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		got, err := rd.ReadString('\n')
		if err != nil || got != line {
			t.Fatalf("echo %d = %q (err=%v), want %q", i, got, err, line)
		}
		time.Sleep(150 * time.Millisecond)
	}
	if strings.Contains(logBuf.String(), "TCP fallback") {
		t.Fatalf("unexpected TCP fallback during hop test:\n%s", logBuf.String())
	}
}
