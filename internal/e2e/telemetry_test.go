package e2e

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

func waitClientState(t *testing.T, cl *client.Client, want client.ConnectionState, timeout time.Duration) client.ClientStatusSnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		snap := cl.Snapshot()
		if snap.State == want {
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for client state %q (last=%+v)", want, snap)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestE2EClientSnapshotUDPAutoTCPAndFailover(t *testing.T) {
	t.Parallel()

	t.Run("udp_hop_active_stream_and_target_unreachable", func(t *testing.T) {
		t.Parallel()
		logger, _ := newLogger(t)

		// Quiet echo server to hold an active SOCKS5 stream open while inspecting Snapshot().
		echoLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = echoLn.Close() })
		go func() {
			for {
				c, err := echoLn.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, _ = io.Copy(c, c)
				}(c)
			}
		}()

		closedLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedAddr := closedLn.Addr().String()
		_ = closedLn.Close()

		srv, err := server.New(server.Config{
			ListenAddr:   "127.0.0.1:0",
			PSK:          testPSK,
			FEC:          "4:1",
			UDPPorts:     "42450-42469",
			HopInterval:  5 * time.Second,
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
			ServerAddr:  srv.Addr().String(),
			SOCKSAddr:   "127.0.0.1:0",
			PSK:         testPSK,
			Insecure:    true,
			MaxMbps:     20,
			ProbeJitter: func(_, _ time.Duration) time.Duration { return 150 * time.Millisecond },
			Logger:      logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("client.Start: %v", err)
		}
		t.Cleanup(func() { _ = cl.Close() })

		snap := waitClientState(t, cl, client.StateConnectedUDP, 5*time.Second)
		if snap.SessionID == 0 || snap.FEC != "4:1" || snap.ActiveTransport != "UDP" {
			t.Fatalf("unexpected UDP snapshot: %+v", snap)
		}
		if snap.Hop.Status != "active" || !snap.Hop.Enabled || snap.Hop.CurrentPort < 42450 || snap.Hop.CurrentPort > 42469 {
			t.Fatalf("unexpected hop snapshot: %+v", snap.Hop)
		}
		if snap.FailoverThreshold <= 0 || snap.RateCeilingBps != 20*125_000 {
			t.Fatalf("unexpected thresholds/ceiling: %+v", snap)
		}

		// Wait until at least one OOB health probe completes.
		deadline := time.Now().Add(5 * time.Second)
		for cl.Snapshot().LastProbeAt.IsZero() {
			if time.Now().After(deadline) {
				t.Fatalf("LastProbeAt remained zero: %+v", cl.Snapshot())
			}
			time.Sleep(25 * time.Millisecond)
		}

		// Open an active stream and inspect live stream telemetry.
		echoAddr := echoLn.Addr().String()
		sock := socksConnect(t, cl.Addr().String(), echoAddr)
		if _, err := sock.Write([]byte("hello-telemetry")); err != nil {
			_ = sock.Close()
			t.Fatal(err)
		}
		reply := make([]byte, len("hello-telemetry"))
		if _, err := io.ReadFull(sock, reply); err != nil {
			_ = sock.Close()
			t.Fatal(err)
		}

		deadline = time.Now().Add(2 * time.Second)
		for {
			snap = cl.Snapshot()
			if snap.ActiveStreams == 1 && len(snap.Streams) == 1 &&
				snap.Streams[0].BytesTX >= uint64(len(reply)) && snap.Streams[0].BytesRX >= uint64(len(reply)) {
				break
			}
			if time.Now().After(deadline) {
				_ = sock.Close()
				t.Fatalf("active stream snapshot did not reflect open stream: %+v", snap)
			}
			time.Sleep(15 * time.Millisecond)
		}
		if snap.Streams[0].Target != echoAddr || snap.Streams[0].Plane != "UDP" {
			_ = sock.Close()
			t.Fatalf("stream metadata = %+v, want target=%s plane=UDP", snap.Streams[0], echoAddr)
		}
		if snap.UDPBytesTX < uint64(len(reply)) || snap.UDPBytesRX < uint64(len(reply)) {
			_ = sock.Close()
			t.Fatalf("UDP byte counters too low: tx=%d rx=%d", snap.UDPBytesTX, snap.UDPBytesRX)
		}
		_ = sock.Close()

		deadline = time.Now().Add(2 * time.Second)
		for cl.Snapshot().ActiveStreams != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("ActiveStreams did not return to 0: %+v", cl.Snapshot())
			}
			time.Sleep(15 * time.Millisecond)
		}
		if cl.Snapshot().TotalStreams < 1 {
			t.Fatalf("TotalStreams = %d, want >= 1", cl.Snapshot().TotalStreams)
		}

		// Trigger ErrTargetUnreachable via closed loopback target and verify counter.
		badConn, err := net.DialTimeout("tcp", cl.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = badConn.SetDeadline(time.Now().Add(4 * time.Second))
		_, _ = badConn.Write([]byte{0x05, 0x01, 0x00})
		var method [2]byte
		if _, err := io.ReadFull(badConn, method[:]); err != nil {
			_ = badConn.Close()
			t.Fatal(err)
		}
		rawTarget, err := proto.EncodeSOCKS5Addr(closedAddr)
		if err != nil {
			t.Fatal(err)
		}
		req := append([]byte{0x05, 0x01, 0x00}, rawTarget...)
		_, _ = badConn.Write(req)
		var rep [10]byte
		_, _ = io.ReadFull(badConn, rep[:])
		_ = badConn.Close()

		if got := cl.Snapshot().SOCKS5Errors.TargetUnreachable; got < 1 {
			t.Fatalf("SOCKS5Errors.TargetUnreachable = %d, want >= 1", got)
		}
	})

	t.Run("auto_slow_tcp_and_failover_transitions", func(t *testing.T) {
		t.Parallel()
		logger, _ := newLogger(t)
		target := startTarget(t)
		srv := startServer(t, logger, "")

		// Part A: slow UDP triggers StateConnectedTCPAuto, then clearing delay recovers to StateConnectedUDP.
		delayProxy := startUDPDelayProxy(t, srv.Addr().String())
		delayProxy.SetOneWayDelay(100 * time.Millisecond)

		clAuto := client.New(client.Config{
			ServerAddr:  srv.Addr().String(),
			UDPAddr:     delayProxy.Addr(),
			SOCKSAddr:   "127.0.0.1:0",
			PSK:         testPSK,
			Insecure:    true,
			Transport:   transport.TransportAuto,
			ProbeJitter: fastTestProbeJitter,
			Logger:      logger,
		})
		if err := clAuto.Start(); err != nil {
			t.Fatalf("clAuto.Start: %v", err)
		}
		t.Cleanup(func() { _ = clAuto.Close() })

		snapAuto := waitClientState(t, clAuto, client.StateConnectedTCPAuto, 5*time.Second)
		if snapAuto.ActiveTransport != "TCP" || snapAuto.FailoverCount != 0 {
			t.Fatalf("unexpected auto-TCP snapshot: %+v", snapAuto)
		}
		if got := socksHTTPGet(t, clAuto.Addr().String(), target.Listener.Addr().String(), "/snap-auto-tcp"); got != "hello /snap-auto-tcp" {
			t.Fatalf("GET = %q", got)
		}
		snapAuto = clAuto.Snapshot()
		if snapAuto.TCPBytesTX == 0 || snapAuto.TCPBytesRX == 0 {
			t.Fatalf("expected non-zero TCP byte counters in auto-TCP: tx=%d rx=%d", snapAuto.TCPBytesTX, snapAuto.TCPBytesRX)
		}

		delayProxy.SetOneWayDelay(0)
		waitClientState(t, clAuto, client.StateConnectedUDP, 15*time.Second)
		_ = clAuto.Close()

		// Part B: UDP blackhole triggers StateConnectedTCPFailover and increments FailoverCount.
		blkProxy := startUDPObserverProxy(t, srv.Addr().String())
		clFail := startClientWithProbeJitter(t, logger, srv.Addr().String(), blkProxy.Addr(), fastTestProbeJitter)
		waitClientState(t, clFail, client.StateConnectedUDP, 5*time.Second)

		blkProxy.SetBlocked(true)
		snapFail := waitClientState(t, clFail, client.StateConnectedTCPFailover, 15*time.Second)
		if snapFail.FailoverCount < 1 || snapFail.ActiveTransport != "TCP" {
			t.Fatalf("unexpected failover snapshot: %+v", snapFail)
		}

		blkProxy.SetBlocked(false)
		snapRecov := waitClientState(t, clFail, client.StateConnectedUDP, 20*time.Second)
		if snapRecov.FailoverCount < 1 {
			t.Fatalf("FailoverCount did not persist after recovery: %+v", snapRecov)
		}
	})
}

func TestE2ELiveSetTransportModeReconnectAndSetMaxMbpsInPlace(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	target := startTarget(t)
	bulkAddr := startBulkTarget(t)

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

	proxy := startUDPObserverProxy(t, srv.Addr().String())
	cl := client.New(client.Config{
		ServerAddr:  srv.Addr().String(),
		UDPAddr:     proxy.Addr(),
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		Insecure:    true,
		MaxMbps:     50,
		Transport:   transport.TransportAuto,
		ProbeJitter: fastTestProbeJitter,
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	initialSnap := waitClientState(t, cl, client.StateConnectedUDP, 5*time.Second)

	// 1. Live SetMaxMbps(1) while a persistent bulk stream is already open.
	// Open a persistent echo-like bulk stream? Let's use a custom persistent target
	// that stays open across multiple writes/reads so we prove the open stream is NOT dropped.
	persistLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = persistLn.Close() })
	go func() {
		for {
			c, err := persistLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				for {
					var hdr [4]byte
					if _, err := io.ReadFull(c, hdr[:]); err != nil {
						return
					}
					n := binary.BigEndian.Uint32(hdr[:])
					if _, err := io.CopyN(io.Discard, c, int64(n)); err != nil {
						return
					}
					if _, err := c.Write([]byte{'K'}); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	openSock := socksConnect(t, cl.Addr().String(), persistLn.Addr().String())
	defer openSock.Close()
	_ = openSock.SetDeadline(time.Now().Add(30 * time.Second))

	sendFrame := func(payload []byte) time.Duration {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
		start := time.Now()
		if _, err := openSock.Write(hdr[:]); err != nil {
			t.Fatalf("write frame hdr: %v", err)
		}
		if _, err := openSock.Write(payload); err != nil {
			t.Fatalf("write frame payload: %v", err)
		}
		var ack [1]byte
		if _, err := io.ReadFull(openSock, ack[:]); err != nil {
			t.Fatalf("read frame ack: %v", err)
		}
		if ack[0] != 'K' {
			t.Fatalf("unexpected ack %q", ack[0])
		}
		return time.Since(start)
	}

	// Send initial warmup frame over the open stream at 50 Mbps.
	sendFrame(bytes.Repeat([]byte{0x11}, 8*1024))

	// Throttle live in place to 1 Mbps (125,000 B/s) without dropping the open stream!
	if err := cl.SetMaxMbps(1); err != nil {
		t.Fatalf("SetMaxMbps(1): %v", err)
	}
	snap := cl.Snapshot()
	if snap.MaxMbps != 1 || snap.RateCeilingBps != 125_000 || snap.SessionID != initialSnap.SessionID {
		t.Fatalf("SetMaxMbps(1) snapshot = %+v (want MaxMbps=1, same SessionID=%08x)", snap, initialSnap.SessionID)
	}
	if snap.ActiveStreams != 1 {
		t.Fatalf("ActiveStreams = %d, want 1 (open stream must survive SetMaxMbps)", snap.ActiveStreams)
	}

	// Upload 450 KB over the SAME open stream; at 125,000 B/s (initial burst 16 KiB) >= 2.8s.
	throttledDur := sendFrame(bytes.Repeat([]byte{0x22}, 450_000))
	if throttledDur < 2200*time.Millisecond {
		t.Fatalf("open stream upload bypassed live SetMaxMbps(1): elapsed=%v", throttledDur)
	}

	// Uncap live in place (0 = unlimited) and verify fast upload on a fresh bulk stream too.
	if err := cl.SetMaxMbps(0); err != nil {
		t.Fatalf("SetMaxMbps(0): %v", err)
	}
	if snap = cl.Snapshot(); snap.MaxMbps != 0 || snap.RateCeilingBps != 0 || snap.ActiveRateBps != 0 {
		t.Fatalf("SetMaxMbps(0) snapshot = %+v", snap)
	}
	uncappedDur := socksBulkUpload(t, cl.Addr().String(), bulkAddr, 450_000)
	if uncappedDur > 1500*time.Millisecond {
		t.Fatalf("uncapped upload after SetMaxMbps(0) too slow: %v", uncappedDur)
	}
	_ = openSock.Close()

	// 2. Live SetTransportMode(TransportTCP) reconnects cleanly with zero UDP traffic.
	if err := cl.SetTransportMode(transport.TransportTCP); err != nil {
		t.Fatalf("SetTransportMode(tcp): %v", err)
	}
	tcpSnap := waitClientState(t, cl, client.StateConnectedTCPAuto, 10*time.Second)
	if tcpSnap.ConfiguredTransport != transport.TransportTCP || tcpSnap.ActiveTransport != "TCP" || tcpSnap.ReconnectCount < 1 {
		t.Fatalf("post SetTransportMode(tcp) snapshot = %+v", tcpSnap)
	}
	time.Sleep(150 * time.Millisecond)
	pktsBefore := len(proxy.Packets())
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/mode-tcp"); got != "hello /mode-tcp" {
		t.Fatalf("GET in TCP mode = %q", got)
	}
	time.Sleep(250 * time.Millisecond)
	if pktsAfter := len(proxy.Packets()); pktsAfter != pktsBefore {
		t.Fatalf("SetTransportMode(tcp) emitted %d UDP packet(s), want 0", pktsAfter-pktsBefore)
	}

	// 3. Live SetTransportMode(TransportUDP) switches back to UDP.
	if err := cl.SetTransportMode(transport.TransportUDP); err != nil {
		t.Fatalf("SetTransportMode(udp): %v", err)
	}
	udpSnap := waitClientState(t, cl, client.StateConnectedUDP, 10*time.Second)
	if udpSnap.SessionID == tcpSnap.SessionID {
		t.Fatalf("SetTransportMode(udp) did not establish a new session (sid=%08x)", udpSnap.SessionID)
	}
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/mode-udp"); got != "hello /mode-udp" {
		t.Fatalf("GET in UDP mode = %q", got)
	}

	// 4. Reconnect() cleanly cycles the active tunnel session.
	if err := cl.Reconnect(); err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	var reconSnap client.ClientStatusSnapshot
	for {
		reconSnap = cl.Snapshot()
		if reconSnap.State == client.StateConnectedUDP && reconSnap.SessionID != 0 && reconSnap.SessionID != udpSnap.SessionID {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Reconnect did not produce new UDP session: %+v", reconSnap)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/after-reconnect"); got != "hello /after-reconnect" {
		t.Fatalf("GET after Reconnect = %q", got)
	}
}

func TestE2EDiagnosticBundleWithLiveTrafficAndPrivacy(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")

	pins, err := proto.ParseCertPins(srv.CertPin())
	if err != nil {
		t.Fatalf("ParseCertPins: %v", err)
	}

	cl := client.New(client.Config{
		ServerAddr:  srv.Addr().String(),
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		CertPins:    pins,
		MaxMbps:     25,
		LogLevel:    "debug",
		ProbeJitter: fastTestProbeJitter,
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	waitClientState(t, cl, client.StateConnectedUDP, 5*time.Second)
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/diag-bundle"); got != "hello /diag-bundle" {
		t.Fatalf("GET = %q", got)
	}

	dir := t.TempDir()
	stdPath, err := cl.ExportDiagnosticBundle(filepath.Join(dir, "diag-std.json"), client.DiagnosticBundleOptions{Privacy: false})
	if err != nil {
		t.Fatalf("ExportDiagnosticBundle(std): %v", err)
	}
	privPath, err := cl.ExportDiagnosticBundle(filepath.Join(dir, "diag-priv.json"), client.DiagnosticBundleOptions{Privacy: true})
	if err != nil {
		t.Fatalf("ExportDiagnosticBundle(priv): %v", err)
	}

	stdBytes, err := os.ReadFile(stdPath)
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, raw := range [][]byte{stdBytes, privBytes} {
		s := string(raw)
		if strings.Contains(s, string(testPSK)) || strings.Contains(s, hex.EncodeToString(testPSK)) {
			t.Fatalf("diagnostic bundle leaked PSK:\n%s", s)
		}
	}

	var stdBundle, privBundle client.DiagnosticBundle
	if err := json.Unmarshal(stdBytes, &stdBundle); err != nil {
		t.Fatalf("Unmarshal std bundle: %v", err)
	}
	if err := json.Unmarshal(privBytes, &privBundle); err != nil {
		t.Fatalf("Unmarshal priv bundle: %v", err)
	}

	if stdBundle.Snapshot.State != client.StateConnectedUDP || stdBundle.Snapshot.UDPBytesTX == 0 || stdBundle.Snapshot.TotalStreams < 1 {
		t.Fatalf("unexpected std snapshot in bundle: %+v", stdBundle.Snapshot)
	}
	if len(stdBundle.Logs) == 0 || stdBundle.Runtime.NumGoroutine <= 0 {
		t.Fatalf("missing logs/runtime in bundle: logs=%d goroutines=%d", len(stdBundle.Logs), stdBundle.Runtime.NumGoroutine)
	}

	privStr := string(privBytes)
	pinHex := strings.TrimPrefix(srv.CertPin(), "sha256:")
	if strings.Contains(privStr, pinHex) {
		t.Fatalf("privacy bundle leaked cert pin %s", pinHex)
	}
	if strings.Contains(privStr, srv.Addr().String()) {
		t.Fatalf("privacy bundle leaked server address %s", srv.Addr().String())
	}
	if len(privBundle.Config.CertPins) != 1 || privBundle.Config.CertPins[0] != "sha256:<redacted>" {
		t.Fatalf("privacy bundle CertPins = %v", privBundle.Config.CertPins)
	}
}
