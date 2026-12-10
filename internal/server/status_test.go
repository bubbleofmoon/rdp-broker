package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	utls "github.com/refraction-networking/utls"
)

func startTestDecoyServer(t *testing.T, cc []byte, banner string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				cr, err := proto.ReadTPKT(c)
				if err != nil {
					return
				}
				if req, rerr := proto.ParseX224ConnReq(cr); rerr == nil && !req.HasNegReq {
					_, _ = c.Write([]byte(banner))
					return
				}
				if _, err := c.Write(cc); err != nil {
					return
				}
				buf := make([]byte, 2048)
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write([]byte(banner))
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

func makeSignedHello(t *testing.T, psk []byte) []byte {
	t.Helper()
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	uConn := utls.UClient(cSide, &utls.Config{InsecureSkipVerify: true}, utls.HelloCustom)
	spec := proto.Win11SChannelSpec("")
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	helloBody := append([]byte(nil), uConn.HandshakeState.Hello.Raw...)
	tok, err := proto.GenerateKnock(psk, helloBody)
	if err != nil {
		t.Fatal(err)
	}
	copy(helloBody[6:38], tok)
	rec := make([]byte, 5+len(helloBody))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(helloBody)))
	copy(rec[5:], helloBody)
	return rec
}

func sendRawProbeToDecoy(t *testing.T, addr string, cr, second []byte, wantCC []byte, wantBanner string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(cr); err != nil {
		t.Fatal(err)
	}
	if len(wantCC) > 0 {
		gotCC := make([]byte, len(wantCC))
		if _, err := io.ReadFull(c, gotCC); err != nil {
			t.Fatalf("read CC: %v", err)
		}
		if !bytes.Equal(gotCC, wantCC) {
			t.Fatalf("CC = %x, want %x", gotCC, wantCC)
		}
	}
	if len(second) > 0 {
		if _, err := c.Write(second); err != nil {
			t.Fatal(err)
		}
	}
	got := make([]byte, len(wantBanner))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read decoy banner: %v", err)
	}
	if string(got) != wantBanner {
		t.Fatalf("decoy banner = %q, want %q", got, wantBanner)
	}
}

func TestServerStatusSnapshotKnockAndDecoyAttribution(t *testing.T) {
	t.Parallel()
	psk := []byte("status-test-psk-01")
	decoyCC := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x11, 0x22, 0x00,
		0x02, 0x01, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
	}
	const wantBanner = "DECOY-PARITY-OK"
	decoyAddr := startTestDecoyServer(t, decoyCC, wantBanner)

	var clockOffset atomic.Int64
	srv, err := New(Config{
		ListenAddr:       "127.0.0.1:0",
		FallbackAddr:     decoyAddr,
		PSK:              psk,
		MaxPendingConns:  17,
		MaxFallbackConns: 23,
		Now:              func() time.Time { return time.Now().Add(time.Duration(clockOffset.Load())) },
		Logger:           log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	st0 := srv.Status()
	if st0.Version != version.Version {
		t.Fatalf("Version = %q, want %q", st0.Version, version.Version)
	}
	if st0.ListenAddr != srv.Addr().String() {
		t.Fatalf("ListenAddr = %q, want %q", st0.ListenAddr, srv.Addr().String())
	}
	if st0.CertPin != srv.CertPin() {
		t.Fatalf("CertPin = %q, want %q", st0.CertPin, srv.CertPin())
	}
	if st0.CertNotAfter.IsZero() || !st0.CertNotAfter.After(time.Now()) {
		t.Fatalf("CertNotAfter = %v, want future timestamp", st0.CertNotAfter)
	}
	if st0.PendingConns.Capacity != 17 || st0.FallbackConns.Capacity != 23 {
		t.Fatalf("capacities = (%d, %d), want (17, 23)", st0.PendingConns.Capacity, st0.FallbackConns.Capacity)
	}

	// 1. Non-TLS X.224 CR -> decoy splice (byte-identical banner)
	legacyCR := []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00}
	sendRawProbeToDecoy(t, srv.Addr().String(), legacyCR, nil, nil, wantBanner)

	// 2. Malformed TLS ClientHello after TLS X.224 CR -> decoy splice without counting as FailedKnock.
	malformedCH := make([]byte, 48)
	malformedCH[0], malformedCH[1], malformedCH[2], malformedCH[4] = 0x16, 0x03, 0x01, 43
	malformedCH[5] = 0x02 // ServerHello/invalid handshake type instead of ClientHello (0x01)
	sendRawProbeToDecoy(t, srv.Addr().String(), proto.X224ConnReq, malformedCH, decoyCC, wantBanner)

	// 3. Invalid HMAC knock -> decoy splice (byte-identical CC + banner)
	badHello := makeSignedHello(t, []byte("wrong-psk"))
	sendRawProbeToDecoy(t, srv.Addr().String(), proto.X224ConnReq, badHello, decoyCC, wantBanner)

	// 4. Valid knock -> ok, then replay the exact same hello -> replay decoy splice
	goodHello := makeSignedHello(t, psk)
	cAuth, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cAuth.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = cAuth.Write(proto.X224ConnReq)
	gotCC := make([]byte, len(decoyCC))
	if _, err := io.ReadFull(cAuth, gotCC); err != nil {
		t.Fatal(err)
	}
	_, _ = cAuth.Write(goodHello)
	// Read ServerHello record header to confirm server proceeded to TLS.
	var shHdr [5]byte
	if _, err := io.ReadFull(cAuth, shHdr[:]); err != nil {
		t.Fatalf("expected TLS ServerHello after valid knock: %v", err)
	}
	if shHdr[0] != 0x16 {
		t.Fatalf("expected TLS record 0x16 after valid knock, got %#x", shHdr[0])
	}
	_ = cAuth.Close()

	// Replay the exact same ClientHello -> must splice to decoy identically.
	sendRawProbeToDecoy(t, srv.Addr().String(), proto.X224ConnReq, goodHello, decoyCC, wantBanner)

	// 5. Clock skew: shift server clock via Config.Now.
	clockOffset.Store(int64(2 * time.Minute))
	skewHello := makeSignedHello(t, psk)
	sendRawProbeToDecoy(t, srv.Addr().String(), proto.X224ConnReq, skewHello, decoyCC, wantBanner)

	// Wait briefly for server handler goroutines to finish recording and releasing semaphores.
	deadline := time.Now().Add(2 * time.Second)
	var st ServerStatusSnapshot
	for {
		st = srv.Status()
		if st.DecoySplices.NonTLSX224 == 1 &&
			st.DecoySplices.MalformedHello == 1 &&
			st.DecoySplices.FailedKnock == 3 &&
			st.Knocks.OK == 1 &&
			st.Knocks.InvalidHMAC == 1 &&
			st.Knocks.Replay == 1 &&
			st.Knocks.ClockSkew == 1 &&
			st.PendingConns.InUse == 0 &&
			st.FallbackConns.InUse == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected ServerStatusSnapshot: %+v", st)
		}
		time.Sleep(15 * time.Millisecond)
	}
	wantFailedKnock := st.Knocks.InvalidHMAC + st.Knocks.ClockSkew + st.Knocks.Replay + st.Knocks.PersistError
	if st.DecoySplices.FailedKnock != wantFailedKnock {
		t.Fatalf("DecoySplices.FailedKnock = %d, want %d", st.DecoySplices.FailedKnock, wantFailedKnock)
	}
	wantTotal := st.DecoySplices.NonTLSX224 + st.DecoySplices.MalformedHello + st.DecoySplices.FailedKnock
	if st.DecoySplices.Total != wantTotal || st.DecoySplices.Total != 5 {
		t.Fatalf("DecoySplices.Total = %d, want %d (5)", st.DecoySplices.Total, wantTotal)
	}

	// Verify structured logs carry attribution reasons without leaking PSK.
	var sawInvalidHMAC, sawReplay, sawSkew bool
	for _, e := range srv.LogStore().Entries() {
		plain := e.FormatPlain()
		if strings.Contains(plain, string(psk)) {
			t.Fatalf("log leaked PSK: %s", plain)
		}
		for _, a := range e.Attrs {
			if a.Key == "reason" {
				switch a.Value {
				case "invalid_hmac":
					sawInvalidHMAC = true
				case "replay":
					sawReplay = true
				case "clock_skew":
					sawSkew = true
				}
			}
		}
	}
	if !sawInvalidHMAC || !sawReplay || !sawSkew {
		t.Fatalf("missing structured knock reasons in LogStore: hmac=%v replay=%v skew=%v", sawInvalidHMAC, sawReplay, sawSkew)
	}
}

func TestServerPublicHostResolutionLogLevelAndBuildLink(t *testing.T) {
	t.Parallel()

	fakePublicAndPrivateAddrs := func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("192.168.1.50"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("100.64.0.5"), Mask: net.CIDRMask(10, 32)},
			&net.IPNet{IP: net.ParseIP("2001:4860:4860::8888"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("93.184.216.34"), Mask: net.CIDRMask(24, 32)},
		}, nil
	}
	fakePrivateOnlyAddrs := func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("10.0.0.5"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
		}, nil
	}
	fakeIPv6OnlyAddrs := func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("2606:4700:4700::1111"), Mask: net.CIDRMask(64, 128)},
		}, nil
	}

	// 1. Precedence: -public-host > non-wildcard -listen > public IPv4 > public IPv6 > empty.
	if got, ok := resolveExplicitOrListenHost("vpn.example.com:8443", "127.0.0.1:3389"); !ok || got != "vpn.example.com:8443" {
		t.Fatalf("resolveExplicitOrListenHost(-public-host) = (%q, %v), want (vpn.example.com:8443, true)", got, ok)
	}
	if got, ok := resolveExplicitOrListenHost("", "198.51.100.7:3389"); !ok || got != "198.51.100.7" {
		t.Fatalf("resolveExplicitOrListenHost(non-wildcard listen) = (%q, %v), want (198.51.100.7, true)", got, ok)
	}
	if got, ok := resolveExplicitOrListenHost("", "[2001:db8::5]:4443"); !ok || got != "2001:db8::5" {
		t.Fatalf("resolveExplicitOrListenHost(non-wildcard ipv6 listen) = (%q, %v), want (2001:db8::5, true)", got, ok)
	}
	for _, wildcard := range []string{":3389", "0.0.0.0:3389", "[::]:3389"} {
		if got, ok := resolveExplicitOrListenHost("", wildcard); ok || got != "" {
			t.Fatalf("resolveExplicitOrListenHost(wildcard=%q) = (%q, %v), want (\"\", false)", wildcard, got, ok)
		}
		srvWild, err := New(Config{
			ListenAddr: wildcard,
			PSK:        []byte("wildcard-status-psk-1"),
			Logger:     log.New(io.Discard, "", 0),
		})
		if err != nil {
			t.Fatalf("New(wildcard=%q): %v", wildcard, err)
		}
		srvWild.ifaceAddrs = fakePublicAndPrivateAddrs
		if got := srvWild.Status().PublicHost; got != "93.184.216.34" {
			_ = srvWild.Close()
			t.Fatalf("Server.Status(wildcard=%q, v4+v6 NICs).PublicHost = %q, want 93.184.216.34", wildcard, got)
		}
		_ = srvWild.Close()
	}
	if got := resolveLocalNonPrivateIP(fakePublicAndPrivateAddrs); got != "93.184.216.34" {
		t.Fatalf("resolveLocalNonPrivateIP(v4+v6 NICs) = %q, want 93.184.216.34", got)
	}
	if got := resolveLocalNonPrivateIP(fakeIPv6OnlyAddrs); got != "2606:4700:4700::1111" {
		t.Fatalf("resolveLocalNonPrivateIP(v6-only NIC) = %q, want 2606:4700:4700::1111", got)
	}
	if got := resolveLocalNonPrivateIP(fakePrivateOnlyAddrs); got != "" {
		t.Fatalf("resolveLocalNonPrivateIP(private-only) = %q, want empty", got)
	}
	if got := resolveLocalNonPrivateIP(nil); got != "" {
		t.Fatalf("resolveLocalNonPrivateIP(nil) = %q, want empty", got)
	}
	if got := resolveLocalNonPrivateIP(func() ([]net.Addr, error) { return nil, errors.New("boom") }); got != "" {
		t.Fatalf("resolveLocalNonPrivateIP(error) = %q, want empty", got)
	}

	// 2. Server with resolved host via PublicHost, SetLogLevel, and BuildConnectionLink.
	const secretPSK = "slice1-secret-psk-99"
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PublicHost: "edge.example.org",
		PSK:        []byte(secretPSK),
		LogLevel:   "info",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	st := srv.Status()
	if st.LogLevel != "info" {
		t.Fatalf("Status().LogLevel = %q, want info", st.LogLevel)
	}
	if st.PublicHost != "edge.example.org" {
		t.Fatalf("Status().PublicHost = %q, want edge.example.org", st.PublicHost)
	}
	if !st.LinkAvailable {
		t.Fatal("Status().LinkAvailable = false, want true")
	}

	if err := srv.SetLogLevel("debug"); err != nil {
		t.Fatalf("SetLogLevel(debug): %v", err)
	}
	if got := srv.Status().LogLevel; got != "debug" {
		t.Fatalf("after SetLogLevel(debug), Status().LogLevel = %q", got)
	}
	if err := srv.SetLogLevel("bogus"); err == nil {
		t.Fatal("expected error for SetLogLevel(bogus)")
	}

	link, err := srv.BuildConnectionLink("")
	if err != nil {
		t.Fatalf("BuildConnectionLink(\"\"): %v", err)
	}
	parsed, err := proto.ParseConnectionLink(link)
	if err != nil {
		t.Fatalf("ParseConnectionLink(%q): %v", link, err)
	}
	_, wantPort, _ := net.SplitHostPort(srv.Addr().String())
	if parsed.ServerAddr != "edge.example.org:"+wantPort || string(parsed.PSK) != secretPSK {
		t.Fatalf("unexpected parsed link: %+v (want port %s)", parsed, wantPort)
	}

	// Generated link must be registered on LogStore().Redactor() so logging it never leaks.
	srv.LogStore().Logger("server").Info("link leak test", "msg", link)
	for _, e := range srv.LogStore().Entries() {
		plain := e.FormatPlain()
		if strings.Contains(plain, secretPSK) || strings.Contains(plain, "rdpbroker://") {
			t.Fatalf("Redactor failed to strip generated link/PSK: %s", plain)
		}
	}

	// Override host takes precedence over Config.PublicHost.
	overrideLink, err := srv.BuildConnectionLink("custom.example.net:9443")
	if err != nil {
		t.Fatalf("BuildConnectionLink(override): %v", err)
	}
	parsedOverride, err := proto.ParseConnectionLink(overrideLink)
	if err != nil {
		t.Fatalf("ParseConnectionLink(override): %v", err)
	}
	if parsedOverride.ServerAddr != "custom.example.net:9443" {
		t.Fatalf("override ServerAddr = %q, want custom.example.net:9443", parsedOverride.ServerAddr)
	}

	// 3. Server with unresolved host reports LinkAvailable=false and errors on BuildConnectionLink("").
	if resolveLocalNonPrivateIP(net.InterfaceAddrs) == "" {
		srvUnresolved, err := New(Config{
			ListenAddr: ":3389",
			PSK:        []byte(secretPSK),
			Logger:     log.New(io.Discard, "", 0),
		})
		if err != nil {
			t.Fatalf("New(unresolved): %v", err)
		}
		defer srvUnresolved.Close()
		stUn := srvUnresolved.Status()
		if stUn.PublicHost != "" || stUn.LinkAvailable {
			t.Fatalf("unresolved status = %+v, want empty PublicHost and LinkAvailable=false", stUn)
		}
		if _, err := srvUnresolved.BuildConnectionLink(""); !errors.Is(err, ErrPublicHostUnresolved) {
			t.Fatalf("BuildConnectionLink(\"\") err = %v, want ErrPublicHostUnresolved", err)
		}
		manualLink, err := srvUnresolved.BuildConnectionLink("203.0.113.88")
		if err != nil {
			t.Fatalf("BuildConnectionLink(manual): %v", err)
		}
		parsedManual, err := proto.ParseConnectionLink(manualLink)
		if err != nil {
			t.Fatalf("ParseConnectionLink(manual): %v", err)
		}
		if parsedManual.ServerAddr != "203.0.113.88:3389" {
			t.Fatalf("manual ServerAddr = %q, want 203.0.113.88:3389", parsedManual.ServerAddr)
		}
	}
}

func TestServerStatusCachesWildcardPublicHostLookup(t *testing.T) {
	t.Parallel()

	curTime := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	fakeNow := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		timeMu.Lock()
		curTime = curTime.Add(d)
		timeMu.Unlock()
	}

	srv, err := New(Config{
		ListenAddr: "0.0.0.0:3389",
		PSK:        []byte("cache-test-psk-value"),
		Logger:     log.New(io.Discard, "", 0),
		Now:        fakeNow,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()

	var calls atomic.Int32
	var addrMu sync.Mutex
	currentIP := net.ParseIP("93.184.216.34")
	srv.ifaceAddrs = func() ([]net.Addr, error) {
		calls.Add(1)
		addrMu.Lock()
		ip := currentIP
		addrMu.Unlock()
		if ip == nil {
			return []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.5"), Mask: net.CIDRMask(24, 32)}}, nil
		}
		return []net.Addr{&net.IPNet{IP: ip, Mask: net.CIDRMask(24, 32)}}, nil
	}

	// Simulate 500 ms status polls across 5 seconds: only 1 OS interface lookup should occur.
	for i := 0; i < 10; i++ {
		st := srv.Status()
		if st.PublicHost != "93.184.216.34" {
			t.Fatalf("poll %d PublicHost = %q, want 93.184.216.34", i, st.PublicHost)
		}
		advance(500 * time.Millisecond)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("ifaceAddrs calls within TTL = %d, want 1", got)
	}

	// Advance past the 30s cache TTL and change the NIC IP: next poll refreshes.
	addrMu.Lock()
	currentIP = net.ParseIP("1.1.1.1")
	addrMu.Unlock()
	advance(26 * time.Second)
	st := srv.Status()
	if st.PublicHost != "1.1.1.1" {
		t.Fatalf("refreshed PublicHost = %q, want 1.1.1.1", st.PublicHost)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("ifaceAddrs calls after TTL = %d, want 2", got)
	}

	// Empty (unresolved) results are also cached for the TTL window.
	addrMu.Lock()
	currentIP = nil
	addrMu.Unlock()
	advance(31 * time.Second)
	for i := 0; i < 5; i++ {
		if got := srv.Status().PublicHost; got != "" {
			t.Fatalf("unresolved poll %d PublicHost = %q, want empty", i, got)
		}
		advance(500 * time.Millisecond)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("ifaceAddrs calls for cached empty result = %d, want 3", got)
	}
}

type transientAcceptListener struct {
	net.Listener
	errsRemaining atomic.Int32
	acceptedOnce  sync.Once
	acceptedCh    chan struct{}
}

func (l *transientAcceptListener) Accept() (net.Conn, error) {
	if l.errsRemaining.Add(-1) >= 0 {
		return nil, errors.New("simulated EMFILE transient accept failure")
	}
	conn, err := l.Listener.Accept()
	if err == nil && l.acceptedCh != nil {
		l.acceptedOnce.Do(func() { close(l.acceptedCh) })
	}
	return conn, err
}

func TestServerStartWarnsOnShortPSK(t *testing.T) {
	t.Parallel()

	const shortPSK = "short-psk"
	var logBuf bytes.Buffer
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte(shortPSK),
		Logger:     log.New(&logBuf, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	_ = srv.Close()

	logs := logBuf.String()
	if !strings.Contains(logs, "shorter than recommended minimum") {
		t.Fatalf("expected short-PSK warning in logs, got:\n%s", logs)
	}
	if strings.Contains(logs, shortPSK) {
		t.Fatalf("short PSK value leaked in warning logs:\n%s", logs)
	}
}

type terminalAcceptListener struct {
	net.Listener
	err   error
	calls atomic.Int32
}

func (l *terminalAcceptListener) Accept() (net.Conn, error) {
	l.calls.Add(1)
	return nil, l.err
}

func testTerminalAcceptError(t *testing.T, acceptErr error) {
	t.Parallel()
	ln := &terminalAcceptListener{err: &net.OpError{Op: "accept", Net: "tcp", Err: acceptErr}}
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", PSK: []byte("terminal-accept-test")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		srv.acceptLoop(ln)
	}()
	select {
	case <-srv.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("terminal Accept error did not signal shutdown")
	}
	if err := srv.Err(); !errors.Is(err, acceptErr) {
		t.Fatalf("Err() = %v, want %v", err, acceptErr)
	}
	if calls := ln.calls.Load(); calls != 1 {
		t.Fatalf("Accept called %d times, want 1", calls)
	}
}

func TestServerDoneReportsUnexpectedListenerClose(t *testing.T) {
	t.Parallel()
	s, err := New(Config{ListenAddr: "127.0.0.1:0", PSK: []byte("test-psk")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if err := s.tcpLn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop after its listener closed")
	}
	if err := s.Err(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Server.Err() = %v, want net.ErrClosed", err)
	}
}

func TestServerAcceptLoopRetriesTransientNonTimeoutError(t *testing.T) {
	t.Parallel()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &transientAcceptListener{
		Listener:   rawLn,
		acceptedCh: make(chan struct{}),
	}
	wrapped.errsRemaining.Store(13)

	var logBuf bytes.Buffer
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("0123456789abcdef-strong-psk"),
		Logger:     log.New(&logBuf, "", 0),
	})
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		srv.acceptLoop(wrapped)
	}()

	// Dial after transient accept failures; wait until acceptLoop survives >12 errors and accepts.
	conn, err := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
	if err != nil {
		_ = rawLn.Close()
		_ = srv.Close()
		t.Fatalf("Dial after transient Accept error: %v", err)
	}
	select {
	case <-wrapped.acceptedCh:
	case <-time.After(15 * time.Second):
		_ = conn.Close()
		_ = rawLn.Close()
		_ = srv.Close()
		t.Fatal("timed out waiting for acceptLoop to accept after transient Accept errors")
	}
	_ = conn.Close()
	_ = rawLn.Close()
	_ = srv.Close()

	if !strings.Contains(logBuf.String(), "TCP Accept error; retrying") {
		t.Fatalf("expected retry warning log, got:\n%s", logBuf.String())
	}
}
