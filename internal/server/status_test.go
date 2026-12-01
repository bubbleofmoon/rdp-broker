package server

import (
	"bytes"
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
