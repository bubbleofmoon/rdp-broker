package e2e

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"

	utls "github.com/refraction-networking/utls"
)

// TestRealClientSChannelWireProfile verifies the real client.Client emits a
// Windows 11 25H2 SChannel ClientHello (32-byte legacy_session_id, 0x0301 record
// version, no GREASE, no ALPN, conditional SNI, 20 ciphers, 10 extensions,
// exact JA3/JA4) and completes a full SOCKS5-over-UDP-and-TLS tunnel request.
func TestRealClientSChannelWireProfile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		sni  string
	}{
		{name: "default-empty-sni", sni: ""},
		{name: "explicit-sni", sni: "rdp.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			logger, _ := newLogger(t)
			target := startTarget(t)
			srv := startTestServer(t, logger, "")
			tapAddr, getCaptured := startTCPTap(t, srv.Addr().String())

			cl := client.New(client.Config{
				ServerAddr: tapAddr,
				UDPAddr:    srv.Addr().String(),
				SOCKSAddr:  "127.0.0.1:0",
				PSK:        testPSK,
				SNI:        tc.sni,
				Insecure:   true,
				Logger:     logger,
			})
			if err := cl.Start(); err != nil {
				t.Fatalf("client.Start: %v", err)
			}
			t.Cleanup(func() { _ = cl.Close() })

			if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/schannel"); got != "hello /schannel" {
				t.Fatalf("HTTP response = %q, want %q", got, "hello /schannel")
			}

			captured := getCaptured()
			if !bytes.HasPrefix(captured, proto.X224ConnReq) {
				t.Fatalf("client did not start with X224ConnReq: %x", captured)
			}
			helloRec := captured[len(proto.X224ConnReq):]
			if len(helloRec) < 5 || helloRec[0] != 0x16 {
				t.Fatalf("expected TLS ClientHello after X224ConnReq, got %x", helloRec)
			}
			recLen := int(binary.BigEndian.Uint16(helloRec[3:5]))
			if len(helloRec) < 5+recLen {
				t.Fatalf("captured ClientHello truncated: %d < %d", len(helloRec), 5+recLen)
			}
			helloRec = helloRec[:5+recLen]

			assertWireSChannelClientHello(t, helloRec, tc.sni)
		})
	}
}

func startTCPTap(t *testing.T, targetAddr string) (string, func() []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var firstConnBytes bytes.Buffer
	capturedFirst := false

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			record := !capturedFirst
			capturedFirst = true
			mu.Unlock()

			go func(c net.Conn, record bool) {
				defer c.Close()
				b, err := net.Dial("tcp", targetAddr)
				if err != nil {
					return
				}
				defer b.Close()

				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					buf := make([]byte, 4096)
					for {
						n, rerr := c.Read(buf)
						if n > 0 {
							if record {
								mu.Lock()
								if firstConnBytes.Len() < 16384 {
									firstConnBytes.Write(buf[:n])
								}
								mu.Unlock()
							}
							if _, werr := b.Write(buf[:n]); werr != nil {
								return
							}
						}
						if rerr != nil {
							if tc, ok := b.(*net.TCPConn); ok {
								_ = tc.CloseWrite()
							}
							return
						}
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(c, b)
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				wg.Wait()
			}(c, record)
		}
	}()

	return ln.Addr().String(), func() []byte {
		deadline := time.Now().Add(2 * time.Second)
		for {
			mu.Lock()
			out := append([]byte(nil), firstConnBytes.Bytes()...)
			mu.Unlock()
			if len(out) > len(proto.X224ConnReq)+5 || time.Now().After(deadline) {
				return out
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func assertWireSChannelClientHello(t *testing.T, rec []byte, wantSNI string) {
	t.Helper()
	if len(rec) < 44 || rec[0] != 0x16 || rec[5] != 0x01 {
		t.Fatalf("not a TLS ClientHello record (len=%d)", len(rec))
	}
	recVer := binary.BigEndian.Uint16(rec[1:3])
	if recVer != 0x0301 {
		t.Fatalf("TLS record version = %#04x, want 0x0301", recVer)
	}
	clientVer := binary.BigEndian.Uint16(rec[9:11])
	if clientVer != 0x0303 {
		t.Fatalf("ClientHello version = %#04x, want 0x0303", clientVer)
	}

	pos := 43
	sidLen := int(rec[pos])
	pos++
	if sidLen != 32 {
		t.Fatalf("legacy_session_id len = %d, want 32", sidLen)
	}
	pos += sidLen

	csLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	var ciphers []uint16
	for i := 0; i < csLen; i += 2 {
		c := binary.BigEndian.Uint16(rec[pos+i : pos+i+2])
		if isGREASE(c) {
			t.Fatalf("unexpected GREASE cipher %#04x", c)
		}
		ciphers = append(ciphers, c)
	}
	wantCiphers := []uint16{
		0x1302, 0x1301,
		0xc02c, 0xc02b, 0xc030, 0xc02f,
		0xc024, 0xc023, 0xc028, 0xc027,
		0xc00a, 0xc009, 0xc014, 0xc013,
		0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
	}
	if !slices.Equal(ciphers, wantCiphers) {
		t.Fatalf("cipher suites = %#x, want %#x", ciphers, wantCiphers)
	}
	pos += csLen

	compLen := int(rec[pos])
	pos += 1 + compLen
	extsLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	end := pos + extsLen
	if end != len(rec) {
		t.Fatalf("extensions end=%d != len(rec)=%d", end, len(rec))
	}

	var extIDs []uint16
	exts := make(map[uint16][]byte)
	var gotSNI string
	for pos < end {
		extType := binary.BigEndian.Uint16(rec[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(rec[pos+2 : pos+4]))
		body := rec[pos+4 : pos+4+extLen]
		pos += 4 + extLen

		if isGREASE(extType) {
			t.Fatalf("unexpected GREASE extension %#04x", extType)
		}
		if extType == 16 {
			t.Fatal("unexpected ALPN extension")
		}
		if extType == 0 && len(body) >= 5 {
			nLen := int(binary.BigEndian.Uint16(body[3:5]))
			gotSNI = string(body[5 : 5+nLen])
		}
		if extType == 10 { // supported_groups
			for i := 2; i+1 < len(body); i += 2 {
				if g := binary.BigEndian.Uint16(body[i : i+2]); isGREASE(g) {
					t.Fatalf("unexpected GREASE group %#04x", g)
				}
			}
		}
		if extType == 43 { // supported_versions
			for i := 1; i+1 < len(body); i += 2 {
				if v := binary.BigEndian.Uint16(body[i : i+2]); isGREASE(v) {
					t.Fatalf("unexpected GREASE version %#04x", v)
				}
			}
		}
		extIDs = append(extIDs, extType)
		exts[extType] = body
	}

	wantExts := []uint16{43, 13, 35, 10, 11, 51, 49, 23, 65281, 45}
	if wantSNI != "" {
		wantExts = append([]uint16{0}, wantExts...)
		if gotSNI != wantSNI {
			t.Fatalf("SNI = %q, want %q", gotSNI, wantSNI)
		}
	} else if slices.Contains(extIDs, uint16(0)) {
		t.Fatal("unexpected SNI extension when SNI is empty")
	}
	if !slices.Equal(extIDs, wantExts) {
		t.Fatalf("extensions = %v, want %v", extIDs, wantExts)
	}

	if wantSNI == "" {
		ja3, ja4 := computeWireJA3JA4(clientVer, ciphers, extIDs, exts)
		if ja3 != "97fdf2ec3a65cf52e01241699b677063" {
			t.Fatalf("JA3 = %s, want 97fdf2ec3a65cf52e01241699b677063", ja3)
		}
		if ja4 != "t13i201000_2b729b4bf6f3_36bf25f296df" {
			t.Fatalf("JA4 = %s, want t13i201000_2b729b4bf6f3_36bf25f296df", ja4)
		}
	}
}

func computeWireJA3JA4(clientVer uint16, ciphers, extIDs []uint16, exts map[uint16][]byte) (string, string) {
	joinDec := func(vals []uint16) string {
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = fmt.Sprintf("%d", v)
		}
		return strings.Join(parts, "-")
	}
	var curves []uint16
	if sg := exts[10]; len(sg) >= 2 {
		for i := 2; i+1 < len(sg); i += 2 {
			curves = append(curves, binary.BigEndian.Uint16(sg[i:i+2]))
		}
	}
	var pts []uint16
	if ep := exts[11]; len(ep) >= 1 {
		for _, pt := range ep[1:] {
			pts = append(pts, uint16(pt))
		}
	}
	ja3Plain := fmt.Sprintf("%d,%s,%s,%s,%s", clientVer, joinDec(ciphers), joinDec(extIDs), joinDec(curves), joinDec(pts))
	ja3Sum := md5.Sum([]byte(ja3Plain))
	ja3 := hex.EncodeToString(ja3Sum[:])

	sortedCiphers := append([]uint16(nil), ciphers...)
	sort.Slice(sortedCiphers, func(i, j int) bool { return sortedCiphers[i] < sortedCiphers[j] })
	cHex := make([]string, len(sortedCiphers))
	for i, c := range sortedCiphers {
		cHex[i] = fmt.Sprintf("%04x", c)
	}
	bSum := sha256.Sum256([]byte(strings.Join(cHex, ",")))

	sortedExts := append([]uint16(nil), extIDs...)
	sort.Slice(sortedExts, func(i, j int) bool { return sortedExts[i] < sortedExts[j] })
	eHex := make([]string, len(sortedExts))
	for i, e := range sortedExts {
		eHex[i] = fmt.Sprintf("%04x", e)
	}
	cIn := strings.Join(eHex, ",")
	if sa := exts[13]; len(sa) >= 2 {
		var saHex []string
		for i := 2; i+1 < len(sa); i += 2 {
			saHex = append(saHex, fmt.Sprintf("%04x", binary.BigEndian.Uint16(sa[i:i+2])))
		}
		cIn += "_" + strings.Join(saHex, ",")
	}
	cSum := sha256.Sum256([]byte(cIn))

	ja4 := fmt.Sprintf("t13i%02d%02d00_%s_%s", len(ciphers), len(extIDs), hex.EncodeToString(bSum[:])[:12], hex.EncodeToString(cSum[:])[:12])
	return ja3, ja4
}

func TestClientAcceptsSelectedProtocolVariants(t *testing.T) {
	t.Parallel()
	cert := mustSelfSignedTLSCert(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	serveCC := func(t *testing.T, cc []byte) string {
		t.Helper()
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
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					if _, err := proto.ReadTPKT(c); err != nil {
						return
					}
					if _, err := c.Write(cc); err != nil {
						return
					}
					tc := tls.Server(c, tlsCfg)
					if err := tc.Handshake(); err != nil {
						return
					}
					defer tc.Close()
					_ = proto.WriteSessionGrant(tc, proto.SessionGrant{
						Version:   proto.GrantVersion,
						Flags:     0,
						SessionID: 0x01020304,
						FECData:   10,
						FECParity: 3,
					})
					_, _ = io.Copy(io.Discard, tc)
				}(c)
			}
		}()
		return ln.Addr().String()
	}

	makeCC := func(negType uint8, sel uint32) []byte {
		b := []byte{
			0x03, 0x00, 0x00, 0x13,
			0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
			negType, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
		}
		binary.LittleEndian.PutUint32(b[15:19], sel)
		return b
	}

	for _, sel := range []uint32{proto.RDPProtocolSSL, proto.RDPProtocolHybrid, proto.RDPProtocolHybridEx} {
		addr := serveCC(t, makeCC(0x02, sel))
		logger, logBuf := newLogger(t)
		cl := client.New(client.Config{
			ServerAddr: addr,
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("selectedProtocol=%#x Start: %v", sel, err)
		}
		waitLogContains(t, logBuf, "connected to", 5*time.Second)
		_ = cl.Close()
	}

	for _, tc := range []struct {
		name string
		cc   []byte
	}{
		{"plaintext_rdp", makeCC(0x02, 0x00)},
		{"neg_failure", makeCC(0x03, 0x01)},
	} {
		addr := serveCC(t, tc.cc)
		logger, logBuf := newLogger(t)
		cl := client.New(client.Config{
			ServerAddr: addr,
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("Start(%s): %v", tc.name, err)
		}
		waitLogContains(t, logBuf, "invalid RDP X.224 confirm", 5*time.Second)
		if rep := socksConnectExpectReply(t, cl.Addr().String(), 0x01, net.IPv4(127, 0, 0, 1).To4(), 80); rep == 0x00 {
			_ = cl.Close()
			t.Fatalf("client accepted invalid X.224 CC (%s)", tc.name)
		}
		_ = cl.Close()
	}
}

func TestServerAcceptsStructuralX224Variants(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	decoyAddr, dec := startDecoy(t)
	srv := startTestServer(t, logger, decoyAddr)

	// 1. Valid Cookie + CorrelationInfo CR with valid knock authenticates and gets Grant v3.
	cr := buildX224CR("Cookie: mstshash=admin\r\n", true)
	c1, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_ = c1.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c1.Write(cr); err != nil {
		t.Fatal(err)
	}
	cc, err := proto.ReadTPKT(c1)
	if err != nil {
		t.Fatalf("read CC: %v", err)
	}
	if _, err := proto.ParseX224ConnConfirm(cc); err != nil {
		t.Fatalf("ParseX224ConnConfirm: %v", err)
	}
	uConn := utls.UClient(c1, &utls.Config{InsecureSkipVerify: true}, utls.HelloCustom)
	spec := proto.Win11SChannelSpec("")
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if err := proto.ApplyUTLSKnock(uConn, testPSK); err != nil {
		t.Fatal(err)
	}
	if err := uConn.Handshake(); err != nil {
		t.Fatalf("uTLS handshake after cookie+corr CR: %v", err)
	}
	grant, err := proto.ReadSessionGrant(uConn)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	if grant.Version != 3 {
		t.Fatalf("grant.Version = %d, want 3", grant.Version)
	}

	// 2. Same valid Cookie + CorrelationInfo CR without knock is spliced cleanly to decoy.
	c2, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c2.Write(cr); err != nil {
		t.Fatal(err)
	}
	cc2, err := proto.ReadTPKT(c2)
	if err != nil {
		t.Fatalf("read CC2: %v", err)
	}
	if !bytes.Equal(cc2, proto.X224ConnConfirm) {
		t.Fatalf("unexpected CC2: %x", cc2)
	}
	if _, err := c2.Write(bogusClientHello()); err != nil {
		t.Fatal(err)
	}
	banner := make([]byte, len("DECOY-BANNER"))
	if _, err := io.ReadFull(c2, banner); err != nil {
		t.Fatalf("cookie+corr probe not spliced to decoy: %v", err)
	}
	if string(banner) != "DECOY-BANNER" {
		t.Fatalf("banner = %q, want DECOY-BANNER", banner)
	}
	if gotCR := dec.FirstCR(); !bytes.Equal(gotCR, cr) {
		t.Fatalf("decoy CR = %x, want %x", gotCR, cr)
	}
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func TestProbesSplicedToDecoyBothSessionIDLayouts(t *testing.T) {
	t.Parallel()
	staleKnock := makeKnockAt(t, testPSK, time.Now().Add(-5*time.Minute))
	// Build a valid bound knock for one ClientHello, then misplace it into SessionId.
	donorHello := buildUTLSClientHelloBytes(t, true, make([]byte, proto.KnockLen), nil)
	validKnockForSIDMisplacement, err := proto.GenerateKnock(testPSK, donorHello[5:])
	if err != nil {
		t.Fatal(err)
	}

	t.Run("invalid-0byte-sessionid", func(t *testing.T) {
		hello := buildUTLSClientHelloBytes(t, false, bytes.Repeat([]byte{0x42}, proto.KnockLen), nil)
		assertProbeSplicedToDecoy(t, hello)
	})

	t.Run("invalid-32byte-sessionid-knock-in-sid", func(t *testing.T) {
		// Knock placed in SessionId instead of ClientHello.Random must be rejected
		// and spliced to decoy.
		hello := buildUTLSClientHelloBytes(t, true, bytes.Repeat([]byte{0x24}, proto.KnockLen), validKnockForSIDMisplacement)
		assertProbeSplicedToDecoy(t, hello)
	})

	t.Run("stale-0byte-sessionid", func(t *testing.T) {
		hello := buildUTLSClientHelloBytes(t, false, staleKnock, nil)
		assertProbeSplicedToDecoy(t, hello)
	})

	t.Run("stale-32byte-sessionid", func(t *testing.T) {
		hello := buildUTLSClientHelloBytes(t, true, staleKnock, bytes.Repeat([]byte{0x11}, proto.KnockLen))
		assertProbeSplicedToDecoy(t, hello)
	})

	t.Run("malformed-non-clienthello-tls", func(t *testing.T) {
		rec := make([]byte, 48)
		rec[0] = 0x16
		rec[1], rec[2] = 0x03, 0x01
		rec[3], rec[4] = 0x00, 43
		rec[5] = 0x02 // ServerHello instead of ClientHello
		assertProbeSplicedToDecoy(t, rec)
	})

	t.Run("malformed-short-clienthello", func(t *testing.T) {
		rec := make([]byte, 40)
		rec[0] = 0x16
		rec[1], rec[2] = 0x03, 0x01
		rec[3], rec[4] = 0x00, 35
		rec[5] = 0x01
		assertProbeSplicedToDecoy(t, rec)
	})

	t.Run("malformed-non-tls-after-cc", func(t *testing.T) {
		assertStreamingProbeSplicedToDecoy(t, []byte("GET / HTTP/1.1\r\nHost: probe\r\n\r\n"))
	})

	t.Run("malformed-truncated-clienthello", func(t *testing.T) {
		partialHello := []byte{0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c, 0x03, 0x03}
		assertStreamingProbeSplicedToDecoy(t, partialHello)
	})
}

func TestReplayed32ByteSessionIDRandomKnockSplicedToDecoy(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	decoyAddr, dec := startDecoy(t)
	srv := startTestServer(t, logger, decoyAddr)

	// 1. Authenticate using a 32-byte SessionId ClientHello with valid ClientHello.Random knock.
	c1, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_ = c1.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := c1.Write(proto.X224ConnReq); err != nil {
		t.Fatal(err)
	}
	confirm1 := make([]byte, 19)
	if _, err := io.ReadFull(c1, confirm1); err != nil || confirm1[5] != 0xd0 {
		t.Fatalf("read confirm1: err=%v resp=%x", err, confirm1)
	}

	rec := &recordingConn{Conn: c1}
	uConn := utls.UClient(rec, &utls.Config{
		ServerName:         "",
		InsecureSkipVerify: true,
	}, utls.HelloCustom)
	spec := proto.Win11SChannelSpec("")
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	// Keep uTLS's 32-byte middlebox-compat SessionId; inject bound knock into Random.
	if len(uConn.HandshakeState.Hello.SessionId) != proto.KnockLen {
		t.Fatalf("expected 32-byte SessionId from ApplyPreset, got %d", len(uConn.HandshakeState.Hello.SessionId))
	}
	if err := proto.ApplyUTLSKnock(uConn, testPSK); err != nil {
		t.Fatal(err)
	}
	if err := uConn.Handshake(); err != nil {
		t.Fatalf("32-byte SessionId handshake with valid Random knock failed: %v", err)
	}
	grant, err := proto.ReadSessionGrant(uConn)
	if err != nil {
		t.Fatalf("read session grant: %v", err)
	}
	if grant.SessionID == 0 && grant.Flags == 0 {
		t.Fatal("empty session grant")
	}

	written := rec.Written()
	recLen := int(binary.BigEndian.Uint16(written[3:5]))
	capturedHello := append([]byte(nil), written[:5+recLen]...)
	if capturedHello[43] != 32 {
		t.Fatalf("captured SessionId len = %d, want 32", capturedHello[43])
	}

	// 2. Replay the exact 32-byte SessionId ClientHello and assert decoy splice.
	c2, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := c2.Write(proto.X224ConnReq); err != nil {
		t.Fatal(err)
	}
	confirm2 := make([]byte, 19)
	if _, err := io.ReadFull(c2, confirm2); err != nil || confirm2[5] != 0xd0 {
		t.Fatalf("read confirm2: err=%v resp=%x", err, confirm2)
	}
	if _, err := c2.Write(capturedHello); err != nil {
		t.Fatal(err)
	}

	banner := make([]byte, len("DECOY-BANNER"))
	if _, err := io.ReadFull(c2, banner); err != nil {
		t.Fatalf("replayed 32-byte SessionId knock was not spliced to decoy: %v", err)
	}
	if string(banner) != "DECOY-BANNER" {
		t.Fatalf("unexpected decoy bytes on replay: %q", banner)
	}
	if gotCR := dec.FirstCR(); !bytes.Equal(gotCR, proto.X224ConnReq) {
		t.Fatalf("decoy CR = %x, want %x", gotCR, proto.X224ConnReq)
	}
	if gotAfter := dec.FirstAfterConfirm(); !bytes.Equal(gotAfter, capturedHello) {
		t.Fatalf("decoy after-confirm mismatch (got %dB, want %dB)", len(gotAfter), len(capturedHello))
	}
}

func assertStreamingProbeSplicedToDecoy(t *testing.T, followUp []byte) {
	t.Helper()
	logger, _ := newLogger(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type decoyResult struct {
		cr    []byte
		after []byte
		err   error
	}
	decoyCh := make(chan decoyResult, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			decoyCh <- decoyResult{err: err}
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))

		cr, err := proto.ReadTPKT(c)
		if err != nil {
			decoyCh <- decoyResult{err: err}
			return
		}
		if _, err := c.Write(proto.X224ConnConfirm); err != nil {
			decoyCh <- decoyResult{err: err}
			return
		}
		after, err := io.ReadAll(c)
		if err != nil {
			decoyCh <- decoyResult{err: err}
			return
		}
		_, _ = c.Write([]byte("STREAM-DECOY"))
		decoyCh <- decoyResult{cr: cr, after: after}
	}()

	srv := startTestServer(t, logger, ln.Addr().String())
	conn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write(proto.X224ConnReq); err != nil {
		t.Fatal(err)
	}
	confirm := make([]byte, 19)
	if _, err := io.ReadFull(conn, confirm); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(confirm, proto.X224ConnConfirm) {
		t.Fatalf("unexpected confirm: %x", confirm)
	}

	if _, err := conn.Write(followUp); err != nil {
		t.Fatal(err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read decoy reply: %v", err)
	}
	if string(got) != "STREAM-DECOY" {
		t.Fatalf("got %q, want %q", got, "STREAM-DECOY")
	}

	res := <-decoyCh
	if res.err != nil {
		t.Fatalf("decoy error: %v", res.err)
	}
	if !bytes.Equal(res.cr, proto.X224ConnReq) {
		t.Fatalf("decoy CR = %x, want %x", res.cr, proto.X224ConnReq)
	}
	if !bytes.Equal(res.after, followUp) {
		t.Fatalf("decoy after-confirm = %x, want %x", res.after, followUp)
	}
}

func assertProbeSplicedToDecoy(t *testing.T, followUp []byte) {
	t.Helper()
	logger, _ := newLogger(t)
	decoyAddr, dec := startDecoy(t)
	srv := startTestServer(t, logger, decoyAddr)

	conn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := conn.Write(proto.X224ConnReq); err != nil {
		t.Fatal(err)
	}
	confirm := make([]byte, 19)
	if _, err := io.ReadFull(conn, confirm); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(confirm, proto.X224ConnConfirm) {
		t.Fatalf("unexpected confirm: %x", confirm)
	}

	if _, err := conn.Write(followUp); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("DECOY-BANNER"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("probe did not reach decoy: %v", err)
	}
	if string(got) != "DECOY-BANNER" {
		t.Fatalf("unexpected decoy bytes (duplicate confirm leak?): %x", got)
	}
	if gotCR := dec.FirstCR(); !bytes.Equal(gotCR, proto.X224ConnReq) {
		t.Fatalf("decoy CR = %x, want %x", gotCR, proto.X224ConnReq)
	}
	if gotAfter := dec.FirstAfterConfirm(); !bytes.Equal(gotAfter, followUp) {
		t.Fatalf("decoy after-confirm = %x, want %x", gotAfter, followUp)
	}
}

// startTestServer avoids Windows Hyper-V/WinNAT UDP excluded ephemeral port
// collisions (e.g. 61872-62071) when server.Start binds UDP on the TCP port.
func startTestServer(t *testing.T, logger *log.Logger, fallback string) *server.Server {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		addr := "127.0.0.1:0"
		if attempt > 0 {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err == nil {
				addr = pc.LocalAddr().String()
				_ = pc.Close()
			}
		}
		srv, err := server.New(server.Config{
			ListenAddr:   addr,
			FallbackAddr: fallback,
			PSK:          testPSK,
			AllowPrivate: true,
			Logger:       logger,
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			_ = srv.Close()
			lastErr = err
			continue
		}
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}
	t.Fatalf("server.Start failed after retries: %v", lastErr)
	return nil
}

func buildUTLSClientHelloBytes(t *testing.T, keep32ByteSessionID bool, random, sessionID []byte) []byte {
	t.Helper()
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		uConn := utls.UClient(cSide, &utls.Config{
			ServerName:         "",
			InsecureSkipVerify: true,
		}, utls.HelloCustom)
		spec := proto.Win11SChannelSpec("")
		if err := uConn.ApplyPreset(&spec); err != nil {
			t.Errorf("ApplyPreset: %v", err)
			return
		}
		if keep32ByteSessionID {
			if sessionID != nil {
				uConn.HandshakeState.Hello.SessionId = append([]byte(nil), sessionID...)
			}
		} else {
			uConn.HandshakeState.Hello.SessionId = nil
		}
		if err := uConn.SetClientRandom(random); err != nil {
			t.Errorf("SetClientRandom: %v", err)
			return
		}
		_ = uConn.Handshake()
	}()

	var hdr [5]byte
	if _, err := io.ReadFull(sSide, hdr[:]); err != nil {
		t.Fatalf("read ClientHello header: %v", err)
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	rec := make([]byte, 5+recLen)
	copy(rec[:5], hdr[:])
	if _, err := io.ReadFull(sSide, rec[5:]); err != nil {
		t.Fatalf("read ClientHello body: %v", err)
	}
	_ = sSide.Close()
	<-done
	return rec
}

func makeKnockAt(t *testing.T, psk []byte, ts time.Time) []byte {
	t.Helper()
	token := make([]byte, proto.KnockLen)
	nonce := token[0:12]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], uint64(ts.Unix()))

	maskMAC := hmac.New(sha256.New, psk)
	maskMAC.Write([]byte("mask"))
	maskMAC.Write(nonce)
	mask := maskMAC.Sum(nil)[:8]
	for i := 0; i < 8; i++ {
		token[12+i] = tsBytes[i] ^ mask[i]
	}

	authMAC := hmac.New(sha256.New, psk)
	authMAC.Write([]byte("auth"))
	authMAC.Write(nonce)
	authMAC.Write(tsBytes[:])
	copy(token[20:32], authMAC.Sum(nil)[:12])
	return token
}

// TestTamperedClientHelloSplicedToDecoy captures an unspent bound ClientHello,
// flips a single bit across multiple ClientHello fields (Random, SessionId,
// cipher suites, extensions, and key_share), and verifies every tampered probe
// fails authentication before tls.Server (zero TLS alerts) and splices cleanly
// to the decoy — while the unmodified original still authenticates.
func TestTamperedClientHelloSplicedToDecoy(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	decoyAddr, _ := startDecoy(t)
	srv := startTestServer(t, logger, decoyAddr)

	// Capture an unspent bound ClientHello via net.Pipe.
	cSide, sSide := net.Pipe()
	uConn := utls.UClient(cSide, &utls.Config{
		ServerName:         "rdp.example.test",
		InsecureSkipVerify: true,
	}, utls.HelloCustom)
	spec := proto.Win11SChannelSpec("rdp.example.test")
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if err := proto.ApplyUTLSKnock(uConn, testPSK); err != nil {
		t.Fatal(err)
	}
	doneCapture := make(chan struct{})
	go func() {
		defer close(doneCapture)
		_ = uConn.Handshake()
	}()
	capturedHello, _, err := proto.ReadTLSClientHello(sSide)
	_ = sSide.Close()
	_ = cSide.Close()
	<-doneCapture
	if err != nil {
		t.Fatalf("capture ClientHello: %v", err)
	}

	// Flip 1 bit in: Random, SessionId, CipherSuites, SNI/extensions, KeyShare/tail.
	tamperOffsets := []int{
		15,                     // ClientHello.Random
		44,                     // legacy_session_id
		44 + 32 + 2,            // cipher_suites
		len(capturedHello) - 9, // key_share / trailing extension
	}
	for _, off := range tamperOffsets {
		tampered := append([]byte(nil), capturedHello...)
		tampered[off] ^= 0x01

		conn, err := net.Dial("tcp", srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(proto.X224ConnReq); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		cc, err := proto.ReadTPKT(conn)
		if err != nil || !bytes.Equal(cc, proto.X224ConnConfirm) {
			_ = conn.Close()
			t.Fatalf("off=%d read CC: err=%v cc=%x", off, err, cc)
		}
		if _, err := conn.Write(tampered); err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
		banner := make([]byte, len("DECOY-BANNER"))
		if _, err := io.ReadFull(conn, banner); err != nil {
			_ = conn.Close()
			t.Fatalf("off=%d tampered ClientHello did not splice to decoy (TLS alert?): %v", off, err)
		}
		_ = conn.Close()
		if string(banner) != "DECOY-BANNER" {
			t.Fatalf("off=%d got %q, want DECOY-BANNER", off, banner)
		}
	}

	// Untampered captured ClientHello must still authenticate and receive a TLS
	// ServerHello (0x16), proving earlier tampered attempts did not burn the nonce.
	conn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(proto.X224ConnReq); err != nil {
		t.Fatal(err)
	}
	if _, err := proto.ReadTPKT(conn); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(capturedHello); err != nil {
		t.Fatal(err)
	}
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read ServerHello after valid knock: %v", err)
	}
	if hdr[0] != 0x16 {
		t.Fatalf("expected TLS ServerHello record (0x16), got %#x", hdr[0])
	}
}

// TestReplayedKnockSplicedAcrossServerRestart persists the replay log across a
// server restart and verifies that replaying an exact captured (X.224 CR,
// ClientHello) handshake after restart splices cleanly to the decoy.
func TestReplayedKnockSplicedAcrossServerRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	replayPath := filepath.Join(dir, "rdp-broker-replay.log")
	certPath := filepath.Join(dir, "rdp-broker-cert.pem")
	keyPath := filepath.Join(dir, "rdp-broker-key.pem")

	logger, _ := newLogger(t)
	decoyAddr, dec := startDecoy(t)

	srv1, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		FallbackAddr: decoyAddr,
		PSK:          testPSK,
		AutoCertFile: certPath,
		AutoKeyFile:  keyPath,
		ReplayFile:   replayPath,
		AllowPrivate: true,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("srv1 server.New: %v", err)
	}
	if err := srv1.Start(); err != nil {
		t.Fatalf("srv1.Start: %v", err)
	}

	c1, err := net.Dial("tcp", srv1.Addr().String())
	if err != nil {
		_ = srv1.Close()
		t.Fatal(err)
	}
	_ = c1.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c1.Write(proto.X224ConnReq); err != nil {
		_ = c1.Close()
		_ = srv1.Close()
		t.Fatal(err)
	}
	if _, err := proto.ReadTPKT(c1); err != nil {
		_ = c1.Close()
		_ = srv1.Close()
		t.Fatal(err)
	}

	rec := &recordingConn{Conn: c1}
	uConn := utls.UClient(rec, &utls.Config{InsecureSkipVerify: true}, utls.HelloCustom)
	spec := proto.Win11SChannelSpec("")
	if err := uConn.ApplyPreset(&spec); err != nil {
		_ = c1.Close()
		_ = srv1.Close()
		t.Fatal(err)
	}
	if err := proto.ApplyUTLSKnock(uConn, testPSK); err != nil {
		_ = c1.Close()
		_ = srv1.Close()
		t.Fatal(err)
	}
	if err := uConn.Handshake(); err != nil {
		_ = c1.Close()
		_ = srv1.Close()
		t.Fatalf("genuine handshake: %v", err)
	}
	if _, err := proto.ReadSessionGrant(uConn); err != nil {
		_ = c1.Close()
		_ = srv1.Close()
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	_ = c1.Close()
	_ = srv1.Close()

	written := rec.Written()
	recLen := int(binary.BigEndian.Uint16(written[3:5]))
	capturedHello := append([]byte(nil), written[:5+recLen]...)
	if _, err := os.Stat(replayPath); err != nil {
		t.Fatalf("replay file not created: %v", err)
	}

	// Restart server with the same persisted replay log and cert/key.
	srv2, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		FallbackAddr: decoyAddr,
		PSK:          testPSK,
		AutoCertFile: certPath,
		AutoKeyFile:  keyPath,
		ReplayFile:   replayPath,
		AllowPrivate: true,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("srv2 server.New: %v", err)
	}
	if err := srv2.Start(); err != nil {
		_ = srv2.Close()
		t.Fatalf("srv2.Start: %v", err)
	}
	defer srv2.Close()

	c2, err := net.Dial("tcp", srv2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c2.Write(proto.X224ConnReq); err != nil {
		t.Fatal(err)
	}
	if _, err := proto.ReadTPKT(c2); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Write(capturedHello); err != nil {
		t.Fatal(err)
	}
	banner := make([]byte, len("DECOY-BANNER"))
	if _, err := io.ReadFull(c2, banner); err != nil {
		t.Fatalf("replayed handshake after restart did not splice to decoy: %v", err)
	}
	if string(banner) != "DECOY-BANNER" {
		t.Fatalf("got %q, want DECOY-BANNER", banner)
	}
	if dec.Hits() == 0 {
		t.Fatal("decoy never hit on post-restart replay")
	}
}
