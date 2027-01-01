package proto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func testClientHelloHandshake(t *testing.T, sni string) []byte {
	t.Helper()
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	uConn := utls.UClient(cSide, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	}, utls.HelloCustom)
	spec := Win11SChannelSpec(sni)
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	return append([]byte(nil), uConn.HandshakeState.Hello.Raw...)
}

func makeBoundKnockAt(t *testing.T, psk, helloHandshake []byte, ts time.Time) []byte {
	t.Helper()
	token, err := generateKnockAt(psk, helloHandshake, ts)
	if err != nil {
		t.Fatalf("generateKnockAt: %v", err)
	}
	return token
}

func TestKnockSkewIs30Seconds(t *testing.T) {
	if KnockSkew != 30*time.Second {
		t.Fatalf("KnockSkew = %v, want 30s", KnockSkew)
	}
}

func TestKnockRoundTrip(t *testing.T) {
	psk := []byte("unit-test-psk")
	hello := testClientHelloHandshake(t, "")
	token, err := GenerateKnock(psk, hello)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != KnockLen {
		t.Fatalf("token len = %d, want %d", len(token), KnockLen)
	}
	copy(hello[6:38], token)

	nonce, ok := verifyKnock(psk, hello, time.Now())
	if !ok {
		t.Fatal("fresh bound knock rejected")
	}
	if !bytes.Equal(nonce[:], token[:12]) {
		t.Fatalf("returned nonce = %x, want %x", nonce, token[:12])
	}
}

func TestKnockWrongPSK(t *testing.T) {
	hello := testClientHelloHandshake(t, "")
	token, err := GenerateKnock([]byte("client-psk"), hello)
	if err != nil {
		t.Fatal(err)
	}
	copy(hello[6:38], token)

	if _, ok := verifyKnock([]byte("server-psk"), hello, time.Now()); ok {
		t.Fatal("knock with wrong PSK accepted")
	}
}

func TestKnockSkewBounds(t *testing.T) {
	psk := []byte("unit-test-psk")
	baseNow := time.Unix(1760000000, 0)

	for _, tc := range []struct {
		name   string
		offset time.Duration
		want   bool
	}{
		{"past_31s_rejected", -31 * time.Second, false},
		{"future_31s_rejected", 31 * time.Second, false},
		{"past_29s_accepted", -29 * time.Second, true},
		{"future_29s_accepted", 29 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hello := testClientHelloHandshake(t, "")
			token := makeBoundKnockAt(t, psk, hello, baseNow.Add(tc.offset))
			copy(hello[6:38], token)
			if _, got := verifyKnock(psk, hello, baseNow); got != tc.want {
				t.Fatalf("verifyKnock(offset=%v) = %v, want %v", tc.offset, got, tc.want)
			}
		})
	}
}

func TestKnockTamperedClientHelloRejected(t *testing.T) {
	psk := []byte("unit-test-psk")
	baseHello := testClientHelloHandshake(t, "rdp.example.test")
	token, err := GenerateKnock(psk, baseHello)
	if err != nil {
		t.Fatal(err)
	}
	copy(baseHello[6:38], token)

	// Every byte in the ClientHello handshake (header, version, knock, sessionId,
	// cipher suites, extensions, SNI, key_share) is bound: flipping any bit fails.
	for _, offset := range []int{0, 2, 4, 6, 25, 38, 45, 80, len(baseHello) - 1} {
		tampered := append([]byte(nil), baseHello...)
		tampered[offset] ^= 0x01
		if _, ok := verifyKnock(psk, tampered, time.Now()); ok {
			t.Fatalf("tampered ClientHello at offset %d was accepted", offset)
		}
	}

	// Re-wrapping the valid knock into a different ClientHello must fail.
	otherHello := testClientHelloHandshake(t, "other.example.test")
	copy(otherHello[6:38], token)
	if _, ok := verifyKnock(psk, otherHello, time.Now()); ok {
		t.Fatal("re-wrapped knock in different ClientHello was accepted")
	}

	// Original untouched ClientHello still verifies cleanly.
	if _, ok := verifyKnock(psk, baseHello, time.Now()); !ok {
		t.Fatal("unmodified bound ClientHello rejected after failed tamper checks")
	}
}

func TestApplyUTLSKnockPreservesKeySharesSessionIDAndProfile(t *testing.T) {
	psk := []byte("unit-test-psk")
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	uConn := utls.UClient(cSide, &utls.Config{
		InsecureSkipVerify: true,
	}, utls.HelloCustom)
	spec := Win11SChannelSpec("")
	if err := uConn.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	origSID := append([]byte(nil), uConn.HandshakeState.Hello.SessionId...)
	if len(origSID) != 32 {
		t.Fatalf("SessionId len = %d, want 32", len(origSID))
	}
	var origKeyShares [][]byte
	for _, ext := range uConn.Extensions {
		if ksExt, ok := ext.(*utls.KeyShareExtension); ok {
			for _, ks := range ksExt.KeyShares {
				origKeyShares = append(origKeyShares, append([]byte(nil), ks.Data...))
			}
		}
	}
	if len(origKeyShares) != 3 {
		t.Fatalf("KeyShares count = %d, want 3", len(origKeyShares))
	}

	if err := ApplyUTLSKnock(uConn, psk); err != nil {
		t.Fatalf("ApplyUTLSKnock: %v", err)
	}

	if !bytes.Equal(uConn.HandshakeState.Hello.SessionId, origSID) {
		t.Fatal("ApplyUTLSKnock mutated SessionId")
	}
	if len(uConn.HandshakeState.Hello.KeyShares) != 3 {
		t.Fatalf("HandshakeState KeyShares count = %d, want 3", len(uConn.HandshakeState.Hello.KeyShares))
	}
	for i, ks := range uConn.HandshakeState.Hello.KeyShares {
		if !bytes.Equal(ks.Data, origKeyShares[i]) {
			t.Fatalf("ApplyUTLSKnock mutated KeyShare[%d]", i)
		}
	}

	// Capture the record actually emitted by Handshake() to verify Handshake()
	// keeps the exact same bound ClientHello, KeyShares, SessionId, JA3, and JA4.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = uConn.Handshake()
	}()
	rec, helloBody, err := ReadTLSClientHello(sSide)
	_ = sSide.Close()
	<-done
	if err != nil {
		t.Fatalf("ReadTLSClientHello: %v", err)
	}
	if !bytes.Equal(helloBody, rec[5:]) {
		t.Fatal("helloBody slice does not match rec[5:]")
	}
	if !bytes.Equal(helloBody[6:38], uConn.HandshakeState.Hello.Random) {
		t.Fatal("wire ClientHello.Random does not match installed knock")
	}
	parsed := parseClientHelloRecord(t, rec)
	if !bytes.Equal(parsed.sessionID, origSID) {
		t.Fatal("wire SessionId does not match original SessionId")
	}
	ja3, ja4 := computeJA3JA4(parsed)
	if ja3 != wantWin11JA3 {
		t.Fatalf("JA3 = %s, want %s", ja3, wantWin11JA3)
	}
	if ja4 != wantWin11JA4 {
		t.Fatalf("JA4 = %s, want %s", ja4, wantWin11JA4)
	}

	if _, ok := verifyKnock(psk, helloBody, time.Now()); !ok {
		t.Fatal("wire ClientHello from ApplyUTLSKnock + Handshake rejected by VerifyKnock")
	}
}

func TestReadTLSClientHello(t *testing.T) {
	for _, sidLen := range []int{0, 16, KnockLen} {
		random := make([]byte, KnockLen)
		if _, err := io.ReadFull(rand.Reader, random); err != nil {
			t.Fatal(err)
		}
		sid := make([]byte, sidLen)
		if _, err := io.ReadFull(rand.Reader, sid); err != nil {
			t.Fatal(err)
		}

		// HandshakeType(1) + Len(3) + Version(2) + Random(32) + SessionIDLen(1) + SessionID
		body := make([]byte, 39+sidLen)
		body[0] = 0x01 // ClientHello
		hsLen := len(body) - 4
		body[1] = byte(hsLen >> 16)
		body[2] = byte(hsLen >> 8)
		body[3] = byte(hsLen)
		body[4] = 0x03
		body[5] = 0x03
		copy(body[6:38], random)
		body[38] = byte(sidLen)
		copy(body[39:], sid)

		rec := []byte{0x16, 0x03, 0x01, byte(len(body) >> 8), byte(len(body))}
		rec = append(rec, body...)

		raw, gotBody, err := ReadTLSClientHello(bytes.NewReader(rec))
		if err != nil {
			t.Fatalf("sidLen=%d: ReadTLSClientHello: %v", sidLen, err)
		}
		if !bytes.Equal(gotBody, body) {
			t.Fatalf("sidLen=%d: body mismatch: %x vs %x", sidLen, gotBody, body)
		}
		if !bytes.Equal(gotBody[6:38], random) {
			t.Fatalf("sidLen=%d: random mismatch: %x vs %x", sidLen, gotBody[6:38], random)
		}
		if !bytes.Equal(raw, rec) {
			t.Fatalf("sidLen=%d: raw record not returned verbatim", sidLen)
		}
	}
}

func TestReadTLSClientHelloRejectsMalformedRecord(t *testing.T) {
	// Handshake record that is not ClientHello (e.g. ServerHello 0x02).
	notCH := make([]byte, 44)
	notCH[0] = 0x16
	notCH[1], notCH[2] = 0x03, 0x01
	notCH[3], notCH[4] = 0x00, 39
	notCH[5] = 0x02 // ServerHello
	raw, body, err := ReadTLSClientHello(bytes.NewReader(notCH))
	if err == nil || body != nil || !bytes.Equal(raw, notCH) {
		t.Fatalf("non-ClientHello: got raw=%x body=%x err=%v", raw, body, err)
	}

	// Complete TLS record that is shorter than the 43-byte ClientHello.Random end.
	tooShort := make([]byte, 42)
	tooShort[0] = 0x16
	tooShort[1], tooShort[2] = 0x03, 0x01
	tooShort[3], tooShort[4] = 0x00, 37
	tooShort[5] = 0x01
	raw, body, err = ReadTLSClientHello(bytes.NewReader(tooShort))
	if err == nil || body != nil || !bytes.Equal(raw, tooShort) {
		t.Fatalf("short ClientHello: got raw=%x body=%x err=%v", raw, body, err)
	}

	// ClientHello with mismatched 24-bit handshake length.
	badHSLen := make([]byte, 48)
	badHSLen[0] = 0x16
	badHSLen[1], badHSLen[2] = 0x03, 0x01
	badHSLen[3], badHSLen[4] = 0x00, 43
	badHSLen[5] = 0x01
	badHSLen[8] = 99 // mismatch: should be 39
	raw, body, err = ReadTLSClientHello(bytes.NewReader(badHSLen))
	if err == nil || body != nil || !bytes.Equal(raw, badHSLen) {
		t.Fatalf("mismatched hsLen ClientHello: got raw=%x body=%x err=%v", raw, body, err)
	}
}

func TestReadTLSClientHelloRejectsNonTLS(t *testing.T) {
	raw, body, err := ReadTLSClientHello(bytes.NewReader([]byte{0x03, 0x00, 0x00, 0x13}))
	if err == nil || body != nil || len(raw) != 4 {
		t.Fatalf("ReadTLSClientHello non-TLS = (%x, %x, %v)", raw, body, err)
	}
}

func TestReadTLSClientHelloPartialBytes(t *testing.T) {
	short := []byte{0x47, 0x45, 0x54} // "GET"
	raw, body, err := ReadTLSClientHello(bytes.NewReader(short))
	if err == nil {
		t.Fatal("expected error on 3-byte input")
	}
	if body != nil {
		t.Fatalf("expected nil body, got %x", body)
	}
	if !bytes.Equal(raw, short) {
		t.Fatalf("partial header bytes = %x, want %x", raw, short)
	}

	truncRec := []byte{0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c}
	raw, body, err = ReadTLSClientHello(bytes.NewReader(truncRec))
	if err == nil {
		t.Fatal("expected error on truncated TLS record")
	}
	if body != nil {
		t.Fatalf("expected nil body, got %x", body)
	}
	if !bytes.Equal(raw, truncRec) {
		t.Fatalf("partial record bytes = %x, want %x", raw, truncRec)
	}
}

func TestReadTPKTPartialBytesAndValidation(t *testing.T) {
	got, err := ReadTPKT(bytes.NewReader(X224ConnReq))
	if err != nil || !bytes.Equal(got, X224ConnReq) {
		t.Fatalf("ReadTPKT(valid) = (%x, %v)", got, err)
	}

	httpBytes := []byte("GET / HTTP/1.1\r\n")
	got, err = ReadTPKT(bytes.NewReader(httpBytes))
	if err == nil || !bytes.Equal(got, httpBytes[:4]) {
		t.Fatalf("ReadTPKT(non-TPKT) = (%x, %v), want (%x, err)", got, err, httpBytes[:4])
	}

	short := []byte{0x03, 0x00}
	got, err = ReadTPKT(bytes.NewReader(short))
	if err == nil || !bytes.Equal(got, short) {
		t.Fatalf("ReadTPKT(short) = (%x, %v), want (%x, err)", got, err, short)
	}

	trunc := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0}
	got, err = ReadTPKT(bytes.NewReader(trunc))
	if err == nil || !bytes.Equal(got, trunc) {
		t.Fatalf("ReadTPKT(trunc) = (%x, %v), want (%x, err)", got, err, trunc)
	}

	if !IsX224ConnConfirm(X224ConnConfirm) {
		t.Fatal("IsX224ConnConfirm rejected valid CC")
	}
	if IsX224ConnConfirm(X224ConnReq) {
		t.Fatal("IsX224ConnConfirm accepted CR")
	}
}

func TestPrefixConnReplays(t *testing.T) {
	a, b := tcpPair(t)
	defer a.Close()
	defer b.Close()

	pc := NewPrefixConn(a, []byte("hello"))
	got := make([]byte, 5)
	if _, err := io.ReadFull(pc, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q", got)
	}
}

func TestPrefixConnCloseWrite(t *testing.T) {
	t.Run("forwards_when_supported", func(t *testing.T) {
		a, b := tcpPair(t)
		defer a.Close()
		defer b.Close()

		pc := NewPrefixConn(a, []byte("pre"))
		cw, ok := any(pc).(interface{ CloseWrite() error })
		if !ok {
			t.Fatal("PrefixConn does not implement CloseWrite() error")
		}
		if err := cw.CloseWrite(); err != nil {
			t.Fatalf("PrefixConn.CloseWrite: %v", err)
		}
		// Peer b must see EOF while pc can still read its buffered prefix.
		_ = b.SetReadDeadline(time.Now().Add(time.Second))
		var eof [1]byte
		if n, err := b.Read(eof[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("peer Read after CloseWrite = (%d, %v), want (0, io.EOF)", n, err)
		}
		got := make([]byte, 3)
		if _, err := io.ReadFull(pc, got); err != nil || string(got) != "pre" {
			t.Fatalf("pc.Read after CloseWrite = (%q, %v), want (\"pre\", nil)", got, err)
		}
	})

	t.Run("returns_ErrUnsupported_when_underlying_lacks_CloseWrite", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		pc := NewPrefixConn(c1, []byte("pre"))
		cw, ok := any(pc).(interface{ CloseWrite() error })
		if !ok {
			t.Fatal("PrefixConn does not implement CloseWrite() error")
		}
		if err := cw.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("PrefixConn.CloseWrite on net.Pipe = %v, want errors.ErrUnsupported", err)
		}
		// Underlying connection remains readable for prefix and stream data.
		got := make([]byte, 3)
		if _, err := io.ReadFull(pc, got); err != nil || string(got) != "pre" {
			t.Fatalf("pc.Read = (%q, %v), want (\"pre\", nil)", got, err)
		}
	})
}

func TestX224TemplatesMatchWin11Baseline(t *testing.T) {
	wantCR := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00,
	}
	if !bytes.Equal(X224ConnReq, wantCR) {
		t.Fatalf("X224ConnReq = %x, want %x", X224ConnReq, wantCR)
	}
	wantCC := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		0x02, 0x01, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00,
	}
	if !bytes.Equal(X224ConnConfirm, wantCC) {
		t.Fatalf("X224ConnConfirm = %x, want %x", X224ConnConfirm, wantCC)
	}
}

func buildX224CR(cookie string, negFlags uint8, protos uint32, includeNeg bool, corr []byte) []byte {
	var pdu []byte
	pdu = append(pdu, 0x03, 0x00, 0x00, 0x00) // TPKT placeholder
	pdu = append(pdu, 0x00, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00)
	if cookie != "" {
		pdu = append(pdu, []byte(cookie)...)
	}
	if includeNeg {
		neg := make([]byte, 8)
		neg[0] = 0x01
		neg[1] = negFlags
		binary.LittleEndian.PutUint16(neg[2:4], 8)
		binary.LittleEndian.PutUint32(neg[4:8], protos)
		pdu = append(pdu, neg...)
	}
	if corr != nil {
		pdu = append(pdu, corr...)
	}
	binary.BigEndian.PutUint16(pdu[2:4], uint16(len(pdu)))
	pdu[4] = byte(len(pdu) - 5)
	return pdu
}

func makeCorrelationInfo() []byte {
	c := make([]byte, 36)
	c[0] = 0x06
	c[1] = 0x00
	binary.LittleEndian.PutUint16(c[2:4], 36)
	c[4] = 0xaa
	return c
}

func TestParseX224ConnReq(t *testing.T) {
	corr := makeCorrelationInfo()
	valid := []struct {
		name      string
		pdu       []byte
		wantHasNR bool
		wantProto uint32
		wantCorr  bool
	}{
		{
			name:      "win11_direct_ip",
			pdu:       buildX224CR("", 0x00, RDPProtocolSSL|RDPProtocolHybrid|RDPProtocolHybridEx, true, nil),
			wantHasNR: true,
			wantProto: 0x0b,
		},
		{
			name:      "with_cookie_mstshash",
			pdu:       buildX224CR("Cookie: mstshash=alice\r\n", 0x00, RDPProtocolSSL, true, nil),
			wantHasNR: true,
			wantProto: 0x01,
		},
		{
			name:      "with_routing_token",
			pdu:       buildX224CR("Cookie: msts=1234.5678.0\r\n", 0x00, RDPProtocolSSL|RDPProtocolHybrid, true, nil),
			wantHasNR: true,
			wantProto: 0x03,
		},
		{
			name:      "with_correlation_info",
			pdu:       buildX224CR("", 0x08, 0x0b, true, corr),
			wantHasNR: true,
			wantProto: 0x0b,
			wantCorr:  true,
		},
		{
			name:      "with_cookie_and_correlation_info",
			pdu:       buildX224CR("Cookie: mstshash=bob\r\n", 0x08, 0x0b, true, corr),
			wantHasNR: true,
			wantProto: 0x0b,
			wantCorr:  true,
		},
		{
			name:      "legacy_no_neg_req",
			pdu:       buildX224CR("", 0, 0, false, nil),
			wantHasNR: false,
		},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			info, err := ParseX224ConnReq(tc.pdu)
			if err != nil {
				t.Fatalf("ParseX224ConnReq failed: %v", err)
			}
			if info.HasNegReq != tc.wantHasNR {
				t.Fatalf("HasNegReq = %v, want %v", info.HasNegReq, tc.wantHasNR)
			}
			if info.RequestedProtocols != tc.wantProto {
				t.Fatalf("RequestedProtocols = %#x, want %#x", info.RequestedProtocols, tc.wantProto)
			}
			if info.HasCorrelationInfo != tc.wantCorr {
				t.Fatalf("HasCorrelationInfo = %v, want %v", info.HasCorrelationInfo, tc.wantCorr)
			}
		})
	}

	// Build a malformed CR with correlation flag set but no correlation body.
	missingCorr := buildX224CR("", 0x08, 0x0b, true, nil)
	// Build a malformed CR with trailing bytes without correlation flag.
	trailingBytes := buildX224CR("", 0x00, 0x0b, true, corr)
	// Build a CR with wrong LI.
	badLI := buildX224CR("", 0x00, 0x0b, true, nil)
	badLI[4] = 0x06
	// Build a CR with wrong RDP_NEG_REQ length.
	badNegLen := buildX224CR("", 0x00, 0x0b, true, nil)
	badNegLen[13] = 0x09

	invalid := []struct {
		name string
		pdu  []byte
	}{
		{"http_get", []byte("GET / HTTP/1.1\r\n\r\n")},
		{"tls_client_hello", []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c, 0x03, 0x03}},
		{"too_short", []byte{0x03, 0x00, 0x00, 0x0a, 0x05, 0xe0, 0x00, 0x00, 0x00, 0x00}},
		{"wrong_tpdu_cc", append([]byte(nil), X224ConnConfirm...)},
		{"bad_li", badLI},
		{"bad_neg_len", badNegLen},
		{"missing_correlation_info", missingCorr},
		{"unexpected_trailing_bytes", trailingBytes},
		{"unterminated_cookie", buildX224CR("Cookie: mstshash=no_crlf", 0x00, 0x0b, true, nil)},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if _, err := ParseX224ConnReq(tc.pdu); err == nil {
				t.Fatalf("ParseX224ConnReq(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestParseX224ConnConfirm(t *testing.T) {
	makeCC := func(flags uint8, negType uint8, negLen uint16, protoSel uint32) []byte {
		b := []byte{
			0x03, 0x00, 0x00, 0x13,
			0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
			negType, flags, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		}
		binary.LittleEndian.PutUint16(b[13:15], negLen)
		binary.LittleEndian.PutUint32(b[15:19], protoSel)
		return b
	}

	for _, sel := range []uint32{RDPProtocolSSL, RDPProtocolHybrid, RDPProtocolHybridEx} {
		cc := makeCC(0x01, 0x02, 8, sel)
		got, err := ParseX224ConnConfirm(cc)
		if err != nil {
			t.Fatalf("ParseX224ConnConfirm(sel=%#x): %v", sel, err)
		}
		if got != sel {
			t.Fatalf("selected = %#x, want %#x", got, sel)
		}
	}

	invalid := []struct {
		name    string
		pdu     []byte
		wantErr error
	}{
		{"plaintext_rdp", makeCC(0x01, 0x02, 8, 0x00), ErrDecoyProtocolRDP},
		{"unknown_proto", makeCC(0x01, 0x02, 8, 0x04), nil},
		{"neg_failure", makeCC(0x00, 0x03, 8, 0x01), nil},
		{"bad_neg_len", makeCC(0x01, 0x02, 6, 0x01), nil},
		{"short_no_neg_rsp", []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00}, ErrDecoyProtocolRDP},
		{"wrong_tpdu_cr", append([]byte(nil), X224ConnReq...), nil},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			_, err := ParseX224ConnConfirm(tc.pdu)
			if err == nil {
				t.Fatalf("ParseX224ConnConfirm(%s) succeeded, want error", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseX224ConnConfirm(%s) err = %v, want errors.Is(_, %v)", tc.name, err, tc.wantErr)
			}
			if tc.wantErr == nil && errors.Is(err, ErrDecoyProtocolRDP) {
				t.Fatalf("ParseX224ConnConfirm(%s) unexpectedly matched ErrDecoyProtocolRDP", tc.name)
			}
		})
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		ch <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2 := <-ch
	if c2 == nil {
		t.Fatal("accept failed")
	}
	return c1, c2
}

func TestVerifyKnockDetailedReasons(t *testing.T) {
	psk := []byte("unit-test-psk")
	baseNow := time.Unix(1760000000, 0)

	// 1. Valid knock -> KnockOK
	helloOK := testClientHelloHandshake(t, "")
	tokOK := makeBoundKnockAt(t, psk, helloOK, baseNow)
	copy(helloOK[6:38], tokOK)
	nonce, res := VerifyKnockDetailed(psk, helloOK, baseNow)
	if res != KnockOK || res.String() != "ok" {
		t.Fatalf("valid knock: got (%v, %q), want (KnockOK, \"ok\")", res, res.String())
	}
	if !bytes.Equal(nonce[:], tokOK[:12]) {
		t.Fatalf("nonce = %x, want %x", nonce, tokOK[:12])
	}

	// 2. Wrong PSK -> KnockInvalidHMAC (even if skewed timestamp inside)
	if _, res := VerifyKnockDetailed([]byte("wrong-psk"), helloOK, baseNow.Add(120*time.Second)); res != KnockInvalidHMAC || res.String() != "invalid_hmac" {
		t.Fatalf("wrong PSK: got (%v, %q), want (KnockInvalidHMAC, \"invalid_hmac\")", res, res.String())
	}

	// 3. Malformed ClientHello -> KnockInvalidHMAC
	if _, res := VerifyKnockDetailed(psk, []byte{0x01, 0x00, 0x00, 0x02}, baseNow); res != KnockInvalidHMAC {
		t.Fatalf("malformed ClientHello: got %v, want KnockInvalidHMAC", res)
	}

	// 4. Valid HMAC with timestamp past +-30s -> KnockClockSkew
	for _, offset := range []time.Duration{-31 * time.Second, 31 * time.Second} {
		helloSkew := testClientHelloHandshake(t, "")
		tokSkew := makeBoundKnockAt(t, psk, helloSkew, baseNow.Add(offset))
		copy(helloSkew[6:38], tokSkew)
		if _, res := VerifyKnockDetailed(psk, helloSkew, baseNow); res != KnockClockSkew || res.String() != "clock_skew" {
			t.Fatalf("skew offset=%v: got (%v, %q), want (KnockClockSkew, \"clock_skew\")", offset, res, res.String())
		}
	}
}

func verifyKnock(psk, helloHandshake []byte, now time.Time) ([12]byte, bool) {
	key, res := VerifyKnockDetailed(psk, helloHandshake, now)
	return key, res == KnockOK
}
