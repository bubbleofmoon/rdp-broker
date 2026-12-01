package proto

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"strings"
	"testing"

	utls "github.com/refraction-networking/utls"
)

const (
	wantWin11JA3 = "97fdf2ec3a65cf52e01241699b677063"
	wantWin11JA4 = "t13i201000_2b729b4bf6f3_36bf25f296df"
)

func TestWin11SChannelSpecWireCaptureNoSNI(t *testing.T) {
	knock := make([]byte, KnockLen)
	if _, err := io.ReadFull(rand.Reader, knock); err != nil {
		t.Fatal(err)
	}

	raw := captureUTLSClientHello(t, "", knock)

	parsed := parseClientHelloRecord(t, raw)
	if parsed.recordVersion != 0x0301 {
		t.Fatalf("TLS record version = %#04x, want 0x0301", parsed.recordVersion)
	}
	if parsed.clientVersion != 0x0303 {
		t.Fatalf("ClientHello version = %#04x, want 0x0303", parsed.clientVersion)
	}
	if !bytes.Equal(parsed.random, knock) {
		t.Fatalf("ClientHello.Random = %x, want %x", parsed.random, knock)
	}
	if len(parsed.sessionID) != 32 {
		t.Fatalf("legacy_session_id len = %d, want 32", len(parsed.sessionID))
	}

	wantCiphers := []uint16{
		0x1302, 0x1301,
		0xc02c, 0xc02b, 0xc030, 0xc02f,
		0xc024, 0xc023, 0xc028, 0xc027,
		0xc00a, 0xc009, 0xc014, 0xc013,
		0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
	}
	if !slices.Equal(parsed.ciphers, wantCiphers) {
		t.Fatalf("cipher suites = %#x, want %#x", parsed.ciphers, wantCiphers)
	}
	for _, c := range parsed.ciphers {
		if isGREASEValue(c) {
			t.Fatalf("unexpected GREASE cipher %#04x", c)
		}
		if c == 0x1303 {
			t.Fatal("unexpected TLS_CHACHA20_POLY1305_SHA256 (0x1303)")
		}
	}

	wantExtOrder := []uint16{43, 13, 35, 10, 11, 51, 49, 23, 65281, 45}
	if !slices.Equal(parsed.extIDs, wantExtOrder) {
		t.Fatalf("extension order = %v, want %v", parsed.extIDs, wantExtOrder)
	}
	for _, id := range parsed.extIDs {
		if isGREASEValue(id) {
			t.Fatalf("unexpected GREASE extension %#04x", id)
		}
		if id == 0 {
			t.Fatal("unexpected SNI extension when sni is empty")
		}
		if id == 16 {
			t.Fatal("unexpected ALPN extension")
		}
	}

	assertSChannelExtensionFields(t, parsed.exts)

	ja3, ja4 := computeJA3JA4(parsed)
	if ja3 != wantWin11JA3 {
		t.Fatalf("JA3 = %s, want %s", ja3, wantWin11JA3)
	}
	if ja4 != wantWin11JA4 {
		t.Fatalf("JA4 = %s, want %s", ja4, wantWin11JA4)
	}
}

func TestWin11SChannelSpecWithSNIAndIsolation(t *testing.T) {
	knock1 := make([]byte, KnockLen)
	knock2 := make([]byte, KnockLen)
	if _, err := io.ReadFull(rand.Reader, knock1); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(rand.Reader, knock2); err != nil {
		t.Fatal(err)
	}

	raw1 := captureUTLSClientHello(t, "rdp.example.test", knock1)
	parsed1 := parseClientHelloRecord(t, raw1)

	if parsed1.recordVersion != 0x0301 {
		t.Fatalf("TLS record version = %#04x, want 0x0301", parsed1.recordVersion)
	}
	if len(parsed1.sessionID) != 32 {
		t.Fatalf("legacy_session_id len = %d, want 32", len(parsed1.sessionID))
	}
	wantExtOrder := []uint16{0, 43, 13, 35, 10, 11, 51, 49, 23, 65281, 45}
	if !slices.Equal(parsed1.extIDs, wantExtOrder) {
		t.Fatalf("extension order with SNI = %v, want %v", parsed1.extIDs, wantExtOrder)
	}
	sniBody := parsed1.exts[0]
	if len(sniBody) < 5 || sniBody[2] != 0x00 {
		t.Fatalf("malformed SNI extension body: %x", sniBody)
	}
	nameLen := int(binary.BigEndian.Uint16(sniBody[3:5]))
	if gotHost := string(sniBody[5 : 5+nameLen]); gotHost != "rdp.example.test" {
		t.Fatalf("SNI hostname = %q, want %q", gotHost, "rdp.example.test")
	}
	for _, id := range parsed1.extIDs {
		if isGREASEValue(id) {
			t.Fatalf("unexpected GREASE extension %#04x", id)
		}
		if id == 16 {
			t.Fatal("unexpected ALPN extension when SNI is set")
		}
	}
	assertSChannelExtensionFields(t, parsed1.exts)

	// Fresh spec per call: a second capture without SNI generates its own key shares
	// and SessionId and does not leak the first call's SNI or key shares.
	raw2 := captureUTLSClientHello(t, "", knock2)
	parsed2 := parseClientHelloRecord(t, raw2)
	if slices.Contains(parsed2.extIDs, uint16(0)) {
		t.Fatal("SNI leaked into second ClientHello")
	}
	if bytes.Equal(parsed1.exts[51], parsed2.exts[51]) {
		t.Fatal("two ClientHellos shared identical key_share bytes")
	}
	if bytes.Equal(parsed1.sessionID, parsed2.sessionID) {
		t.Fatal("two ClientHellos shared identical legacy_session_id")
	}
}

func captureUTLSClientHello(t *testing.T, sni string, clientRandom []byte) []byte {
	t.Helper()
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		uConn := utls.UClient(cSide, &utls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		}, utls.HelloCustom)
		spec := Win11SChannelSpec(sni)
		if err := uConn.ApplyPreset(&spec); err != nil {
			t.Errorf("ApplyPreset: %v", err)
			return
		}
		if err := uConn.SetClientRandom(clientRandom); err != nil {
			t.Errorf("SetClientRandom: %v", err)
			return
		}
		// Handshake writes ClientHello then blocks waiting for ServerHello.
		_ = uConn.Handshake()
	}()

	var hdr [5]byte
	if _, err := io.ReadFull(sSide, hdr[:]); err != nil {
		t.Fatalf("read TLS header: %v", err)
	}
	if hdr[0] != 0x16 {
		t.Fatalf("record type = %#x, want 0x16", hdr[0])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	rec := make([]byte, 5+recLen)
	copy(rec[:5], hdr[:])
	if _, err := io.ReadFull(sSide, rec[5:]); err != nil {
		t.Fatalf("read TLS record body: %v", err)
	}
	_ = sSide.Close()
	<-done
	return rec
}

type parsedClientHello struct {
	recordVersion uint16
	clientVersion uint16
	random        []byte
	sessionID     []byte
	ciphers       []uint16
	extIDs        []uint16
	exts          map[uint16][]byte
}

func parseClientHelloRecord(t *testing.T, rec []byte) parsedClientHello {
	t.Helper()
	if len(rec) < 44 || rec[0] != 0x16 || rec[5] != 0x01 {
		t.Fatalf("invalid ClientHello record (len=%d)", len(rec))
	}
	out := parsedClientHello{
		recordVersion: binary.BigEndian.Uint16(rec[1:3]),
		clientVersion: binary.BigEndian.Uint16(rec[9:11]),
		random:        rec[11:43],
		exts:          make(map[uint16][]byte),
	}
	pos := 43
	sidLen := int(rec[pos])
	pos++
	if pos+sidLen > len(rec) {
		t.Fatalf("truncated session ID")
	}
	out.sessionID = rec[pos : pos+sidLen]
	pos += sidLen

	if pos+2 > len(rec) {
		t.Fatalf("truncated cipher suites length")
	}
	csLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	if csLen%2 != 0 || pos+csLen > len(rec) {
		t.Fatalf("invalid cipher suites length %d", csLen)
	}
	for i := 0; i < csLen; i += 2 {
		out.ciphers = append(out.ciphers, binary.BigEndian.Uint16(rec[pos+i:pos+i+2]))
	}
	pos += csLen

	if pos+1 > len(rec) {
		t.Fatalf("truncated compression methods")
	}
	compLen := int(rec[pos])
	pos += 1 + compLen
	if pos+2 > len(rec) {
		t.Fatalf("truncated extensions length")
	}
	extsLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	if pos+extsLen != len(rec) {
		t.Fatalf("extensions length mismatch: pos=%d extsLen=%d total=%d", pos, extsLen, len(rec))
	}
	end := pos + extsLen
	for pos < end {
		if pos+4 > end {
			t.Fatalf("truncated extension header")
		}
		extType := binary.BigEndian.Uint16(rec[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(rec[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			t.Fatalf("truncated extension %d body", extType)
		}
		out.extIDs = append(out.extIDs, extType)
		out.exts[extType] = rec[pos : pos+extLen]
		pos += extLen
	}
	return out
}

func assertSChannelExtensionFields(t *testing.T, exts map[uint16][]byte) {
	t.Helper()

	// ec_point_formats (11): [1B len=1][0x00 uncompressed]
	if !bytes.Equal(exts[11], []byte{0x01, 0x00}) {
		t.Fatalf("ec_point_formats = %x, want 0100", exts[11])
	}

	// post_handshake_auth (49): empty body
	if body, ok := exts[49]; !ok || len(body) != 0 {
		t.Fatalf("post_handshake_auth present=%v len=%d, want present=true len=0", ok, len(body))
	}

	// signature_algorithms (13): 12 RSA-PSS-first schemes
	sa := exts[13]
	if len(sa) < 2 {
		t.Fatalf("short signature_algorithms: %x", sa)
	}
	var sigAlgs []uint16
	for i := 2; i+1 < len(sa); i += 2 {
		sigAlgs = append(sigAlgs, binary.BigEndian.Uint16(sa[i:i+2]))
	}
	wantSigAlgs := []uint16{
		0x0804, 0x0805, 0x0806,
		0x0401, 0x0501, 0x0201,
		0x0403, 0x0503, 0x0203,
		0x0202, 0x0601, 0x0603,
	}
	if !slices.Equal(sigAlgs, wantSigAlgs) {
		t.Fatalf("signature_algorithms = %#x, want %#x", sigAlgs, wantSigAlgs)
	}

	// psk_key_exchange_modes (45): [1B len=1][0x01 psk_dhe_ke]
	if !bytes.Equal(exts[45], []byte{0x01, 0x01}) {
		t.Fatalf("psk_key_exchange_modes = %x, want 0101", exts[45])
	}

	// supported_groups (10): [2B list len][2B group]...
	sg := exts[10]
	if len(sg) < 2 {
		t.Fatalf("short supported_groups: %x", sg)
	}
	var groups []uint16
	for i := 2; i+1 < len(sg); i += 2 {
		g := binary.BigEndian.Uint16(sg[i : i+2])
		if isGREASEValue(g) {
			t.Fatalf("unexpected GREASE group %#04x", g)
		}
		groups = append(groups, g)
	}
	wantGroups := []uint16{0x001d, 0x0017, 0x0018} // X25519, CurveP256, CurveP384
	if !slices.Equal(groups, wantGroups) {
		t.Fatalf("supported_groups = %#x, want %#x", groups, wantGroups)
	}

	// supported_versions (43): [1B list len][2B version]...
	sv := exts[43]
	if len(sv) < 1 {
		t.Fatalf("short supported_versions: %x", sv)
	}
	var versions []uint16
	for i := 1; i+1 < len(sv); i += 2 {
		v := binary.BigEndian.Uint16(sv[i : i+2])
		if isGREASEValue(v) {
			t.Fatalf("unexpected GREASE version %#04x", v)
		}
		versions = append(versions, v)
	}
	wantVersions := []uint16{0x0304, 0x0303, 0x0302, 0x0301}
	if !slices.Equal(versions, wantVersions) {
		t.Fatalf("supported_versions = %#x, want %#x", versions, wantVersions)
	}

	// key_share (51): 3 groups (X25519 32B, P256 65B, P384 97B)
	ks := exts[51]
	if len(ks) < 2 {
		t.Fatalf("short key_share: %x", ks)
	}
	totalLen := int(binary.BigEndian.Uint16(ks[0:2]))
	if totalLen != len(ks)-2 {
		t.Fatalf("key_share total len = %d, want %d", totalLen, len(ks)-2)
	}
	var ksGroups []uint16
	var ksLens []int
	for p := 2; p+4 <= len(ks); {
		grp := binary.BigEndian.Uint16(ks[p : p+2])
		kLen := int(binary.BigEndian.Uint16(ks[p+2 : p+4]))
		p += 4 + kLen
		ksGroups = append(ksGroups, grp)
		ksLens = append(ksLens, kLen)
	}
	if !slices.Equal(ksGroups, []uint16{0x001d, 0x0017, 0x0018}) {
		t.Fatalf("key_share groups = %#x, want [0x001d 0x0017 0x0018]", ksGroups)
	}
	if !slices.Equal(ksLens, []int{32, 65, 97}) {
		t.Fatalf("key_share key lens = %v, want [32 65 97]", ksLens)
	}
}

func computeJA3JA4(p parsedClientHello) (string, string) {
	var ciphersNoG []uint16
	for _, c := range p.ciphers {
		if !isGREASEValue(c) {
			ciphersNoG = append(ciphersNoG, c)
		}
	}
	var extsNoG []uint16
	for _, e := range p.extIDs {
		if !isGREASEValue(e) {
			extsNoG = append(extsNoG, e)
		}
	}

	joinDec := func(vals []uint16) string {
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = fmt.Sprintf("%d", v)
		}
		return strings.Join(parts, "-")
	}
	var curves []uint16
	if sg := p.exts[10]; len(sg) >= 2 {
		for i := 2; i+1 < len(sg); i += 2 {
			g := binary.BigEndian.Uint16(sg[i : i+2])
			if !isGREASEValue(g) {
				curves = append(curves, g)
			}
		}
	}
	var pts []uint16
	if ep := p.exts[11]; len(ep) >= 1 {
		for _, pt := range ep[1:] {
			pts = append(pts, uint16(pt))
		}
	}
	ja3Plain := fmt.Sprintf("%d,%s,%s,%s,%s",
		p.clientVersion, joinDec(ciphersNoG), joinDec(extsNoG), joinDec(curves), joinDec(pts))
	ja3Sum := md5.Sum([]byte(ja3Plain))
	ja3 := hex.EncodeToString(ja3Sum[:])

	verStr := "12"
	if sv := p.exts[43]; len(sv) >= 1 {
		for i := 1; i+1 < len(sv); i += 2 {
			if binary.BigEndian.Uint16(sv[i:i+2]) == 0x0304 {
				verStr = "13"
				break
			}
		}
	}
	sniChar := "i"
	if _, ok := p.exts[0]; ok {
		sniChar = "d"
	}
	ja4a := fmt.Sprintf("t%s%s%02d%02d00", verStr, sniChar, min(len(ciphersNoG), 99), min(len(extsNoG), 99))

	sortedCiphers := append([]uint16(nil), ciphersNoG...)
	sort.Slice(sortedCiphers, func(i, j int) bool { return sortedCiphers[i] < sortedCiphers[j] })
	cHex := make([]string, len(sortedCiphers))
	for i, c := range sortedCiphers {
		cHex[i] = fmt.Sprintf("%04x", c)
	}
	bSum := sha256.Sum256([]byte(strings.Join(cHex, ",")))
	ja4b := hex.EncodeToString(bSum[:])[:12]

	var filteredExts []uint16
	for _, e := range extsNoG {
		if e != 0 && e != 16 {
			filteredExts = append(filteredExts, e)
		}
	}
	sort.Slice(filteredExts, func(i, j int) bool { return filteredExts[i] < filteredExts[j] })
	eHex := make([]string, len(filteredExts))
	for i, e := range filteredExts {
		eHex[i] = fmt.Sprintf("%04x", e)
	}
	cIn := strings.Join(eHex, ",")
	if sa := p.exts[13]; len(sa) >= 2 {
		var saHex []string
		for i := 2; i+1 < len(sa); i += 2 {
			saHex = append(saHex, fmt.Sprintf("%04x", binary.BigEndian.Uint16(sa[i:i+2])))
		}
		if len(saHex) > 0 {
			cIn += "_" + strings.Join(saHex, ",")
		}
	}
	cSum := sha256.Sum256([]byte(cIn))
	ja4c := hex.EncodeToString(cSum[:])[:12]

	return ja3, fmt.Sprintf("%s_%s_%s", ja4a, ja4b, ja4c)
}

func isGREASEValue(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}
