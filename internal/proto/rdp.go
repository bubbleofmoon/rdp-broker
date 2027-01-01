// Package proto implements the RDP-shaped handshake, the stealth knock carried
// inside TLS ClientHello.Random, and the SOCKS5/stream framing used on
// top of the multiplexed tunnel.
package proto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	// RDP security protocol flags in RDP_NEG_REQ / RDP_NEG_RSP (MS-RDPBCGR §2.2.1.1.1).
	RDPProtocolSSL      uint32 = 0x00000001
	RDPProtocolHybrid   uint32 = 0x00000002
	RDPProtocolHybridEx uint32 = 0x00000008

	x224NegFlagCorrelationInfo uint8 = 0x08
)

// Standard 19-byte direct-IP Win11 25H2 mstsc.exe X.224 Connection Request
// (TPKT + X.224 CR + RDP_NEG_REQ: PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX).
var X224ConnReq = []byte{
	0x03, 0x00, 0x00, 0x13, // TPKT v3, len=19
	0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 Connection Request
	0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, // RDP_NEG_REQ (0x0b)
}

// Standard 19-byte RDP X.224 Connection Confirm (EXTENDED_CLIENT_DATA_SUPPORTED, PROTOCOL_SSL).
var X224ConnConfirm = []byte{
	0x03, 0x00, 0x00, 0x13, // TPKT v3, len=19
	0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, // X.224 Connection Confirm
	0x02, 0x01, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, // RDP_NEG_RSP (flags=0x01, PROTOCOL_SSL)
}

// X224ConnReqInfo holds fields extracted by ParseX224ConnReq.
type X224ConnReqInfo struct {
	Cookie             []byte
	HasNegReq          bool
	NegFlags           uint8
	RequestedProtocols uint32
	HasCorrelationInfo bool
}

// ParseX224ConnReq structurally parses an MS-RDPBCGR §2.2.1.1 X.224 Connection
// Request PDU (supporting Cookie/routingToken, RDP_NEG_REQ, and optional
// RDP_CORRELATION_INFO).
func ParseX224ConnReq(pdu []byte) (X224ConnReqInfo, error) {
	var info X224ConnReqInfo
	if err := validateTPKTX224Header(pdu, 11, 0xe0); err != nil {
		return info, err
	}

	pos := 11
	if bytes.HasPrefix(pdu[pos:], []byte("Cookie: ")) {
		crlf := bytes.Index(pdu[pos:], []byte("\r\n"))
		if crlf < 0 {
			return info, errors.New("unterminated X.224 cookie")
		}
		cookieLine := pdu[pos : pos+crlf+2]
		if !bytes.HasPrefix(cookieLine, []byte("Cookie: mstshash=")) &&
			!bytes.HasPrefix(cookieLine, []byte("Cookie: msts=")) {
			return info, errors.New("invalid X.224 cookie prefix")
		}
		info.Cookie = cookieLine
		pos += len(cookieLine)
	}

	if pos == len(pdu) {
		return info, nil
	}
	if pos+8 > len(pdu) {
		return info, errors.New("truncated RDP_NEG_REQ")
	}
	if pdu[pos] != 0x01 {
		return info, fmt.Errorf("unexpected X.224 neg type 0x%02x", pdu[pos])
	}
	if negLen := binary.LittleEndian.Uint16(pdu[pos+2 : pos+4]); negLen != 8 {
		return info, fmt.Errorf("invalid RDP_NEG_REQ length %d", negLen)
	}
	info.HasNegReq = true
	info.NegFlags = pdu[pos+1]
	info.RequestedProtocols = binary.LittleEndian.Uint32(pdu[pos+4 : pos+8])
	pos += 8

	if info.NegFlags&x224NegFlagCorrelationInfo != 0 {
		if pos+36 != len(pdu) {
			return info, errors.New("missing or malformed RDP_CORRELATION_INFO")
		}
		if pdu[pos] != 0x06 || binary.LittleEndian.Uint16(pdu[pos+2:pos+4]) != 36 {
			return info, errors.New("invalid RDP_CORRELATION_INFO header")
		}
		info.HasCorrelationInfo = true
		return info, nil
	}
	if pos != len(pdu) {
		return info, errors.New("unexpected trailing bytes in X.224 CR")
	}
	return info, nil
}

// IsX224ConnConfirm reports whether pdu has the minimal TPKT + X.224 CC TPDU
// header expected from a decoy backend.
func IsX224ConnConfirm(pdu []byte) bool {
	return len(pdu) >= 7 && pdu[0] == 0x03 && pdu[5] == 0xd0
}

// ErrDecoyProtocolRDP is returned by ParseX224ConnConfirm when an X.224
// Connection Confirm selects plaintext PROTOCOL_RDP (0x0) rather than TLS.
var ErrDecoyProtocolRDP = errors.New("unsupported non-TLS selectedProtocol 0x0 (PROTOCOL_RDP)")

// ErrDecoyNegFailure is returned by ParseX224ConnConfirm when an X.224
// Connection Confirm carries an RDP_NEG_FAILURE structure (type 0x03).
var ErrDecoyNegFailure = errors.New("decoy returned RDP_NEG_FAILURE")

// ParseX224ConnConfirm structurally validates an MS-RDPBCGR §2.2.1.2 X.224
// Connection Confirm PDU and verifies selectedProtocol carries TLS (0x01, 0x02,
// or 0x08).
func ParseX224ConnConfirm(pdu []byte) (uint32, error) {
	if err := validateTPKTX224Header(pdu, 11, 0xd0); err != nil {
		return 0, err
	}
	if len(pdu) == 11 {
		return 0, ErrDecoyProtocolRDP
	}
	if len(pdu) != 19 {
		return 0, fmt.Errorf("unexpected X.224 CC length %d", len(pdu))
	}
	negType := pdu[11]
	if negType == 0x03 {
		code := binary.LittleEndian.Uint32(pdu[15:19])
		return 0, fmt.Errorf("%w code 0x%x", ErrDecoyNegFailure, code)
	}
	if negType != 0x02 {
		return 0, fmt.Errorf("unexpected RDP_NEG_RSP type 0x%02x", negType)
	}
	if negLen := binary.LittleEndian.Uint16(pdu[13:15]); negLen != 8 {
		return 0, fmt.Errorf("invalid RDP_NEG_RSP length %d", negLen)
	}
	sel := binary.LittleEndian.Uint32(pdu[15:19])
	switch sel {
	case RDPProtocolSSL, RDPProtocolHybrid, RDPProtocolHybridEx:
		return sel, nil
	case 0:
		return 0, ErrDecoyProtocolRDP
	default:
		return 0, fmt.Errorf("unsupported non-TLS selectedProtocol 0x%x", sel)
	}
}

func validateTPKTX224Header(pdu []byte, minLen int, tpduCode byte) error {
	if len(pdu) < minLen || len(pdu) > 4096 {
		return fmt.Errorf("invalid X.224 PDU length %d", len(pdu))
	}
	if pdu[0] != 0x03 || pdu[1] != 0x00 {
		return errors.New("invalid TPKT header")
	}
	if tpktLen := int(binary.BigEndian.Uint16(pdu[2:4])); tpktLen != len(pdu) {
		return fmt.Errorf("TPKT length mismatch %d != %d", tpktLen, len(pdu))
	}
	if int(pdu[4]) != len(pdu)-5 {
		return fmt.Errorf("X.224 LI mismatch %d != %d", pdu[4], len(pdu)-5)
	}
	if pdu[5] != tpduCode {
		return fmt.Errorf("unexpected X.224 TPDU code 0x%02x", pdu[5])
	}
	if pdu[10] != 0x00 {
		return fmt.Errorf("unexpected X.224 class 0x%02x", pdu[10])
	}
	return nil
}

const (
	// KnockLen is the fixed 32-byte knock length carried in ClientHello.Random.
	KnockLen = 32
	// KnockSkew is the tolerated clock skew for the masked timestamp.
	KnockSkew = 30 * time.Second
)

// ClientHelloDigest computes SHA-256 over a TLS ClientHello handshake message
// with its 32-byte Random slot ([6:38]) zeroed.
func ClientHelloDigest(helloHandshake []byte) ([32]byte, error) {
	var sum [32]byte
	if len(helloHandshake) < 38 || helloHandshake[0] != 0x01 {
		return sum, errors.New("invalid ClientHello handshake")
	}
	hsLen := int(helloHandshake[1])<<16 | int(helloHandshake[2])<<8 | int(helloHandshake[3])
	if hsLen != len(helloHandshake)-4 {
		return sum, errors.New("ClientHello handshake length mismatch")
	}
	h := sha256.New()
	h.Write(helloHandshake[:6])
	var zeros [KnockLen]byte
	h.Write(zeros[:])
	h.Write(helloHandshake[38:])
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// GenerateKnock builds a 32-byte uniform-random-looking auth token bound to
// the ClientHello handshake message (with Random zeroed):
// [12B nonce] || [8B masked unix timestamp] || [12B HMAC-SHA256 tag].
func GenerateKnock(psk, helloHandshake []byte) ([]byte, error) {
	return generateKnockAt(psk, helloHandshake, time.Now())
}

func generateKnockAt(psk, helloHandshake []byte, ts time.Time) ([]byte, error) {
	digest, err := ClientHelloDigest(helloHandshake)
	if err != nil {
		return nil, err
	}
	token := make([]byte, KnockLen)
	nonce := token[0:12]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], uint64(ts.Unix()))

	mask := hmacSum(psk, []byte("mask"), nonce)[:8]
	for i := 0; i < 8; i++ {
		token[12+i] = tsBytes[i] ^ mask[i]
	}

	tag := hmacSum(psk, []byte("auth"), nonce, tsBytes[:], digest[:])[:12]
	copy(token[20:32], tag)
	return token, nil
}

// KnockVerifyResult describes the internal attribution outcome of
// VerifyKnockDetailed.
type KnockVerifyResult uint8

const (
	KnockOK KnockVerifyResult = iota
	KnockInvalidHMAC
	KnockClockSkew
)

func (r KnockVerifyResult) String() string {
	switch r {
	case KnockOK:
		return "ok"
	case KnockInvalidHMAC:
		return "invalid_hmac"
	case KnockClockSkew:
		return "clock_skew"
	default:
		return "invalid_hmac"
	}
}

// VerifyKnockDetailed verifies helloHandshake and distinguishes valid knocks,
// invalid HMAC/malformed hellos, and clock skew past +-KnockSkew.
func VerifyKnockDetailed(psk, helloHandshake []byte, now time.Time) ([12]byte, KnockVerifyResult) {
	var key [12]byte
	digest, err := ClientHelloDigest(helloHandshake)
	if err != nil {
		return key, KnockInvalidHMAC
	}
	token := helloHandshake[6:38]
	nonce := token[0:12]
	maskedTS := token[12:20]
	tag := token[20:32]

	mask := hmacSum(psk, []byte("mask"), nonce)[:8]
	var tsBytes [8]byte
	for i := 0; i < 8; i++ {
		tsBytes[i] = maskedTS[i] ^ mask[i]
	}

	expectedTag := hmacSum(psk, []byte("auth"), nonce, tsBytes[:], digest[:])[:12]
	if !hmac.Equal(tag, expectedTag) {
		return key, KnockInvalidHMAC
	}

	ts := int64(binary.BigEndian.Uint64(tsBytes[:]))
	nowUnix := now.Unix()
	skew := int64(KnockSkew / time.Second)
	if ts < nowUnix-skew || ts > nowUnix+skew {
		return key, KnockClockSkew
	}
	copy(key[:], nonce)
	return key, KnockOK
}

func hmacSum(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, key)
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

// ReadTLSClientHello reads one full TLS handshake record and returns
// (rawRecord, helloHandshake). The returned rawRecord includes the 5-byte TLS
// record header so it can be replayed verbatim into tls.Server via PrefixConn
// or spliced to a decoy; on error, rawRecord holds any partial bytes read.
func ReadTLSClientHello(r io.Reader) ([]byte, []byte, error) {
	var hdr [5]byte
	if n, err := io.ReadFull(r, hdr[:]); err != nil {
		return hdr[:n], nil, err
	}
	if hdr[0] != 0x16 {
		return hdr[:], nil, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen == 0 || recLen > 16384 {
		return hdr[:], nil, errors.New("unexpected TLS record length")
	}

	raw := make([]byte, 5+recLen)
	copy(raw[:5], hdr[:])
	if n, err := io.ReadFull(r, raw[5:]); err != nil {
		return raw[:5+n], nil, err
	}

	if len(raw) < 43 || raw[5] != 0x01 {
		return raw, nil, errors.New("invalid TLS ClientHello")
	}
	hsLen := int(raw[6])<<16 | int(raw[7])<<8 | int(raw[8])
	if hsLen != len(raw)-9 {
		return raw, nil, errors.New("invalid TLS ClientHello length")
	}
	return raw, raw[5:], nil
}

// ReadTPKT reads one TPKT PDU, always returning any bytes read so far alongside
// errors so callers can splice non-TPKT or partial probes to a decoy verbatim.
func ReadTPKT(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if n, err := io.ReadFull(r, hdr[:]); err != nil {
		return hdr[:n], err
	}
	if hdr[0] != 0x03 {
		return hdr[:], errors.New("not a TPKT header")
	}
	n := int(binary.BigEndian.Uint16(hdr[2:4]))
	if n < 4 || n > 4096 {
		return hdr[:], errors.New("invalid TPKT length")
	}
	pdu := make([]byte, n)
	copy(pdu, hdr[:])
	if got, err := io.ReadFull(r, pdu[4:]); err != nil {
		return pdu[:4+got], err
	}
	return pdu, nil
}

// PrefixConn replays already-read bytes before reading from the underlying net.Conn.
type PrefixConn struct {
	net.Conn
	prefix []byte
}

func NewPrefixConn(c net.Conn, prefix []byte) *PrefixConn {
	return &PrefixConn{Conn: c, prefix: prefix}
}

func (p *PrefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		if len(p.prefix) == 0 {
			p.prefix = nil
		}
		return n, nil
	}
	return p.Conn.Read(b)
}

// CloseWrite forwards half-close to the underlying connection when supported.
func (p *PrefixConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
