package proto

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

var fuzzPSK = []byte("rdp-broker-fuzz-psk-0123456789abcdef")

type fuzzSOCKS5Conn struct {
	r *bytes.Reader
}

func (c *fuzzSOCKS5Conn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *fuzzSOCKS5Conn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *fuzzSOCKS5Conn) Close() error                     { return nil }
func (c *fuzzSOCKS5Conn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *fuzzSOCKS5Conn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *fuzzSOCKS5Conn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzSOCKS5Conn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzSOCKS5Conn) SetWriteDeadline(time.Time) error { return nil }

func fuzzWin11ClientHelloRecord(sni string, withKnock bool) []byte {
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	uConn := utls.UClient(cSide, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	}, utls.HelloCustom)
	spec := Win11SChannelSpec(sni)
	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil
	}
	if withKnock {
		if err := ApplyUTLSKnock(uConn, fuzzPSK); err != nil {
			return nil
		}
	} else if err := uConn.BuildHandshakeState(); err != nil {
		return nil
	}
	body := append([]byte(nil), uConn.HandshakeState.Hello.Raw...)
	rec := make([]byte, 5+len(body))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(body)))
	copy(rec[5:], body)
	return rec
}

func FuzzReadTPKT(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(X224ConnReq)
	f.Add(X224ConnConfirm)
	f.Add([]byte("GET / HTTP/1.1\r\n"))
	f.Add([]byte{0x03, 0x00})
	f.Add([]byte{0x03, 0x00, 0x00, 0x03})
	f.Add([]byte{0x03, 0x00, 0x00, 0x04})
	f.Add([]byte{0x03, 0x00, 0x10, 0x00, 0x01, 0x02})
	f.Add([]byte{0x03, 0x00, 0x10, 0x01, 0x01, 0x02})

	f.Fuzz(func(t *testing.T, data []byte) {
		pdu, err := ReadTPKT(bytes.NewReader(data))
		if err == nil && (len(pdu) < 4 || len(pdu) > 4096) {
			t.Fatalf("ReadTPKT returned out-of-bounds PDU len %d", len(pdu))
		}
	})
}

func FuzzParseX224ConnReq(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(X224ConnReq)
	f.Add(X224ConnConfirm)
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))

	withCookie := append([]byte{}, X224ConnReq[:11]...)
	withCookie = append(withCookie, []byte("Cookie: mstshash=alice\r\n")...)
	withCookie = append(withCookie, X224ConnReq[11:]...)
	binary.BigEndian.PutUint16(withCookie[2:4], uint16(len(withCookie)))
	withCookie[4] = byte(len(withCookie) - 5)
	f.Add(withCookie)

	withRouting := append([]byte{}, X224ConnReq[:11]...)
	withRouting = append(withRouting, []byte("Cookie: msts=1234.5678.0\r\n")...)
	binary.BigEndian.PutUint16(withRouting[2:4], uint16(len(withRouting)))
	withRouting[4] = byte(len(withRouting) - 5)
	f.Add(withRouting)

	withCorr := append([]byte{}, X224ConnReq...)
	withCorr[12] = x224NegFlagCorrelationInfo
	corr := make([]byte, 36)
	corr[0] = 0x06
	binary.LittleEndian.PutUint16(corr[2:4], 36)
	withCorr = append(withCorr, corr...)
	binary.BigEndian.PutUint16(withCorr[2:4], uint16(len(withCorr)))
	withCorr[4] = byte(len(withCorr) - 5)
	f.Add(withCorr)

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseX224ConnReq(data)
	})
}

func FuzzParseX224ConnConfirm(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(X224ConnConfirm)
	f.Add(X224ConnReq)

	protoRDP := append([]byte(nil), X224ConnConfirm...)
	binary.LittleEndian.PutUint32(protoRDP[15:19], 0)
	f.Add(protoRDP)

	hybridEx := append([]byte(nil), X224ConnConfirm...)
	binary.LittleEndian.PutUint32(hybridEx[15:19], RDPProtocolHybridEx)
	f.Add(hybridEx)

	negFail := append([]byte(nil), X224ConnConfirm...)
	negFail[11] = 0x03
	f.Add(negFail)

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseX224ConnConfirm(data)
	})
}

func FuzzReadTLSClientHelloAndVerifyKnock(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{0x03, 0x00, 0x00, 0x13})
	f.Add([]byte("GET / HTTP/1.1\r\n"))
	if rec := fuzzWin11ClientHelloRecord("", true); len(rec) > 0 {
		f.Add(rec)
		f.Add(rec[5:])
	}
	if rec := fuzzWin11ClientHelloRecord("rdp.example.test", false); len(rec) > 0 {
		f.Add(rec)
		f.Add(rec[:len(rec)/2])
	}

	// Minimal synthetic handshake record and non-ClientHello record.
	synth := make([]byte, 48)
	synth[0] = 0x16
	synth[1], synth[2] = 0x03, 0x01
	binary.BigEndian.PutUint16(synth[3:5], 43)
	synth[5] = 0x01
	synth[8] = 39
	f.Add(synth)

	notCH := append([]byte(nil), synth...)
	notCH[5] = 0x02
	f.Add(notCH)

	now := time.Now()
	f.Fuzz(func(t *testing.T, data []byte) {
		_, body, err := ReadTLSClientHello(bytes.NewReader(data))
		if err == nil {
			_, _ = ClientHelloDigest(body)
			_, _ = VerifyKnock(fuzzPSK, body, now)
		}
		_, _ = ClientHelloDigest(data)
		_, _ = VerifyKnock(fuzzPSK, data, now)
	})
}

func FuzzReadSessionGrant(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(make([]byte, GrantLen-1))

	var buf bytes.Buffer
	_ = WriteSessionGrant(&buf, SessionGrant{
		Version:   GrantVersion,
		Flags:     GrantFlagUDP,
		SessionID: 0x11223344,
		FECData:   DefaultFECData,
		FECParity: DefaultFECParity,
	})
	f.Add(buf.Bytes())

	buf.Reset()
	_ = WriteSessionGrant(&buf, SessionGrant{
		Version:    GrantVersion,
		Flags:      GrantFlagUDP | GrantFlagHop,
		SessionID:  0x55667788,
		FECData:    0,
		FECParity:  0,
		PortMin:    42000,
		PortMax:    42100,
		HopSeconds: DefaultHopSeconds,
	})
	f.Add(buf.Bytes())

	badVer := append([]byte(nil), buf.Bytes()...)
	badVer[0] = 99
	f.Add(badVer)

	badHop := append([]byte(nil), buf.Bytes()...)
	binary.BigEndian.PutUint16(badHop[42:44], 42100)
	binary.BigEndian.PutUint16(badHop[44:46], 42000)
	f.Add(badHop)

	f.Fuzz(func(t *testing.T, data []byte) {
		g, err := ReadSessionGrant(bytes.NewReader(data))
		if err == nil {
			if verr := ValidateSessionGrant(g); verr != nil {
				t.Fatalf("ReadSessionGrant returned invalid grant: %v", verr)
			}
		}
	})
}

func FuzzAcceptSOCKS5(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{0x04, 0x01})
	f.Add([]byte{0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0x00, 0x50})
	f.Add(append([]byte{0x05, 0x02, 0x00, 0x02, 0x05, 0x01, 0x00, 0x03, 11}, []byte("example.com\x01\xbb")...))
	f.Add(append(append([]byte{0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x04}, make([]byte, 16)...), 0x01, 0xbb))
	f.Add([]byte{0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
	f.Add([]byte{0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 0x00, 0, 80})
	f.Add([]byte{0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x09})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = AcceptSOCKS5(&fuzzSOCKS5Conn{r: bytes.NewReader(data)})
	})
}

func FuzzReadStreamAndPingHeader(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{0x7f})
	f.Add([]byte{StreamTypePing})

	var proxyIPv4 bytes.Buffer
	_ = WriteProxyHeader(&proxyIPv4, []byte{0x01, 10, 1, 2, 3, 0x1f, 0x90})
	f.Add(proxyIPv4.Bytes())

	var proxyDomain bytes.Buffer
	_ = WriteProxyHeader(&proxyDomain, append([]byte{0x03, 11}, []byte("example.com\x01\xbb")...))
	f.Add(proxyDomain.Bytes())

	var pingBuf bytes.Buffer
	_, _ = pingBuf.Write([]byte{StreamTypePing})
	_ = WritePingFrame(&pingBuf, 0x0102030405060708, 0x11223344)
	f.Add(pingBuf.Bytes())

	oversizedPing := make([]byte, PingHeaderLen+PingMaxPad+1)
	oversizedPing[12] = PingMaxPad + 1
	f.Add(oversizedPing)

	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		st, _, err := ReadStreamHeader(r)
		if err == nil && st == StreamTypePing {
			_, _, _ = ReadPingFrame(r)
		}
		_, _, _ = ReadPingFrame(bytes.NewReader(data))
		_ = ReadProxyDialStatus(bytes.NewReader(data))
	})
}
