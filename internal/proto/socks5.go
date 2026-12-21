package proto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	StreamTypeProxy    byte = 0x01
	StreamTypeDatagram byte = 0x03

	// StreamDialOK and StreamDialErr are the 1-byte server replies to a
	// StreamTypeProxy header indicating whether the target dial succeeded.
	StreamDialOK  byte = 0x00
	StreamDialErr byte = 0x01
)

// ErrTargetUnreachable indicates the server answered the stream header cleanly
// but could not connect to the requested destination.
var ErrTargetUnreachable = errors.New("server could not reach target")

// WriteProxyDialStatus sends the 1-byte target dial status back to the client.
func WriteProxyDialStatus(w io.Writer, ok bool) error {
	b := StreamDialErr
	if ok {
		b = StreamDialOK
	}
	_, err := w.Write([]byte{b})
	return err
}

// ReadProxyDialStatus reads the 1-byte target dial status from the server.
// Transport read errors are returned directly so callers can distinguish
// a dead transport from ErrTargetUnreachable.
func ReadProxyDialStatus(r io.Reader) error {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return err
	}
	if status[0] != StreamDialOK {
		return ErrTargetUnreachable
	}
	return nil
}

const (
	defaultSOCKS5HandshakeTimeout = 10 * time.Second
	bufferedHeaderReaderSize      = 512
)

var bufferedHeaderReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, bufferedHeaderReaderSize)
	},
}

// ReadWithBufferedConn runs fn against a pooled 512-byte bufio.Reader backed
// by conn under an optional read timeout, clears the read deadline before
// returning, and wraps any unread buffered bytes in a PrefixConn.
func ReadWithBufferedConn(conn net.Conn, timeout time.Duration, fn func(*bufio.Reader) error) (net.Conn, error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() {
			_ = conn.SetReadDeadline(time.Time{})
		}()
	}
	br := bufferedHeaderReaderPool.Get().(*bufio.Reader)
	br.Reset(conn)
	defer func() {
		br.Reset(nil)
		bufferedHeaderReaderPool.Put(br)
	}()

	if err := fn(br); err != nil {
		return nil, err
	}
	if n := br.Buffered(); n > 0 {
		leftover := make([]byte, n)
		if _, err := io.ReadFull(br, leftover); err != nil {
			return nil, err
		}
		return NewPrefixConn(conn, leftover), nil
	}
	return conn, nil
}

// SOCKSRequest owns the socket, including bytes buffered past the handshake.
// Address is the destination for CONNECT and a source hint for UDP ASSOCIATE.
type SOCKSRequest struct {
	Peer      net.Conn
	Address   []byte
	Associate bool
}

// AcceptSOCKS5 handles CONNECT and UDP ASSOCIATE with a bounded handshake.
func AcceptSOCKS5(conn net.Conn) (SOCKSRequest, error) {
	return readRequest(conn, defaultSOCKS5HandshakeTimeout)
}

func readRequest(conn net.Conn, timeout time.Duration) (SOCKSRequest, error) {
	var request SOCKSRequest
	if timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		defer func() {
			_ = conn.SetWriteDeadline(time.Time{})
		}()
	}
	var rawAddr []byte
	peer, err := ReadWithBufferedConn(conn, timeout, func(br *bufio.Reader) error {
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return err
		}
		if hdr[0] != 0x05 {
			return errors.New("unsupported SOCKS version")
		}
		var methodsBuf [255]byte
		methods := methodsBuf[:hdr[1]]
		if _, err := io.ReadFull(br, methods); err != nil {
			return err
		}
		if hdr[1] == 0 || !bytes.Contains(methods, []byte{0x00}) {
			_, _ = conn.Write([]byte{0x05, 0xff})
			return errors.New("SOCKS5 client did not offer no-auth method (0x00)")
		}
		// No authentication required.
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return err
		}

		var req [4]byte
		if _, err := io.ReadFull(br, req[:]); err != nil {
			return err
		}
		request.Associate = req[1] == 0x03
		if req[0] != 0x05 || req[2] != 0 || (req[1] != 0x01 && !request.Associate) {
			_ = SendSOCKS5Reply(conn, 0x07)
			return errors.New("unsupported SOCKS5 command")
		}

		switch req[3] {
		case 0x01: // IPv4
			rawAddr = make([]byte, 1+4+2)
			rawAddr[0] = req[3]
			if _, err := io.ReadFull(br, rawAddr[1:]); err != nil {
				return err
			}
		case 0x03: // Domain
			var dlen [1]byte
			if _, err := io.ReadFull(br, dlen[:]); err != nil {
				return err
			}
			if dlen[0] == 0 {
				_ = SendSOCKS5Reply(conn, 0x01)
				return errors.New("empty domain name")
			}
			rawAddr = make([]byte, 1+1+int(dlen[0])+2)
			rawAddr[0] = req[3]
			rawAddr[1] = dlen[0]
			if _, err := io.ReadFull(br, rawAddr[2:]); err != nil {
				return err
			}
			if err := validateSOCKS5Domain(rawAddr[2 : 2+int(dlen[0])]); err != nil {
				_ = SendSOCKS5Reply(conn, 0x01)
				return err
			}
		case 0x04: // IPv6
			rawAddr = make([]byte, 1+16+2)
			rawAddr[0] = req[3]
			if _, err := io.ReadFull(br, rawAddr[1:]); err != nil {
				return err
			}
		default:
			_ = SendSOCKS5Reply(conn, 0x08)
			return fmt.Errorf("unsupported atyp: %d", req[3])
		}
		if !request.Associate && binary.BigEndian.Uint16(rawAddr[len(rawAddr)-2:]) == 0 {
			_ = SendSOCKS5Reply(conn, 0x01)
			return errors.New("invalid zero port")
		}
		return nil
	})
	if err != nil {
		return SOCKSRequest{}, err
	}
	request.Peer = peer
	request.Address = rawAddr
	return request, nil
}

func SendSOCKS5Reply(conn net.Conn, rep byte) error {
	_, err := conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

// DialSOCKS5Context dials socksAddr over TCP, performs a no-auth SOCKS5
// CONNECT handshake for targetAddr with bounded setup timeout and context
// cancellation, clears deadlines, and returns the connected stream.
func DialSOCKS5Context(ctx context.Context, socksAddr, network, targetAddr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("unsupported SOCKS5 network %q", network)
	}
	rawTarget, err := EncodeSOCKS5Addr(targetAddr)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, err
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	var stopOnce sync.Once
	stopWatcher := func() {
		stopOnce.Do(func() {
			close(done)
			wg.Wait()
		})
	}
	wg.Add(1)
	defer stopWatcher()
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	deadline := time.Now().Add(defaultSOCKS5HandshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 proxy rejected no-auth greeting (ver=%d method=%d)", methodResp[0], methodResp[1])
	}

	req := make([]byte, 3+len(rawTarget))
	req[0] = 0x05
	req[1] = 0x01 // CONNECT
	req[2] = 0x00
	copy(req[3:], rawTarget)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT failed with reply code 0x%02x", repHdr[1])
	}

	switch repHdr[3] {
	case 0x01:
		var buf [6]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case 0x04:
		var buf [18]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		tail := make([]byte, int(dlen[0])+2)
		if _, err := io.ReadFull(conn, tail); err != nil {
			_ = conn.Close()
			return nil, err
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 reply unsupported atyp 0x%02x", repHdr[3])
	}

	stopWatcher()
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// EncodeSOCKS5Addr encodes a "host:port" destination into the raw SOCKS5 address
// wire format (ATYP || ADDR || PORT) used by WriteProxyHeader.
func EncodeSOCKS5Addr(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", target, err)
	}
	if host == "" {
		return nil, fmt.Errorf("invalid target %q: empty host", target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	var raw []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			raw = make([]byte, 1+4+2)
			raw[0] = 0x01
			copy(raw[1:5], ip4)
		} else {
			ip16 := ip.To16()
			raw = make([]byte, 1+16+2)
			raw[0] = 0x04
			copy(raw[1:17], ip16)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("invalid target host %q: domain exceeds 255 bytes", host)
		}
		if err := validateSOCKS5Domain([]byte(host)); err != nil {
			return nil, err
		}
		raw = make([]byte, 1+1+len(host)+2)
		raw[0] = 0x03
		raw[1] = byte(len(host))
		copy(raw[2:], host)
	}
	binary.BigEndian.PutUint16(raw[len(raw)-2:], uint16(port))
	return raw, nil
}

// WriteProxyHeader writes [StreamTypeProxy][rawAddr][1B padLen][random padding].
// Random padding smears nested TLS ClientHello sizes to defeat TLS-in-TLS
// fingerprinting.
func WriteProxyHeader(w io.Writer, rawAddr []byte) error {
	var pLenByte [1]byte
	_, _ = rand.Read(pLenByte[:])
	padLen := 32 + int(pLenByte[0]%192) // 32..223 random padding bytes

	buf := make([]byte, 1+len(rawAddr)+1+padLen)
	buf[0] = StreamTypeProxy
	copy(buf[1:], rawAddr)
	buf[1+len(rawAddr)] = byte(padLen)
	_, _ = rand.Read(buf[2+len(rawAddr):])

	_, err := w.Write(buf)
	return err
}

// FormatSOCKS5Addr decodes a raw SOCKS5 address (ATYP || ADDR || PORT) into a
// human-readable "host:port" string.
func FormatSOCKS5Addr(rawAddr []byte) (string, error) {
	r := bytes.NewReader(rawAddr)
	target, err := readSOCKS5Addr(r)
	if err != nil {
		return "", err
	}
	if r.Len() != 0 {
		return "", fmt.Errorf("trailing %d bytes in raw SOCKS5 address", r.Len())
	}
	return target, nil
}

// ReadStreamHeader reads the stream type and returns the parsed host:port target.
func ReadStreamHeader(r io.Reader) (streamType byte, target string, err error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return 0, "", err
	}
	streamType = t[0]
	if streamType == StreamTypeDatagram {
		target, err = readSOCKS5Addr(r)
		return streamType, target, err
	}
	if streamType != StreamTypeProxy {
		return 0, "", fmt.Errorf("unknown stream type: %d", streamType)
	}

	target, err = readSOCKS5Addr(r)
	if err != nil {
		return 0, "", err
	}

	var padLen [1]byte
	if _, err := io.ReadFull(r, padLen[:]); err != nil {
		return 0, "", err
	}
	if padLen[0] > 0 {
		if br, ok := r.(*bufio.Reader); ok {
			if _, err := br.Discard(int(padLen[0])); err != nil {
				return 0, "", err
			}
		} else {
			var discard [256]byte
			if _, err := io.ReadFull(r, discard[:padLen[0]]); err != nil {
				return 0, "", err
			}
		}
	}

	return StreamTypeProxy, target, nil
}

func readSOCKS5Addr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}

	var host string
	switch atyp[0] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(r, dlen[:]); err != nil {
			return "", err
		}
		if dlen[0] == 0 {
			return "", errors.New("empty domain name")
		}
		var domBuf [255]byte
		dom := domBuf[:dlen[0]]
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		if err := validateSOCKS5Domain(dom); err != nil {
			return "", err
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", errors.New("invalid atyp")
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	if port == 0 {
		return "", errors.New("invalid zero port")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func validateSOCKS5Domain(dom []byte) error {
	if len(dom) == 0 {
		return errors.New("empty domain name")
	}
	hasNonSpace := false
	for _, b := range dom {
		if b < 0x20 || b == 0x7f {
			return errors.New("invalid control character in domain name")
		}
		if b == ' ' {
			return errors.New("invalid whitespace in domain name")
		}
		if b == ':' || b == '[' || b == ']' {
			return errors.New("invalid address delimiter in domain name")
		}
		hasNonSpace = true
	}
	if !hasNonSpace {
		return errors.New("empty domain name")
	}
	for _, r := range string(dom) {
		if r >= 0x80 && r <= 0x9f {
			return errors.New("invalid control character in domain name")
		}
	}
	return nil
}
