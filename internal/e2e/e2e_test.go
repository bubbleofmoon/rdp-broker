package e2e

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"

	utls "github.com/refraction-networking/utls"
)

var testPSK = []byte("e2e-test-pre-shared-key")

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newLogger(t *testing.T) (*log.Logger, *syncBuf) {
	buf := &syncBuf{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("--- tunnel logs ---\n%s", buf.String())
		}
	})
	return log.New(buf, "", log.Ltime|log.Lmicroseconds), buf
}

func waitLogContains(t *testing.T, buf *syncBuf, substr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if strings.Contains(buf.String(), substr) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for log %q; logs:\n%s", substr, buf.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func startTarget(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", r.URL.Path)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func startServer(t *testing.T, logger *log.Logger, fallback string) *server.Server {
	t.Helper()
	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		FallbackAddr: fallback,
		PSK:          testPSK,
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
	return srv
}

func fastTestProbeJitter(_, _ time.Duration) time.Duration {
	return 300 * time.Millisecond
}

func startClientWithProbeJitter(t *testing.T, logger *log.Logger, serverAddr, udpAddr string, jitter func(min, max time.Duration) time.Duration) *client.Client {
	t.Helper()
	cl := client.New(client.Config{
		ServerAddr:  serverAddr,
		UDPAddr:     udpAddr,
		SOCKSAddr:   "127.0.0.1:0",
		PSK:         testPSK,
		SNI:         "",
		Insecure:    true,
		ProbeJitter: jitter,
		Logger:      logger,
	})
	if err := cl.Start(); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	return cl
}

func startClient(t *testing.T, logger *log.Logger, serverAddr, udpAddr string) *client.Client {
	return startClientWithProbeJitter(t, logger, serverAddr, udpAddr, nil)
}

// TestTunnelOverUDPAndTCP exercises the full stack: SOCKS5 -> smux -> KCP+FEC
// over the authenticated UDP plane, automatic failover when UDP is blocked,
// and automatic recovery once UDP returns.
func TestTunnelOverUDPAndTCP(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")
	proxy := startUDPObserverProxy(t, srv.Addr().String())
	cl := startClientWithProbeJitter(t, logger, srv.Addr().String(), proxy.Addr(), fastTestProbeJitter)

	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/udp"); got != "hello /udp" {
		t.Fatalf("UDP request body = %q", got)
	}
	c2s1, s2c1 := proxy.DataStats()
	if len(c2s1) == 0 || len(s2c1) == 0 {
		t.Fatalf("expected UDP DATA packets for /udp, got c2s=%d s2c=%d", len(c2s1), len(s2c1))
	}

	// Block UDP at the observer proxy and wait for automatic failover to TCP.
	proxy.SetBlocked(true)
	waitLogContains(t, logBuf, "TCP fallback", 15*time.Second)

	_, s2cBeforeTCP := proxy.DataStats()
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/tcp"); got != "hello /tcp" {
		t.Fatalf("TCP request body = %q", got)
	}
	_, s2cAfterTCP := proxy.DataStats()
	if len(s2cAfterTCP) != len(s2cBeforeTCP) {
		t.Fatalf("unexpected UDP traffic during TCP fallback: %d -> %d", len(s2cBeforeTCP), len(s2cAfterTCP))
	}

	// Unblock UDP: monitor must recover back onto the UDP data plane on its own.
	proxy.SetBlocked(false)
	waitLogContains(t, logBuf, "back to UDP", 25*time.Second)

	c2sBeforeRec, s2cBeforeRec := proxy.DataStats()
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/recovered"); got != "hello /recovered" {
		t.Fatalf("post-recovery request body = %q", got)
	}
	c2sAfterRec, s2cAfterRec := proxy.DataStats()
	if len(c2sAfterRec) <= len(c2sBeforeRec) || len(s2cAfterRec) <= len(s2cBeforeRec) {
		t.Fatalf("post-recovery stream did not use UDP: c2s %d->%d s2c %d->%d",
			len(c2sBeforeRec), len(c2sAfterRec), len(s2cBeforeRec), len(s2cAfterRec))
	}
}

// TestAutomaticFailoverToTCP points the UDP plane at a dead port and waits for
// the client to carry traffic over the TCP fallback without operator help.
func TestAutomaticFailoverToTCP(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")

	// Port 1 on loopback: nothing listens, so every datagram is black-holed.
	deadUDP := net.JoinHostPort("127.0.0.1", "1")
	cl := startClientWithProbeJitter(t, logger, srv.Addr().String(), deadUDP, fastTestProbeJitter)

	waitLogContains(t, logBuf, "TCP only", 15*time.Second)

	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/failover"); got != "hello /failover" {
		t.Fatalf("request after failover = %q", got)
	}
}

// TestActiveProbeSplicedToDecoy verifies that a non-tunnel RDP connection is
// relayed byte-for-byte to the real backend in proper xrdp handshake order.
func TestActiveProbeSplicedToDecoy(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	decoyAddr, dec := startDecoy(t)
	srv := startServer(t, logger, decoyAddr)

	// A real mstsc-style Connection Request with a cookie: not our template.
	cr := append([]byte{}, proto.X224ConnReq...)
	cr = append(cr, []byte("Cookie: mstshash=probe\r\n")...)
	binary.BigEndian.PutUint16(cr[2:4], uint16(len(cr)))

	conn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(cr); err != nil {
		t.Fatal(err)
	}

	confirm := make([]byte, 19)
	if _, err := io.ReadFull(conn, confirm); err != nil {
		t.Fatalf("read decoy confirm: %v", err)
	}
	if !bytes.Equal(confirm, proto.X224ConnConfirm) {
		t.Fatalf("decoy's X.224 confirm was not passed through: %x", confirm)
	}

	hello := bogusClientHello()
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}

	got := make([]byte, len("DECOY-BANNER"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read decoy banner: %v", err)
	}
	if string(got) != "DECOY-BANNER" {
		t.Fatalf("probe did not reach the decoy: %q", got)
	}
	if dec.Hits() == 0 {
		t.Fatal("decoy backend was never dialed")
	}
	if gotCR := dec.FirstCR(); !bytes.Equal(gotCR, cr) {
		t.Fatalf("decoy CR = %x, want %x", gotCR, cr)
	}
	if gotAfter := dec.FirstAfterConfirm(); !bytes.HasPrefix(gotAfter, hello) {
		t.Fatalf("decoy after-confirm = %x, want prefix %x", gotAfter, hello)
	}
}

// TestBadKnockSplicedToDecoy sends our exact X.224 template followed by a
// ClientHello with an invalid knock. The server must replay X224ConnReq, swallow
// the decoy's duplicate Connection Confirm, and then replay the ClientHello.
func TestBadKnockSplicedToDecoy(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	decoyAddr, dec := startDecoy(t)
	srv := startServer(t, logger, decoyAddr)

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

	hello := bogusClientHello()
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("DECOY-BANNER"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("bad knock did not reach the decoy: %v", err)
	}
	if string(got) != "DECOY-BANNER" {
		t.Fatalf("unexpected decoy bytes (duplicate confirm leak?): %x", got)
	}
	if gotCR := dec.FirstCR(); !bytes.Equal(gotCR, proto.X224ConnReq) {
		t.Fatalf("decoy CR = %x, want %x", gotCR, proto.X224ConnReq)
	}
	if gotAfter := dec.FirstAfterConfirm(); !bytes.Equal(gotAfter, hello) {
		t.Fatalf("decoy after-confirm = %x, want %x", gotAfter, hello)
	}
}

// TestReplayedKnockSplicedToDecoy captures a real uTLS ClientHello carrying a
// valid knock, verifies the first session authenticates and receives a grant,
// then replays the exact captured ClientHello on a second connection and asserts
// that the server treats it as a probe and splices it to the decoy.
func TestReplayedKnockSplicedToDecoy(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	decoyAddr, dec := startDecoy(t)
	srv := startServer(t, logger, decoyAddr)

	// 1. Genuine session: record wire bytes written by uTLS after X.224 CC.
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
	uConn.HandshakeState.Hello.SessionId = nil
	if err := proto.ApplyUTLSKnock(uConn, testPSK); err != nil {
		t.Fatal(err)
	}

	if err := uConn.Handshake(); err != nil {
		t.Fatalf("genuine uTLS handshake failed: %v", err)
	}
	grant, err := proto.ReadSessionGrant(uConn)
	if err != nil {
		t.Fatalf("read session grant: %v", err)
	}
	if grant.SessionID == 0 && grant.Flags == 0 {
		t.Fatal("empty session grant")
	}

	written := rec.Written()
	if len(written) < 5 || written[0] != 0x16 {
		t.Fatalf("did not capture TLS ClientHello record: %x", written)
	}
	recLen := int(binary.BigEndian.Uint16(written[3:5]))
	if len(written) < 5+recLen {
		t.Fatalf("captured ClientHello truncated: %d < %d", len(written), 5+recLen)
	}
	capturedHello := append([]byte(nil), written[:5+recLen]...)

	// 2. Replay the exact ClientHello on a new connection.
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
		t.Fatalf("replayed knock was not spliced to decoy: %v", err)
	}
	if string(banner) != "DECOY-BANNER" {
		t.Fatalf("unexpected decoy bytes on replay: %q", banner)
	}
	if gotCR := dec.FirstCR(); !bytes.Equal(gotCR, proto.X224ConnReq) {
		t.Fatalf("decoy CR = %x, want %x", gotCR, proto.X224ConnReq)
	}
	if gotAfter := dec.FirstAfterConfirm(); !bytes.Equal(gotAfter, capturedHello) {
		t.Fatalf("decoy after-confirm len=%d did not match replayed ClientHello len=%d", len(gotAfter), len(capturedHello))
	}
}

// TestHalfCloseWithoutContentLength verifies that CloseWrite half-close
// propagates in both directions through the tunnel without closing the full
// stream prematurely.
func TestHalfCloseWithoutContentLength(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	srv := startServer(t, logger, "")
	cl := startClient(t, logger, srv.Addr().String(), "")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	originDone := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		req, _ := io.ReadAll(c)
		_, _ = c.Write([]byte("half-close-payload"))
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		originDone <- string(req)
	}()

	conn := socksConnect(t, cl.Addr().String(), ln.Addr().String())
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte("client-request")); err != nil {
		t.Fatal(err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll after server CloseWrite: %v", err)
	}
	if string(got) != "half-close-payload" {
		t.Fatalf("got %q, want %q", got, "half-close-payload")
	}
	if req := <-originDone; req != "client-request" {
		t.Fatalf("origin got %q, want %q", req, "client-request")
	}
}

// TestServerCloseWithActiveClient ensures Server.Close tears down active client
// sessions and returns promptly without hanging.
func TestServerCloseWithActiveClient(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)
	target := startTarget(t)
	srv := startServer(t, logger, "")
	cl := startClient(t, logger, srv.Addr().String(), "")

	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/active"); got != "hello /active" {
		t.Fatalf("got %q", got)
	}

	closedCh := make(chan error, 1)
	go func() {
		closedCh <- srv.Close()
	}()
	select {
	case err := <-closedCh:
		if err != nil {
			t.Fatalf("srv.Close error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv.Close hung with an active client session")
	}
}

type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *recordingConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.buf.Write(p)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *recordingConn) Written() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.buf.Bytes()...)
}

// bogusClientHello builds a syntactically valid TLS handshake record carrying a
// 32-byte SessionID that is not an authentic knock.
func bogusClientHello() []byte {
	body := make([]byte, 71)
	body[0] = 0x01
	body[3] = 67
	body[4], body[5] = 0x03, 0x03
	for i := 6; i < 38; i++ {
		body[i] = byte(i)
	}
	body[38] = proto.KnockLen
	for i := 39; i < 71; i++ {
		body[i] = byte(0xa0 + i)
	}
	rec := []byte{0x16, 0x03, 0x01, 0x00, byte(len(body))}
	return append(rec, body...)
}

func startDecoy(t *testing.T) (string, *decoy) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &decoy{}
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

				cr, err := proto.ReadTPKT(c)
				if err != nil || len(cr) < 6 || cr[0] != 0x03 || cr[5] != 0xe0 {
					return
				}
				if _, err := c.Write(proto.X224ConnConfirm); err != nil {
					return
				}

				afterConfirm, err := readDecoyFollowUp(c)
				if err != nil || len(afterConfirm) == 0 {
					return
				}
				d.record(cr, afterConfirm)

				if _, err := c.Write([]byte("DECOY-BANNER")); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String(), d
}

func readDecoyFollowUp(r io.Reader) ([]byte, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return nil, err
	}
	if first[0] == 0x16 {
		var hdrRest [4]byte
		if _, err := io.ReadFull(r, hdrRest[:]); err != nil {
			return nil, err
		}
		recLen := int(binary.BigEndian.Uint16(hdrRest[2:4]))
		rec := make([]byte, 5+recLen)
		rec[0] = first[0]
		copy(rec[1:5], hdrRest[:])
		if _, err := io.ReadFull(r, rec[5:]); err != nil {
			return nil, err
		}
		return rec, nil
	}
	buf := make([]byte, 4096)
	buf[0] = first[0]
	n, err := r.Read(buf[1:])
	if err != nil && n == 0 {
		return buf[:1], nil
	}
	return buf[:1+n], nil
}

// decoy is a fake xrdp daemon: it enforces the real X.224 CR -> CC -> follow-up
// state machine, records each phase separately, and answers with a marker banner.
type decoy struct {
	mu           sync.Mutex
	hits         int
	cr           []byte
	afterConfirm []byte
}

func (d *decoy) record(cr, afterConfirm []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hits++
	if d.hits == 1 {
		d.cr = append([]byte(nil), cr...)
		d.afterConfirm = append([]byte(nil), afterConfirm...)
	}
}

func (d *decoy) Hits() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.hits
}

func (d *decoy) FirstCR() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.cr...)
}

func (d *decoy) FirstAfterConfirm() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.afterConfirm...)
}

// socksConnect performs a SOCKS5 CONNECT handshake and returns the connected stream.
func socksConnect(t *testing.T, socksAddr, target string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if method[0] != 0x05 || method[1] != 0x00 {
		_ = conn.Close()
		t.Fatalf("SOCKS method reply: %x", method)
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		_ = conn.Close()
		t.Fatalf("test target is not IPv4: %s", target)
	}
	port, _ := strconv.Atoi(portStr)

	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}

	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if reply[1] != 0x00 {
		_ = conn.Close()
		t.Fatalf("SOCKS CONNECT failed with rep=%d", reply[1])
	}
	return conn
}

// socksHTTPGet performs a SOCKS5 CONNECT and a minimal HTTP/1.1 GET.
func socksHTTPGet(t *testing.T, socksAddr, target, path string) string {
	t.Helper()
	conn := socksConnect(t, socksAddr, target)
	defer conn.Close()

	httpReq := "GET " + path + " HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(httpReq)); err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read HTTP response: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read HTTP body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	return strings.TrimSpace(string(body))
}

type capturedUDPPkt struct {
	dir    string
	uFlags uint16
	raw    []byte
	at     time.Time
}

type udpPacketSample struct {
	at  time.Time
	len int
}

type udpObserverProxy struct {
	pc      net.PacketConn
	dst     *net.UDPAddr
	blocked atomic.Bool
	mu      sync.Mutex
	client  net.Addr
	packets []capturedUDPPkt
}

func (p *udpObserverProxy) SetBlocked(v bool) {
	p.blocked.Store(v)
}

func startUDPObserverProxy(t *testing.T, targetAddr string) *udpObserverProxy {
	t.Helper()
	dst, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		t.Fatalf("resolve target UDP addr: %v", err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP proxy: %v", err)
	}
	p := &udpObserverProxy{
		pc:  pc,
		dst: dst,
	}
	t.Cleanup(func() { _ = pc.Close() })
	go p.loop()
	return p
}

func (p *udpObserverProxy) Addr() string {
	return p.pc.LocalAddr().String()
}

func (p *udpObserverProxy) loop() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := p.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if p.blocked.Load() {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		var flags uint16
		if len(pkt) >= 8 {
			flags = binary.BigEndian.Uint16(pkt[6:8])
		}
		now := time.Now()
		if uaddr, ok := addr.(*net.UDPAddr); ok && uaddr.Port == p.dst.Port && uaddr.IP.Equal(p.dst.IP) {
			p.mu.Lock()
			cli := p.client
			p.packets = append(p.packets, capturedUDPPkt{dir: "s2c", uFlags: flags, raw: pkt, at: now})
			p.mu.Unlock()
			if cli != nil {
				_, _ = p.pc.WriteTo(pkt, cli)
			}
			continue
		}
		p.mu.Lock()
		p.client = addr
		p.packets = append(p.packets, capturedUDPPkt{dir: "c2s", uFlags: flags, raw: pkt, at: now})
		p.mu.Unlock()
		_, _ = p.pc.WriteTo(pkt, p.dst)
	}
}

func (p *udpObserverProxy) Packets() []capturedUDPPkt {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]capturedUDPPkt(nil), p.packets...)
}

func (p *udpObserverProxy) Stats() (c2s, s2c []int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pkt := range p.packets {
		if pkt.dir == "s2c" {
			s2c = append(s2c, len(pkt.raw))
		} else {
			c2s = append(c2s, len(pkt.raw))
		}
	}
	return c2s, s2c
}

func (p *udpObserverProxy) DataStats() (c2s, s2c []int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pkt := range p.packets {
		if len(pkt.raw) < 8 || pkt.uFlags != 0x0008 {
			continue
		}
		if pkt.dir == "s2c" {
			s2c = append(s2c, len(pkt.raw))
		} else {
			c2s = append(c2s, len(pkt.raw))
		}
	}
	return c2s, s2c
}

func (p *udpObserverProxy) Samples() (c2s, s2c []udpPacketSample) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pkt := range p.packets {
		s := udpPacketSample{at: pkt.at, len: len(pkt.raw)}
		if pkt.dir == "s2c" {
			s2c = append(s2c, s)
		} else {
			c2s = append(c2s, s)
		}
	}
	return c2s, s2c
}

// buildX224CR builds an MS-RDPBCGR X.224 Connection Request PDU with an
// optional cookie line, RDP_NEG_REQ, and optional RDP_CORRELATION_INFO.
func buildX224CR(cookie string, withCorr bool) []byte {
	var pdu []byte
	pdu = append(pdu, 0x03, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00)
	pdu = append(pdu, []byte(cookie)...)
	flags := uint8(0x00)
	if withCorr {
		flags = 0x08
	}
	pdu = append(pdu, 0x01, flags, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00)
	if withCorr {
		corr := make([]byte, 36)
		corr[0] = 0x06
		binary.LittleEndian.PutUint16(corr[2:4], 36)
		corr[4] = 0x55
		pdu = append(pdu, corr...)
	}
	binary.BigEndian.PutUint16(pdu[2:4], uint16(len(pdu)))
	pdu[4] = byte(len(pdu) - 5)
	return pdu
}
