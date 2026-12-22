package e2e

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func udpEndpoint(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err = c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

func associate(t *testing.T, addr string, requested uint16) (net.Conn, *net.UDPAddr) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err = c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Use a pipelined RFC 1928 greeting and UDP association request.
	if _, err = c.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, byte(requested >> 8), byte(requested)}); err != nil {
		t.Fatal(err)
	}
	var rep [12]byte
	if _, err = io.ReadFull(c, rep[:]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rep[:6], []byte{5, 0, 5, 0, 0, 1}) {
		t.Fatalf("association rejected: %x", rep)
	}
	a := &net.UDPAddr{IP: rep[6:10], Port: int(binary.BigEndian.Uint16(rep[10:]))}
	if !a.IP.IsLoopback() || a.Port == 0 {
		t.Fatalf("invalid bound address %v", a)
	}
	return c, a
}

func sendPacket(t *testing.T, app *net.UDPConn, relay *net.UDPAddr, dst *net.UDPConn, payload []byte) []byte {
	t.Helper()
	target, err := proto.EncodeSOCKS5Addr(dst.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := append(append([]byte{0, 0, 0}, target...), payload...)
	if _, err = app.WriteToUDP(b, relay); err != nil {
		t.Fatal(err)
	}
	return b
}

func receivePacket(t *testing.T, c *net.UDPConn, want []byte) *net.UDPAddr {
	t.Helper()
	buf := make([]byte, 65536)
	n, src, err := c.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("datagram mismatch, got %d bytes, want %d", n, len(want))
	}
	return src
}

func TestApplicationUDP(t *testing.T) {
	t.Parallel()
	log, _ := newLogger(t)
	server := startServer(t, log, "")
	cl := startClient(t, log, server.Addr().String())
	waitClientState(t, cl, client.StateConnected, 5*time.Second)
	app, dst := udpEndpoint(t), udpEndpoint(t)
	ctrl, relay := associate(t, cl.Addr().String(), 0)
	if cl.Snapshot().Datagrams != client.DatagramSupported {
		t.Fatal("missing negotiated support")
	}
	for _, p := range [][]byte{[]byte("first"), {}, bytes.Repeat([]byte("Z"), 30000), []byte("last")} {
		want := sendPacket(t, app, relay, dst, p)
		source := receivePacket(t, dst, p)
		if _, err := dst.WriteToUDP(p, source); err != nil {
			t.Fatal(err)
		}
		if from := receivePacket(t, app, want); from.String() != relay.String() {
			t.Fatal("unexpected relay address")
		}
	}
	target := startTarget(t)
	if got := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/udp"); got != "hello /udp" {
		t.Fatalf("parallel TCP: %s", got)
	}
	if err := ctrl.Close(); err != nil {
		t.Fatal(err)
	}
	waitForIdleStreams(t, cl)
}

func TestUDPSourceIsolationAndAssociationLifetime(t *testing.T) {
	t.Parallel()
	log, _ := newLogger(t)
	srv := startServer(t, log, "")
	cl := startClient(t, log, srv.Addr().String())
	app, other := udpEndpoint(t), udpEndpoint(t)
	ctrl, relay := associate(t, cl.Addr().String(), app.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	dst1, dst2 := udpEndpoint(t), udpEndpoint(t)
	sendPacket(t, other, relay, dst1, []byte("not this source"))
	addr, _ := proto.EncodeSOCKS5Addr(dst1.LocalAddr().String())
	if _, err := app.WriteToUDP(append([]byte{0, 0, 1}, addr...), relay); err != nil {
		t.Fatal(err)
	}
	first := sendPacket(t, app, relay, dst1, []byte("one"))
	second := sendPacket(t, app, relay, dst2, []byte("two"))
	p1 := receivePacket(t, dst1, []byte("one"))
	p2 := receivePacket(t, dst2, []byte("two"))
	for _, m := range []struct {
		dst      *net.UDPConn
		returnTo *net.UDPAddr
		reply    []byte
	}{{dst2, p2, second}, {dst1, p1, first}} {
		if _, err := m.dst.WriteToUDP(m.reply[10:], m.returnTo); err != nil {
			t.Fatal(err)
		}
		receivePacket(t, app, m.reply)
	}
	if err := ctrl.Close(); err != nil {
		t.Fatal(err)
	}
	waitForIdleStreams(t, cl)
	if err := cl.Close(); err != nil {
		t.Fatal(err)
	}
	free, err := net.ListenUDP("udp4", relay)
	if err != nil {
		t.Fatalf("association survived client shutdown: %v", err)
	}
	free.Close()
}

func TestUDPDefaultPolicyRejectsLocalDestinations(t *testing.T) {
	t.Parallel()
	log, _ := newLogger(t)
	srv, err := server.New(server.Config{ListenAddr: "127.0.0.1:0", PSK: testPSK, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	cl := startClient(t, log, srv.Addr().String())
	_, relay := associate(t, cl.Addr().String(), 0)
	app, dst := udpEndpoint(t), udpEndpoint(t)
	sendPacket(t, app, relay, dst, []byte("deny"))
	port := dst.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	domain := append([]byte{0, 0, 0, 3, 9}, []byte("localhost")...)
	if _, err = app.WriteToUDP(append(domain, byte(port>>8), byte(port), 1), relay); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for srv.Status().EgressBlocked < 2 || cl.Snapshot().SOCKS5Errors.TargetUnreachable < 2 {
		if time.Now().After(deadline) {
			t.Fatal("missing literal and name rejections in server or client status")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := dst.SetReadDeadline(time.Now().Add(125 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err = dst.ReadFromUDP(make([]byte, 16)); err == nil {
		t.Fatal("disallowed destination received data")
	}
	if cl.Snapshot().SOCKS5Errors.Transport != 0 {
		t.Fatal("access policy rejection counted as a transport outage")
	}
}

func TestUDPAssociationFollowsShorterIdleLimit(t *testing.T) {
	t.Parallel()
	log, _ := newLogger(t)
	srv := startServer(t, log, "")
	cl := client.New(client.Config{ServerAddr: srv.Addr().String(), SOCKSAddr: "127.0.0.1:0", PSK: testPSK, Insecure: true, Logger: log, StreamIdle: "250ms"})
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ctrl, relay := associate(t, cl.Addr().String(), 0)
	_ = ctrl.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if _, err := ctrl.Read(b[:]); err != io.EOF {
		t.Fatalf("expected expiry of idle association, got %v", err)
	}
	again, err := net.ListenUDP("udp4", relay)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

func TestClosingUDPControlCancelsPendingCapabilityCheck(t *testing.T) {
	t.Parallel()
	stall, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer stall.Close()
	log, _ := newLogger(t)
	cl := client.New(client.Config{ServerAddr: stall.Addr().String(), SOCKSAddr: "127.0.0.1:0", PSK: testPSK, Insecure: true, Logger: log, PoolSize: 1})
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	_ = stall.SetDeadline(time.Now().Add(5 * time.Second))
	blocked, err := stall.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()
	c, err := net.DialTimeout("tcp4", cl.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{5, 0} {
		t.Fatal("expected a local greeting")
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(reply[:]); err != io.EOF || n != 0 {
		t.Fatalf("abandoned association waited for a remote session: n=%d err=%v", n, err)
	}
}

func TestUDPAssociationCapacityAndRelease(t *testing.T) {
	t.Parallel()
	log, _ := newLogger(t)
	srv := startServer(t, log, "")
	cl := startClient(t, log, srv.Addr().String())
	var first net.Conn
	for i := 0; i < 64; i++ {
		c, _ := associate(t, cl.Addr().String(), 0)
		if i == 0 {
			first = c
		}
	}
	// Exhaustion should fail only associations. A regular request still works.
	check := func() byte {
		t.Helper()
		c, err := net.DialTimeout("tcp4", cl.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		var reply [12]byte
		if _, err := io.ReadFull(c, reply[:]); err != nil || reply[0] != 5 || reply[1] != 0 || reply[2] != 5 {
			t.Fatalf("missing association response: %v", err)
		}
		return reply[3]
	}
	if check() != 1 {
		t.Fatal("client admitted more than 64 UDP associations")
	}
	target := startTarget(t)
	if body := socksHTTPGet(t, cl.Addr().String(), target.Listener.Addr().String(), "/capacity"); body != "hello /capacity" {
		t.Fatal("association cap prevented a TCP request")
	}
	first.Close()
	until := time.Now().Add(3 * time.Second)
	for check() != 0 {
		if time.Now().After(until) {
			t.Fatal("association capacity not returned after control close")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
