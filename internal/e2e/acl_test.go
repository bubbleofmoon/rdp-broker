package e2e

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func TestE2EServerEgressACLDefaultDenyAndAllowPrivateOptIn(t *testing.T) {
	t.Parallel()
	logger, _ := newLogger(t)

	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()

	_, originPortStr, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	originPortInt, err := strconv.Atoi(originPortStr)
	if err != nil {
		t.Fatal(err)
	}
	originPort := uint16(originPortInt)

	// Start a decoy on loopback too; AllowPrivate=false must only restrict
	// proxy egress, never the operator-configured local decoy fallback.
	decoyAddr, dec := startDecoy(t)

	// Default AllowPrivate is false.
	denySrv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		FallbackAddr: decoyAddr,
		PSK:          testPSK,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("server.New (default deny): %v", err)
	}
	if err := denySrv.Start(); err != nil {
		t.Fatalf("denySrv.Start: %v", err)
	}
	t.Cleanup(func() { _ = denySrv.Close() })

	cl := startClient(t, logger, denySrv.Addr().String(), "")

	blockedCases := []struct {
		name string
		atyp byte
		addr []byte
		port uint16
	}{
		{name: "loopback_ipv4", atyp: 0x01, addr: net.IPv4(127, 0, 0, 1).To4(), port: originPort},
		{name: "loopback_ipv6", atyp: 0x04, addr: net.ParseIP("::1").To16(), port: originPort},
		{name: "ipv4_mapped_loopback", atyp: 0x04, addr: net.ParseIP("::ffff:127.0.0.1").To16(), port: originPort},
		{name: "localhost_domain", atyp: 0x03, addr: append([]byte{byte(len("localhost"))}, "localhost"...), port: originPort},
		{name: "rfc1918_10", atyp: 0x01, addr: net.IPv4(10, 0, 0, 1).To4(), port: 80},
		{name: "rfc1918_172", atyp: 0x01, addr: net.IPv4(172, 16, 0, 1).To4(), port: 80},
		{name: "rfc1918_192", atyp: 0x01, addr: net.IPv4(192, 168, 1, 1).To4(), port: 80},
		{name: "link_local_metadata", atyp: 0x01, addr: net.IPv4(169, 254, 169, 254).To4(), port: 80},
		{name: "cgnat", atyp: 0x01, addr: net.IPv4(100, 64, 0, 1).To4(), port: 80},
	}

	for _, tc := range blockedCases {
		t.Run("blocked/"+tc.name, func(t *testing.T) {
			rep := socksConnectExpectReply(t, cl.Addr().String(), tc.atyp, tc.addr, tc.port)
			if rep == 0x00 {
				t.Fatalf("SOCKS CONNECT to %s succeeded under default-deny ACL", tc.name)
			}
		})
	}

	if hits := originHits.Load(); hits != 0 {
		t.Fatalf("loopback origin received %d hits under default-deny ACL, want 0", hits)
	}

	// Verify local decoy splicing still works when AllowPrivate=false.
	probe, err := net.DialTimeout("tcp", denySrv.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial denySrv for probe: %v", err)
	}
	defer probe.Close()
	_ = probe.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := probe.Write(proto.X224ConnReq); err != nil {
		t.Fatal(err)
	}
	confirm := make([]byte, len(proto.X224ConnConfirm))
	if _, err := io.ReadFull(probe, confirm); err != nil {
		t.Fatal(err)
	}
	if _, err := probe.Write(bogusClientHello()); err != nil {
		t.Fatal(err)
	}
	banner := make([]byte, len("DECOY-BANNER"))
	if _, err := io.ReadFull(probe, banner); err != nil {
		t.Fatalf("probe splice failed under AllowPrivate=false: %v", err)
	}
	if dec.Hits() == 0 {
		t.Fatal("decoy was not dialed when AllowPrivate=false")
	}

	// Explicit AllowPrivate=true permits dialing the local loopback origin.
	allowSrv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		AllowPrivate: true,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("server.New (allow-private): %v", err)
	}
	if err := allowSrv.Start(); err != nil {
		t.Fatalf("allowSrv.Start: %v", err)
	}
	t.Cleanup(func() { _ = allowSrv.Close() })

	allowClient := startClient(t, logger, allowSrv.Addr().String(), "")
	if body := socksHTTPGet(t, allowClient.Addr().String(), origin.Listener.Addr().String(), "/ok"); body != "origin-ok" {
		t.Fatalf("HTTP GET via AllowPrivate=true = %q, want %q", body, "origin-ok")
	}
	if body := socksHTTPGetDomain(t, allowClient.Addr().String(), "localhost", originPort, "/ok-host"); body != "origin-ok" {
		t.Fatalf("HTTP GET localhost via AllowPrivate=true = %q, want %q", body, "origin-ok")
	}
	if hits := originHits.Load(); hits != 2 {
		t.Fatalf("origin hits = %d, want 2", hits)
	}
}

func socksHandshake(t *testing.T, socksAddr string, atyp byte, addr []byte, port uint16) (net.Conn, byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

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
		t.Fatalf("unexpected SOCKS method reply: %x", method)
	}

	req := make([]byte, 0, 4+len(addr)+2)
	req = append(req, 0x05, 0x01, 0x00, atyp)
	req = append(req, addr...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}

	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		_ = conn.Close()
		t.Fatalf("read SOCKS5 reply: %v", err)
	}
	return conn, reply[1]
}

func socksConnectExpectReply(t *testing.T, socksAddr string, atyp byte, addr []byte, port uint16) byte {
	t.Helper()
	conn, rep := socksHandshake(t, socksAddr, atyp, addr, port)
	_ = conn.Close()
	return rep
}

func socksHTTPGetDomain(t *testing.T, socksAddr, host string, port uint16, path string) string {
	t.Helper()
	addr := append([]byte{byte(len(host))}, host...)
	conn, rep := socksHandshake(t, socksAddr, 0x03, addr, port)
	defer conn.Close()
	if rep != 0x00 {
		t.Fatalf("SOCKS5 CONNECT %s:%d failed with rep=%d", host, port, rep)
	}
	if _, err := conn.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read HTTP response: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read HTTP body: %v", err)
	}
	return strings.TrimSpace(string(body))
}
