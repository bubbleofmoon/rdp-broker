package server

import (
	"net"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestServerCongestionScope(t *testing.T) {
	// Only use the process's already permitted choices, even as root.
	available, err := os.ReadFile("/proc/sys/net/ipv4/tcp_allowed_congestion_control")
	if err != nil {
		t.Skip(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	get := func(c net.Conn) string {
		raw, err := c.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var name string
		var optErr error
		if err := raw.Control(func(fd uintptr) {
			name, optErr = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
		}); err != nil || optErr != nil {
			t.Fatalf("get congestion %v %v", err, optErr)
		}
		return name
	}
	system := get(conn)
	for _, name := range strings.Fields(string(available)) {
		if name != "reno" && name != "cubic" && name != "bbr" {
			continue
		}
		if err := setCongestion(peer, name); err != nil {
			t.Fatal(err)
		}
		if get(peer) != name || get(conn) != system {
			t.Fatal("per-connection option applied outside the selected socket")
		}
	}
}

func TestServerBBRUnavailableKeepsListening(t *testing.T) {
	s, err := New(Config{PSK: []byte("congestion-test-only"), ListenAddr: "127.0.0.1:0", BBR: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if st := s.Status(); !st.BBRRequested || st.BBRUnavailable != (checkBBR() != nil) {
		t.Fatal("unexpected BBR status")
	}
	initial := s.Status()
	if initial.BBRActive != 0 || (initial.BBRReason != "") != initial.BBRUnavailable {
		t.Fatal("startup predicted an active BBR connection or omitted a failure")
	}
	if bbrIssue(unix.EPERM) != BBRDenied || bbrIssue(unix.EACCES) != BBRDenied || bbrIssue(errBBRMissing) != BBRMissing || bbrIssue(unix.EINVAL) != BBRSocketError {
		t.Fatal("incorrect kernel error classification")
	}
	s.checkCongestion(unix.EPERM)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if st := s.Status(); !st.BBRUnavailable || st.StreamIdle != "30m" {
		t.Fatal("BBR failure did not fall back to system defaults")
	}
}
