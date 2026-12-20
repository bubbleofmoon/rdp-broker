package server

import (
	"errors"
	"net"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Avoid triggering module autoload. A probe on an unbound socket also
// checks permissions in the actual service identity and network namespace.
func checkBBR() error {
	available, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(string(available)), "bbr") {
		return errBBRMissing
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return selectCongestion(fd, "bbr")
}

func selectCongestion(fd int, name string) error {
	if err := unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, name); err != nil {
		return err
	}
	active, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	if err != nil {
		return err
	}
	if active != name {
		return errors.New("kernel did not select the requested congestion control")
	}
	return nil
}

func setCongestion(conn net.Conn, name string) error {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return errors.New("TCP socket unavailable")
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = selectCongestion(int(fd), name)
	}); err != nil {
		return err
	}
	return sockErr
}
