package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// ErrEgressBlocked indicates a proxy target dial was denied by the non-public egress ACL.
var ErrEgressBlocked = errors.New("egress blocked")

var (
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	thisNetworkPrefix = netip.MustParsePrefix("0.0.0.0/8")
	ipv4BroadcastAddr = netip.MustParseAddr("255.255.255.255")
)

// CheckEgressIP verifies that addr is a globally routable unicast address.
// It rejects loopback, RFC1918/RFC4193 private, link-local, CGNAT
// (100.64.0.0/10), multicast, unspecified ("0.0.0.0/8", "::"), and broadcast
// addresses, including IPv4-mapped IPv6 encodings.
func CheckEgressIP(addr netip.Addr) error {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrEgressBlocked)
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		thisNetworkPrefix.Contains(addr) ||
		cgnatPrefix.Contains(addr) ||
		addr == ipv4BroadcastAddr {
		return fmt.Errorf("%w for non-public IP %s", ErrEgressBlocked, addr)
	}
	return nil
}

// NewEgressDialer builds a net.Dialer that enforces CheckEgressIP on the
// resolved peer socket address via Control unless allowPrivate is true.
func NewEgressDialer(timeout time.Duration, allowPrivate bool) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if allowPrivate {
		return d
	}
	d.Control = func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("egress ACL: invalid peer address %q: %w", address, err)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("egress ACL: invalid peer IP %q: %w", host, err)
		}
		return CheckEgressIP(ip)
	}
	return d
}

func dialProxyTarget(ctx context.Context, target string, allowPrivate bool) (net.Conn, error) {
	if !allowPrivate {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy target %q: %w", target, err)
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if err := CheckEgressIP(ip); err != nil {
				return nil, err
			}
		} else {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("resolve proxy target %q: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("resolve proxy target %q: no addresses", host)
			}
			for _, ip := range ips {
				if err := CheckEgressIP(ip); err != nil {
					return nil, err
				}
			}
		}
	}
	return NewEgressDialer(10*time.Second, allowPrivate).DialContext(ctx, "tcp", target)
}
