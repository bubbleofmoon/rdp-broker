package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockEgressResolver struct {
	mu      sync.Mutex
	answers map[string][]netip.Addr
	errs    map[string]error
	calls   map[string]int
	total   int
}

func newMockEgressResolver() *mockEgressResolver {
	return &mockEgressResolver{
		answers: make(map[string][]netip.Addr),
		errs:    make(map[string]error),
		calls:   make(map[string]int),
	}
}

func (m *mockEgressResolver) set(host string, ips ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	parsed := make([]netip.Addr, 0, len(ips))
	for _, raw := range ips {
		parsed = append(parsed, netip.MustParseAddr(raw))
	}
	m.answers[host] = parsed
	delete(m.errs, host)
}

func (m *mockEgressResolver) setErr(host string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.errs[host] = err
	delete(m.answers, host)
}

func (m *mockEgressResolver) callCount(host string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls[host]
}

func (m *mockEgressResolver) totalCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.total
}

func (m *mockEgressResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls[host]++
	m.total++
	if err, ok := m.errs[host]; ok {
		return nil, err
	}
	ips := m.answers[host]
	out := make([]netip.Addr, len(ips))
	copy(out, ips)
	return out, nil
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestCheckEgressIP(t *testing.T) {
	blocked := []string{
		// Loopback
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		// RFC1918 & RFC4193 private
		"10.0.0.1",
		"10.255.255.255",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.0.1",
		"192.168.255.254",
		"fc00::1",
		"fd12:3456:789a::1",
		// Link-local
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"fe80::1%eth0",
		// CGNAT (RFC 6598)
		"100.64.0.1",
		"100.127.255.254",
		// Multicast
		"224.0.0.1",
		"239.255.255.250",
		"ff01::1",
		"ff02::1",
		"ff05::1:3",
		// Unspecified & broadcast
		"0.0.0.0",
		"0.0.0.1",
		"::",
		"255.255.255.255",
		// IPv4-mapped IPv6 bypass attempts
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:100.64.0.1",
		"::ffff:192.168.1.1",
		"::ffff:192.0.2.1",
		"::ffff:198.51.100.1",
		"::ffff:203.0.113.1",
		"::ffff:192.88.99.1",
		// IPv6 NAT64 / translation / transition
		"64:ff9b::127.0.0.1",
		"64:ff9b::8.8.8.8",
		"64:ff9b::ffff:ffff",
		"64:ff9b:1::1",
		"64:ff9b:1:ffff::1",
		"2001::1",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"2002::1",
		"2002:7f00:1::1",
		"::ffff:0:127.0.0.1",
		"::ffff:0:1.1.1.1",
		// Deprecated IPv6 site-local
		"fec0::1",
		"feff:ffff::1",
		// IANA special-use / documentation / discard / benchmarking
		"100::1",
		"100::ffff:ffff:ffff:ffff",
		"2001:2::1",
		"2001:2:0:ffff::1",
		"2001:db8::1",
		"2001:db8:ffff::1",
		"3fff::1",
		"3fff:0fff:ffff::1",
		"192.0.2.1",
		"198.51.100.1",
		"203.0.113.1",
		"192.88.99.1",
	}
	for _, raw := range blocked {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if err := CheckEgressIP(addr); !errors.Is(err, ErrEgressBlocked) {
			t.Errorf("CheckEgressIP(%s) = %v, want ErrEgressBlocked", raw, err)
		}
	}

	if err := CheckEgressIP(netip.Addr{}); !errors.Is(err, ErrEgressBlocked) {
		t.Errorf("CheckEgressIP(invalid) = %v, want ErrEgressBlocked", err)
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"100.63.255.255",
		"100.128.0.0",
		"172.15.255.255",
		"172.32.0.1",
		"192.0.1.255",
		"192.0.3.1",
		"192.88.98.255",
		"192.88.100.1",
		"198.51.99.255",
		"198.51.101.1",
		"203.0.112.255",
		"203.0.114.1",
		"::ffff:1.1.1.1",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
		"2003::1",
		"3fff:1000::1",
	}
	for _, raw := range allowed {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if err := CheckEgressIP(addr); err != nil {
			t.Errorf("CheckEgressIP(%s) = %v, want nil", raw, err)
		}
	}
}

func startLoopbackAcceptCounter(t *testing.T) (addr string, accepted *atomic.Int32, waitAccepted func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted = &atomic.Int32{}
	acceptedCh := make(chan struct{}, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			select {
			case acceptedCh <- struct{}{}:
			default:
			}
			_ = c.Close()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	waitAccepted = func() {
		t.Helper()
		select {
		case <-acceptedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for loopback listener accept")
		}
	}
	return ln.Addr().String(), accepted, waitAccepted
}

func TestEgressDialerSocketControlBlocksPrivateAndAllowsOptIn(t *testing.T) {
	lnAddr, accepted, waitAccepted := startLoopbackAcceptCounter(t)

	_, port, err := net.SplitHostPort(lnAddr)
	if err != nil {
		t.Fatal(err)
	}

	denyEgress := newEgressDialer(egressDialerOptions{Timeout: 2 * time.Second, AllowPrivate: false})
	denyDialer := denyEgress.dialer
	if denyDialer.Control == nil {
		t.Fatal("egressDialer(..., false).dialer.Control = nil, want non-nil socket control hook")
	}

	// Direct socket-level Control checks (simulating DNS rebinding to disallowed peers).
	for _, addr := range []string{
		"127.0.0.1:80",
		"[::1]:80",
		"10.0.0.1:80",
		"172.16.0.1:80",
		"192.168.1.1:80",
		"169.254.169.254:80",
		"[fe80::1]:80",
		"100.64.0.1:80",
		"[::ffff:127.0.0.1]:80",
		"[::ffff:169.254.169.254]:80",
	} {
		if err := denyDialer.Control("tcp", addr, nil); err == nil {
			t.Errorf("Control(%q) = nil, want error", addr)
		}
	}
	if err := denyDialer.Control("tcp4", "1.1.1.1:443", nil); err != nil {
		t.Errorf("Control(1.1.1.1:443) = %v, want nil", err)
	}

	// Real DialContext against 127.0.0.1 and localhost must fail inside Control before connect(2).
	for _, target := range []string{lnAddr, net.JoinHostPort("localhost", port)} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := denyDialer.DialContext(ctx, "tcp", target)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Fatalf("DialContext(%q) succeeded with allowPrivate=false", target)
		}
	}

	// Non-routable RFC1918/link-local/CGNAT must fail immediately via Control without waiting for 5s timeout.
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if conn, err := denyDialer.DialContext(ctx, "tcp", "169.254.169.254:80"); err == nil {
		_ = conn.Close()
		cancel()
		t.Fatal("DialContext(169.254.169.254:80) succeeded with allowPrivate=false")
	}
	cancel()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("DialContext(169.254.169.254:80) took %v, expected immediate Control rejection", elapsed)
	}

	if got := accepted.Load(); got != 0 {
		t.Fatalf("loopback listener accepted %d connections, want 0", got)
	}

	// Opt-in AllowPrivate=true permits dialing the loopback listener.
	allowEgress := newEgressDialer(egressDialerOptions{Timeout: 2 * time.Second, AllowPrivate: true})
	conn, err := allowEgress.DialContext(context.Background(), lnAddr)
	if err != nil {
		t.Fatalf("allowEgress.DialContext(%s): %v", lnAddr, err)
	}
	_ = conn.Close()
	waitAccepted()
	if got := allowEgress.BlockedCount(); got != 0 {
		t.Fatalf("allowEgress.BlockedCount() = %d, want 0", got)
	}
	if got := accepted.Load(); got != 1 {
		t.Fatalf("loopback listener accepted %d connections after allowPrivate=true dial, want 1", got)
	}
}

func TestEgressDialerSingleLookupCacheHitAndTTLExpiry(t *testing.T) {
	res := newMockEgressResolver()
	res.set("example.com", "93.184.216.34")
	res.set("Example.COM.", "93.184.216.36")
	clk := newFakeClock(time.Unix(1700000000, 0))

	var dialed []string
	d := newEgressDialer(egressDialerOptions{
		Resolver: res,
		Now:      clk.Now,
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" {
				t.Errorf("network = %q, want tcp", network)
			}
			dialed = append(dialed, address)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	ctx := context.Background()
	c, err := d.DialContext(ctx, "example.com:443")
	if err != nil {
		t.Fatalf("first DialContext: %v", err)
	}
	_ = c.Close()

	if got := res.totalCalls(); got != 1 {
		t.Fatalf("resolver calls after miss = %d, want 1", got)
	}
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("dialed = %v, want [93.184.216.34:443]", dialed)
	}

	// Case-insensitive relative host hits the cache with 0 lookups.
	clk.Advance(defaultEgressCacheTTL - time.Millisecond)
	c, err = d.DialContext(ctx, "Example.COM:443")
	if err != nil {
		t.Fatalf("cached DialContext: %v", err)
	}
	_ = c.Close()

	if got := res.totalCalls(); got != 1 {
		t.Fatalf("resolver calls on cache hit = %d, want 1", got)
	}
	if len(dialed) != 2 || dialed[1] != "93.184.216.34:443" {
		t.Fatalf("dialed = %v, want second dial to 93.184.216.34:443", dialed)
	}

	// Trailing-dot FQDN must not share a DNS cache key with the search-relative host.
	c, err = d.DialContext(ctx, "Example.COM.:443")
	if err != nil {
		t.Fatalf("FQDN DialContext: %v", err)
	}
	_ = c.Close()
	if got := res.totalCalls(); got != 2 {
		t.Fatalf("resolver calls after distinct trailing-dot lookup = %d, want 2", got)
	}
	if len(dialed) != 3 || dialed[2] != "93.184.216.36:443" {
		t.Fatalf("dialed = %v, want third dial to 93.184.216.36:443", dialed)
	}

	// Reaching exact TTL boundary expires the entry and triggers a fresh lookup.
	clk.Advance(time.Millisecond)
	res.set("example.com", "93.184.216.35")
	c, err = d.DialContext(ctx, "example.com:443")
	if err != nil {
		t.Fatalf("post-expiry DialContext: %v", err)
	}
	_ = c.Close()

	if got := res.totalCalls(); got != 3 {
		t.Fatalf("resolver calls after TTL expiry = %d, want 3", got)
	}
	if len(dialed) != 4 || dialed[3] != "93.184.216.35:443" {
		t.Fatalf("dialed = %v, want fourth dial to 93.184.216.35:443", dialed)
	}
	if errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("unexpected ErrEgressBlocked")
	}
}

func TestCheckEgressIPBlocksIPv4CompatibleAndORCHIDPrefixes(t *testing.T) {
	t.Parallel()

	for _, s := range []string{
		"::127.0.0.1",
		"::10.0.0.1",
		"::1.1.1.1",
		"100:0:0:1::1",
		"2001:10::1",
		"2001:20::1",
		"5f00::1",
	} {
		addr := netip.MustParseAddr(s)
		if err := CheckEgressIP(addr); !errors.Is(err, ErrEgressBlocked) {
			t.Fatalf("CheckEgressIP(%s) = %v, want ErrEgressBlocked", s, err)
		}
	}
}

func TestEgressDialerRejectsAndNeverCachesBlockedOrErrorAnswers(t *testing.T) {
	res := newMockEgressResolver()
	clk := newFakeClock(time.Unix(1700000000, 0))

	var dialCalls atomic.Int32
	d := newEgressDialer(egressDialerOptions{
		Resolver: res,
		Now:      clk.Now,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalls.Add(1)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	blockedCases := []struct {
		name string
		host string
		ips  []string
	}{
		{name: "private_rfc1918", host: "private.example", ips: []string{"10.0.0.5"}},
		{name: "loopback_v4", host: "loopback4.example", ips: []string{"127.0.0.1"}},
		{name: "loopback_v6", host: "loopback6.example", ips: []string{"::1"}},
		{name: "link_local", host: "metadata.example", ips: []string{"169.254.169.254"}},
		{name: "cgnat", host: "cgnat.example", ips: []string{"100.64.0.1"}},
		{name: "broadcast", host: "bcast.example", ips: []string{"255.255.255.255"}},
		{name: "mixed_public_then_private", host: "mixed1.example", ips: []string{"93.184.216.34", "192.168.1.10"}},
		{name: "mixed_private_then_public", host: "mixed2.example", ips: []string{"172.16.0.1", "1.1.1.1"}},
		{name: "ipv4_mapped_loopback", host: "mapped.example", ips: []string{"::ffff:127.0.0.1"}},
	}

	var wantBlocked uint64
	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			res.set(tc.host, tc.ips...)
			target := net.JoinHostPort(tc.host, "443")

			// Call twice to prove blocked responses are NEVER cached.
			for attempt := 1; attempt <= 2; attempt++ {
				c, err := d.DialContext(context.Background(), target)
				if err == nil {
					_ = c.Close()
					t.Fatalf("attempt %d: DialContext(%q) succeeded, want ErrEgressBlocked", attempt, target)
				}
				if !errors.Is(err, ErrEgressBlocked) {
					t.Fatalf("attempt %d: err = %v, want ErrEgressBlocked", attempt, err)
				}
				wantBlocked++
				if got := d.BlockedCount(); got != wantBlocked {
					t.Fatalf("attempt %d: BlockedCount() = %d, want %d", attempt, got, wantBlocked)
				}
				if got := res.callCount(tc.host); got != attempt {
					t.Fatalf("attempt %d: resolver calls(%q) = %d, want %d (must not cache blocked answers)", attempt, tc.host, got, attempt)
				}
			}

			// Re-resolving to a valid public IP immediately afterward succeeds with 0 stale block cache.
			res.set(tc.host, "93.184.216.34")
			c, err := d.DialContext(context.Background(), target)
			if err != nil {
				t.Fatalf("DialContext(%q) after fixing DNS = %v, want nil", target, err)
			}
			_ = c.Close()
		})
	}

	// DNS errors and empty responses must also never be cached and must not increment BlockedCount.
	dnsErr := errors.New("temporary dns failure")
	res.setErr("err.example", dnsErr)
	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := d.DialContext(context.Background(), "err.example:443"); err == nil {
			t.Fatalf("attempt %d: DialContext(err.example) = nil, want error", attempt)
		} else if errors.Is(err, ErrEgressBlocked) {
			t.Fatalf("attempt %d: DNS error should not wrap ErrEgressBlocked: %v", attempt, err)
		}
		if got := res.callCount("err.example"); got != attempt {
			t.Fatalf("attempt %d: resolver calls(err.example) = %d, want %d", attempt, got, attempt)
		}
	}
	res.set("empty.example")
	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := d.DialContext(context.Background(), "empty.example:443"); err == nil {
			t.Fatalf("attempt %d: DialContext(empty.example) = nil, want error", attempt)
		} else if errors.Is(err, ErrEgressBlocked) {
			t.Fatalf("attempt %d: empty DNS answer should not wrap ErrEgressBlocked: %v", attempt, err)
		}
		if got := res.callCount("empty.example"); got != attempt {
			t.Fatalf("attempt %d: resolver calls(empty.example) = %d, want %d", attempt, got, attempt)
		}
	}
	if got := d.BlockedCount(); got != wantBlocked {
		t.Fatalf("BlockedCount() after DNS error/empty = %d, want %d", got, wantBlocked)
	}

	// Blocked IP literals must increment BlockedCount and skip dialing and resolver.
	beforeCalls := res.totalCalls()
	for _, literal := range []string{"127.0.0.1:80", "10.0.0.1:80", "169.254.169.254:80", "[::ffff:127.0.0.1]:80"} {
		if _, err := d.DialContext(context.Background(), literal); !errors.Is(err, ErrEgressBlocked) {
			t.Fatalf("DialContext(%q) err = %v, want ErrEgressBlocked", literal, err)
		}
		wantBlocked++
	}
	if got := d.BlockedCount(); got != wantBlocked {
		t.Fatalf("BlockedCount() after blocked literals = %d, want %d", got, wantBlocked)
	}
	if got := res.totalCalls(); got != beforeCalls {
		t.Fatalf("IP literals triggered resolver calls: got %d, want %d", got, beforeCalls)
	}
	if got := dialCalls.Load(); got != int32(len(blockedCases)) {
		t.Fatalf("dialCalls = %d, want %d (only the post-fix public resolves)", got, len(blockedCases))
	}
}

func TestEgressDialerCacheBoundedEviction(t *testing.T) {
	res := newMockEgressResolver()
	clk := newFakeClock(time.Unix(1700000000, 0))

	d := newEgressDialer(egressDialerOptions{
		Resolver: res,
		Now:      clk.Now,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	ctx := context.Background()
	// Fill cache to exact capacity (1024 entries).
	for i := 0; i < defaultEgressCacheMaxEntries; i++ {
		host := fmt.Sprintf("host-%04d.example", i)
		res.set(host, "93.184.216.34")
		c, err := d.DialContext(ctx, net.JoinHostPort(host, "443"))
		if err != nil {
			t.Fatalf("DialContext(%s): %v", host, err)
		}
		_ = c.Close()
	}

	// Touch host-0000 so it is more recently used than host-0001 (which becomes LRU).
	c, err := d.DialContext(ctx, "host-0000.example:443")
	if err != nil {
		t.Fatalf("DialContext(host-0000): %v", err)
	}
	_ = c.Close()
	if got := res.callCount("host-0000.example"); got != 1 {
		t.Fatalf("host-0000 lookup count = %d, want 1", got)
	}

	// Insert 1025th entry while all 1024 entries are still within TTL -> evicts host-0001 (LRU).
	res.set("overflow.example", "93.184.216.35")
	c, err = d.DialContext(ctx, "overflow.example:443")
	if err != nil {
		t.Fatalf("DialContext(overflow): %v", err)
	}
	_ = c.Close()

	// host-0000 must still be cached (1 total lookup); host-0001 must have been evicted (2nd lookup).
	c, err = d.DialContext(ctx, "host-0000.example:443")
	if err != nil {
		t.Fatalf("DialContext(host-0000 after overflow): %v", err)
	}
	_ = c.Close()
	if got := res.callCount("host-0000.example"); got != 1 {
		t.Fatalf("host-0000 lookup count after overflow = %d, want 1", got)
	}

	c, err = d.DialContext(ctx, "host-0001.example:443")
	if err != nil {
		t.Fatalf("DialContext(host-0001 after eviction): %v", err)
	}
	_ = c.Close()
	if got := res.callCount("host-0001.example"); got != 2 {
		t.Fatalf("host-0001 lookup count after eviction = %d, want 2", got)
	}
}

func TestEgressDialerCachePurgesExpiredBeforeEvictingLive(t *testing.T) {
	res := newMockEgressResolver()
	clk := newFakeClock(time.Unix(1700000000, 0))

	d := newEgressDialer(egressDialerOptions{
		Resolver: res,
		Now:      clk.Now,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	ctx := context.Background()
	const half = defaultEgressCacheMaxEntries / 2
	for i := 0; i < half; i++ {
		host := fmt.Sprintf("old-%04d.example", i)
		res.set(host, "93.184.216.34")
		c, err := d.DialContext(ctx, net.JoinHostPort(host, "443"))
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}

	clk.Advance(20 * time.Second)
	for i := half; i < defaultEgressCacheMaxEntries; i++ {
		host := fmt.Sprintf("fresh-%04d.example", i)
		res.set(host, "93.184.216.34")
		c, err := d.DialContext(ctx, net.JoinHostPort(host, "443"))
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}

	// At t=35s, old-* entries are expired while fresh-* entries still have 15s TTL left.
	clk.Advance(15 * time.Second)
	res.set("new-entry.example", "93.184.216.35")
	c, err := d.DialContext(ctx, "new-entry.example:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	// None of the fresh-* entries should have been evicted.
	for i := half; i < defaultEgressCacheMaxEntries; i++ {
		host := fmt.Sprintf("fresh-%04d.example", i)
		c, err := d.DialContext(ctx, net.JoinHostPort(host, "443"))
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if got := res.callCount(host); got != 1 {
			t.Fatalf("%s lookup count = %d, want 1 (expired entries should be purged before live eviction)", host, got)
		}
	}
}

func TestEgressDialerDNSRebindingAndControlBackstop(t *testing.T) {
	lnAddr, accepted, waitAccepted := startLoopbackAcceptCounter(t)

	_, port, err := net.SplitHostPort(lnAddr)
	if err != nil {
		t.Fatal(err)
	}

	res := newMockEgressResolver()
	res.set("rebind.example", "93.184.216.34")
	clk := newFakeClock(time.Unix(1700000000, 0))

	d := newEgressDialer(egressDialerOptions{
		Timeout:  2 * time.Second,
		Resolver: res,
		Now:      clk.Now,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	// Initial lookup succeeds and caches public IP.
	c, err := d.DialContext(context.Background(), net.JoinHostPort("rebind.example", port))
	if err != nil {
		t.Fatalf("initial public DialContext: %v", err)
	}
	_ = c.Close()

	// TTL expires; DNS now rebinds rebind.example to loopback.
	clk.Advance(defaultEgressCacheTTL)
	res.set("rebind.example", "127.0.0.1")
	if _, err := d.DialContext(context.Background(), net.JoinHostPort("rebind.example", port)); !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("rebound DialContext err = %v, want ErrEgressBlocked", err)
	}
	if got := d.BlockedCount(); got != 1 {
		t.Fatalf("BlockedCount() after rebind = %d, want 1", got)
	}

	// Connect-time TOCTOU backstop: even if Control is reached with a loopback peer,
	// d.dialer.DialContext rejects before connect(2) and increments BlockedCount.
	realDialer := newEgressDialer(egressDialerOptions{Timeout: 2 * time.Second, AllowPrivate: false})
	if err := realDialer.dialer.Control("tcp", lnAddr, nil); !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("Control(loopback) err = %v, want ErrEgressBlocked", err)
	}
	if got := realDialer.BlockedCount(); got != 1 {
		t.Fatalf("BlockedCount() after Control block = %d, want 1", got)
	}

	// Real loopback TCP dial via DialContext with allowPrivate=false rejects both literal and localhost with 0 accepted conns.
	for _, target := range []string{lnAddr, net.JoinHostPort("localhost", port)} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := realDialer.DialContext(ctx, target)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Fatalf("DialContext(%q) succeeded with allowPrivate=false", target)
		}
		if !errors.Is(err, ErrEgressBlocked) {
			t.Fatalf("DialContext(%q) err = %v, want ErrEgressBlocked", target, err)
		}
	}
	if got := realDialer.BlockedCount(); got != 3 {
		t.Fatalf("realDialer.BlockedCount() = %d, want 3", got)
	}
	if got := accepted.Load(); got != 0 {
		t.Fatalf("loopback listener accepted %d conns, want 0", got)
	}

	// Real loopback TCP dial via DialContext with allowPrivate=true succeeds.
	allowDialer := newEgressDialer(egressDialerOptions{Timeout: 2 * time.Second, AllowPrivate: true})
	conn, err := allowDialer.DialContext(context.Background(), lnAddr)
	if err != nil {
		t.Fatalf("allowDialer.DialContext(%s): %v", lnAddr, err)
	}
	_ = conn.Close()
	waitAccepted()
	if got := accepted.Load(); got != 1 {
		t.Fatalf("loopback listener accepted %d conns after allowPrivate=true, want 1", got)
	}
}

func TestEgressDialerMultiplePublicIPsFallback(t *testing.T) {
	res := newMockEgressResolver()
	res.set("multi.example", "93.184.216.34", "93.184.216.35")

	var dialed []string
	var dialMu sync.Mutex
	d := newEgressDialer(egressDialerOptions{
		Resolver: res,
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			dialMu.Lock()
			dialed = append(dialed, address)
			dialMu.Unlock()
			if address == "93.184.216.34:443" {
				return nil, errors.New("connection refused")
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	c, err := d.DialContext(context.Background(), "multi.example:443")
	if err != nil {
		t.Fatalf("DialContext(multi.example:443): %v", err)
	}
	_ = c.Close()

	if got := res.totalCalls(); got != 1 {
		t.Fatalf("resolver calls = %d, want 1", got)
	}
	dialMu.Lock()
	defer dialMu.Unlock()
	if len(dialed) != 2 || dialed[0] != "93.184.216.34:443" || dialed[1] != "93.184.216.35:443" {
		t.Fatalf("dialed = %v, want [93.184.216.34:443 93.184.216.35:443]", dialed)
	}
}

func TestEgressDialerPerIPDeadlineSplitting(t *testing.T) {
	t.Run("overall_deadline_split_allows_fallback_when_first_ip_stalls", func(t *testing.T) {
		res := newMockEgressResolver()
		res.set("stalled.example", "93.184.216.34", "93.184.216.35")

		var dialed []string
		var dialMu sync.Mutex
		d := newEgressDialer(egressDialerOptions{
			Resolver: res,
			Timeout:  5 * time.Second,
			DialContext: func(ipCtx context.Context, _, address string) (net.Conn, error) {
				dialMu.Lock()
				dialed = append(dialed, address)
				dialMu.Unlock()
				if address == "93.184.216.34:443" {
					// Stall longer than the overall context deadline unless ipCtx bounds this attempt.
					select {
					case <-ipCtx.Done():
						return nil, ipCtx.Err()
					case <-time.After(2 * time.Second):
						return nil, errors.New("stalled first ip")
					}
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		c, err := d.DialContext(ctx, "stalled.example:443")
		if err != nil {
			t.Fatalf("DialContext(stalled.example:443) = %v, want fallback IP #2 to succeed", err)
		}
		_ = c.Close()

		dialMu.Lock()
		defer dialMu.Unlock()
		if len(dialed) != 2 || dialed[0] != "93.184.216.34:443" || dialed[1] != "93.184.216.35:443" {
			t.Fatalf("dialed = %v, want [93.184.216.34:443 93.184.216.35:443]", dialed)
		}
	})

	t.Run("no_deadline_ctx_bounds_first_ip_with_dialer_timeout", func(t *testing.T) {
		res := newMockEgressResolver()
		res.set("nodeadline.example", "93.184.216.34", "93.184.216.35")

		var dialed []string
		var dialMu sync.Mutex
		d := newEgressDialer(egressDialerOptions{
			Resolver: res,
			Timeout:  150 * time.Millisecond,
			DialContext: func(ipCtx context.Context, _, address string) (net.Conn, error) {
				dialMu.Lock()
				dialed = append(dialed, address)
				dialMu.Unlock()
				if address == "93.184.216.34:443" {
					select {
					case <-ipCtx.Done():
						return nil, ipCtx.Err()
					case <-time.After(2 * time.Second):
						return nil, errors.New("stalled first ip")
					}
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		})

		start := time.Now()
		c, err := d.DialContext(context.Background(), "nodeadline.example:443")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("DialContext(nodeadline.example:443) = %v, want fallback IP #2 to succeed", err)
		}
		_ = c.Close()
		if elapsed >= time.Second {
			t.Fatalf("DialContext took %v, expected per-IP timeout (~150ms) to bound first IP", elapsed)
		}

		dialMu.Lock()
		defer dialMu.Unlock()
		if len(dialed) != 2 || dialed[0] != "93.184.216.34:443" || dialed[1] != "93.184.216.35:443" {
			t.Fatalf("dialed = %v, want [93.184.216.34:443 93.184.216.35:443]", dialed)
		}
	})
}

func TestServerOwnsEgressDialerAndStatusReadsBlockedCount(t *testing.T) {
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if srv.egress == nil {
		t.Fatal("srv.egress = nil, want initialized *egressDialer")
	}
	if got := srv.Status().EgressBlocked; got != 0 {
		t.Fatalf("initial Status().EgressBlocked = %d, want 0", got)
	}

	if _, err := srv.egress.DialContext(context.Background(), "127.0.0.1:80"); !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("srv.egress.DialContext(127.0.0.1:80) err = %v, want ErrEgressBlocked", err)
	}
	if got := srv.Status().EgressBlocked; got != 1 {
		t.Fatalf("Status().EgressBlocked = %d, want 1", got)
	}
}

func TestCheckEgressIPBlocksReservedAndBenchmarkRanges(t *testing.T) {
	t.Parallel()

	for _, ipStr := range []string{"192.0.0.1", "198.18.0.1", "240.0.0.1"} {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckEgressIP(addr); !errors.Is(err, ErrEgressBlocked) {
			t.Fatalf("CheckEgressIP(%s, false) = %v, want ErrEgressBlocked", ipStr, err)
		}
	}
}

func TestEgressDialerBlocksIPv6TransitionSiteLocalAndSpecialUseRanges(t *testing.T) {
	t.Parallel()

	res := newMockEgressResolver()
	var dialCalls atomic.Int32
	d := newEgressDialer(egressDialerOptions{
		Resolver: res,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalls.Add(1)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	blockedTargets := []struct {
		name string
		ip   string
	}{
		{name: "nat64_well_known", ip: "64:ff9b::127.0.0.1"},
		{name: "nat64_local_use", ip: "64:ff9b:1::1"},
		{name: "teredo", ip: "2001::1"},
		{name: "sixto4", ip: "2002:7f00:1::1"},
		{name: "siit_v4_translated", ip: "::ffff:0:127.0.0.1"},
		{name: "site_local_v6", ip: "fec0::1"},
		{name: "discard_v6", ip: "100::1"},
		{name: "benchmark_v6", ip: "2001:2::1"},
		{name: "docs_v6_rfc3849", ip: "2001:db8::1"},
		{name: "docs_v6_rfc9637", ip: "3fff::1"},
		{name: "docs_v4_test_net_1", ip: "192.0.2.1"},
		{name: "docs_v4_test_net_2", ip: "198.51.100.1"},
		{name: "docs_v4_test_net_3", ip: "203.0.113.1"},
		{name: "deprecated_6to4_anycast", ip: "192.88.99.1"},
	}

	var wantBlocked uint64
	for _, tc := range blockedTargets {
		t.Run(tc.name, func(t *testing.T) {
			literal := net.JoinHostPort(tc.ip, "443")
			if _, err := d.DialContext(context.Background(), literal); !errors.Is(err, ErrEgressBlocked) {
				t.Fatalf("DialContext(%q) = %v, want ErrEgressBlocked", literal, err)
			}
			wantBlocked++

			host := tc.name + ".example"
			res.set(host, tc.ip)
			if _, err := d.DialContext(context.Background(), net.JoinHostPort(host, "443")); !errors.Is(err, ErrEgressBlocked) {
				t.Fatalf("DialContext(%s:443 -> %s) = %v, want ErrEgressBlocked", host, tc.ip, err)
			}
			wantBlocked++

			if err := d.dialer.Control("tcp", literal, nil); !errors.Is(err, ErrEgressBlocked) {
				t.Fatalf("Control(%q) = %v, want ErrEgressBlocked", literal, err)
			}
			wantBlocked++
		})
	}

	if got := d.BlockedCount(); got != wantBlocked {
		t.Fatalf("BlockedCount() = %d, want %d", got, wantBlocked)
	}
	if got := dialCalls.Load(); got != 0 {
		t.Fatalf("dialCalls = %d, want 0 for blocked targets", got)
	}

	// Ordinary public IPv4 and IPv6 addresses must still be permitted end-to-end.
	for _, pub := range []struct {
		host string
		ip   string
	}{
		{host: "public-v4-cf.example", ip: "1.1.1.1"},
		{host: "public-v4-iana.example", ip: "93.184.216.34"},
		{host: "public-v6-cf.example", ip: "2606:4700:4700::1111"},
		{host: "public-v6-google.example", ip: "2001:4860:4860::8888"},
	} {
		target := net.JoinHostPort(pub.ip, "443")
		if err := d.dialer.Control("tcp", target, nil); err != nil {
			t.Fatalf("Control(%q) = %v, want nil", target, err)
		}
		res.set(pub.host, pub.ip)
		conn, err := d.DialContext(context.Background(), net.JoinHostPort(pub.host, "443"))
		if err != nil {
			t.Fatalf("DialContext(%s -> %s) = %v, want nil", pub.host, pub.ip, err)
		}
		_ = conn.Close()
	}
}
