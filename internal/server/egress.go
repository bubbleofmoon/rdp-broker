package server

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultEgressDialTimeout     = 10 * time.Second
	defaultEgressCacheTTL        = 30 * time.Second
	defaultEgressCacheMaxEntries = 1024
)

// ErrEgressBlocked indicates a proxy target dial was denied by the non-public egress ACL.
var ErrEgressBlocked = errors.New("egress blocked")

var blockedEgressPrefixes = []netip.Prefix{
	// IPv4 special-use, CGNAT, documentation, benchmarking, and reserved ranges.
	netip.MustParsePrefix("0.0.0.0/8"),       // "This" network (RFC 1122)
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / Shared Address Space (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 documentation (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),  // Deprecated 6to4 relay anycast (RFC 7526)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 documentation (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 documentation (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved for future use (RFC 1112)

	// IPv6 NAT64 / translation / transition, deprecated site-local, and IANA special-use ranges.
	netip.MustParsePrefix("::/96"),           // Deprecated IPv4-compatible IPv6 (RFC 4291)
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 / SIIT local-use prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),        // Discard-only address block (RFC 6666)
	netip.MustParsePrefix("100:0:0:1::/64"),  // Dummy IPv6 prefix (RFC 9780)
	netip.MustParsePrefix("2001::/32"),       // Teredo tunneling (RFC 4380)
	netip.MustParsePrefix("2001:2::/48"),     // IPv6 benchmarking (RFC 5180)
	netip.MustParsePrefix("2001:10::/28"),    // Deprecated ORCHID (RFC 4843)
	netip.MustParsePrefix("2001:20::/28"),    // ORCHIDv2 (RFC 7343)
	netip.MustParsePrefix("2001:db8::/32"),   // IPv6 documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),       // 6to4 tunneling (RFC 3056)
	netip.MustParsePrefix("3fff::/20"),       // IPv6 documentation (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),       // SRv6 SIDs (RFC 9602)
	netip.MustParsePrefix("fec0::/10"),       // Deprecated IPv6 site-local (RFC 3879)
	netip.MustParsePrefix("::ffff:0:0:0/96"), // SIIT IPv4-translated (RFC 2765 / RFC 6145)
}

// CheckEgressIP verifies that addr is a globally routable unicast address.
// It rejects non-global-unicast, loopback, RFC1918/RFC4193 private, link-local,
// CGNAT (100.64.0.0/10), deprecated IPv6 site-local (fec0::/10), IPv6
// NAT64/translation/transition ranges (64:ff9b::/96, 64:ff9b:1::/48,
// 2001::/32, 2002::/16, ::ffff:0:0:0/96), IANA special/documentation/discard/
// benchmarking/reserved ranges (100::/64, 2001:2::/48, 2001:db8::/32,
// 3fff::/20, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 198.18.0.0/15,
// 198.51.100.0/24, 203.0.113.0/24, 240.0.0.0/4), multicast, unspecified
// ("0.0.0.0/8", "::"), and broadcast addresses, including IPv4-mapped IPv6
// encodings.
func CheckEgressIP(addr netip.Addr) error {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrEgressBlocked)
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || inBlockedEgressPrefix(addr) {
		return fmt.Errorf("%w for non-public IP %s", ErrEgressBlocked, addr)
	}
	return nil
}

func inBlockedEgressPrefix(addr netip.Addr) bool {
	for _, prefix := range blockedEgressPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

type egressResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type egressDialerOptions struct {
	AllowPrivate    bool
	Timeout         time.Duration
	Resolver        egressResolver
	Now             func() time.Time
	CacheTTL        time.Duration
	CacheMaxEntries int
	DialContext     func(ctx context.Context, network, address string) (net.Conn, error)
}

type egressCacheEntry struct {
	key       string
	ips       []netip.Addr
	expiresAt time.Time
}

// egressDialer performs single-lookup DNS resolution, non-public IP ACL
// validation, bounded public-IP TTL caching, and direct IP dialing via a
// reused net.Dialer with a socket Control TOCTOU backstop.
type egressDialer struct {
	allowPrivate    bool
	resolver        egressResolver
	now             func() time.Time
	cacheTTL        time.Duration
	cacheMaxEntries int
	dialer          *net.Dialer
	dialHook        func(ctx context.Context, network, address string) (net.Conn, error)

	blocked atomic.Uint64

	mu      sync.Mutex
	entries map[string]*list.Element
	lru     *list.List
}

func newEgressDialer(opts egressDialerOptions) *egressDialer {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultEgressDialTimeout
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultEgressCacheTTL
	}
	cacheMax := opts.CacheMaxEntries
	if cacheMax <= 0 {
		cacheMax = defaultEgressCacheMaxEntries
	}

	d := &egressDialer{
		allowPrivate:    opts.AllowPrivate,
		resolver:        resolver,
		now:             nowFn,
		cacheTTL:        cacheTTL,
		cacheMaxEntries: cacheMax,
		dialHook:        opts.DialContext,
		entries:         make(map[string]*list.Element),
		lru:             list.New(),
	}

	netDialer := &net.Dialer{Timeout: timeout}
	if !opts.AllowPrivate {
		netDialer.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				d.blocked.Add(1)
				return fmt.Errorf("egress ACL: invalid peer address %q: %w", address, err)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				d.blocked.Add(1)
				return fmt.Errorf("egress ACL: invalid peer IP %q: %w", host, err)
			}
			if err := CheckEgressIP(ip); err != nil {
				d.blocked.Add(1)
				return err
			}
			return nil
		}
	}
	d.dialer = netDialer
	return d
}

// BlockedCount returns the total number of outbound proxy dials rejected by the
// egress ACL (pre-dial literal/DNS checks and socket Control TOCTOU checks).
func (d *egressDialer) BlockedCount() uint64 {
	if d == nil {
		return 0
	}
	return d.blocked.Load()
}

// DialContext resolves, validates, and connects to target ("host:port").
func (d *egressDialer) DialContext(ctx context.Context, target string) (net.Conn, error) {
	return d.dialTarget(ctx, "tcp", target)
}

// A connected UDP socket pins the remote endpoint and accepts replies only
// from that peer. Both socket types use the same complete DNS answer checks.
func (d *egressDialer) dialTarget(ctx context.Context, network, target string) (net.Conn, error) {
	if d.allowPrivate {
		return d.dialAddress(ctx, network, target)
	}

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy target %q: %w", target, err)
	}
	if host == "" {
		return nil, fmt.Errorf("invalid proxy target %q: empty host", target)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap().WithZone("")
		if err := CheckEgressIP(ip); err != nil {
			d.blocked.Add(1)
			return nil, err
		}
		return d.dialAddress(ctx, network, net.JoinHostPort(ip.String(), port))
	}

	ips, err := d.resolvePublicIPs(ctx, host)
	if err != nil {
		return nil, err
	}

	if len(ips) == 1 {
		return d.dialAddress(ctx, network, net.JoinHostPort(ips[0].String(), port))
	}
	if network == "udp" {
		// No handshake to race. Try another validated address only if
		// creating the socket failed, never retransmit user data.
		return d.dialSequence(ctx, network, ips, port)
	}
	return d.dialCandidates(ctx, ips, port)
}

// dialCandidates races at most two attempts, using only the immutable, fully
// validated answer. Give the resolver's preferred address a head start, then
// try the other family (or the next address for a single-family host). As in
// RFC 8305 section 5, never wait out a failed first attempt's entire budget.
func (d *egressDialer) dialCandidates(ctx context.Context, ips []netip.Addr, port string) (net.Conn, error) {
	var first, second []netip.Addr
	for _, ip := range ips {
		if ip.Is4() == ips[0].Is4() {
			first = append(first, ip)
		} else {
			second = append(second, ip)
		}
	}
	if len(second) == 0 {
		first, second = first[:1], first[1:]
	}
	delay := 250 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok {
		delay = min(delay, time.Until(deadline)/2)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result)
	start := func(group []netip.Addr) {
		go func() {
			conn, err := d.dialSequence(ctx, "tcp", group, port)
			select {
			case results <- result{conn, err}:
			case <-ctx.Done():
				if conn != nil {
					_ = conn.Close()
				}
			}
		}()
	}
	start(first)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	timerC := timer.C
	failed := 0
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timerC:
			start(second)
			timerC = nil
		case r := <-results:
			if err := ctx.Err(); err != nil {
				if r.conn != nil {
					_ = r.conn.Close()
				}
				return nil, err
			}
			if r.err == nil {
				return r.conn, nil
			}
			failed++
			if failed == 2 || errors.Is(r.err, ErrEgressBlocked) {
				return nil, r.err
			}
			if timerC != nil {
				start(second)
				timerC = nil
			}
		}
	}
}

func (d *egressDialer) dialSequence(ctx context.Context, network string, ips []netip.Addr, port string) (net.Conn, error) {
	var lastErr error
	deadline, hasDeadline := ctx.Deadline()
	for i, ip := range ips {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctxErr
		}
		ipCtx := ctx
		var cancel context.CancelFunc
		if len(ips) > 1 || !hasDeadline {
			if hasDeadline {
				if i < len(ips)-1 {
					remaining := time.Until(deadline)
					if remaining <= 0 {
						if lastErr != nil {
							return nil, lastErr
						}
						return nil, context.DeadlineExceeded
					}
					slice := remaining / time.Duration(len(ips)-i)
					floor := min(2*time.Second, remaining/2)
					if slice < floor {
						slice = floor
					}
					if d.dialer.Timeout > 0 && slice > d.dialer.Timeout {
						slice = d.dialer.Timeout
					}
					ipCtx, cancel = context.WithTimeout(ctx, slice)
				}
			} else if d.dialer.Timeout > 0 {
				ipCtx, cancel = context.WithTimeout(ctx, d.dialer.Timeout)
			}
		}
		conn, err := d.dialAddress(ipCtx, network, net.JoinHostPort(ip.String(), port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if errors.Is(err, ErrEgressBlocked) {
			return nil, err
		}
	}
	return nil, lastErr
}

func (d *egressDialer) dialAddress(ctx context.Context, network, address string) (net.Conn, error) {
	if d.dialHook != nil {
		return d.dialHook(ctx, network, address)
	}
	return d.dialer.DialContext(ctx, network, address)
}

func normalizeEgressHost(host string) string {
	return strings.ToLower(host)
}

func (d *egressDialer) resolvePublicIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	key := normalizeEgressHost(host)
	if ips, ok := d.lookupCache(key, d.now()); ok {
		return ips, nil
	}

	rawIPs, err := d.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve proxy target %q: %w", host, err)
	}
	if len(rawIPs) == 0 {
		return nil, fmt.Errorf("resolve proxy target %q: no addresses", host)
	}

	validated := make([]netip.Addr, 0, len(rawIPs))
	for _, rawIP := range rawIPs {
		ip := rawIP.Unmap().WithZone("")
		if err := CheckEgressIP(ip); err != nil {
			d.blocked.Add(1)
			return nil, err
		}
		validated = append(validated, ip)
	}

	d.storeCache(key, validated, d.now())
	return validated, nil
}

func (d *egressDialer) lookupCache(key string, now time.Time) ([]netip.Addr, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	elem, ok := d.entries[key]
	if !ok {
		return nil, false
	}
	ent := elem.Value.(*egressCacheEntry)
	if !now.Before(ent.expiresAt) {
		d.lru.Remove(elem)
		delete(d.entries, key)
		return nil, false
	}
	d.lru.MoveToFront(elem)
	return ent.ips, true
}

func (d *egressDialer) storeCache(key string, ips []netip.Addr, now time.Time) {
	expiresAt := now.Add(d.cacheTTL)

	d.mu.Lock()
	defer d.mu.Unlock()

	if elem, ok := d.entries[key]; ok {
		ent := elem.Value.(*egressCacheEntry)
		ent.ips = ips
		ent.expiresAt = expiresAt
		d.lru.MoveToFront(elem)
		return
	}

	if len(d.entries) >= d.cacheMaxEntries {
		for elem := d.lru.Back(); elem != nil; {
			prev := elem.Prev()
			ent := elem.Value.(*egressCacheEntry)
			if !now.Before(ent.expiresAt) {
				d.lru.Remove(elem)
				delete(d.entries, ent.key)
			}
			elem = prev
		}
		for len(d.entries) >= d.cacheMaxEntries {
			oldest := d.lru.Back()
			if oldest == nil {
				break
			}
			ent := oldest.Value.(*egressCacheEntry)
			d.lru.Remove(oldest)
			delete(d.entries, ent.key)
		}
	}

	elem := d.lru.PushFront(&egressCacheEntry{
		key:       key,
		ips:       ips,
		expiresAt: expiresAt,
	})
	d.entries[key] = elem
}
