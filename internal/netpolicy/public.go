// Package netpolicy shares the public destination policy between connection
// egress checks and mobile rule downloads.
package netpolicy

import "net/netip"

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

// Public accepts globally routable unicast addresses outside private,
// translation, documentation and other special-use ranges.
func Public(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return addr.IsValid() && addr.IsGlobalUnicast() && !addr.IsPrivate() && !inBlockedEgressPrefix(addr)
}

func inBlockedEgressPrefix(addr netip.Addr) bool {
	for _, prefix := range blockedEgressPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
