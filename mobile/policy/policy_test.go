package policy_test

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/mobile/policy"
)

func TestPreviewLabelsExceptionsAndIDNA(t *testing.T) {
	plain := "[AutoProxy 0.2.9]\n! example\n||example.org^\n@@||private.example.org^\n||bücher.test\n"
	for _, src := range []string{plain, base64.StdEncoding.EncodeToString([]byte(plain))} {
		list, err := policy.Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		for host, line := range map[string]int{"example.org": 3, "WWW.EXAMPLE.ORG.": 3, "notexample.org": 0,
			"sub.private.example.org": 4, "xn--bcher-kva.test": 5, "bücher.test": 5, "1.2.3.4": 0} {
			m, err := list.Lookup(host)
			if err != nil || m.Line != line || (m.Line == 4 && m.Action != policy.Direct) {
				t.Errorf("lookup %s returned %+v %v", host, m, err)
			}
		}
		if list.Report.Exceptions != 1 || list.Report.Domains != 3 || list.Report.Unsupported != 0 {
			t.Fatal(list.Report)
		}
		if _, err := list.Plan(); err == nil {
			t.Fatal("domain rules must stay in preview")
		}
	}
}

func TestOrderedAndTypedRules(t *testing.T) {
	src := "DOMAIN,cdn.example,DIRECT\nDOMAIN-SUFFIX,example,PROXY\nIP-CIDR,192.0.2.8/32,DIRECT,no-resolve\nIP-CIDR,192.0.2.0/24,PROXY\nIP-CIDR6,2001:db8::/32,PROXY\nFINAL,DIRECT"
	x, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]int{"cdn.example": 1, "a.cdn.example": 2, "192.0.2.8": 3, "192.0.2.9": 4, "2001:db8:0:1::2": 5, "example.net": 6} {
		got, e := x.Lookup(host)
		if e != nil || got.Line != want {
			t.Errorf("%s: %+v %v", host, got, e)
		}
	}
	for _, bad := range []string{"", "1.2.3.4:80", "https://example.org", "a..b", "bad name.test", "fe80::1%en1"} {
		if _, err := x.Lookup(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestHostOrderAndLabelBoundariesAgainstLinearScan(t *testing.T) {
	type row struct {
		name  string
		exact bool
		via   policy.Action
	}
	rules := []row{
		{"image.cdn.test", true, policy.Direct},
		{"cdn.test", false, policy.VPN},
		{"other.cdn.test", true, policy.Direct},
		{"test", false, policy.Direct},
		{"one.example", false, policy.VPN},
	}
	var text strings.Builder
	for _, r := range rules {
		mode := "DOMAIN-SUFFIX"
		if r.exact {
			mode = "DOMAIN"
		}
		fmt.Fprintf(&text, "%s,%s,%s\n", mode, r.name, r.via)
	}
	list, err := policy.Parse([]byte(text.String() + "FINAL,DIRECT"))
	if err != nil {
		t.Fatal(err)
	}
	for _, child := range []string{"", "i.", "a.b.", "another", "xyz."} {
		for _, r := range rules {
			q := child + r.name
			want := policy.Match{Line: len(rules) + 1, Action: policy.Direct}
			for i, candidate := range rules {
				if candidate.name == q || !candidate.exact && strings.HasSuffix(q, "."+candidate.name) {
					want = policy.Match{Line: i + 1, Action: candidate.via}
					break
				}
			}
			for _, key := range []string{q, strings.ToUpper(q) + "."} {
				if got, err := list.Lookup(key); err != nil || got != want {
					t.Fatalf("%q: got %+v, want %+v (%v)", key, got, want, err)
				}
			}
		}
	}
	for _, bad := range []string{"-test.net", "bad-.test", "bad..test", "bad.test..", "_bad.test", "a.---x", strings.Repeat("a", 64) + ".test", "test\x00.net"} {
		if _, e := list.Lookup(bad); e == nil {
			t.Errorf("expected invalid hostname %q", bad)
		}
	}
}

func TestUnsupportedOrConflictingInputCannotPartiallyActivate(t *testing.T) {
	for _, bad := range []string{
		"! comments only", "IP-CIDR,10.0.0.1/8,DIRECT", "IP-CIDR6,10.0.0.0/8,PROXY", "IP-CIDR,0.0.0.0/0,DIRECT\nIP-CIDR6,::/0,DIRECT",
		"DOMAIN,test.example,PROXY\n@@|https://test.example/path", "IP-CIDR,192.0.2.0/24,DIRECT\n@@/foo.*/",
		"IP-CIDR,10.0.0.0/8,DIRECT\nIP-CIDR,10.0.0.0/8,PROXY", "FINAL,DIRECT\nIP-CIDR,203.0.113.0/24,PROXY",
		"IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,UNKNOWN", "IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,DIRECT",
		"rdpbroker://private@host:3389?pin=secret", "DOMAIN-KEYWORD,x,PROXY", "IP-CIDR,1.1.1.1/32,DIRECT\nFINAL,PROXY",
		"IP-CIDR6,::ffff:1.1.1.1/128,PROXY", string([]byte{255}), strings.Repeat("x", policy.MaxSource+1),
	} {
		list, err := policy.Parse([]byte(bad))
		if err == nil {
			_, err = list.Plan()
		}
		if err == nil {
			t.Fatalf("invalid list activated (length %d)", len(bad))
		}
		if strings.Contains(err.Error(), "private") {
			t.Fatal("untrusted text in error")
		}
	}
}

func TestNativeRoutesAgreeWithOrderedReference(t *testing.T) {
	type rule struct {
		prefix netip.Prefix
		via    bool
	}
	rng := rand.New(rand.NewPCG(17, 42))
	for _, v6 := range []bool{false, true} {
		for _, fallback := range []bool{false, true} {
			var rows []rule
			var b strings.Builder
			action := func(via bool) string {
				if via {
					return "PROXY"
				}
				return "DIRECT"
			}
			addr := func() netip.Addr {
				if v6 {
					return netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::%x", rng.UintN(65536), rng.UintN(65536)))
				}
				return netip.AddrFrom4([4]byte{203, 0, byte(rng.Uint32()), byte(rng.Uint32())})
			}
			seen := map[netip.Prefix]bool{}
			for len(rows) < 20 {
				size := 18 + rng.IntN(13)
				family := "IP-CIDR"
				if v6 {
					size += 16
					family = "IP-CIDR6"
				}
				p := netip.PrefixFrom(addr(), size).Masked()
				if seen[p] {
					continue
				}
				seen[p] = true
				via := rng.IntN(2) == 0
				rows = append(rows, rule{p, via})
				fmt.Fprintf(&b, "%s,%s,%s\n", family, p, action(via))
			}
			fmt.Fprintf(&b, "FINAL,%s", action(fallback))
			m, err := policy.Parse([]byte(b.String()))
			if err != nil {
				t.Fatal(err)
			}
			routes, err := m.Plan()
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 4000; i++ {
				a := addr()
				want := fallback
				for _, r := range rows {
					if r.prefix.Contains(a) {
						want = r.via
						break
					}
				}
				match, err := m.Lookup(a.String())
				if err != nil || (match.Action == policy.VPN) != want {
					t.Fatalf("index at %s", a)
				}
				hits := 0
				for _, p := range routes {
					if p.Contains(a) {
						hits++
					}
				}
				if hits > 1 || (hits != 0) != want {
					t.Fatalf("route at %s: %d hits expected vpn=%t", a, hits, want)
				}
			}
		}
	}
}

func TestRouteBoundAndDNS(t *testing.T) {
	m, err := policy.Parse([]byte("IP-CIDR,192.0.2.0/24,PROXY\nFINAL,DIRECT"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := m.Plan()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, prefix := range p {
		found = found || prefix.Contains(netip.MustParseAddr(policy.DNS))
	}
	if !found {
		t.Fatal("VPN resolver has no tunnel route")
	}
	var b strings.Builder
	for i := 0; i < policy.MaxRoutes+20; i++ {
		fmt.Fprintf(&b, "IP-CIDR,10.%d.%d.1/32,PROXY\n", i/256, i%256)
	}
	b.WriteString("FINAL,DIRECT")
	m, err = policy.Parse([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Plan(); err == nil {
		t.Fatal("accepted a plan above the OS route budget")
	}
}
