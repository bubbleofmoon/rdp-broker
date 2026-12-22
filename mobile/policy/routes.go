package policy

import "net/netip"

type ipNode struct {
	child [2]int32
	match Match
}
type trie struct{ nodes []ipNode }

func newTrie() *trie { return &trie{nodes: make([]ipNode, 1)} }
func (x *List) tree(a netip.Addr) *trie {
	if a.Is4() {
		return x.ipv4
	}
	return x.ipv6
}

func bit(a netip.Addr, depth int) int {
	v := a.As16()
	if a.Is4() {
		depth += 96
	}
	return int(v[depth/8]>>(7-depth%8)) & 1
}

func (x *List) prefix(s string, width int, m Match) error {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() || p != p.Masked() || width != 0 && width != p.Addr().BitLen() {
		x.problem(m.Line, false)
		return nil
	}
	t := x.tree(p.Addr())
	var id int32
	for i := 0; i < p.Bits(); i++ {
		j := bit(p.Addr(), i)
		next := t.nodes[id].child[j]
		if next == 0 {
			if x.nodes >= maxNodes {
				return ErrInput
			}
			x.nodes++
			next = int32(len(t.nodes))
			t.nodes = append(t.nodes, ipNode{})
			t.nodes[id].child[j] = next
		}
		id = next
	}
	x.insert(&t.nodes[id].match, m)
	x.Report.Networks++
	return nil
}

func (t *trie) match(a netip.Addr) Match {
	var index int32
	hit := t.nodes[0].match
	for n := 0; n < a.BitLen(); n++ {
		index = t.nodes[index].child[bit(a, n)]
		if index == 0 {
			break
		}
		hit = first(hit, t.nodes[index].match)
	}
	return hit
}

func split(p netip.Prefix, right bool) netip.Prefix {
	a := p.Addr()
	if right {
		b := a.As16()
		offset := p.Bits()
		if a.Is4() {
			offset += 96
		}
		b[offset/8] |= 1 << (7 - offset%8)
		if a.Is4() {
			a = netip.AddrFrom4([4]byte(b[12:]))
		} else {
			a = netip.AddrFrom16(b)
		}
	}
	return netip.PrefixFrom(a, p.Bits()+1)
}

// Emit only included prefixes. Both platforms then have identical
// first-match semantics, independent of longest-prefix routing preferences.
func (t *trie) emit(id int32, p netip.Prefix, hit Match, fallback Action, out *[]netip.Prefix) error {
	var n ipNode
	if id >= 0 {
		n = t.nodes[id]
		hit = first(hit, n.match)
	}
	if n.child == [2]int32{} {
		if hit.Action == VPN || hit.Line == 0 && fallback == VPN {
			// At most one pending sibling per address bit before coalescing.
			if len(*out) > MaxRoutes+128 {
				return ErrRouteLimit
			}
			*out = append(*out, p)
		}
		return nil
	}
	firstPos := len(*out)
	for i, child := range n.child {
		if child == 0 {
			child = -1
		}
		if err := t.emit(child, split(p, i == 1), hit, fallback, out); err != nil {
			return err
		}
	}
	if len(*out) == firstPos+2 && (*out)[firstPos].Bits() == p.Bits()+1 && (*out)[firstPos+1].Bits() == p.Bits()+1 {
		*out = append((*out)[:firstPos], p)
	}
	return nil
}

// Plan is all-or-nothing. An OS IP route cannot distinguish domain names
// sharing an address. Keep those rules available for preview only.
func (x *List) Plan() ([]netip.Prefix, error) {
	if x.Report.Networks == 0 || x.Report.Unsupported != 0 || x.Report.Domains != 0 || x.Report.Conflicts != 0 {
		return nil, ErrUnsupported
	}
	var out []netip.Prefix
	for _, base := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		if err := x.tree(base).emit(0, netip.PrefixFrom(base, 0), Match{}, x.fallback.Action, &out); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, ErrNoRoutes
	}
	// Explicitly report a conflict rather than override a user's direct rule.
	dns := netip.MustParseAddr(DNS)
	m := x.ipv4.match(dns)
	if m.Action == Direct {
		return nil, ErrDNS
	}
	if m.Line == 0 && x.fallback.Action == Direct {
		out = append(out, netip.PrefixFrom(dns, 32))
	}
	if len(out) > MaxRoutes {
		return nil, ErrRouteLimit
	}
	return out, nil
}
