// Package policy parses a subscription into a preview and, when every rule is
// representable, compiles an ordered allowlist of OS VPN destination routes.
package policy

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const (
	MaxSource  = 4 << 20
	MaxEntries = 65536
	MaxRoutes  = 512
	DNS        = "1.1.1.1"
	maxNodes   = 125000
)

type Action string

const (
	VPN    Action = "VPN"
	Direct Action = "DIRECT"
)

var (
	ErrInput       = errors.New("invalid, empty or oversized subscription")
	ErrUnsupported = errors.New("unsupported syntax, domains or conflicting rules require review")
	ErrRouteLimit  = errors.New("too many network routes")
	ErrNoRoutes    = errors.New("no VPN traffic selected")
	ErrDNS         = errors.New("a direct rule includes the VPN resolver")
	ErrQuery       = errors.New("expected a host name or numeric address")
)

type Match struct {
	Line      int    `json:"line"`
	Action    Action `json:"action"`
	Exception bool   `json:"exception"`
}

type Report struct {
	Domains      int    `json:"domains"`
	Networks     int    `json:"networks"`
	Exceptions   int    `json:"exceptions"`
	Duplicates   int    `json:"duplicates"`
	Conflicts    int    `json:"conflicts"`
	Unsupported  int    `json:"unsupported"`
	ProblemLines []int  `json:"problemLines,omitempty"`
	Fallback     Action `json:"fallback"`
}

type List struct {
	Report     Report
	domains    domainNode
	ipv4, ipv6 *trie
	fallback   Match
	nodes      int
}

type domainNode struct {
	children      map[string]*domainNode
	exact, suffix Match
}

// Most lookups are already lower-case DNS names. Avoid IDNA processing and
// a failed IP parse on this path. Non-ASCII and ACE labels still use IDNA.
func canonicalASCII(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	letter := false
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			len(label) >= 4 && label[2:4] == "--" {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if c >= 'a' && c <= 'z' {
				letter = true
			} else if c != '-' && (c < '0' || c > '9') {
				return false
			}
		}
	}
	return letter
}

func normalize(name string) (string, error) {
	if host := strings.TrimSuffix(name, "."); canonicalASCII(host) {
		return host, nil
	}
	if name == "" || len(name) > 1024 || strings.HasSuffix(name, "..") {
		return "", ErrQuery
	}
	if _, err := netip.ParseAddr(strings.TrimSuffix(name, ".")); err == nil {
		return "", ErrQuery
	}
	ascii, err := idna.Lookup.ToASCII(name)
	original := strings.TrimSuffix(ascii, ".")
	if err != nil || len(original) > 253 || original == "" || strings.HasSuffix(original, ".") {
		return "", ErrQuery
	}
	for part := range strings.SplitSeq(original, ".") {
		if len(part) == 0 || len(part) > 63 {
			return "", ErrQuery
		}
	}
	if _, err := netip.ParseAddr(original); err == nil {
		return "", ErrQuery
	}
	return strings.ToLower(original), nil
}

func splitLast(host string) (string, string) {
	if i := strings.LastIndexByte(host, '.'); i >= 0 {
		return host[:i], host[i+1:]
	}
	return "", host
}

func (x *List) problem(line int, conflict bool) {
	if conflict {
		x.Report.Conflicts++
	} else {
		x.Report.Unsupported++
	}
	if len(x.Report.ProblemLines) < 6 {
		x.Report.ProblemLines = append(x.Report.ProblemLines, line)
	}
}

// AutoProxy exceptions override ordinary candidates. Within either priority
// tier the first matching line wins, even when another prefix is longer.
func first(a, b Match) Match {
	if b.Line == 0 {
		return a
	}
	if a.Line == 0 || b.Exception && !a.Exception || a.Exception == b.Exception && b.Line < a.Line {
		return b
	}
	return a
}
func (x *List) insert(dest *Match, m Match) {
	if dest.Line != 0 {
		if dest.Action != m.Action && dest.Exception == m.Exception {
			x.problem(m.Line, true)
		} else if dest.Action == m.Action {
			x.Report.Duplicates++
		}
	}
	*dest = first(*dest, m)
}

func (x *List) domain(host string, suffix bool, m Match) error {
	host, err := normalize(host)
	if err != nil {
		x.problem(m.Line, false)
		return nil
	}
	n := &x.domains
	for host != "" {
		var key string
		host, key = splitLast(host)
		if n.children == nil {
			n.children = make(map[string]*domainNode)
		}
		child := n.children[key]
		if child == nil {
			if x.nodes >= maxNodes {
				return ErrInput
			}
			x.nodes++
			child = &domainNode{}
			n.children[key] = child
		}
		n = child
	}
	if suffix {
		x.insert(&n.suffix, m)
	} else {
		x.insert(&n.exact, m)
	}
	x.Report.Domains++
	return nil
}

func action(s string) Action {
	switch strings.ToUpper(s) {
	case "VPN", "PROXY":
		return VPN
	case "DIRECT":
		return Direct
	}
	return ""
}

func decode(source []byte) (string, error) {
	if len(source) == 0 || len(source) > MaxSource || !utf8.Valid(source) {
		return "", ErrInput
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(source), "\ufeff"))
	// Decode only a recognizable AutoProxy list. Arbitrary base64 is not a
	// routing format. Unsupported rules remain visible in the report.
	if strings.HasPrefix(text, "W0F1dG9Q") {
		b, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(text)
		}
		if err != nil || !utf8.Valid(b) || !strings.HasPrefix(string(b), "[AutoProxy") {
			return "", ErrInput
		}
		text = string(b)
	}
	if strings.Contains(text, "\x00") || strings.Contains(strings.ToLower(text), "rdpbroker://") {
		return "", ErrInput
	}
	return text, nil
}

func Parse(source []byte) (*List, error) {
	text, err := decode(source)
	if err != nil {
		return nil, err
	}
	x := &List{ipv4: newTrie(), ipv6: newTrie(), fallback: Match{Action: VPN}}
	line := 0
	for s := range strings.SplitSeq(text, "\n") {
		line++
		if line > MaxEntries || len(s) > 4096 {
			return nil, ErrInput
		}
		s = strings.TrimSpace(s)
		if s == "" || s[0] == '!' || s[0] == '#' {
			continue
		}
		if line == 1 && s == "[AutoProxy 0.2.9]" {
			x.fallback.Action = Direct
			continue
		}
		if x.fallback.Line != 0 {
			x.problem(line, false)
			continue
		}
		if err := x.row(s, line); err != nil {
			return nil, err
		}
	}
	if x.Report.Domains+x.Report.Networks+x.Report.Unsupported == 0 {
		return nil, ErrInput
	}
	x.Report.Fallback = x.fallback.Action
	return x, nil
}

func (x *List) row(s string, line int) error {
	m := Match{Line: line, Action: VPN}
	if strings.HasPrefix(s, "@@") {
		m.Action, m.Exception = Direct, true
		x.Report.Exceptions++
		s = strings.TrimPrefix(s, "@@")
	}
	if strings.HasPrefix(s, "||") {
		return x.domain(strings.TrimSuffix(s[2:], "^"), true, m)
	}
	if !strings.Contains(s, ",") {
		if strings.Contains(s, "/") {
			return x.prefix(s, 0, m)
		}
		if !strings.Contains(s, ".") || strings.ContainsAny(s, "|*/^:$?= []\\") {
			x.problem(line, false)
			return nil
		}
		return x.domain(s, true, m)
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	kind := strings.ToUpper(parts[0])
	if kind == "FINAL" && len(parts) == 2 && !m.Exception && action(parts[1]) != "" {
		x.fallback = Match{Line: line, Action: action(parts[1])}
		return nil
	}
	if len(parts) == 4 && strings.EqualFold(parts[3], "no-resolve") && (kind == "IP-CIDR" || kind == "IP-CIDR6") {
		parts = parts[:3]
	}
	if len(parts) != 3 || m.Exception || action(parts[2]) == "" {
		x.problem(line, false)
		return nil
	}
	m.Action = action(parts[2])
	switch kind {
	case "DOMAIN", "DOMAIN-SUFFIX":
		return x.domain(parts[1], kind == "DOMAIN-SUFFIX", m)
	case "IP-CIDR":
		return x.prefix(parts[1], 32, m)
	case "IP-CIDR6":
		return x.prefix(parts[1], 128, m)
	default:
		x.problem(line, false)
		return nil
	}
}

func (x *List) Lookup(name string) (Match, error) {
	if len(name) > 1024 {
		return Match{}, ErrQuery
	}
	name = strings.TrimSpace(name)
	var hit Match
	if strings.Contains(name, ":") || len(name) > 0 && name[0] >= '0' && name[0] <= '9' {
		if ip, err := netip.ParseAddr(name); err == nil {
			if ip.Zone() != "" {
				return Match{}, ErrQuery
			}
			ip = ip.Unmap()
			hit = x.tree(ip).match(ip)
			if hit.Line == 0 {
				return x.fallback, nil
			}
			return hit, nil
		}
	}
	host, err := normalize(name)
	if err != nil {
		return Match{}, err
	}
	n := &x.domains
	for host != "" {
		var key string
		host, key = splitLast(host)
		n = n.children[key]
		if n == nil {
			break
		}
		hit = first(hit, n.suffix)
		if host == "" {
			hit = first(hit, n.exact)
		}
	}
	if hit.Line == 0 {
		return x.fallback, nil
	}
	return hit, nil
}
