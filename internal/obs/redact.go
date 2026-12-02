package obs

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// RedactedPlaceholder replaces stripped secret values in logs and diagnostics.
const RedactedPlaceholder = "[REDACTED]"

var (
	certPinPattern        = regexp.MustCompile(`sha256:[0-9a-fA-F]{64}`)
	rawHexPinPattern      = regexp.MustCompile(`(?i)(\bpin=)(?:sha256:)?[0-9a-f]{64}`)
	connectionLinkPattern = regexp.MustCompile("(?i)rdpbroker://[^\\s\"'<>`]+")
	ipv4PortPattern       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	bracketIPv6Pattern    = regexp.MustCompile(`\[[0-9a-fA-F:%a-zA-Z0-9._-]+\](?::\d{1,5})?`)
	bareIPv6Pattern       = regexp.MustCompile(`[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:%a-zA-Z0-9._-]*`)
	domainPortPattern     = regexp.MustCompile(`\b(?:localhost|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::\d{1,5})?\b`)
	ignoredFileExts       = map[string]struct{}{
		".pem":  {},
		".key":  {},
		".log":  {},
		".json": {},
		".psk":  {},
		".exe":  {},
		".go":   {},
		".ini":  {},
		".txt":  {},
	}
	secretKeyExactMatch = map[string]struct{}{
		"psk":             {},
		"udp_key":         {},
		"udpkey":          {},
		"knock_nonce":     {},
		"knocknonce":      {},
		"nonce":           {},
		"raw_nonce":       {},
		"rawnonce":        {},
		"admin_token":     {},
		"admintoken":      {},
		"bearer_token":    {},
		"token":           {},
		"secret":          {},
		"password":        {},
		"auth_key":        {},
		"link":            {},
		"connection_link": {},
		"rdp_broker_link": {},
	}
	hostAttrKeys = map[string]struct{}{
		"server":        {},
		"server_addr":   {},
		"udp_addr":      {},
		"socks_addr":    {},
		"listen":        {},
		"listen_addr":   {},
		"fallback":      {},
		"fallback_addr": {},
		"remote":        {},
		"remote_addr":   {},
		"peer":          {},
		"target":        {},
		"host":          {},
		"addr":          {},
	}
	pinAttrKeys = map[string]struct{}{
		"cert_pin":     {},
		"pin":          {},
		"expected_pin": {},
		"got_pin":      {},
	}
)

// Redactor strips secrets (PSK, UDPKey, raw knock nonces) unconditionally and
// optionally masks infrastructure hosts, cert pins, and proxy targets for
// screenshot-safe display or diagnostic bundle export.
type Redactor struct {
	mu           sync.RWMutex
	exactSecrets map[string]struct{}
	subSecrets   []string
	subSeen      map[string]struct{}
}

// RegisterSecret registers raw, hex, and base64 representations of a secret
// byte slice (such as PSK, UDPKey, or a knock nonce) for unconditional redaction.
func (r *Redactor) RegisterSecret(secret []byte) {
	if r == nil || len(secret) == 0 {
		return
	}
	candidates := []string{
		string(secret),
		hex.EncodeToString(secret),
		base64.StdEncoding.EncodeToString(secret),
		base64.RawStdEncoding.EncodeToString(secret),
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.exactSecrets == nil {
		r.exactSecrets = make(map[string]struct{})
	}
	if r.subSeen == nil {
		r.subSeen = make(map[string]struct{})
	}
	changed := false
	next := make([]string, len(r.subSecrets), len(r.subSecrets)+len(candidates))
	copy(next, r.subSecrets)
	for _, s := range candidates {
		if s == "" {
			continue
		}
		r.exactSecrets[s] = struct{}{}
		// Only apply substring replacement to >=6-char forms so short test
		// strings like "psk" do not corrupt unrelated words like "psk-file".
		if len(s) >= 6 {
			if _, ok := r.subSeen[s]; !ok {
				r.subSeen[s] = struct{}{}
				next = append(next, s)
				changed = true
			}
		}
	}
	if changed {
		sort.Slice(next, func(i, j int) bool {
			if len(next[i]) != len(next[j]) {
				return len(next[i]) > len(next[j])
			}
			return next[i] < next[j]
		})
		r.subSecrets = next
	}
}

// RegisterSecretString registers a string secret (e.g. admin bearer token) for
// unconditional redaction.
func (r *Redactor) RegisterSecretString(secret string) {
	if secret == "" {
		return
	}
	r.RegisterSecret([]byte(secret))
}

// RegisterLink registers a raw connection link, its underlying PSK, and the
// URL-encoded userinfo form for unconditional redaction.
func (r *Redactor) RegisterLink(rawLink string, psk []byte) {
	if r == nil {
		return
	}
	r.RegisterSecret(psk)
	if len(psk) > 0 {
		encodedUser := strings.TrimSuffix(strings.TrimPrefix((&url.URL{User: url.User(string(psk))}).String(), "//"), "@")
		r.RegisterSecretString(encodedUser)
	}
	r.RegisterSecretString(rawLink)
}

// StripSecrets replaces any connection-link URIs and registered secret
// substrings in s with [REDACTED].
func (r *Redactor) StripSecrets(s string) string {
	if s == "" {
		return s
	}
	out := connectionLinkPattern.ReplaceAllString(s, RedactedPlaceholder)
	if r == nil {
		return out
	}
	r.mu.RLock()
	subs := r.subSecrets
	r.mu.RUnlock()
	for _, sec := range subs {
		if strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, RedactedPlaceholder)
		}
	}
	return out
}

// StripAttrValue unconditionally masks secret attribute keys and registered
// secret values.
func (r *Redactor) StripAttrValue(key, val string) string {
	if isSecretKey(key) {
		return RedactedPlaceholder
	}
	if r == nil {
		return val
	}
	r.mu.RLock()
	_, exact := r.exactSecrets[val]
	r.mu.RUnlock()
	if exact {
		return RedactedPlaceholder
	}
	return r.StripSecrets(val)
}

func isSecretKey(key string) bool {
	norm := strings.ToLower(strings.TrimSpace(key))
	if idx := strings.LastIndexByte(norm, '.'); idx >= 0 {
		norm = norm[idx+1:]
	}
	_, ok := secretKeyExactMatch[norm]
	return ok
}

// MaskHost masks a host or host:port address while preserving any port suffix.
func (r *Redactor) MaskHost(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		if host == "" {
			return ":" + port
		}
		return "<redacted-host>:" + port
	}
	return "<redacted-host>"
}

// MaskTarget masks a proxy target hostname/IP while preserving any port suffix.
func (r *Redactor) MaskTarget(target string) string {
	return r.MaskHost(target)
}

// MaskCertPin masks a SHA-256 cert pin value.
func (r *Redactor) MaskCertPin(pin string) string {
	trimmed := strings.TrimSpace(pin)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "sha256:") {
		return "sha256:<redacted>"
	}
	return "<redacted-pin>"
}

// RedactText unconditionally strips secrets from s and, when privacy is true,
// also masks hostnames, IP addresses, and cert pins.
func (r *Redactor) RedactText(s string, privacy bool) string {
	out := r.StripSecrets(s)
	if privacy {
		out = r.PrivacyText(out)
	}
	return out
}

// MaskHostIf strips secrets from addr and masks the host portion when privacy is true.
func (r *Redactor) MaskHostIf(addr string, privacy bool) string {
	if !privacy {
		return r.StripSecrets(addr)
	}
	return r.MaskHost(addr)
}

// MaskCertPinIf strips secrets from pin and masks the fingerprint when privacy is true.
func (r *Redactor) MaskCertPinIf(pin string, privacy bool) string {
	if !privacy {
		return r.StripSecrets(pin)
	}
	return r.MaskCertPin(pin)
}

// PrivacyText masks cert pins, IPv4/IPv6 addresses, and domain hostnames in
// free-form log text while preserving non-host tokens like fec=10:3 and
// config filenames like rdp-broker-cert.pem.
func (r *Redactor) PrivacyText(s string) string {
	if s == "" {
		return s
	}
	out := certPinPattern.ReplaceAllString(s, "sha256:<redacted>")
	out = rawHexPinPattern.ReplaceAllString(out, "${1}<redacted>")
	out = bracketIPv6Pattern.ReplaceAllStringFunc(out, func(m string) string {
		return r.MaskHost(m)
	})
	out = ipv4PortPattern.ReplaceAllStringFunc(out, func(m string) string {
		return r.MaskHost(m)
	})
	out = bareIPv6Pattern.ReplaceAllStringFunc(out, func(m string) string {
		if _, err := netip.ParseAddr(m); err == nil {
			return "<redacted-host>"
		}
		return m
	})
	out = domainPortPattern.ReplaceAllStringFunc(out, func(m string) string {
		if !strings.Contains(m, ":") {
			if idx := strings.LastIndexByte(m, '.'); idx >= 0 {
				if _, skip := ignoredFileExts[strings.ToLower(m[idx:])]; skip {
					return m
				}
			}
		}
		return r.MaskHost(m)
	})
	return out
}

// SanitizeTerminal escapes ASCII C0/DEL control bytes, C1 control runes
// (U+0080..U+009F), and invalid single-byte UTF-8 sequences so untrusted
// error, target, or log strings cannot inject ANSI/OSC terminal escape sequences.
func SanitizeTerminal(s string) string {
	if s == "" {
		return s
	}
	needs := false
	for i := 0; i < len(s); {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			needs = true
			break
		}
		if b < 0x80 {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || (r >= 0x80 && r <= 0x9f) {
			needs = true
			break
		}
		i += size
	}
	if !needs {
		return s
	}
	var out strings.Builder
	out.Grow(len(s) + 8)
	for i := 0; i < len(s); {
		b := s[i]
		if b < 0x80 {
			switch b {
			case '\n':
				out.WriteString(`\n`)
			case '\r':
				out.WriteString(`\r`)
			case '\t':
				out.WriteString(`\t`)
			default:
				if b < 0x20 || b == 0x7f {
					fmt.Fprintf(&out, `\x%02x`, b)
				} else {
					out.WriteByte(b)
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&out, `\x%02x`, b)
			i++
			continue
		}
		if r >= 0x80 && r <= 0x9f {
			fmt.Fprintf(&out, `\x%02x`, r)
			i += size
			continue
		}
		out.WriteRune(r)
		i += size
	}
	return out.String()
}

// RedactEntry returns a copy of e with secrets stripped unconditionally,
// terminal control sequences escaped, and, when privacy is true, hosts, cert
// pins, and targets masked.
func (r *Redactor) RedactEntry(e LogEntry, privacy bool) LogEntry {
	out := e.Clone()
	out.Level = SanitizeTerminal(out.Level)
	out.Component = SanitizeTerminal(out.Component)
	out.Message = SanitizeTerminal(r.StripSecrets(out.Message))
	for i := range out.Attrs {
		out.Attrs[i].Key = SanitizeTerminal(out.Attrs[i].Key)
		out.Attrs[i].Value = SanitizeTerminal(r.StripAttrValue(out.Attrs[i].Key, out.Attrs[i].Value))
	}
	if !privacy {
		return out
	}
	out.Message = SanitizeTerminal(r.PrivacyText(out.Message))
	for i := range out.Attrs {
		if out.Attrs[i].Value == RedactedPlaceholder {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(out.Attrs[i].Key))
		if idx := strings.LastIndexByte(key, '.'); idx >= 0 {
			key = key[idx+1:]
		}
		if _, isHost := hostAttrKeys[key]; isHost {
			out.Attrs[i].Value = SanitizeTerminal(r.MaskHost(out.Attrs[i].Value))
			continue
		}
		if _, isPin := pinAttrKeys[key]; isPin {
			out.Attrs[i].Value = SanitizeTerminal(r.MaskCertPin(out.Attrs[i].Value))
			continue
		}
		out.Attrs[i].Value = SanitizeTerminal(r.PrivacyText(out.Attrs[i].Value))
	}
	return out
}
