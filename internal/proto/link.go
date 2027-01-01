package proto

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// LinkScheme is the canonical URI scheme for single-line rdp-broker share links.
const LinkScheme = "rdpbroker"

// MaxLinkFileBytes is the maximum permitted byte size when reading a persisted
// connection link file.
const MaxLinkFileBytes = 8 * 1024

// ConnectionLink holds all parameters encoded in a single-line rdpbroker:// URI.
type ConnectionLink struct {
	ServerAddr string
	PSK        []byte
	CertPins   []CertPin
	SNI        string
	Label      string
}

// Equal reports whether l and other match on server address, PSK, certificate
// pins (in order), and SNI, ignoring the display-only Label.
func (l ConnectionLink) Equal(other ConnectionLink) bool {
	return l.ServerAddr == other.ServerAddr &&
		l.SNI == other.SNI &&
		subtle.ConstantTimeCompare(l.PSK, other.PSK) == 1 &&
		slices.Equal(l.CertPins, other.CertPins)
}

// FormatConnectionLink validates l and formats it as:
// rdpbroker://<psk>@<host>:<port>?pin=<hex1>[,<hex2>][&sni=<hostname>][#<label>].
func FormatConnectionLink(l ConnectionLink) (string, error) {
	if len(l.PSK) == 0 {
		return "", errors.New("empty PSK")
	}
	if err := validateHostPort(l.ServerAddr); err != nil {
		return "", fmt.Errorf("invalid server address %q: %w", l.ServerAddr, err)
	}
	if hasControlOrSpace(strings.TrimSpace(l.SNI)) {
		return "", errors.New("invalid link SNI")
	}
	if hasControlChars(strings.TrimSpace(l.Label)) {
		return "", errors.New("invalid link label")
	}
	if len(l.CertPins) == 0 {
		return "", errors.New("at least one certificate pin is required")
	}

	hexPins := make([]string, len(l.CertPins))
	for i, p := range l.CertPins {
		hexPins[i] = p.Hex()
	}

	rawQuery := "pin=" + strings.Join(hexPins, ",")
	if sni := strings.TrimSpace(l.SNI); sni != "" {
		rawQuery += "&sni=" + url.QueryEscape(sni)
	}

	u := &url.URL{
		Scheme:   LinkScheme,
		User:     url.User(string(l.PSK)),
		Host:     strings.TrimSpace(l.ServerAddr),
		RawQuery: rawQuery,
		Fragment: strings.TrimSpace(l.Label),
	}
	return u.String(), nil
}

// TrimConnectionLink removes any leading UTF-8 BOM and surrounding whitespace
// from a connection link string.
func TrimConnectionLink(raw string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\xef\xbb\xbf"))
}

// ParseConnectionLink parses and validates a single-line rdpbroker:// share link.
func ParseConnectionLink(raw string) (ConnectionLink, error) {
	trimmed := TrimConnectionLink(raw)
	if trimmed == "" {
		return ConnectionLink{}, errors.New("empty connection link")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return ConnectionLink{}, errors.New("connection link must be a single line without whitespace or control characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ConnectionLink{}, fmt.Errorf("invalid connection link: %w", ue.Err)
		}
		return ConnectionLink{}, errors.New("invalid connection link syntax")
	}
	if !strings.EqualFold(u.Scheme, LinkScheme) {
		return ConnectionLink{}, fmt.Errorf("unsupported link scheme %q (want %s://)", u.Scheme, LinkScheme)
	}
	if u.User == nil {
		return ConnectionLink{}, errors.New("connection link missing PSK userinfo")
	}
	if _, hasPass := u.User.Password(); hasPass {
		return ConnectionLink{}, errors.New("connection link must not contain a password (use <psk>@<host>:<port>)")
	}
	psk := u.User.Username()
	if psk == "" {
		return ConnectionLink{}, errors.New("connection link has empty PSK")
	}
	if err := validateHostPort(u.Host); err != nil {
		return ConnectionLink{}, fmt.Errorf("invalid link server %q: %w", u.Host, err)
	}
	if u.Path != "" && u.Path != "/" {
		return ConnectionLink{}, fmt.Errorf("unexpected link path %q", u.Path)
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return ConnectionLink{}, fmt.Errorf("invalid link query: %w", err)
	}
	for k, vals := range q {
		if k != "pin" && k != "sni" {
			return ConnectionLink{}, fmt.Errorf("unsupported link query parameter %q", k)
		}
		if len(vals) > 1 {
			return ConnectionLink{}, fmt.Errorf("duplicate link query parameter %q", k)
		}
	}

	rawPin := strings.TrimSpace(q.Get("pin"))
	if rawPin == "" {
		return ConnectionLink{}, errors.New("connection link missing required pin query parameter")
	}
	pins, err := ParseCertPins(rawPin)
	if err != nil {
		return ConnectionLink{}, fmt.Errorf("invalid link pin: %w", err)
	}
	if len(pins) == 0 {
		return ConnectionLink{}, errors.New("connection link missing certificate pin")
	}

	sni := strings.TrimSpace(q.Get("sni"))
	if hasControlOrSpace(sni) {
		return ConnectionLink{}, errors.New("invalid link sni query parameter")
	}
	label := strings.TrimSpace(u.Fragment)
	if hasControlChars(label) {
		return ConnectionLink{}, errors.New("invalid link label")
	}

	return ConnectionLink{
		ServerAddr: u.Host,
		PSK:        []byte(psk),
		CertPins:   pins,
		SNI:        sni,
		Label:      label,
	}, nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

func validatePort(portStr string) error {
	if len(portStr) == 0 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("invalid port %q", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	return nil
}

func validateHostPort(addr string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return err
	}
	if strings.TrimSpace(host) == "" {
		return errors.New("empty host")
	}
	if hasControlOrSpace(host) {
		return errors.New("invalid whitespace or control character in host")
	}
	if strings.ContainsAny(host, "@#/?%\\[]") {
		return errors.New("invalid delimiter character in host")
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return errors.New("invalid colon in non-IP host")
	}
	return validatePort(portStr)
}

// ResolvePublicServerAddr normalizes a user-supplied host or host:port for
// share-link generation, inheriting the port from listenAddr (default 3389)
// when publicHostPort omits one.
func ResolvePublicServerAddr(publicHostPort, listenAddr string) (string, error) {
	raw := strings.TrimSpace(publicHostPort)
	if raw == "" {
		return "", errors.New("empty public server host")
	}
	if validateHostPort(raw) == nil {
		host, port, _ := net.SplitHostPort(raw)
		return net.JoinHostPort(strings.TrimSpace(host), port), nil
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return "", fmt.Errorf("invalid public server address %q", publicHostPort)
	}

	port := "3389"
	if _, listenPort, err := net.SplitHostPort(strings.TrimSpace(listenAddr)); err == nil && validatePort(listenPort) == nil {
		port = listenPort
	}
	host := raw
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	candidate := net.JoinHostPort(host, port)
	if err := validateHostPort(candidate); err != nil {
		return "", fmt.Errorf("invalid public server address %q: %w", publicHostPort, err)
	}
	return candidate, nil
}
