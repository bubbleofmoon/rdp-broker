package proto

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// LinkScheme is the canonical URI scheme for single-line rdp-broker share links.
const LinkScheme = "rdpbroker"

// ConnectionLink holds all parameters encoded in a single-line rdpbroker:// URI.
type ConnectionLink struct {
	ServerAddr string
	PSK        []byte
	CertPins   []CertPin
	SNI        string
	Label      string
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

// ParseConnectionLink parses and validates a single-line rdpbroker:// share link.
func ParseConnectionLink(raw string) (ConnectionLink, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ConnectionLink{}, errors.New("empty connection link")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ConnectionLink{}, fmt.Errorf("invalid connection link: %w", err)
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
	for k := range q {
		if k != "pin" && k != "sni" {
			return ConnectionLink{}, fmt.Errorf("unsupported link query parameter %q", k)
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

	return ConnectionLink{
		ServerAddr: u.Host,
		PSK:        []byte(psk),
		CertPins:   pins,
		SNI:        strings.TrimSpace(q.Get("sni")),
		Label:      strings.TrimSpace(u.Fragment),
	}, nil
}

func validatePort(portStr string) error {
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
	host := strings.Trim(raw, "[]")
	candidate := net.JoinHostPort(host, port)
	if err := validateHostPort(candidate); err != nil {
		return "", fmt.Errorf("invalid public server address %q: %w", publicHostPort, err)
	}
	return candidate, nil
}
