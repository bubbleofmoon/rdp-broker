package updater

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

type socksFallbackTransport struct {
	primary  *http.Transport
	fallback *http.Transport
}

func (t *socksFallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.primary != nil {
		resp, err := t.primary.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		if req.Context().Err() != nil || req.Body != nil {
			return nil, err
		}
	}
	return t.fallback.RoundTrip(req)
}

func (t *socksFallbackTransport) CloseIdleConnections() {
	if t.primary != nil {
		t.primary.CloseIdleConnections()
	}
	if t.fallback != nil {
		t.fallback.CloseIdleConnections()
	}
}

func (u *Updater) effectiveSOCKSAddr(socksAddr string) (string, error) {
	raw := strings.TrimSpace(socksAddr)
	if raw == "" {
		raw = strings.TrimSpace(u.opts.SOCKSAddr)
	}
	if raw == "" {
		return "", nil
	}
	return LocalProxyAddr(raw)
}

// LocalProxyAddr validates an already bound local endpoint. A configured
// port zero or wildcard bind is not an address to which we can safely dial.
func LocalProxyAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("invalid updater SOCKS address %q", raw)
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid updater SOCKS port %q", portStr)
	}
	if !adminapi.IsLoopbackHost(host) {
		return "", fmt.Errorf("updater SOCKS address %q must be loopback", raw)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func resolveLoopbackSOCKSAddr(ctx context.Context, socksAddr string) (string, error) {
	host, port, err := net.SplitHostPort(socksAddr)
	if err != nil {
		return "", fmt.Errorf("invalid updater SOCKS address %q: %w", socksAddr, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() {
			return "", fmt.Errorf("updater SOCKS address %q must be loopback", socksAddr)
		}
		return net.JoinHostPort(ip.String(), port), nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", fmt.Errorf("resolve updater SOCKS host %q: %w", host, err)
	}
	for _, addr := range ips {
		if addr.IP != nil && addr.IP.IsLoopback() {
			return net.JoinHostPort(addr.IP.String(), port), nil
		}
	}
	return "", fmt.Errorf("updater SOCKS host %q did not resolve to a loopback address", host)
}

func (u *Updater) newHTTPClient(socksAddr string, checkRedirect func(*http.Request, []*http.Request) error) (*http.Client, error) {
	effectiveSOCKS, err := u.effectiveSOCKSAddr(socksAddr)
	if err != nil {
		return nil, err
	}
	var rt http.RoundTripper
	if u.opts.TransportFunc != nil {
		rt = u.opts.TransportFunc(effectiveSOCKS)
	}
	if rt == nil {
		direct := &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     u.opts.tlsConfig,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
		}
		rt = direct
		if effectiveSOCKS != "" {
			socksTr := &http.Transport{
				Proxy:           nil,
				TLSClientConfig: u.opts.tlsConfig,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					pinnedSOCKS, derr := resolveLoopbackSOCKSAddr(ctx, effectiveSOCKS)
					if derr != nil {
						return nil, derr
					}
					return proto.DialSOCKS5Context(ctx, pinnedSOCKS, network, addr)
				},
				TLSHandshakeTimeout: 10 * time.Second,
			}
			if u.opts.AllowDirectFallback {
				rt = &socksFallbackTransport{primary: socksTr, fallback: direct}
			} else {
				rt = socksTr
			}
		}
	}
	if checkRedirect == nil {
		checkRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return u.validateURL(req.URL)
		}
	}
	return &http.Client{
		Transport:     rt,
		Timeout:       60 * time.Second,
		CheckRedirect: checkRedirect,
	}, nil
}

func (u *Updater) validateURLString(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	return u.validateURL(parsed)
}

func (u *Updater) validateURL(parsed *url.URL) error {
	if parsed == nil {
		return errors.New("untrusted URL (nil)")
	}
	if parsed.User != nil {
		return fmt.Errorf("untrusted URL userinfo in %q", parsed.Redacted())
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return fmt.Errorf("untrusted URL scheme %q (HTTPS required)", parsed.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if _, ok := u.allowedHosts[host]; !ok {
		return fmt.Errorf("untrusted host %q", host)
	}
	port := strings.TrimSpace(parsed.Port())
	if port != "" && port != "443" {
		if _, isProdHost := productionAllowedHosts[host]; isProdHost || !u.customTestHosts[host] {
			return fmt.Errorf("untrusted non-443 port %q in URL", port)
		}
	}
	return nil
}

func (u *Updater) validateWebFallbackTarget(resolved *url.URL) error {
	webBase, err := url.Parse(u.opts.webBaseURL)
	if err != nil {
		return fmt.Errorf("invalid webBaseURL %q: %w", u.opts.webBaseURL, err)
	}
	if !strings.EqualFold(resolved.Hostname(), webBase.Hostname()) || resolved.Port() != webBase.Port() {
		return fmt.Errorf("unsafe fallback redirect host %q (want %q)", resolved.Host, webBase.Host)
	}
	if resolved.RawQuery != "" || resolved.Fragment != "" {
		return fmt.Errorf("unsafe fallback redirect query/fragment in %q", resolved.String())
	}
	return nil
}
