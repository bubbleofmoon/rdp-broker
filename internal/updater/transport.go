package updater

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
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

func (u *Updater) effectiveSOCKSAddr(socksAddr string) string {
	if s := strings.TrimSpace(socksAddr); s != "" {
		return adminapi.NormalizeLoopbackAddr(s)
	}
	return adminapi.NormalizeLoopbackAddr(strings.TrimSpace(u.opts.SOCKSAddr))
}

func (u *Updater) newHTTPClient(socksAddr string, checkRedirect func(*http.Request, []*http.Request) error) *http.Client {
	effectiveSOCKS := u.effectiveSOCKSAddr(socksAddr)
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
					return proto.DialSOCKS5Context(ctx, effectiveSOCKS, network, addr)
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
	}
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
	if !strings.EqualFold(parsed.Scheme, "https") {
		return fmt.Errorf("untrusted URL scheme %q (HTTPS required)", parsed.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if _, ok := u.allowedHosts[host]; !ok {
		return fmt.Errorf("untrusted host %q", host)
	}
	return nil
}
