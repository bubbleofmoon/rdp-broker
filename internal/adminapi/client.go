package adminapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

const (
	defaultClientTimeout  = 5 * time.Second
	defaultClientLogLimit = 500
	maxLogSyncPages       = 10
	maxJSONResponseBytes  = 8 << 20
	maxStreamLineBytes    = 4 << 20
	maxStreamTotalBytes   = 16 << 20
	maxStreamEvents       = 4096
	maxDrainResponseBytes = 64 << 10
)

var (
	// ErrUnauthorized indicates an HTTP 401 Unauthorized Admin API response.
	ErrUnauthorized = errors.New("admin API unauthorized")
	// ErrForbidden indicates an HTTP 403 Forbidden Admin API response.
	ErrForbidden = errors.New("admin API forbidden")
	// ErrStopStream may be returned by a PostNDJSON line callback to stop
	// consuming the NDJSON response cleanly without error.
	ErrStopStream = errors.New("stop NDJSON stream")
)

// StatusError captures a non-2xx HTTP response from an Admin API server.
type StatusError struct {
	StatusCode int
	Message    string
}

func (e *StatusError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("HTTP %d %s: %s", e.StatusCode, http.StatusText(e.StatusCode), e.Message)
}

func (e *StatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	switch e.StatusCode {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusConflict:
		return ErrConflict
	default:
		return nil
	}
}

// ClientConfig configures an Admin API HTTP/HTTPS client.
type ClientConfig struct {
	AdminAddr       string
	AdminScheme     string
	RequireHTTPS    bool
	CertPin         string
	ExplicitCertPin bool
	Token           string
	ExplicitToken   bool
	StateFile       string
	// LoadState is a protected alternative to a state file for the Windows service.
	LoadState        func() (RuntimeState, error)
	ClientIdentity   string
	AllowStateReload bool
	TLSConfig        *tls.Config
	HTTPClient       *http.Client
	StreamClient     *http.Client
	Timeout          time.Duration
	LogLimit         int
	Redactor         *obs.Redactor
}

// Client is a thread-safe HTTP/HTTPS client for the rdp-broker Admin API
// supporting Bearer authentication, JSON requests, NDJSON streaming, runtime
// state file reload on disconnect, and cursor-based log synchronization.
type Client struct {
	loadState          func() (RuntimeState, error)
	clientIdentity     string
	identityGeneration uint64
	allowStateReload   bool
	explicitToken      bool
	explicitCertPin    bool
	requireHTTPS       bool
	baseTLSConfig      *tls.Config
	timeout            time.Duration
	httpTimeout        time.Duration
	streamTimeout      time.Duration
	customHTTPClient   bool
	customStreamClient bool
	baseCheckRedirect  func(*http.Request, []*http.Request) error
	streamRedirect     func(*http.Request, []*http.Request) error
	logLimit           int
	redactor           *obs.Redactor

	reloadMu        sync.Mutex
	mu              sync.RWMutex
	httpClient      *http.Client
	streamClient    *http.Client
	baseURL         string
	adminAddr       string
	adminScheme     string
	certPin         string
	token           string
	lastState       RuntimeState
	lastSeq         uint64
	cursorGen       uint64
	ingestMu        sync.Mutex
	hasSyncedStatus bool
	lastStartedAt   time.Time
	disconnected    bool
	lastErr         string
}

func verifyConnectionCertPin(pinCheck func([][]byte, [][]*x509.Certificate) error) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		rawCerts := make([][]byte, len(cs.PeerCertificates))
		for i, cert := range cs.PeerCertificates {
			if cert != nil {
				rawCerts[i] = cert.Raw
			}
		}
		return pinCheck(rawCerts, cs.VerifiedChains)
	}
}

func buildAdminTLSConfig(base *tls.Config, rawPin string) (*tls.Config, string, error) {
	pinStr := strings.TrimSpace(rawPin)
	var parsedPin proto.CertPin
	hasPin := false
	if pinStr != "" {
		var err error
		parsedPin, err = proto.ParseCertPin(pinStr)
		if err != nil {
			return nil, "", fmt.Errorf("invalid admin cert pin: %w", err)
		}
		pinStr = parsedPin.String()
		hasPin = true
	}
	if base != nil {
		cloned := base.Clone()
		if cloned.MinVersion == 0 {
			cloned.MinVersion = tls.VersionTLS12
		}
		if hasPin {
			pinCheck := proto.VerifyPeerCertPin(parsedPin)
			connPinCheck := verifyConnectionCertPin(pinCheck)
			cloned.ClientSessionCache = nil
			cloned.SessionTicketsDisabled = true

			prevVerifyConn := cloned.VerifyConnection
			cloned.VerifyConnection = func(cs tls.ConnectionState) error {
				if err := connPinCheck(cs); err != nil {
					return err
				}
				if prevVerifyConn != nil {
					return prevVerifyConn(cs)
				}
				return nil
			}
			if cloned.InsecureSkipVerify {
				prevVerify := cloned.VerifyPeerCertificate
				cloned.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
					if err := pinCheck(rawCerts, verifiedChains); err != nil {
						return err
					}
					if prevVerify != nil {
						return prevVerify(rawCerts, verifiedChains)
					}
					return nil
				}
			}
		}
		return cloned, pinStr, nil
	}
	if hasPin {
		pinCheck := proto.VerifyPeerCertPin(parsedPin)
		return &tls.Config{
			MinVersion:             tls.VersionTLS12,
			InsecureSkipVerify:     true,
			ClientSessionCache:     nil,
			SessionTicketsDisabled: true,
			VerifyPeerCertificate:  pinCheck,
			VerifyConnection:       verifyConnectionCertPin(pinCheck),
		}, pinStr, nil
	}
	return nil, "", nil
}

func rejectAdminRedirect(prev func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if prev != nil {
			if err := prev(req, via); err != nil {
				return err
			}
		}
		return http.ErrUseLastResponse
	}
}

func cloneClientRejectingRedirects(src *http.Client) *http.Client {
	if src == nil {
		return nil
	}
	cloned := *src
	cloned.CheckRedirect = rejectAdminRedirect(src.CheckRedirect)
	return &cloned
}

func newDefaultAdminTransport(tlsCfg *tls.Config) *http.Transport {
	return &http.Transport{
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		TLSClientConfig:     tlsCfg,
	}
}

func newDefaultAdminHTTPClient(tlsCfg *tls.Config, checkRedirect func(*http.Request, []*http.Request) error) *http.Client {
	return &http.Client{
		Transport:     newDefaultAdminTransport(tlsCfg),
		CheckRedirect: rejectAdminRedirect(checkRedirect),
	}
}

func newAdminHTTPClients(tlsCfg *tls.Config) (hc, sc *http.Client) {
	return newDefaultAdminHTTPClient(tlsCfg, nil), newDefaultAdminHTTPClient(tlsCfg, nil)
}

// NewClient validates cfg and constructs an Admin API Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	stateFile := strings.TrimSpace(cfg.StateFile)
	lookup := cfg.LoadState
	if stateFile != "" {
		if lookup != nil {
			return nil, errors.New("specify a single state source")
		}
		lookup = func() (RuntimeState, error) { return LookupLiveRuntimeState(stateFile) }
	}
	rawAddr := strings.TrimSpace(cfg.AdminAddr)
	token := strings.TrimSpace(cfg.Token)
	if cfg.Token != "" && token == "" {
		return nil, errors.New("admin client token must not be whitespace-only")
	}
	if lookup == nil && rawAddr == "" {
		return nil, errors.New("admin client requires AdminAddr or StateFile")
	}

	adminScheme := strings.ToLower(strings.TrimSpace(cfg.AdminScheme))
	if adminScheme != "" && adminScheme != "http" && adminScheme != "https" {
		return nil, fmt.Errorf("invalid admin scheme %q (expected http or https)", cfg.AdminScheme)
	}

	tlsCfg, normPin, err := adminTransportTLS(cfg.TLSConfig, cfg.CertPin, cfg.ClientIdentity)
	if err != nil {
		return nil, err
	}

	var baseURL, addr, resolvedScheme string
	useTLS := cfg.RequireHTTPS || tlsCfg != nil || adminScheme == "https"
	if rawAddr != "" {
		baseURL, addr, resolvedScheme, err = normalizeAdminBaseURL(rawAddr, adminScheme, useTLS)
		if err != nil {
			return nil, err
		}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	limit := cfg.LogLimit
	if limit <= 0 {
		limit = defaultClientLogLimit
	}

	customHTTPClient := cfg.HTTPClient != nil && cfg.HTTPClient.Transport != nil
	customStreamClient := (cfg.StreamClient != nil && cfg.StreamClient.Transport != nil) ||
		(cfg.StreamClient == nil && cfg.HTTPClient != nil && cfg.HTTPClient.Transport != nil)
	var baseCheckRedirect func(*http.Request, []*http.Request) error
	if cfg.HTTPClient != nil {
		baseCheckRedirect = cfg.HTTPClient.CheckRedirect
	}
	streamRedirect := baseCheckRedirect
	if cfg.StreamClient != nil {
		streamRedirect = cfg.StreamClient.CheckRedirect
	}
	hc := cloneClientRejectingRedirects(cfg.HTTPClient)
	sc := cloneClientRejectingRedirects(cfg.StreamClient)
	var httpTimeout, streamTimeout time.Duration
	if hc != nil {
		httpTimeout = hc.Timeout
	}
	if sc != nil {
		streamTimeout = sc.Timeout
	}
	if hc == nil {
		defaultHC, defaultSC := newAdminHTTPClients(tlsCfg)
		hc = defaultHC
		if sc == nil {
			sc = defaultSC
		}
	} else {
		if hc.Transport == nil {
			hc.Transport = newDefaultAdminTransport(tlsCfg)
		}
		if sc == nil {
			var tr http.RoundTripper
			if cfg.HTTPClient.Transport != nil {
				tr = cfg.HTTPClient.Transport
			} else {
				tr = newDefaultAdminTransport(tlsCfg)
			}
			sc = &http.Client{
				Transport:     tr,
				CheckRedirect: rejectAdminRedirect(baseCheckRedirect),
			}
		}
	}
	if sc != nil && sc.Transport == nil {
		sc.Transport = newDefaultAdminTransport(tlsCfg)
	}

	var baseTLSConfig *tls.Config
	if cfg.TLSConfig != nil {
		baseTLSConfig = cfg.TLSConfig.Clone()
	}

	if token != "" && cfg.Redactor != nil {
		cfg.Redactor.RegisterSecretString(token)
	}

	return &Client{
		loadState:          lookup,
		clientIdentity:     cfg.ClientIdentity,
		allowStateReload:   cfg.AllowStateReload,
		explicitToken:      cfg.ExplicitToken,
		explicitCertPin:    cfg.ExplicitCertPin,
		requireHTTPS:       cfg.RequireHTTPS,
		baseTLSConfig:      baseTLSConfig,
		timeout:            timeout,
		httpTimeout:        httpTimeout,
		streamTimeout:      streamTimeout,
		customHTTPClient:   customHTTPClient,
		customStreamClient: customStreamClient,
		baseCheckRedirect:  baseCheckRedirect,
		streamRedirect:     streamRedirect,
		logLimit:           limit,
		redactor:           cfg.Redactor,
		httpClient:         hc,
		streamClient:       sc,
		baseURL:            baseURL,
		adminAddr:          addr,
		adminScheme:        resolvedScheme,
		certPin:            normPin,
		token:              token,
	}, nil
}

func normalizeAdminBaseURL(raw, adminScheme string, useTLS bool) (baseURL, addr, scheme string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", errors.New("empty admin address")
	}
	if !strings.Contains(s, "://") {
		sch := "http"
		switch strings.ToLower(strings.TrimSpace(adminScheme)) {
		case "https":
			sch = "https"
		case "http":
			sch = "http"
		case "":
			if useTLS {
				sch = "https"
			}
		default:
			return "", "", "", fmt.Errorf("invalid admin scheme %q", adminScheme)
		}
		s = sch + "://" + NormalizeLoopbackAddr(s)
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid admin address %q: %w", raw, err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", "", fmt.Errorf("invalid admin address %q", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
		return "", "", "", fmt.Errorf("invalid admin address %q: must not include userinfo, query, or fragment", raw)
	}
	if adminScheme != "" && u.Scheme != adminScheme {
		return "", "", "", fmt.Errorf("admin scheme %q conflicts with explicit URL scheme %q", adminScheme, u.Scheme)
	}
	if useTLS && u.Scheme != "https" {
		return "", "", "", fmt.Errorf("refusing plaintext http admin connection: TLS configuration requires https:// (got %q)", raw)
	}
	u.Host = NormalizeLoopbackAddr(u.Host)
	if err := validateAdminURLSecurity(u); err != nil {
		return "", "", "", err
	}
	return strings.TrimRight(u.String(), "/"), u.Host, u.Scheme, nil
}

func validateAdminURLSecurity(u *url.URL) error {
	if u == nil {
		return errors.New("missing admin URL")
	}
	if !strings.EqualFold(u.Scheme, "https") && !IsLoopbackHost(u.Hostname()) {
		return fmt.Errorf("refusing plaintext %s admin connection to non-loopback host %q (use https://)", u.Scheme, u.Host)
	}
	return nil
}

// Close releases idle HTTP transport resources held by Client.
func (c *Client) Close() {
	if c == nil {
		return
	}
	c.mu.RLock()
	hc := c.httpClient
	sc := c.streamClient
	c.mu.RUnlock()
	if hc != nil {
		hc.CloseIdleConnections()
	}
	if sc != nil {
		sc.CloseIdleConnections()
	}
}

func (c *Client) hasTarget() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.baseURL != ""
}

// LastState returns the most recently loaded RuntimeState snapshot.
func (c *Client) LastState() RuntimeState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastState
}

// Disconnected reports whether the most recent Admin API request marked the
// target disconnected.
func (c *Client) Disconnected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.disconnected
}

// LastError returns the redacted error string recorded by markDisconnected.
func (c *Client) LastError() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastErr
}

func (c *Client) markDisconnected(err error) {
	msg := c.redactor.SanitizeError(err)
	c.mu.Lock()
	c.disconnected = true
	c.lastErr = msg
	c.mu.Unlock()
}

func (c *Client) markConnected() {
	c.mu.Lock()
	c.disconnected = false
	c.lastErr = ""
	c.mu.Unlock()
}

func (c *Client) resetLogCursor() {
	c.ingestMu.Lock()
	c.mu.Lock()
	c.lastSeq = 0
	c.cursorGen++
	c.mu.Unlock()
	c.ingestMu.Unlock()
}

func validateRuntimeToken(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if raw != "" && trimmed == "" {
		return "", errors.New("runtime state token must not be whitespace-only")
	}
	return trimmed, nil
}

func applyRuntimeStateDefaults(cfg *ClientConfig, st RuntimeState, discoverAddr bool) error {
	stTok, err := validateRuntimeToken(st.Token)
	if err != nil {
		return err
	}
	if discoverAddr {
		cfg.AdminAddr = st.AdminAddr
		cfg.AdminScheme = st.AdminScheme
	} else if !strings.Contains(cfg.AdminAddr, "://") && strings.TrimSpace(cfg.AdminScheme) == "" && strings.TrimSpace(st.AdminScheme) != "" {
		cfg.AdminScheme = strings.TrimSpace(st.AdminScheme)
	}
	if !cfg.ExplicitToken && strings.TrimSpace(cfg.Token) == "" {
		cfg.Token = stTok
	}
	if !cfg.ExplicitCertPin && strings.TrimSpace(cfg.CertPin) == "" && strings.TrimSpace(st.CertPin) != "" {
		cfg.CertPin = strings.TrimSpace(st.CertPin)
	}
	cfg.ClientIdentity = st.ClientIdentity
	return nil
}

// HydrateClientConfig resolves or enriches ClientConfig from cfg.StateFile.
// When AdminAddr is empty, it discovers live RuntimeState and enables
// AllowStateReload; when AdminAddr matches the live state's address, it
// populates non-explicit Token, CertPin, and AdminScheme while preserving
// AllowStateReload (clearing StateFile on address mismatch).
func HydrateClientConfig(cfg ClientConfig) (ClientConfig, error) {
	out := cfg
	statePath := strings.TrimSpace(cfg.StateFile)
	rawAddr := strings.TrimSpace(cfg.AdminAddr)
	if rawAddr != "" {
		out.AdminAddr = rawAddr
		if statePath != "" {
			if st, err := LookupLiveRuntimeState(statePath); err == nil && sameAdminAddr(st.AdminAddr, rawAddr) {
				if err := applyRuntimeStateDefaults(&out, st, false); err != nil {
					return ClientConfig{}, err
				}
				out.StateFile = statePath
			} else {
				out.StateFile = ""
			}
		}
		return out, nil
	}
	if statePath == "" {
		return ClientConfig{}, errors.New("no runtime state file path configured")
	}
	st, err := LookupLiveRuntimeState(statePath)
	if err != nil {
		return ClientConfig{}, err
	}
	if err := applyRuntimeStateDefaults(&out, st, true); err != nil {
		return ClientConfig{}, err
	}
	out.StateFile = statePath
	out.AllowStateReload = true
	return out, nil
}

func (c *Client) reloadState() (bool, error) {
	if c.loadState == nil {
		return false, errors.New("no state file configured")
	}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	st, err := c.loadState()
	if err != nil {
		return false, err
	}

	c.mu.RLock()
	curCertPin := c.certPin
	unchanged := c.lastState.ClientIdentity != "" && !runtimeStateChanged(c.lastState, st)
	c.mu.RUnlock()
	// Avoid reparsing the protected certificate and private key on every
	// dashboard tick when the entire published generation is unchanged.
	if unchanged {
		return false, nil
	}

	rawPin := strings.TrimSpace(st.CertPin)
	if c.explicitCertPin {
		rawPin = curCertPin
	}
	tlsCfg, normPin, err := adminTransportTLS(c.baseTLSConfig, rawPin, st.ClientIdentity)
	if err != nil {
		return false, err
	}
	useTLS := c.requireHTTPS || tlsCfg != nil || strings.EqualFold(strings.TrimSpace(st.AdminScheme), "https")
	newBase, newAddr, newScheme, err := normalizeAdminBaseURL(st.AdminAddr, st.AdminScheme, useTLS)
	if err != nil {
		return false, err
	}

	c.ingestMu.Lock()
	defer c.ingestMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.allowStateReload && c.adminAddr != "" && !sameAdminAddr(newAddr, c.adminAddr) {
		return false, fmt.Errorf("runtime state admin_addr %q does not match %q", newAddr, c.adminAddr)
	}
	if !c.allowStateReload && c.adminScheme != "" && newScheme != c.adminScheme {
		return false, fmt.Errorf("runtime state admin_scheme %q does not match %q", newScheme, c.adminScheme)
	}
	stTok, err := validateRuntimeToken(st.Token)
	if err != nil {
		return false, err
	}
	st.Token = stTok
	addrChanged := (c.allowStateReload || c.baseURL == "") && newBase != c.baseURL
	pinChanged := !c.explicitCertPin && normPin != c.certPin
	tokenChanged := !c.explicitToken && st.Token != "" && st.Token != c.token
	identityChanged := st.ClientIdentity != c.clientIdentity
	if identityChanged && c.clientIdentity != "" && st.ClientIdentity == "" {
		return false, errors.New("refusing to discard the local admin identity")
	}
	changed := addrChanged || pinChanged || identityChanged || tokenChanged || runtimeStateChanged(c.lastState, st)
	if changed {
		if c.httpClient != nil {
			c.httpClient.CloseIdleConnections()
		}
		if c.streamClient != nil {
			c.streamClient.CloseIdleConnections()
		}
	}
	if pinChanged || identityChanged {
		c.rebuildDefaultClientsLocked(tlsCfg)
		c.certPin = normPin
		c.clientIdentity = st.ClientIdentity
		c.identityGeneration++
	}
	if c.allowStateReload || c.baseURL == "" {
		c.baseURL = newBase
		c.adminAddr = newAddr
		c.adminScheme = newScheme
	}
	if tokenChanged {
		c.token = st.Token
		if c.redactor != nil {
			c.redactor.RegisterSecretString(st.Token)
		}
	}
	c.lastState = st
	if changed {
		c.lastSeq = 0
		c.cursorGen++
	}
	return changed, nil
}

func stripURLSchemeAndSlash(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	return strings.TrimRight(s, "/")
}

func sameAdminAddr(a, b string) bool {
	na := NormalizeLoopbackAddr(stripURLSchemeAndSlash(a))
	nb := NormalizeLoopbackAddr(stripURLSchemeAndSlash(b))
	if na == "" || nb == "" {
		return false
	}
	if strings.EqualFold(na, nb) {
		return true
	}
	ha, pa, errA := net.SplitHostPort(na)
	hb, pb, errB := net.SplitHostPort(nb)
	if errA != nil || errB != nil || pa != pb {
		return false
	}
	ipA, errIPA := netip.ParseAddr(ha)
	ipB, errIPB := netip.ParseAddr(hb)
	if errIPA == nil && errIPB == nil {
		return ipA.Unmap() == ipB.Unmap()
	}
	return strings.EqualFold(ha, hb)
}

func (c *Client) rebuildDefaultClientsLocked(tlsCfg *tls.Config) {
	if !c.customHTTPClient {
		if c.httpClient != nil {
			c.httpClient.CloseIdleConnections()
		}
		hc := newDefaultAdminHTTPClient(tlsCfg, c.baseCheckRedirect)
		hc.Timeout = c.httpTimeout
		c.httpClient = hc
	}
	if !c.customStreamClient {
		if c.streamClient != nil {
			c.streamClient.CloseIdleConnections()
		}
		sc := newDefaultAdminHTTPClient(tlsCfg, c.streamRedirect)
		sc.Timeout = c.streamTimeout
		c.streamClient = sc
	}
}

func runtimeStateChanged(prev, cur RuntimeState) bool {
	return prev.PID != cur.PID ||
		prev.AdminAddr != cur.AdminAddr ||
		prev.AdminScheme != cur.AdminScheme ||
		prev.CertPin != cur.CertPin ||
		prev.ClientIdentity != cur.ClientIdentity ||
		prev.ExecID != cur.ExecID ||
		prev.Token != cur.Token ||
		!prev.StartedAt.Equal(cur.StartedAt)
}

type authSnapshot struct {
	baseURL            string
	token              string
	certPin            string
	identityGeneration uint64
}

func (c *Client) target(stream bool) (snap authSnapshot, hc *http.Client) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	snap = authSnapshot{
		baseURL:            c.baseURL,
		token:              c.token,
		certPin:            c.certPin,
		identityGeneration: c.identityGeneration,
	}
	if stream {
		return snap, c.streamClient
	}
	return snap, c.httpClient
}

func (c *Client) openRequest(ctx context.Context, stream bool, method, reqPath string, reqBody any) (*http.Response, authSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	snap, hc := c.target(stream)
	if snap.baseURL == "" {
		return nil, snap, errors.New("missing admin API address")
	}
	u, err := url.Parse(snap.baseURL)
	if err != nil {
		return nil, snap, fmt.Errorf("invalid admin URL: %w", err)
	}
	if err := validateAdminURLSecurity(u); err != nil {
		return nil, snap, err
	}
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return nil, snap, fmt.Errorf("encode request: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, snap.baseURL+reqPath, bodyReader)
	if err != nil {
		return nil, snap, err
	}
	if snap.token != "" {
		req.Header.Set("Authorization", "Bearer "+snap.token)
	}
	if reqBody != nil || isMutatingMethod(method) {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, snap, c.redactErr(err)
	}
	return resp, snap, nil
}

func closeResponseBody(body io.ReadCloser, drain bool) {
	if body == nil {
		return
	}
	if drain {
		_, _ = io.Copy(io.Discard, io.LimitReader(body, maxDrainResponseBytes))
	}
	_ = body.Close()
}

func (c *Client) doJSON(ctx context.Context, method, reqPath string, reqBody, dst any) (authSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && !c.customHTTPClient && c.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	resp, snap, err := c.openRequest(ctx, false, method, reqPath, reqBody)
	if err != nil {
		return snap, err
	}
	drain := true
	defer func() {
		closeResponseBody(resp.Body, drain)
	}()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONResponseBytes))
	if err != nil {
		drain = false
		return snap, c.redactErr(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return snap, c.formatStatusError(resp.StatusCode, raw)
	}
	if dst == nil || len(bytes.TrimSpace(raw)) == 0 {
		return snap, nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return snap, fmt.Errorf("decode admin response: %w", err)
	}
	return snap, nil
}

func (c *Client) postNDJSON(ctx context.Context, reqPath string, reqBody any, onLine func([]byte) error) (authSnapshot, error) {
	resp, snap, err := c.openRequest(ctx, true, http.MethodPost, reqPath, reqBody)
	if err != nil {
		return snap, err
	}
	drain := false
	defer func() {
		closeResponseBody(resp.Body, drain)
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if readErr == nil {
			drain = true
		}
		return snap, c.formatStatusError(resp.StatusCode, body)
	}

	lr := &io.LimitedReader{R: resp.Body, N: maxStreamTotalBytes + 1}
	scanner := bufio.NewScanner(lr)
	scanner.Buffer(make([]byte, 0, 64*1024), maxStreamLineBytes)
	events := 0
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		events++
		if events > maxStreamEvents {
			return snap, fmt.Errorf("NDJSON stream exceeded %d events", maxStreamEvents)
		}
		if onLine != nil {
			if err := onLine(line); err != nil {
				if errors.Is(err, ErrStopStream) {
					return snap, nil
				}
				return snap, err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return snap, c.redactErr(err)
	}
	if lr.N <= 0 {
		return snap, fmt.Errorf("NDJSON stream exceeded %d bytes", maxStreamTotalBytes)
	}
	drain = true
	return snap, nil
}

func (c *Client) syncLogs(ctx context.Context, store *obs.LogStore) error {
	c.mu.RLock()
	sinceSeq := c.lastSeq
	startGen := c.cursorGen
	wasDisconnected := c.disconnected
	limit := c.logLimit
	c.mu.RUnlock()

	restarted := false
	if wasDisconnected && sinceSeq > 0 {
		latest, _, err := c.fetchLogs(ctx, 0, 1)
		if err == nil && (len(latest) == 0 || latest[0].Seq < sinceSeq) {
			sinceSeq = 0
			restarted = true
		}
	}

	for page := 0; page < maxLogSyncPages; page++ {
		entries, used, err := c.fetchLogs(ctx, sinceSeq, limit)
		if err != nil && page == 0 && errors.Is(err, ErrUnauthorized) && c.reloadStateForUnauthorized(used) {
			restarted = false
			c.mu.RLock()
			sinceSeq = c.lastSeq
			startGen = c.cursorGen
			c.mu.RUnlock()
			entries, _, err = c.fetchLogs(ctx, sinceSeq, limit)
		}
		if err != nil {
			c.markDisconnected(err)
			return err
		}
		c.ingestMu.Lock()
		c.mu.Lock()
		if page == 0 && restarted && c.cursorGen == startGen {
			c.cursorGen++
			startGen = c.cursorGen
			c.lastSeq = 0
		}
		sameGen := c.cursorGen == startGen
		committed := c.lastSeq
		c.mu.Unlock()
		if !sameGen {
			c.ingestMu.Unlock()
			break
		}
		prevSeq := sinceSeq
		for _, entry := range entries {
			if entry.Seq <= sinceSeq {
				continue
			}
			sinceSeq = entry.Seq
			if store != nil && entry.Seq > committed {
				store.IngestRemote(entry)
				committed = entry.Seq
			}
		}
		if sinceSeq > prevSeq {
			c.mu.Lock()
			if c.cursorGen == startGen && sinceSeq > c.lastSeq {
				c.lastSeq = sinceSeq
			}
			c.mu.Unlock()
		}
		c.ingestMu.Unlock()
		if len(entries) < limit || sinceSeq == 0 || sinceSeq == prevSeq {
			break
		}
	}

	c.mu.Lock()
	if c.cursorGen == startGen && sinceSeq > c.lastSeq {
		c.lastSeq = sinceSeq
	}
	c.disconnected = false
	c.lastErr = ""
	c.mu.Unlock()
	return nil
}

func (c *Client) fetchLogs(ctx context.Context, sinceSeq uint64, limit int) ([]obs.LogEntry, authSnapshot, error) {
	q := url.Values{}
	q.Set("since_seq", strconv.FormatUint(sinceSeq, 10))
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var entries []obs.LogEntry
	used, err := c.doJSON(ctx, http.MethodGet, "/api/v1/logs?"+q.Encode(), nil, &entries)
	if err != nil {
		return nil, used, err
	}
	return entries, used, nil
}

func (c *Client) sanitizeText(s string) string {
	var r *obs.Redactor
	if c != nil {
		r = c.redactor
	}
	return obs.SanitizeTerminal(r.StripSecrets(s))
}

func (c *Client) formatStatusError(statusCode int, raw []byte) *StatusError {
	msg := c.sanitizeText(extractErrorField(raw, http.StatusText(statusCode)))
	return &StatusError{
		StatusCode: statusCode,
		Message:    msg,
	}
}

type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

func (c *Client) redactErr(err error) error {
	if err == nil {
		return nil
	}
	return sanitizeErr(err, c.sanitizeText)
}

func sanitizeErr(err error, strip func(string) string) error {
	if err == nil {
		return nil
	}
	if ue, ok := err.(*url.Error); ok {
		return &url.Error{
			Op:  strip(ue.Op),
			URL: strip(ue.URL),
			Err: sanitizeErr(ue.Err, strip),
		}
	}
	rawMsg := err.Error()
	redacted := strip(rawMsg)
	if redacted == rawMsg {
		return err
	}
	if unwrapper, ok := err.(interface{ Unwrap() error }); ok {
		return &redactedError{
			msg: redacted,
			err: sanitizeErr(unwrapper.Unwrap(), strip),
		}
	}
	return errors.New(redacted)
}

func extractErrorField(body []byte, fallback string) string {
	var parsed struct {
		Error string `json:"error"`
	}
	if len(body) > 0 && json.Unmarshal(body, &parsed) == nil && strings.TrimSpace(parsed.Error) != "" {
		return strings.TrimSpace(parsed.Error)
	}
	if trimmed := strings.TrimSpace(string(body)); trimmed != "" {
		return trimmed
	}
	return fallback
}
