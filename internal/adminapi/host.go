package adminapi

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

const (
	// DefaultAdminWriteTimeout is the default per-request write deadline enforced
	// on Admin API handlers via http.ResponseController. Individual streaming or
	// long-running routes may extend or override their deadline.
	DefaultAdminWriteTimeout = 35 * time.Second

	defaultHostMaxBodyBytes int64 = 4096
)

// HostConfig configures a shared Admin API HTTP/HTTPS server lifecycle host.
type HostConfig struct {
	Addr             string
	LoopbackOnly     bool
	Token            string
	RequireTokenFunc func(r *http.Request) bool
	TLSConfig        *tls.Config
	LocalMutualTLS   bool
	PublishState     func(RuntimeState) error
	StateFile        string
	BuildState       func(addr, scheme string) RuntimeState
	LogStore         *obs.LogStore
	HonorPrivacy     bool
	SetLogLevel      func(level string) error
	MaxBodyBytes     int64
	ErrorLog         *log.Logger
	OnServeError     func(error)
	RegisterRoutes   func(mux *http.ServeMux)
	WriteTimeout     time.Duration
}

// Host owns the shared Admin API HTTP/HTTPS server lifecycle: listener binding,
// optional TLS wrapping, Host/Bearer/JSON middleware, per-request
// write deadline enforcement, unified /api/v1/logs and /api/v1/log-level routes,
// runtime state file lease management, and graceful shutdown with serve-goroutine join.
type Host struct {
	addr           string
	loopbackOnly   bool
	token          string
	tlsConfig      *tls.Config
	localPin       string
	clientIdentity string
	publishState   func(RuntimeState) error
	stateFile      string
	buildState     func(addr, scheme string) RuntimeState
	logStore       *obs.LogStore
	honorPrivacy   bool
	setLogLevel    func(level string) error
	maxBodyBytes   int64
	onServeError   func(error)
	srv            *http.Server

	mu        sync.Mutex
	ln        net.Listener
	lease     *StateLease
	started   bool
	closed    bool
	serveDone chan struct{}
	closeDone chan struct{}
	closeErr  error
}

// NewHost validates cfg and constructs an Admin API Host ready to bind via
// Start/StartWithListener or inspect via Handler.
func NewHost(cfg HostConfig) (*Host, error) {
	if cfg.PublishState != nil && cfg.StateFile != "" {
		return nil, errors.New("specify only one protected admin state destination")
	}
	if cfg.Token != "" && strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("admin host token must not be whitespace-only")
	}
	if cfg.LoopbackOnly {
		if err := ValidateLoopbackAdminConfig(cfg.Addr); err != nil {
			return nil, err
		}
	} else {
		if strings.TrimSpace(cfg.Addr) != "" {
			if _, _, err := net.SplitHostPort(strings.TrimSpace(cfg.Addr)); err != nil {
				return nil, fmt.Errorf("invalid non-loopback admin address %q: %w", cfg.Addr, err)
			}
		}
		if strings.TrimSpace(cfg.Token) == "" {
			return nil, errors.New("non-loopback admin host requires a non-empty token")
		}
		if cfg.TLSConfig == nil {
			return nil, errors.New("non-loopback admin host requires TLSConfig")
		}
	}

	var tlsCfg *tls.Config
	var pin, identity string
	if cfg.LocalMutualTLS && cfg.LoopbackOnly {
		var err error
		tlsCfg, pin, identity, err = localTLS(cfg.TLSConfig)
		if err != nil {
			return nil, fmt.Errorf("prepare local admin TLS: %w", err)
		}
	} else if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
	}
	if tlsCfg != nil {
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		tlsCfg.NextProtos = []string{"http/1.1"}
	}

	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultAdminWriteTimeout
	}
	maxBodyBytes := cfg.MaxBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultHostMaxBodyBytes
	}

	h := &Host{
		addr:           strings.TrimSpace(cfg.Addr),
		loopbackOnly:   cfg.LoopbackOnly,
		token:          strings.TrimSpace(cfg.Token),
		tlsConfig:      tlsCfg,
		localPin:       pin,
		clientIdentity: identity,
		publishState:   cfg.PublishState,
		stateFile:      strings.TrimSpace(cfg.StateFile),
		buildState:     cfg.BuildState,
		logStore:       cfg.LogStore,
		honorPrivacy:   cfg.HonorPrivacy,
		setLogLevel:    cfg.SetLogLevel,
		maxBodyBytes:   maxBodyBytes,
		onServeError:   cfg.OnServeError,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/logs", h.handleLogs)
	mux.HandleFunc("/api/v1/log-level", h.handleLogLevel)
	if cfg.RegisterRoutes != nil {
		cfg.RegisterRoutes(mux)
	}

	inner := Middleware(MiddlewareOptions{
		LoopbackOnly:     cfg.LoopbackOnly,
		Token:            h.token,
		RequireTokenFunc: cfg.RequireTokenFunc,
	}, mux)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTimeout))
		inner.ServeHTTP(w, r)
	})

	h.srv = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      0, // check:allow-write-timeout-zero (per-request ResponseController deadline enforced by Host)
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
		ErrorLog:          cfg.ErrorLog,
	}
	return h, nil
}

// Handler returns the configured HTTP handler (with middleware and per-request
// write deadline wrapper) for use in httptest or custom servers.
func (h *Host) Handler() http.Handler {
	if h == nil || h.srv == nil {
		return nil
	}
	return h.srv.Handler
}

// Addr returns the bound listener address, or nil if the host has not started.
func (h *Host) Addr() net.Addr {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	ln := h.ln
	h.mu.Unlock()
	if ln == nil {
		return nil
	}
	return ln.Addr()
}

func (h *Host) wrapListener(ln net.Listener) net.Listener {
	if h.tlsConfig == nil {
		return ln
	}
	return tls.NewListener(ln, h.tlsConfig.Clone())
}

// Start binds a TCP listener on HostConfig.Addr and serves requests until Close.
func (h *Host) Start() error {
	if h == nil {
		return errors.New("nil admin host")
	}
	if h.addr == "" {
		return errors.New("empty admin listen address")
	}
	ln, err := net.Listen("tcp", h.addr)
	if err != nil {
		return err
	}
	return h.StartWithListener(ln)
}

// VerifyLoopbackListenerAddr checks that addr represents a bound IP whose
// unmapped address is loopback, failing closed on wildcard, non-IP, or external
// bindings (for example when "localhost" resolved non-loopback).
func VerifyLoopbackListenerAddr(addr net.Addr) error {
	if addr == nil {
		return errors.New("loopback listener check: nil address")
	}
	if ta, ok := addr.(*net.TCPAddr); ok && ta != nil {
		ip, ok := netip.AddrFromSlice(ta.IP)
		if !ok || !ip.Unmap().IsLoopback() {
			return fmt.Errorf("loopback listener check: bound address %q is not loopback", addr.String())
		}
		return nil
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return fmt.Errorf("loopback listener check: parse %q: %w", addr.String(), err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return fmt.Errorf("loopback listener check: bound address %q is not loopback", addr.String())
	}
	return nil
}

// StartWithListener wraps rawLn with TLS when configured, acquires any
// configured RuntimeState lease, and begins serving in a background goroutine.
func (h *Host) StartWithListener(rawLn net.Listener) error {
	if h == nil {
		return errors.New("nil admin host")
	}
	if rawLn == nil {
		return errors.New("nil admin listener")
	}
	if h.loopbackOnly {
		if err := VerifyLoopbackListenerAddr(rawLn.Addr()); err != nil {
			_ = rawLn.Close()
			return err
		}
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = rawLn.Close()
		return errors.New("admin host closed")
	}
	if h.started {
		h.mu.Unlock()
		_ = rawLn.Close()
		return errors.New("admin host already started")
	}

	ln := h.wrapListener(rawLn)
	scheme := "http"
	if h.tlsConfig != nil {
		scheme = "https"
	}

	var lease *StateLease
	if h.stateFile != "" || h.publishState != nil {
		var st RuntimeState
		if h.buildState != nil {
			st = h.buildState(ln.Addr().String(), scheme)
		} else {
			st = RuntimeState{
				PID:         os.Getpid(),
				AdminAddr:   ln.Addr().String(),
				AdminScheme: scheme,
				Token:       h.token,
				StartedAt:   time.Now().UTC(),
			}
		}
		if h.clientIdentity != "" {
			st.CertPin = h.localPin
			st.ClientIdentity = h.clientIdentity
		}
		var err error
		if h.publishState != nil {
			err = h.publishState(st)
		} else {
			lease, err = AcquireRuntimeState(h.stateFile, st)
		}
		if err != nil {
			h.mu.Unlock()
			_ = ln.Close()
			return err
		}
	}

	done := make(chan struct{})
	h.ln = ln
	h.lease = lease
	h.started = true
	h.serveDone = done
	h.mu.Unlock()

	go func() {
		defer close(done)
		if serr := h.srv.Serve(ln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			if h.onServeError != nil {
				h.onServeError(serr)
			} else if h.srv.ErrorLog != nil {
				h.srv.ErrorLog.Printf("admin HTTP server exited: %v", serr)
			}
		}
	}()
	return nil
}

// Close gracefully shuts down the Admin API HTTP server (2s timeout, falling
// back to immediate Close), joins the serve goroutine, and releases any
// acquired RuntimeState lease. Close is idempotent.
func (h *Host) Close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	if h.closed {
		done := h.closeDone
		h.mu.Unlock()
		if done != nil {
			<-done
		}
		return h.closeErr
	}
	h.closed = true
	closeDone := make(chan struct{})
	h.closeDone = closeDone
	started := h.started
	serveDone := h.serveDone
	lease := h.lease
	h.lease = nil
	h.mu.Unlock()

	defer close(closeDone)

	if started && h.srv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if serr := h.srv.Shutdown(shutCtx); serr != nil {
			_ = h.srv.Close()
		}
		cancel()
		if serveDone != nil {
			<-serveDone
		}
	}

	if lease != nil {
		h.closeErr = lease.Release()
	}
	return h.closeErr
}

func (h *Host) handleLogs(w http.ResponseWriter, r *http.Request) {
	if !RequireReadOnlyMethod(w, r) {
		return
	}
	q, err := ParseLogsQuery(r)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.logStore == nil {
		WriteError(w, http.StatusInternalServerError, "log store unavailable")
		return
	}

	entries := h.logStore.QuerySince(q.Level, q.SinceSeq, q.Limit)
	privacy := h.honorPrivacy && q.Privacy
	redactor := h.logStore.Redactor()
	out := make([]obs.LogEntry, len(entries))
	for i, e := range entries {
		out[i] = redactor.RedactEntry(e, privacy)
	}
	WriteJSON(w, http.StatusOK, out)
}

func (h *Host) handleLogLevel(w http.ResponseWriter, r *http.Request) {
	if !RequirePostMethod(w, r) {
		return
	}
	var req struct {
		Level string `json:"level"`
	}
	if err := DecodeJSONBody(w, r, h.maxBodyBytes, &req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var err error
	switch {
	case h.setLogLevel != nil:
		err = h.setLogLevel(req.Level)
	case h.logStore != nil:
		err = h.logStore.SetLevelString(req.Level)
	default:
		WriteError(w, http.StatusInternalServerError, "log store unavailable")
		return
	}
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	norm := strings.ToLower(strings.TrimSpace(req.Level))
	if h.logStore != nil {
		norm = strings.ToLower(strings.TrimSpace(h.logStore.Level().String()))
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"level":     norm,
		"log_level": norm,
	})
}
