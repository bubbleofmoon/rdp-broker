package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

func validateAdminConfig(adminAddr, adminToken string, pprofEnabled bool) (loopbackOnly bool, err error) {
	addr := strings.TrimSpace(adminAddr)
	if addr == "" {
		if pprofEnabled {
			return false, errors.New("-pprof requires -admin to be set")
		}
		return false, nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false, fmt.Errorf("invalid -admin address %q: %w", adminAddr, err)
	}
	if !validPortString(port) {
		return false, fmt.Errorf("invalid -admin port %q", port)
	}
	loopbackOnly = isLoopbackAdminHost(host)
	if !loopbackOnly && strings.TrimSpace(adminToken) == "" {
		return false, fmt.Errorf("non-loopback -admin %q requires a non-empty -admin-token", adminAddr)
	}
	return loopbackOnly, nil
}

func validPortString(port string) bool {
	if port == "" {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 0 && n <= 65535
}

func isLoopbackAdminHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

func isLoopbackRequestHost(rawHost string) bool {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return false
	}
	if strings.HasPrefix(h, "[") {
		if strings.HasSuffix(h, "]") {
			return isLoopbackAdminHost(h[1 : len(h)-1])
		}
		host, port, err := net.SplitHostPort(h)
		if err != nil || !validPortString(port) {
			return false
		}
		return isLoopbackAdminHost(host)
	}
	if strings.Count(h, ":") == 1 {
		host, port, err := net.SplitHostPort(h)
		if err != nil || !validPortString(port) {
			return false
		}
		return isLoopbackAdminHost(host)
	}
	return isLoopbackAdminHost(h)
}

func validLogQueryLevel(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "debug", "info", "warn", "warning", "error":
		return true
	default:
		return false
	}
}

func (s *Server) newAdminHTTPServer(loopbackOnly bool) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", s.handleAdminStatus)
	mux.HandleFunc("/api/v1/logs", s.handleAdminLogs)
	if s.cfg.Pprof {
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	}

	handler := s.wrapAdminMiddleware(mux, loopbackOnly)
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
		ErrorLog:          s.logger,
	}
}

func (s *Server) wrapAdminMiddleware(next http.Handler, loopbackOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if loopbackOnly && !isLoopbackRequestHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if s.cfg.AdminToken != "" {
			if !bearerTokenMatches(r.Header.Get("Authorization"), s.cfg.AdminToken) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func bearerTokenMatches(authHeader, wantToken string) bool {
	const prefix = "Bearer "
	if len(authHeader) < len(prefix) || !strings.EqualFold(authHeader[:len(prefix)], prefix) {
		return false
	}
	got := authHeader[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(got), []byte(wantToken)) == 1
}

func requireReadOnlyMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}
	writeJSON(w, s.Status())
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}
	q := r.URL.Query()
	level := strings.TrimSpace(q.Get("level"))
	if !validLogQueryLevel(level) {
		http.Error(w, "invalid level parameter", http.StatusBadRequest)
		return
	}
	limit := 0
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 0 {
			http.Error(w, "invalid limit parameter", http.StatusBadRequest)
			return
		}
		limit = n
	}

	entries := s.logStore.Query(level, limit)
	redactor := s.logStore.Redactor()
	out := make([]obs.LogEntry, len(entries))
	for i, e := range entries {
		out[i] = redactor.RedactEntry(e, false)
	}
	writeJSON(w, out)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
