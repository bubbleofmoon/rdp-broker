package server

import (
	"errors"
	"net/http"
	"net/http/pprof"
	"path"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

const maxServerAdminBodyBytes = 4096

func validateAdminConfig(adminAddr, adminToken string, pprofEnabled bool) (loopbackOnly bool, err error) {
	if strings.TrimSpace(adminAddr) == "" {
		if pprofEnabled {
			return false, errors.New("-pprof requires -admin to be set")
		}
		return false, nil
	}
	return adminapi.ValidateAdminConfig(adminAddr, adminToken)
}

func isLegacyUnauthenticatedReadRoute(p string) bool {
	return p == "/api/v1/status" || p == "/api/v1/logs"
}

func (s *Server) newAdminHTTPServer(loopbackOnly bool) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", s.handleAdminStatus)
	mux.HandleFunc("/api/v1/logs", s.handleAdminLogs)
	mux.HandleFunc("/api/v1/log-level", s.handleAdminLogLevel)
	mux.HandleFunc("/api/v1/link", s.handleAdminLink)
	if s.cfg.Pprof {
		mux.HandleFunc("/debug/pprof/cmdline", http.NotFound)
		mux.HandleFunc("/debug/pprof/cmdline/", http.NotFound)
		mux.HandleFunc("/debug/pprof/", func(w http.ResponseWriter, r *http.Request) {
			cleaned := strings.ToLower(path.Clean(r.URL.Path))
			if cleaned == "/debug/pprof/cmdline" || strings.HasPrefix(cleaned, "/debug/pprof/cmdline/") {
				http.NotFound(w, r)
				return
			}
			pprof.Index(w, r)
		})
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	}

	handler := adminapi.Middleware(adminapi.MiddlewareOptions{
		LoopbackOnly: loopbackOnly,
		Token:        s.adminToken,
		RequireTokenFunc: func(r *http.Request) bool {
			if s.adminRequireTokenForReads {
				return true
			}
			return !isLegacyUnauthenticatedReadRoute(r.URL.Path)
		},
	}, mux)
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

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequireReadOnlyMethod(w, r) {
		return
	}
	adminapi.WriteJSON(w, http.StatusOK, s.Status())
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequireReadOnlyMethod(w, r) {
		return
	}
	q, err := adminapi.ParseLogsQuery(r)
	if err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	entries := s.logStore.QuerySince(q.Level, q.SinceSeq, q.Limit)
	redactor := s.logStore.Redactor()
	out := make([]obs.LogEntry, len(entries))
	for i, e := range entries {
		out[i] = redactor.RedactEntry(e, false)
	}
	adminapi.WriteJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminLogLevel(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	var req struct {
		Level string `json:"level"`
	}
	if err := adminapi.DecodeJSONBody(w, r, maxServerAdminBodyBytes, &req); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := s.SetLogLevel(req.Level); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	normalized := strings.ToLower(strings.TrimSpace(s.logStore.Level().String()))
	adminapi.WriteJSON(w, http.StatusOK, map[string]string{"level": normalized})
}

func (s *Server) handleAdminLink(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	var req struct {
		Host string `json:"host"`
	}
	if err := adminapi.DecodeJSONBody(w, r, maxServerAdminBodyBytes, &req); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	link, publicHost, err := s.buildConnectionLink(req.Host)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrPublicHostUnresolved) {
			status = http.StatusUnprocessableEntity
		}
		adminapi.WriteError(w, status, err.Error())
		return
	}
	adminapi.WriteJSON(w, http.StatusOK, map[string]string{
		"link":        link,
		"public_host": publicHost,
	})
}
