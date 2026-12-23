package server

import (
	"errors"
	"net/http"
	"net/http/pprof"
	"os"
	"path"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/usage"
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

func (s *Server) newAdminHost(loopbackOnly bool, startedAt time.Time) (*adminapi.Host, error) {
	if s.gate == nil || s.gate.tlsCfg == nil {
		return nil, errors.New("server admin listener requires a TLS identity")
	}
	return adminapi.NewHost(adminapi.HostConfig{
		Addr:           s.cfg.AdminAddr,
		LoopbackOnly:   loopbackOnly,
		Token:          s.adminToken,
		LocalMutualTLS: true,
		TLSConfig:      s.gate.tlsCfg,
		StateFile:      s.cfg.StateFile,
		BuildState: func(addr, scheme string) adminapi.RuntimeState {
			return adminapi.RuntimeState{
				PID:         os.Getpid(),
				AdminAddr:   addr,
				AdminScheme: scheme,
				CertPin:     s.CertPin(),
				Token:       s.adminToken,
				StartedAt:   startedAt,
			}
		},
		LogStore:     s.logStore,
		HonorPrivacy: true,
		SetLogLevel:  s.SetLogLevel,
		MaxBodyBytes: maxServerAdminBodyBytes,
		ErrorLog:     s.logger,
		OnServeError: func(serr error) {
			s.slog.Warn("[server] admin HTTP server exited", "err", serr.Error())
		},
		RegisterRoutes: s.registerAdminRoutes,
	})
}

func (s *Server) registerAdminRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/status", s.handleAdminStatus)
	mux.HandleFunc("/api/v1/link", s.handleAdminLink)
	mux.HandleFunc("/api/v1/traffic", s.handleTrafficCalendar)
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
}

func (s *Server) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequireReadOnlyMethod(w, r) {
		return
	}
	privacy, err := adminapi.ParseOptionalBoolQuery(r.URL.Query().Get("privacy"))
	if err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid privacy query parameter")
		return
	}
	var redactor *obs.Redactor
	if s.logStore != nil {
		redactor = s.logStore.Redactor()
	}
	adminapi.WriteJSON(w, http.StatusOK, s.Status().Redacted(redactor, privacy))
}

func (s *Server) handleTrafficCalendar(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	var change struct {
		Day *int `json:"reset_day"`
	}
	if err := adminapi.DecodeJSONBody(w, r, maxServerAdminBodyBytes, &change); err != nil || change.Day == nil {
		adminapi.WriteError(w, http.StatusBadRequest, "reset_day is required")
		return
	}
	if err := s.SetTrafficResetDay(*change.Day); err != nil {
		if errors.Is(err, usage.ErrInvalidDay) {
			adminapi.WriteError(w, http.StatusBadRequest, usage.ErrInvalidDay.Error())
		} else {
			adminapi.WriteError(w, http.StatusInternalServerError, "traffic schedule could not be saved")
		}
		return
	}
	adminapi.WriteJSON(w, http.StatusOK, change)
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
