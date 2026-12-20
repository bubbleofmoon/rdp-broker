package client

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
)

func (c *Client) newAdminHost(socksAddr string) (*adminapi.Host, error) {
	return adminapi.NewHost(adminapi.HostConfig{
		Addr:           c.cfg.AdminAddr,
		LoopbackOnly:   c.adminLoopback,
		Token:          c.adminToken,
		StateFile:      c.cfg.StateFile,
		LocalMutualTLS: true,
		PublishState:   c.cfg.PublishState,
		BuildState: func(addr, scheme string) adminapi.RuntimeState {
			return adminapi.RuntimeState{
				PID:         os.Getpid(),
				AdminAddr:   addr,
				AdminScheme: scheme,
				Token:       c.adminToken,
				SOCKSAddr:   socksAddr,
				ExecID:      adminapi.CurrentExecID(),
				StartedAt:   time.Now().UTC(),
			}
		},
		LogStore:     c.logStore,
		HonorPrivacy: true,
		SetLogLevel:  c.SetLogLevel,
		MaxBodyBytes: maxClientAdminBodyBytes,
		ErrorLog:     c.logger,
		OnServeError: func(serr error) {
			c.slog.Warn("[client] admin HTTP server exited", "err", serr.Error())
		},
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("/api/v1/status", c.handleAdminStatus)
			mux.HandleFunc("/api/v1/reconnect", c.handleAdminReconnect)
			mux.HandleFunc("/api/v1/preflight", c.handleAdminPreflight)
			mux.HandleFunc("/api/v1/speedtest", c.handleAdminSpeedTest)
			mux.HandleFunc("/api/v1/diag-export", c.handleAdminDiagExport)
			if c.history != nil {
				mux.HandleFunc("/api/v1/diagnostic-history", c.handleHistory)
			}
			mux.HandleFunc("/api/v1/shutdown", c.handleAdminShutdown)
		},
	})
}

// RestartExitCode is returned by client -daemon when POST /api/v1/shutdown
// receives {"restart": true}, signalling service supervisors (systemd
// Restart=on-failure, launchd SuccessfulExit=false, Task Scheduler
// RestartOnFailure) to restart the daemon on the updated binary.
const RestartExitCode = 75

const maxClientAdminBodyBytes = 1 << 20

func (c *Client) deriveAdminContext(r *http.Request) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(r.Context())
	go func() {
		select {
		case <-c.closed:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func (c *Client) tryBeginActiveTest() bool {
	return c.activeTest.CompareAndSwap(false, true)
}

func (c *Client) endActiveTest() {
	c.activeTest.Store(false)
}

func (c *Client) handleAdminStatus(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequireReadOnlyMethod(w, r) {
		return
	}
	privacy, err := adminapi.ParseOptionalBoolQuery(r.URL.Query().Get("privacy"))
	if err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid privacy parameter")
		return
	}
	adminapi.WriteJSON(w, http.StatusOK, c.Snapshot().Redacted(c.logStore.Redactor(), privacy))
}

func (c *Client) handleAdminReconnect(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	var req struct{}
	if err := adminapi.DecodeJSONBody(w, r, maxClientAdminBodyBytes, &req); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := c.Reconnect(); err != nil {
		msg := c.logStore.Redactor().SanitizeError(err)
		if errors.Is(err, net.ErrClosed) {
			adminapi.WriteError(w, http.StatusServiceUnavailable, msg)
			return
		}
		adminapi.WriteError(w, http.StatusInternalServerError, msg)
		return
	}
	adminapi.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": "reconnecting",
	})
}

func (c *Client) handleAdminPreflight(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	privacy, err := adminapi.ParseOptionalBoolQuery(r.URL.Query().Get("privacy"))
	if err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid privacy parameter")
		return
	}
	var opts PreflightOptions
	if err := adminapi.DecodeJSONBody(w, r, maxClientAdminBodyBytes, &opts); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := opts.Validate(); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, c.logStore.Redactor().SanitizeError(err))
		return
	}
	if !c.tryBeginActiveTest() {
		adminapi.WriteError(w, http.StatusConflict, "preflight or speedtest already in progress")
		return
	}
	defer c.endActiveTest()

	stageTimeout := opts.Timeout
	if stageTimeout <= 0 {
		stageTimeout = defaultPreflightStageTimeout
	}
	preflightWriteBudget := 5*stageTimeout + 10*time.Second
	if preflightWriteBudget < adminapi.DefaultAdminWriteTimeout {
		preflightWriteBudget = adminapi.DefaultAdminWriteTimeout
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(preflightWriteBudget))

	ctx, cancel := c.deriveAdminContext(r)
	defer cancel()

	report := c.RunPreflight(ctx, opts).Redacted(c.logStore.Redactor(), privacy)
	adminapi.WriteJSON(w, http.StatusOK, report)
}

func (c *Client) handleAdminSpeedTest(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	privacy, err := adminapi.ParseOptionalBoolQuery(r.URL.Query().Get("privacy"))
	if err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid privacy parameter")
		return
	}
	var opts SpeedTestOptions
	if err := adminapi.DecodeJSONBody(w, r, maxClientAdminBodyBytes, &opts); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := opts.Validate(); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, c.logStore.Redactor().SanitizeError(err))
		return
	}
	if !c.tryBeginActiveTest() {
		adminapi.WriteError(w, http.StatusConflict, "preflight or speedtest already in progress")
		return
	}
	defer c.endActiveTest()

	const speedTestWriteTimeout = 10 * time.Second

	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(speedTestWriteTimeout))
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}

	ctx, cancel := c.deriveAdminContext(r)
	defer cancel()

	var writeMu sync.Mutex
	var streamClosed bool
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	writeEvent := func(ev SpeedTestStreamEvent) {
		writeMu.Lock()
		defer writeMu.Unlock()
		if streamClosed || r.Context().Err() != nil || ctx.Err() != nil {
			return
		}
		_ = rc.SetWriteDeadline(time.Now().Add(speedTestWriteTimeout))
		if err := enc.Encode(ev); err != nil {
			streamClosed = true
			cancel()
			return
		}
		if err := rc.Flush(); err != nil {
			streamClosed = true
			cancel()
			return
		}
	}

	redactor := c.logStore.Redactor()
	report := c.RunSpeedTest(ctx, opts, func(p SpeedTestProgress) {
		cp := p
		cp.Message = redactor.RedactText(cp.Message, privacy)
		writeEvent(SpeedTestStreamEvent{
			Type:     "progress",
			Progress: &cp,
		})
	}).Redacted(redactor, privacy)
	writeEvent(SpeedTestStreamEvent{
		Type:   "report",
		Report: &report,
	})
}

func (c *Client) handleAdminDiagExport(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	var opts DiagnosticBundleOptions
	if err := adminapi.DecodeJSONBody(w, r, maxClientAdminBodyBytes, &opts); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	bundle := c.BuildDiagnosticBundle(opts)
	adminapi.WriteJSON(w, http.StatusOK, bundle)
}

func (c *Client) handleAdminShutdown(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	restartQuery, err := adminapi.ParseOptionalBoolQuery(r.URL.Query().Get("restart"))
	if err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid restart query parameter")
		return
	}
	var req struct {
		Restart bool `json:"restart"`
	}
	if err := adminapi.DecodeJSONBody(w, r, maxClientAdminBodyBytes, &req); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	restart := restartQuery || req.Restart
	firstCall := false
	c.shutdownOnce.Do(func() {
		firstCall = true
		if restart {
			c.restartRequested.Store(true)
			c.slog.Info("[client] restart-on-shutdown requested via Admin API")
		} else {
			c.slog.Info("[client] shutdown requested via Admin API")
		}
		adminapi.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"status":  "shutting_down",
			"restart": restart,
		})
		_ = http.NewResponseController(w).Flush()
		go func() {
			_ = c.Close()
		}()
	})
	if !firstCall {
		adminapi.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"status":  "shutting_down",
			"restart": c.restartRequested.Load(),
		})
	}
}

func (c *Client) handleHistory(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	var req struct {
		Action history.Action `json:"action"`
	}
	if err := adminapi.DecodeJSONBody(w, r, 256, &req); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid history request")
		return
	}
	report, err := c.ManageHistory(req.Action)
	if err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "history request failed, check storage and permissions")
		return
	}
	adminapi.WriteJSON(w, http.StatusOK, report)
}
