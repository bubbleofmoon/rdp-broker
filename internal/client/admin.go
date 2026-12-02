package client

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

const defaultClientAdminWriteTimeout = 35 * time.Second

func (c *Client) newAdminHTTPServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", c.handleAdminStatus)
	mux.HandleFunc("/api/v1/logs", c.handleAdminLogs)
	mux.HandleFunc("/api/v1/reconnect", c.handleAdminReconnect)
	mux.HandleFunc("/api/v1/log-level", c.handleAdminLogLevel)
	mux.HandleFunc("/api/v1/preflight", c.handleAdminPreflight)
	mux.HandleFunc("/api/v1/speedtest", c.handleAdminSpeedTest)
	mux.HandleFunc("/api/v1/diag-export", c.handleAdminDiagExport)
	mux.HandleFunc("/api/v1/shutdown", c.handleAdminShutdown)

	boundedMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(defaultClientAdminWriteTimeout))
		mux.ServeHTTP(w, r)
	})

	handler := adminapi.Middleware(adminapi.MiddlewareOptions{
		LoopbackOnly: c.adminLoopback,
		Token:        c.adminToken,
		// Require Bearer auth on every client Admin API route.
		RequireTokenFunc: nil,
	}, boundedMux)

	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      0, // check:allow-write-timeout-zero (handlers enforce per-request ResponseController deadlines).
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
		ErrorLog:          c.logger,
	}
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

func (c *Client) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequireReadOnlyMethod(w, r) {
		return
	}
	q, err := adminapi.ParseLogsQuery(r)
	if err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	entries := c.logStore.QuerySince(q.Level, q.SinceSeq, q.Limit)
	redactor := c.logStore.Redactor()
	out := make([]obs.LogEntry, len(entries))
	for i, e := range entries {
		out[i] = redactor.RedactEntry(e, q.Privacy)
	}
	adminapi.WriteJSON(w, http.StatusOK, out)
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
		if errors.Is(err, net.ErrClosed) {
			adminapi.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		adminapi.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	adminapi.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": "reconnecting",
	})
}

func (c *Client) handleAdminLogLevel(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	var req struct {
		Level string `json:"level"`
	}
	if err := adminapi.DecodeJSONBody(w, r, maxClientAdminBodyBytes, &req); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := c.SetLogLevel(req.Level); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	adminapi.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"log_level": strings.ToLower(c.logStore.Level().String()),
	})
}

func (c *Client) handleAdminPreflight(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	var opts PreflightOptions
	if err := adminapi.DecodeJSONBody(w, r, maxClientAdminBodyBytes, &opts); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := opts.Validate(); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, err.Error())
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
	if preflightWriteBudget < defaultClientAdminWriteTimeout {
		preflightWriteBudget = defaultClientAdminWriteTimeout
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(preflightWriteBudget))

	ctx, cancel := c.deriveAdminContext(r)
	defer cancel()

	report := c.RunPreflight(ctx, opts)
	adminapi.WriteJSON(w, http.StatusOK, report)
}

func (c *Client) handleAdminSpeedTest(w http.ResponseWriter, r *http.Request) {
	if !adminapi.RequirePostMethod(w, r) {
		return
	}
	var opts SpeedTestOptions
	if err := adminapi.DecodeJSONBody(w, r, maxClientAdminBodyBytes, &opts); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := opts.Validate(); err != nil {
		adminapi.WriteError(w, http.StatusBadRequest, err.Error())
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

	report := c.RunSpeedTest(ctx, opts, func(p SpeedTestProgress) {
		cp := p
		writeEvent(SpeedTestStreamEvent{
			Type:     "progress",
			Progress: &cp,
		})
	})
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
