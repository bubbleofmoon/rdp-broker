package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

const (
	defaultRemoteHTTPTimeout    = 5 * time.Second
	defaultRemoteLogLimit       = 500
	unsupportedUploadComparison = "Update the background client to compare uploads."
)

// RemoteClient adapts a running client daemon's loopback Admin API to the
// unified tui.Client interface for attach sessions.
type RemoteClient struct {
	api         *adminapi.Client
	localExecID string
	logStore    *obs.LogStore

	syncMu sync.Mutex

	mu   sync.RWMutex
	snap client.ClientStatusSnapshot
}

// NewRemoteClient constructs a RemoteClient configured from cfg.
func NewRemoteClient(cfg adminapi.ClientConfig) (*RemoteClient, error) {
	stateFile := strings.TrimSpace(cfg.StateFile)
	adminAddr := strings.TrimSpace(cfg.AdminAddr)
	token := strings.TrimSpace(cfg.Token)
	if cfg.Token != "" && token == "" {
		return nil, errors.New("remote client Token must not be whitespace-only")
	}
	if stateFile == "" && adminAddr == "" {
		return nil, errors.New("remote client requires StateFile or AdminAddr")
	}
	if adminAddr != "" && token == "" {
		return nil, errors.New("remote client with explicit AdminAddr requires Token")
	}

	store := obs.NewLogStore(obs.LogStoreOptions{
		Level:    slog.LevelInfo,
		Redactor: cfg.Redactor,
	})
	allowStateReload := (stateFile != "" || cfg.LoadState != nil) && (adminAddr == "" || cfg.AllowStateReload)

	apiCfg := cfg
	apiCfg.AdminAddr = adminAddr
	apiCfg.Token = token
	apiCfg.ExplicitToken = cfg.ExplicitToken || (token != "" && !allowStateReload)
	apiCfg.StateFile = stateFile
	apiCfg.AllowStateReload = allowStateReload
	if apiCfg.Timeout <= 0 {
		apiCfg.Timeout = defaultRemoteHTTPTimeout
	}
	if apiCfg.LogLimit <= 0 {
		apiCfg.LogLimit = defaultRemoteLogLimit
	}
	apiCfg.Redactor = store.Redactor()

	api, err := adminapi.NewClient(apiCfg)
	if err != nil {
		return nil, err
	}

	return &RemoteClient{
		api: api,
		// Resolve our executable once, before rendering or input handling.
		localExecID: adminapi.CurrentExecID(),
		logStore:    store,
	}, nil
}

// Close releases any idle HTTP transport resources held by RemoteClient.
func (r *RemoteClient) Close() {
	if r != nil && r.api != nil {
		r.api.Close()
	}
}

// Snapshot returns the latest cached ClientStatusSnapshot without blocking on
// network I/O.
func (r *RemoteClient) Snapshot() client.ClientStatusSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snap
}

// LogStore returns the local log store populated from cursor-polled daemon logs.
func (r *RemoteClient) LogStore() *obs.LogStore {
	return r.logStore
}

// AttachMode reports true for RemoteClient attach sessions.
func (r *RemoteClient) AttachMode() bool {
	return true
}

// Disconnected reports whether the most recent Admin API poll failed.
func (r *RemoteClient) Disconnected() bool {
	return r.api.Disconnected()
}

func (r *RemoteClient) applySnapshot(snap client.ClientStatusSnapshot) {
	if snap.LogLevel != "" {
		_ = r.logStore.SetLevelString(snap.LogLevel)
	}
	r.mu.Lock()
	r.snap = snap
	r.mu.Unlock()
}

// SyncStatus polls GET /api/v1/status without fetching incremental logs.
func (r *RemoteClient) SyncStatus(ctx context.Context) error {
	r.syncMu.Lock()
	defer r.syncMu.Unlock()

	snap, err := adminapi.SyncStatusOnly[client.ClientStatusSnapshot](ctx, r.api, adminapi.SyncOptions[client.ClientStatusSnapshot]{
		FailOnReloadErr: true,
		StartedAt:       func(s client.ClientStatusSnapshot) time.Time { return s.StartedAt },
	})
	if err != nil {
		return err
	}
	r.applySnapshot(snap)
	return nil
}

// Sync polls GET /api/v1/status and cursor-based GET /api/v1/logs, reloading
// the runtime state file when disconnected so restarted daemons reattach
// automatically.
func (r *RemoteClient) Sync(ctx context.Context) error {
	r.syncMu.Lock()
	defer r.syncMu.Unlock()

	snap, err := adminapi.SyncStatusAndLogs[client.ClientStatusSnapshot](ctx, r.api, adminapi.SyncOptions[client.ClientStatusSnapshot]{
		LogStore:        r.logStore,
		FailOnReloadErr: true,
		StartedAt:       func(s client.ClientStatusSnapshot) time.Time { return s.StartedAt },
	})
	if err != nil {
		return err
	}
	r.applySnapshot(snap)
	return nil
}

// Reconnect triggers POST /api/v1/reconnect on the running client daemon.
func (r *RemoteClient) Reconnect() error {
	return r.api.DoJSON(context.Background(), http.MethodPost, "/api/v1/reconnect", struct{}{}, nil)
}

// SetLogLevel updates the daemon's log verbosity via POST /api/v1/log-level.
func (r *RemoteClient) SetLogLevel(level string) error {
	resolved, err := setRemoteLogLevel(context.Background(), r.api, r.logStore, level)
	if err != nil {
		return err
	}

	r.mu.Lock()
	r.snap.LogLevel = resolved
	r.mu.Unlock()
	return nil
}

func setRemoteLogLevel(ctx context.Context, api *adminapi.Client, logStore *obs.LogStore, level string) (string, error) {
	var resp struct {
		Level    string `json:"level"`
		LogLevel string `json:"log_level"`
	}
	if err := api.DoJSON(ctx, http.MethodPost, "/api/v1/log-level", map[string]string{"level": level}, &resp); err != nil {
		return "", err
	}
	resolved := strings.ToLower(strings.TrimSpace(resp.LogLevel))
	if resolved == "" {
		resolved = strings.ToLower(strings.TrimSpace(resp.Level))
	}
	if resolved == "" {
		return "", errors.New("admin /api/v1/log-level response missing level")
	}
	if err := logStore.SetLevelString(resolved); err != nil {
		return "", fmt.Errorf("admin /api/v1/log-level returned invalid level %q: %w", resolved, err)
	}
	return resolved, nil
}

// RunPreflight executes POST /api/v1/preflight on the daemon and surfaces any
// HTTP 409 Conflict or transport errors as a failing PreflightReport stage.
func (r *RemoteClient) RunPreflight(ctx context.Context, opts client.PreflightOptions) client.PreflightReport {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	serverAddr := r.Snapshot().ServerAddr
	var rep client.PreflightReport
	err := r.api.DoJSON(ctx, http.MethodPost, "/api/v1/preflight", opts, &rep)
	if err != nil {
		if errors.Is(err, adminapi.ErrConflict) {
			msg := statusErrorMessage(err, "preflight or speedtest already in progress")
			conflictRep := preflightErrorReport(serverAddr, opts.Target, fmt.Sprintf("409 Conflict: %s", msg), "Wait for the active preflight or speed test on the daemon to finish, then retry.")
			conflictRep.Conflict = true
			return conflictRep
		}
		var se *adminapi.StatusError
		if errors.As(err, &se) {
			return preflightErrorReport(serverAddr, opts.Target, err.Error(), "")
		}
		return preflightErrorReport(serverAddr, opts.Target, fmt.Sprintf("admin request failed: %v", err), "Check daemon connectivity or press q to detach.")
	}
	return rep
}

// RunSpeedTest streams NDJSON progress and final report events from
// POST /api/v1/speedtest, propagating ctx cancellation cleanly and surfacing
// HTTP 409 Conflict clearly.
func (r *RemoteClient) RunSpeedTest(ctx context.Context, opts client.SpeedTestOptions, onProgress func(client.SpeedTestProgress)) client.SpeedTestReport {
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	ctx, cancel = context.WithTimeout(ctx, client.MaxSpeedTestTimeout+15*time.Second)
	defer cancel()
	snap := r.Snapshot()
	serverAddr := snap.ServerAddr
	// Legacy daemons ignore unknown JSON fields. Do not send an opt-in
	// request unless the current daemon explicitly advertises support.
	if opts.CompareUploads && !snap.SupportsUploadComparison {
		return client.SpeedTestReport{ServerAddr: serverAddr, SingleUpload: client.ThroughputResult{Error: unsupportedUploadComparison}}
	}
	var finalReport *client.SpeedTestReport

	err := r.api.PostNDJSON(ctx, "/api/v1/speedtest", opts, func(line []byte) error {
		var ev client.SpeedTestStreamEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return fmt.Errorf("decode speedtest event: %w", err)
		}
		switch ev.Type {
		case "progress":
			if ev.Progress != nil && onProgress != nil {
				onProgress(*ev.Progress)
			}
		case "report":
			if ev.Report != nil {
				cp := *ev.Report
				finalReport = &cp
				return adminapi.ErrStopStream
			}
		}
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			if finalReport != nil {
				rep := *finalReport
				rep.Cancelled = true
				return rep
			}
			return client.SpeedTestReport{ServerAddr: serverAddr, Cancelled: true}
		}
		if errors.Is(err, adminapi.ErrConflict) {
			msg := statusErrorMessage(err, "preflight or speedtest already in progress")
			return client.SpeedTestReport{
				ServerAddr: serverAddr,
				Conflict:   true,
				Latency:    client.LatencyResult{Error: fmt.Sprintf("409 Conflict: %s", msg)},
			}
		}
		var se *adminapi.StatusError
		if errors.As(err, &se) {
			return client.SpeedTestReport{
				ServerAddr: serverAddr,
				Latency:    client.LatencyResult{Error: err.Error()},
			}
		}
		return client.SpeedTestReport{
			ServerAddr: serverAddr,
			Latency:    client.LatencyResult{Error: fmt.Sprintf("admin request failed: %v", err)},
		}
	}

	if ctx.Err() != nil {
		if finalReport != nil {
			rep := *finalReport
			rep.Cancelled = true
			return rep
		}
		return client.SpeedTestReport{ServerAddr: serverAddr, Cancelled: true}
	}
	if finalReport != nil {
		if opts.CompareUploads && finalReport.MultiUpload == nil && finalReport.Passed() {
			finalReport.SingleUpload.Error = unsupportedUploadComparison
		}
		return *finalReport
	}
	return client.SpeedTestReport{
		ServerAddr: serverAddr,
		Latency:    client.LatencyResult{Error: "speedtest stream ended without final report"},
	}
}

// ExportDiagnosticBundle requests a redacted DiagnosticBundle from
// POST /api/v1/diag-export and writes it locally with 0600 permissions.
func (r *RemoteClient) ExportDiagnosticBundle(path string, opts client.DiagnosticBundleOptions) (string, error) {
	var bundle client.DiagnosticBundle
	if err := r.api.DoJSON(context.Background(), http.MethodPost, "/api/v1/diag-export", opts, &bundle); err != nil {
		return "", err
	}
	bundle = bundle.Redacted(r.logStore.Redactor(), opts.Privacy)
	return client.WriteDiagnosticBundleFile(path, bundle)
}

// CanRestartDaemon reports whether the attached daemon shares this binary's
// executable identity so an in-process self-update upgraded the daemon itself.
func (r *RemoteClient) CanRestartDaemon() bool {
	if r == nil || r.api == nil {
		return false
	}
	daemonExecID := strings.TrimSpace(r.api.LastState().ExecID)
	if daemonExecID == "" {
		return false
	}
	return r.localExecID != "" && daemonExecID == r.localExecID
}

// Shutdown requests a graceful stop (or supervisor restart when restart=true)
// of the background client daemon via POST /api/v1/shutdown.
func (r *RemoteClient) Shutdown(ctx context.Context, restart bool) error {
	return r.api.DoJSON(ctx, http.MethodPost, "/api/v1/shutdown", map[string]bool{
		"restart": restart,
	}, nil)
}

func statusErrorMessage(err error, fallback string) string {
	var se *adminapi.StatusError
	if errors.As(err, &se) && strings.TrimSpace(se.Message) != "" {
		return strings.TrimSpace(se.Message)
	}
	return fallback
}

func preflightErrorReport(serverAddr, target, detail, remediation string) client.PreflightReport {
	return client.PreflightReport{
		ServerAddr: serverAddr,
		Target:     target,
		Stages: []client.PreflightStage{
			{
				Number:      1,
				Name:        "Admin API",
				Status:      client.PreflightFail,
				Detail:      detail,
				Remediation: remediation,
			},
		},
	}
}

func (r *RemoteClient) ManageHistory(action history.Action) (history.Report, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultRemoteHTTPTimeout)
	defer cancel()
	var rep history.Report
	err := r.api.DoJSON(ctx, http.MethodPost, "/api/v1/diagnostic-history", map[string]history.Action{"action": action}, &rep)
	return rep.Validated(), err
}
