package tui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

const defaultRemoteTimeout = 2 * time.Second

var errRemoteAuth = errors.New("admin API authentication failed")

// IsRemoteAuthError reports whether err represents a 401/403 Admin API auth failure.
func IsRemoteAuthError(err error) bool {
	return errors.Is(err, errRemoteAuth)
}

// RemoteServerBackend implements ServerBackend against a remote server Admin API.
type RemoteServerBackend struct {
	syncMu    sync.Mutex
	mu        sync.Mutex
	stateFile string
	timeout   time.Duration
	api       *adminapi.Client
	logStore  *obs.LogStore
	snap      server.ServerStatusSnapshot

	serverStartedAt time.Time
	hasAttached     bool
}

func isLoopbackAdminEndpoint(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.User != nil ||
			u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
			return false
		}
		if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
			return false
		}
		return adminapi.IsLoopbackRequestHost(u.Host)
	}
	return adminapi.ValidateLoopbackAdminConfig(s) == nil
}

// NewRemoteServerBackend validates cfg and constructs a RemoteServerBackend.
func NewRemoteServerBackend(cfg adminapi.ClientConfig) (*RemoteServerBackend, error) {
	if strings.TrimSpace(cfg.AdminAddr) == "" {
		return nil, errors.New("empty admin address")
	}
	if cfg.Token != "" && strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("admin token must not be whitespace-only")
	}
	store := obs.NewLogStore(obs.LogStoreOptions{
		LevelString: "info",
		Redactor:    cfg.Redactor,
	})
	apiCfg := cfg
	if apiCfg.Timeout <= 0 {
		apiCfg.Timeout = defaultRemoteTimeout
	}
	if apiCfg.LogLimit <= 0 {
		apiCfg.LogLimit = defaultRemoteLogLimit
	}
	apiCfg.Redactor = store.Redactor()
	api, err := adminapi.NewClient(apiCfg)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.StateFile) == "" &&
		!isLoopbackAdminEndpoint(cfg.AdminAddr) &&
		strings.TrimSpace(cfg.Token) == "" {
		api.Close()
		return nil, errors.New("non-loopback remote server attach requires Token or StateFile")
	}
	return &RemoteServerBackend{
		stateFile: strings.TrimSpace(cfg.StateFile),
		timeout:   apiCfg.Timeout,
		api:       api,
		logStore:  store,
	}, nil
}

// Close releases any idle HTTP transport connections held by the backend.
func (b *RemoteServerBackend) Close() {
	if b != nil && b.api != nil {
		b.api.Close()
	}
}

// Snapshot returns the most recently polled server telemetry snapshot.
func (b *RemoteServerBackend) Snapshot() server.ServerStatusSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snap
}

// LogStore returns the local log store populated from remote since_seq polls.
func (b *RemoteServerBackend) LogStore() *obs.LogStore {
	return b.logStore
}

// AttachMode reports true for RemoteServerBackend attach sessions.
func (b *RemoteServerBackend) AttachMode() bool {
	return true
}

// Disconnected reports whether the most recent Admin API poll failed and the
// redacted reason string for display in the TUI disconnect banner.
func (b *RemoteServerBackend) Disconnected() (bool, string) {
	return b.api.Disconnected(), b.api.LastError()
}

// SetLogLevel updates the remote server's log level via POST /api/v1/log-level.
func (b *RemoteServerBackend) SetLogLevel(level string) error {
	ctx, cancel := context.WithTimeout(context.Background(), b.timeout)
	defer cancel()

	normalized, err := setRemoteLogLevel(ctx, b.api, b.logStore, level)
	if err != nil {
		return mapRemoteServerError(err)
	}

	b.mu.Lock()
	b.snap.LogLevel = normalized
	b.mu.Unlock()
	return nil
}

// BuildConnectionLink fetches a single-line rdpbroker:// link via POST /api/v1/link.
func (b *RemoteServerBackend) BuildConnectionLink(hostOverride string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), b.timeout)
	defer cancel()

	var resp struct {
		Link       string `json:"link"`
		PublicHost string `json:"public_host"`
	}
	err := b.api.DoJSONWithReload(ctx, http.MethodPost, "/api/v1/link", map[string]string{
		"host": strings.TrimSpace(hostOverride),
	}, &resp)
	if err != nil {
		return "", mapRemoteServerError(err)
	}
	var psk []byte
	if parsed, perr := proto.ParseConnectionLink(resp.Link); perr == nil {
		psk = parsed.PSK
	}
	b.logStore.Redactor().RegisterLink(resp.Link, psk)
	return resp.Link, nil
}

// Sync refreshes server status and incremental logs over the Admin API.
func (b *RemoteServerBackend) Sync(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	b.syncMu.Lock()
	defer b.syncMu.Unlock()

	b.mu.Lock()
	prevStartedAt := b.serverStartedAt
	hasAttached := b.hasAttached
	b.mu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()

	snap, err := adminapi.SyncStatusAndLogs[server.ServerStatusSnapshot](reqCtx, b.api, adminapi.SyncOptions[server.ServerStatusSnapshot]{
		LogStore: b.logStore,
		MapErr:   mapRemoteServerError,
		OnStatus: func(s server.ServerStatusSnapshot) {
			if hasAttached && !s.StartedAt.IsZero() && !prevStartedAt.IsZero() && !s.StartedAt.Equal(prevStartedAt) {
				b.api.ResetLogCursor()
				if b.stateFile != "" {
					_, _ = b.api.ReloadState()
				}
			}
		},
	})
	if err != nil {
		return err
	}

	b.mu.Lock()
	b.snap = snap
	b.serverStartedAt = snap.StartedAt
	b.hasAttached = true
	b.mu.Unlock()

	if strings.TrimSpace(snap.LogLevel) != "" {
		_ = b.logStore.SetLevelString(snap.LogLevel)
	}
	return nil
}

func mapRemoteServerError(err error) error {
	var se *adminapi.StatusError
	if !errors.As(err, &se) {
		return err
	}
	switch se.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w (%s): %s", errRemoteAuth, strconv.Itoa(se.StatusCode), se.Message)
	case http.StatusUnprocessableEntity:
		return fmt.Errorf("%w: %s", server.ErrPublicHostUnresolved, se.Message)
	default:
		return fmt.Errorf("admin API HTTP %d: %s", se.StatusCode, se.Message)
	}
}
