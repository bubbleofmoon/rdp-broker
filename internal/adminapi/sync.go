package adminapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

// SyncOptions configures a single status and incremental log synchronization
// tick via SyncStatusAndLogs. When StartedAt is non-nil, SyncStatusAndLogs
// resets the incremental log cursor and reloads state if the daemon's reported
// start timestamp changes across polls on the same Admin API address.
type SyncOptions[T any] struct {
	LogStore        *obs.LogStore
	FailOnReloadErr bool
	MapErr          func(error) error
	StartedAt       func(T) time.Time
}

func (c *Client) canReloadOnUnauthorized() bool {
	return c != nil && c.loadState != nil && !c.explicitToken
}

func (c *Client) canReloadOnTransportLoss() bool {
	if c == nil || c.loadState == nil {
		return false
	}
	if c.allowStateReload || !c.explicitToken {
		return true
	}
	c.mu.RLock()
	usesHTTPS := c.adminScheme == "https"
	c.mu.RUnlock()
	return usesHTTPS && !c.explicitCertPin
}

func (c *Client) authTargetSnapshot() authSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return authSnapshot{
		baseURL:            c.baseURL,
		token:              c.token,
		certPin:            c.certPin,
		identityGeneration: c.identityGeneration,
	}
}

func (c *Client) reloadStateForUnauthorized(used authSnapshot) bool {
	if !c.canReloadOnUnauthorized() {
		return false
	}
	if _, err := c.reloadState(); err != nil {
		return false
	}
	cur := c.authTargetSnapshot()
	return cur != used
}

// An owner-backed mTLS identity lasts one boot. The same address can
// already belong to a successor before a transport failure is observed.
func (c *Client) hasManagedIdentity() bool {
	if c == nil || c.loadState == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientIdentity != ""
}

func (c *Client) ensureTargetLoaded() error {
	if c == nil || c.loadState == nil || (c.hasTarget() && !c.hasManagedIdentity()) {
		return nil
	}
	_, err := c.reloadState()
	return err
}

func (c *Client) handleObservedStartedAt(observed time.Time, requireReload bool) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	restarted := c.hasSyncedStatus && !observed.IsZero() && !c.lastStartedAt.IsZero() && !observed.Equal(c.lastStartedAt)
	if !restarted {
		c.hasSyncedStatus = true
		if !observed.IsZero() {
			c.lastStartedAt = observed
		}
	}
	c.mu.Unlock()
	if !restarted {
		return nil
	}
	c.resetLogCursor()
	if c.loadState != nil {
		if _, err := c.reloadState(); err != nil && requireReload {
			return err
		}
	}
	c.mu.Lock()
	c.hasSyncedStatus = true
	c.lastStartedAt = observed
	c.mu.Unlock()
	return nil
}

func (c *Client) doWithUnauthorizedRetry(fn func() (authSnapshot, error)) error {
	if err := c.ensureTargetLoaded(); err != nil {
		return err
	}
	used, err := fn()
	if err != nil && errors.Is(err, ErrUnauthorized) && c.reloadStateForUnauthorized(used) {
		_, err = fn()
	}
	return err
}

// DoJSON performs an HTTP/HTTPS JSON request and decodes a 2xx response into
// dst when dst is non-nil. If Client has no resolved target yet and StateFile
// is configured, it hydrates target state lazily first, and on HTTP 401
// Unauthorized for a state-file-backed client without an explicit token, it
// reloads the live runtime state file and retries once if the target or
// credentials changed. Non-2xx responses return *StatusError.
func (c *Client) DoJSON(ctx context.Context, method, reqPath string, reqBody, dst any) error {
	return c.doWithUnauthorizedRetry(func() (authSnapshot, error) {
		return c.doJSON(ctx, method, reqPath, reqBody, dst)
	})
}

// PostNDJSON sends a POST JSON request and invokes onLine for each non-empty
// NDJSON line streamed in the response, lazily hydrating target state when
// configured and reloading/retrying once on HTTP 401 Unauthorized.
func (c *Client) PostNDJSON(ctx context.Context, reqPath string, reqBody any, onLine func([]byte) error) error {
	return c.doWithUnauthorizedRetry(func() (authSnapshot, error) {
		return c.postNDJSON(ctx, reqPath, reqBody, onLine)
	})
}

func fetchStatus[T any](ctx context.Context, client *Client, opts SyncOptions[T]) (T, error) {
	var zero T
	if client == nil {
		return zero, errors.New("nil admin client")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	mapErr := opts.MapErr
	if mapErr == nil {
		mapErr = func(err error) error { return err }
	}

	managed := client.hasManagedIdentity()
	if managed || (client.canReloadOnTransportLoss() && (!client.hasTarget() || client.Disconnected())) {
		if _, err := client.reloadState(); err != nil && (managed || opts.FailOnReloadErr) {
			mapped := mapErr(err)
			client.markDisconnected(mapped)
			return zero, mapped
		}
	}

	var snap T
	statusUsed, statusErr := client.doJSON(ctx, http.MethodGet, "/api/v1/status", nil, &snap)
	if statusErr != nil && !errors.Is(statusErr, ErrForbidden) {
		if errors.Is(statusErr, ErrUnauthorized) {
			if client.reloadStateForUnauthorized(statusUsed) {
				_, statusErr = client.doJSON(ctx, http.MethodGet, "/api/v1/status", nil, &snap)
			}
		} else if client.canReloadOnTransportLoss() {
			if changed, rerr := client.reloadState(); (rerr == nil && changed) || client.authTargetSnapshot() != statusUsed {
				_, statusErr = client.doJSON(ctx, http.MethodGet, "/api/v1/status", nil, &snap)
			}
		}
	}
	if statusErr != nil {
		mapped := mapErr(statusErr)
		client.markDisconnected(mapped)
		return zero, mapped
	}

	if opts.StartedAt != nil {
		requireReload := managed || client.hasManagedIdentity() || opts.FailOnReloadErr
		if err := client.handleObservedStartedAt(opts.StartedAt(snap), requireReload); err != nil {
			mapped := mapErr(err)
			client.markDisconnected(mapped)
			return zero, mapped
		}
	}
	return snap, nil
}

// SyncStatusOnly fetches GET /api/v1/status into T with the same state-reload
// and auth-retry behavior as SyncStatusAndLogs, without polling /api/v1/logs.
func SyncStatusOnly[T any](ctx context.Context, client *Client, opts SyncOptions[T]) (T, error) {
	snap, err := fetchStatus(ctx, client, opts)
	if err != nil {
		var zero T
		return zero, err
	}
	client.markConnected()
	return snap, nil
}

// SyncStatusAndLogs performs one attach-session sync tick: reloading live
// runtime state when unattached, disconnected, or after a 401/transport error,
// fetching GET /api/v1/status into T, detecting same-address restarts via
// StartedAt, and cursor-polling GET /api/v1/logs into LogStore.
func SyncStatusAndLogs[T any](ctx context.Context, client *Client, opts SyncOptions[T]) (T, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	snap, err := fetchStatus(ctx, client, opts)
	if err != nil {
		var zero T
		return zero, err
	}
	if err := client.syncLogs(ctx, opts.LogStore); err != nil {
		mapErr := opts.MapErr
		if mapErr == nil {
			mapErr = func(err error) error { return err }
		}
		mapped := mapErr(err)
		if opts.MapErr != nil {
			client.markDisconnected(mapped)
		}
		var zero T
		return zero, mapped
	}
	client.markConnected()
	return snap, nil
}
