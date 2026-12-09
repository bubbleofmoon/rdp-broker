package adminapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

// SyncOptions configures a single status and incremental log synchronization
// tick via SyncStatusAndLogs.
type SyncOptions[T any] struct {
	LogStore        *obs.LogStore
	FailOnReloadErr bool
	MapErr          func(error) error
	OnStatus        func(T)
}

func (c *Client) canReloadOnUnauthorized() bool {
	return c != nil && c.stateFile != "" && !c.explicitToken
}

func (c *Client) canReloadOnTransportLoss() bool {
	if c == nil || c.stateFile == "" {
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
		baseURL: c.baseURL,
		token:   c.token,
		certPin: c.certPin,
	}
}

func (c *Client) reloadStateForUnauthorized(used authSnapshot) bool {
	if !c.canReloadOnUnauthorized() {
		return false
	}
	if _, err := c.ReloadState(); err != nil {
		return false
	}
	cur := c.authTargetSnapshot()
	return cur.baseURL != used.baseURL || cur.token != used.token || cur.certPin != used.certPin
}

// DoJSONWithReload performs DoJSON and, on HTTP 401 Unauthorized for a
// state-file-backed client without an explicit token, reloads the live runtime
// state file and retries once if the target or credentials changed.
func (c *Client) DoJSONWithReload(ctx context.Context, method, reqPath string, reqBody, dst any) error {
	used, err := c.doJSON(ctx, method, reqPath, reqBody, dst)
	if err != nil && errors.Is(err, ErrUnauthorized) && c.reloadStateForUnauthorized(used) {
		return c.DoJSON(ctx, method, reqPath, reqBody, dst)
	}
	return err
}

// PostNDJSONWithReload performs PostNDJSON and, on HTTP 401 Unauthorized for a
// state-file-backed client without an explicit token (before streaming begins),
// reloads the live runtime state file and retries once if the target or
// credentials changed.
func (c *Client) PostNDJSONWithReload(ctx context.Context, reqPath string, reqBody any, onLine func([]byte) error) error {
	used, err := c.postNDJSON(ctx, reqPath, reqBody, onLine)
	if err != nil && errors.Is(err, ErrUnauthorized) && c.reloadStateForUnauthorized(used) {
		return c.PostNDJSON(ctx, reqPath, reqBody, onLine)
	}
	return err
}

// SyncStatusAndLogs performs one attach-session sync tick: reloading live
// runtime state when unattached, disconnected, or after a 401/transport error,
// fetching GET /api/v1/status into T, invoking OnStatus, and cursor-polling
// GET /api/v1/logs into LogStore.
func SyncStatusAndLogs[T any](ctx context.Context, client *Client, opts SyncOptions[T]) (T, error) {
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

	if client.canReloadOnTransportLoss() && (!client.HasTarget() || client.Disconnected()) {
		if _, err := client.ReloadState(); err != nil && opts.FailOnReloadErr {
			mapped := mapErr(err)
			client.MarkDisconnected(mapped)
			return zero, mapped
		}
	}

	var snap T
	statusUsed, statusErr := client.doJSON(ctx, http.MethodGet, "/api/v1/status", nil, &snap)
	if statusErr != nil && !errors.Is(statusErr, ErrForbidden) {
		if errors.Is(statusErr, ErrUnauthorized) {
			if client.reloadStateForUnauthorized(statusUsed) {
				statusErr = client.DoJSON(ctx, http.MethodGet, "/api/v1/status", nil, &snap)
			}
		} else if client.canReloadOnTransportLoss() {
			if changed, rerr := client.ReloadState(); (rerr == nil && changed) || client.authTargetSnapshot() != statusUsed {
				statusErr = client.DoJSON(ctx, http.MethodGet, "/api/v1/status", nil, &snap)
			}
		}
	}
	if statusErr != nil {
		mapped := mapErr(statusErr)
		client.MarkDisconnected(mapped)
		return zero, mapped
	}

	if opts.OnStatus != nil {
		opts.OnStatus(snap)
	}
	if err := client.SyncLogs(ctx, opts.LogStore); err != nil {
		mapped := mapErr(err)
		if opts.MapErr != nil {
			client.MarkDisconnected(mapped)
		}
		return zero, mapped
	}
	client.MarkConnected()
	return snap, nil
}
