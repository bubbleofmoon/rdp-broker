package tui

import (
	"context"
	"errors"
	"net/http"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

type remoteSyncOptions[T any] struct {
	api              *adminapi.Client
	logStore         *obs.LogStore
	allowStateReload bool
	failOnReloadErr  bool
	mapErr           func(error) error
	onStatus         func(T)
}

func syncRemoteStatusAndLogs[T any](ctx context.Context, opts remoteSyncOptions[T]) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	mapErr := opts.mapErr
	if mapErr == nil {
		mapErr = func(err error) error { return err }
	}

	instanceChanged := false
	if opts.allowStateReload && (!opts.api.HasTarget() || opts.api.Disconnected()) {
		changed, err := opts.api.ReloadState()
		if err != nil && opts.failOnReloadErr {
			mapped := mapErr(err)
			opts.api.MarkDisconnected(mapped)
			return zero, mapped
		}
		instanceChanged = changed
	}

	var snap T
	statusErr := opts.api.DoJSON(ctx, http.MethodGet, "/api/v1/status", nil, &snap)
	if statusErr != nil && opts.allowStateReload && !instanceChanged &&
		!errors.Is(statusErr, adminapi.ErrUnauthorized) &&
		!errors.Is(statusErr, adminapi.ErrForbidden) {
		if changed, rerr := opts.api.ReloadState(); rerr == nil && changed {
			statusErr = opts.api.DoJSON(ctx, http.MethodGet, "/api/v1/status", nil, &snap)
		}
	}
	if statusErr != nil {
		mapped := mapErr(statusErr)
		opts.api.MarkDisconnected(mapped)
		return zero, mapped
	}

	if opts.onStatus != nil {
		opts.onStatus(snap)
	}
	if err := opts.api.SyncLogs(ctx, opts.logStore); err != nil {
		mapped := mapErr(err)
		if opts.mapErr != nil {
			opts.api.MarkDisconnected(mapped)
		}
		return zero, mapped
	}
	opts.api.MarkConnected()
	return snap, nil
}
