//go:build !windows

package winclient

import (
	"context"
	"time"
)

// DirWatcher waits for fallback intervals on platforms without Win32 directory notifications.
type DirWatcher struct{}

// NewDirWatcher returns a timer-backed DirWatcher.
func NewDirWatcher(string) *DirWatcher {
	return &DirWatcher{}
}

// Wait blocks until fallback elapses or ctx is done.
func (w *DirWatcher) Wait(ctx context.Context, fallback time.Duration) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
	if fallback <= 0 {
		return true
	}
	t := time.NewTimer(fallback)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return ctx.Err() == nil
	}
}

// Close is a no-op on non-Windows platforms.
func (w *DirWatcher) Close() {}
