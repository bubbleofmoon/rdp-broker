//go:build !windows

package winclient

import (
	"context"
	"sync"
	"time"
)

// DirWatcher waits for fallback intervals on platforms without Win32 directory notifications.
type DirWatcher struct {
	closeOnce sync.Once
	done      chan struct{}
}

// NewDirWatcher returns a timer-backed DirWatcher.
func NewDirWatcher(string) *DirWatcher {
	return &DirWatcher{done: make(chan struct{})}
}

// Wait blocks until fallback elapses, ctx is done, or Close is called.
func (w *DirWatcher) Wait(ctx context.Context, fallback time.Duration) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
	var done <-chan struct{}
	if w != nil {
		done = w.done
	}
	select {
	case <-done:
		return false
	default:
	}
	if fallback <= 0 {
		return true
	}
	t := time.NewTimer(fallback)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-done:
		return false
	case <-t.C:
		select {
		case <-done:
			return false
		default:
			return ctx.Err() == nil
		}
	}
}

// Close wakes any active Wait.
func (w *DirWatcher) Close() {
	if w == nil || w.done == nil {
		return
	}
	w.closeOnce.Do(func() {
		close(w.done)
	})
}
