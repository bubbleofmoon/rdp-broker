package winclient

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// DirWatcher waits for directory change notifications as a readiness wakeup hint.
type DirWatcher struct {
	waitMu sync.Mutex // Held across WaitForMultipleObjects, FindNextChangeNotification, and handle teardown.
	mu     sync.Mutex // Protects closed/handles for AfterFunc and Close signaling; lock order: waitMu -> mu.
	change windows.Handle
	cancel windows.Handle
	done   chan struct{}
	closed bool
}

func validHandle(h windows.Handle) bool {
	return h != 0 && h != windows.InvalidHandle
}

// NewDirWatcher opens a non-recursive directory change watcher for dir.
// When dir does not exist or cannot be watched, Wait falls back to a timer.
func NewDirWatcher(dir string) *DirWatcher {
	done := make(chan struct{})
	if dir == "" {
		return &DirWatcher{change: windows.InvalidHandle, cancel: windows.InvalidHandle, done: done}
	}
	const filter = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_LAST_WRITE
	change, err := windows.FindFirstChangeNotification(dir, false, filter)
	if err != nil || !validHandle(change) {
		return &DirWatcher{change: windows.InvalidHandle, cancel: windows.InvalidHandle, done: done}
	}
	// Manual-reset event (bManualReset=1), cleared via ResetEvent on each Wait entry.
	cancel, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil || !validHandle(cancel) {
		_ = windows.FindCloseChangeNotification(change)
		return &DirWatcher{change: windows.InvalidHandle, cancel: windows.InvalidHandle, done: done}
	}
	return &DirWatcher{change: change, cancel: cancel, done: done}
}

// Wait blocks until the watched directory changes, fallback elapses, or ctx is done.
// It returns false when ctx is cancelled, its deadline is exceeded, or Close is called.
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
	if w == nil {
		return waitTimer(ctx, nil, fallback)
	}

	w.waitMu.Lock()
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		w.waitMu.Unlock()
		return false
	}
	if !validHandle(w.change) || !validHandle(w.cancel) {
		w.mu.Unlock()
		w.waitMu.Unlock()
		return waitTimer(ctx, done, fallback)
	}
	change, cancel := w.change, w.cancel
	_ = windows.ResetEvent(cancel)
	w.mu.Unlock()

	ms := fallback.Milliseconds()
	if ms <= 0 {
		ms = 1
	}
	var timeoutMs uint32
	if ms >= int64(windows.INFINITE) {
		timeoutMs = windows.INFINITE - 1
	} else {
		timeoutMs = uint32(ms)
	}

	cbDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(cbDone)
		w.mu.Lock()
		if !w.closed && validHandle(w.cancel) {
			_ = windows.SetEvent(w.cancel)
		}
		w.mu.Unlock()
	})

	ev, err := windows.WaitForMultipleObjects([]windows.Handle{change, cancel}, false, timeoutMs)
	if !stop() {
		<-cbDone
	}
	if err != nil {
		w.dropWatchLocked()
		w.waitMu.Unlock()
		return waitTimer(ctx, done, fallback)
	}

	switch ev {
	case windows.WAIT_OBJECT_0:
		w.mu.Lock()
		closed := w.closed
		if !closed && w.change == change {
			if nerr := windows.FindNextChangeNotification(change); nerr != nil {
				_ = windows.FindCloseChangeNotification(w.change)
				w.change = windows.InvalidHandle
			}
		}
		w.mu.Unlock()
		w.waitMu.Unlock()
		return !closed && ctx.Err() == nil
	case windows.WAIT_OBJECT_0 + 1:
		w.waitMu.Unlock()
		return false
	case uint32(windows.WAIT_TIMEOUT):
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		w.waitMu.Unlock()
		return !closed && ctx.Err() == nil
	default:
		w.dropWatchLocked()
		w.waitMu.Unlock()
		return waitTimer(ctx, done, fallback)
	}
}

func (w *DirWatcher) dropWatchLocked() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if validHandle(w.change) {
		_ = windows.FindCloseChangeNotification(w.change)
		w.change = windows.InvalidHandle
	}
}

// Close wakes any active Wait and releases all OS handles held by DirWatcher.
func (w *DirWatcher) Close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	if w.done != nil {
		close(w.done)
	}
	if validHandle(w.cancel) {
		_ = windows.SetEvent(w.cancel)
	}
	w.mu.Unlock()

	w.waitMu.Lock()
	w.mu.Lock()
	if validHandle(w.change) {
		_ = windows.FindCloseChangeNotification(w.change)
		w.change = windows.InvalidHandle
	}
	if validHandle(w.cancel) {
		_ = windows.CloseHandle(w.cancel)
		w.cancel = windows.InvalidHandle
	}
	w.mu.Unlock()
	w.waitMu.Unlock()
}

func waitTimer(ctx context.Context, done <-chan struct{}, fallback time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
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
