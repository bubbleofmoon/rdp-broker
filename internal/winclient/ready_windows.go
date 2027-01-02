package winclient

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// DirWatcher waits for directory change notifications as a readiness wakeup hint.
type DirWatcher struct {
	mu     sync.Mutex
	change windows.Handle
	cancel windows.Handle
	closed bool
}

func validHandle(h windows.Handle) bool {
	return h != 0 && h != windows.InvalidHandle
}

// NewDirWatcher opens a non-recursive directory change watcher for dir.
// When dir does not exist or cannot be watched, Wait falls back to a timer.
func NewDirWatcher(dir string) *DirWatcher {
	if dir == "" {
		return &DirWatcher{change: windows.InvalidHandle, cancel: windows.InvalidHandle}
	}
	const filter = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_LAST_WRITE
	change, err := windows.FindFirstChangeNotification(dir, false, filter)
	if err != nil || !validHandle(change) {
		return &DirWatcher{change: windows.InvalidHandle, cancel: windows.InvalidHandle}
	}
	// Manual-reset event avoids losing a cancellation signaled before WaitForMultipleObjects enters the kernel.
	cancel, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil || !validHandle(cancel) {
		_ = windows.FindCloseChangeNotification(change)
		return &DirWatcher{change: windows.InvalidHandle, cancel: windows.InvalidHandle}
	}
	return &DirWatcher{change: change, cancel: cancel}
}

// Wait blocks until the watched directory changes, fallback elapses, or ctx is done.
// It returns false when ctx is cancelled or its deadline is exceeded.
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
	if w == nil {
		return waitTimer(ctx, fallback)
	}

	w.mu.Lock()
	if w.closed || !validHandle(w.change) || !validHandle(w.cancel) {
		w.mu.Unlock()
		return waitTimer(ctx, fallback)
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
		w.dropWatch()
		return waitTimer(ctx, fallback)
	}

	switch ev {
	case windows.WAIT_OBJECT_0:
		w.mu.Lock()
		if !w.closed && w.change == change {
			if nerr := windows.FindNextChangeNotification(change); nerr != nil {
				_ = windows.FindCloseChangeNotification(w.change)
				w.change = windows.InvalidHandle
			}
		}
		w.mu.Unlock()
		return ctx.Err() == nil
	case windows.WAIT_OBJECT_0 + 1:
		return false
	case uint32(windows.WAIT_TIMEOUT):
		return ctx.Err() == nil
	default:
		w.dropWatch()
		return waitTimer(ctx, fallback)
	}
}

func (w *DirWatcher) dropWatch() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if validHandle(w.change) {
		_ = windows.FindCloseChangeNotification(w.change)
		w.change = windows.InvalidHandle
	}
}

// Close releases all OS handles held by DirWatcher.
func (w *DirWatcher) Close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.closed = true
	if validHandle(w.change) {
		_ = windows.FindCloseChangeNotification(w.change)
		w.change = windows.InvalidHandle
	}
	if validHandle(w.cancel) {
		_ = windows.CloseHandle(w.cancel)
		w.cancel = windows.InvalidHandle
	}
}

func waitTimer(ctx context.Context, fallback time.Duration) bool {
	if ctx.Err() != nil {
		return false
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
