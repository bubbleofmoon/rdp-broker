package winclient_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/winclient"
)

func TestDirWatcherAtomicRenameWakeup(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Win32 directory notification wakeup is Windows-only")
	}

	dir := t.TempDir()
	staged := filepath.Join(dir, "state.tmp")
	target := filepath.Join(dir, "client.json")
	if err := os.WriteFile(staged, []byte(`{"pid":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	w := winclient.NewDirWatcher(dir)
	defer w.Close()

	const fallback = 150 * time.Millisecond
	renameCh := make(chan time.Time, 1)
	go func() {
		time.Sleep(10 * time.Millisecond)
		renameAt := time.Now()
		if err := os.Rename(staged, target); err != nil {
			t.Errorf("os.Rename: %v", err)
		}
		renameCh <- renameAt
	}()

	waitStart := time.Now()
	ok := w.Wait(t.Context(), fallback)
	wokeAt := time.Now()
	renameAt := <-renameCh
	if !ok {
		t.Fatal("Wait returned false on active context")
	}

	wakeupLatency := wokeAt.Sub(renameAt)
	totalWait := wokeAt.Sub(waitStart)
	t.Logf("DirWatcher atomic rename wakeup: latency=%v total=%v fallback=%v", wakeupLatency, totalWait, fallback)
	if wakeupLatency >= 30*time.Millisecond {
		t.Fatalf("DirWatcher wakeup latency = %v, want < 30ms (fallback %v)", wakeupLatency, fallback)
	}
	if totalWait >= fallback {
		t.Fatalf("DirWatcher waited %v >= fallback %v", totalWait, fallback)
	}
}

func TestDirWatcherNonexistentDirFallsBackToTimer(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-subdir")
	w := winclient.NewDirWatcher(missing)
	defer w.Close()

	const fallback = 25 * time.Millisecond
	start := time.Now()
	if !w.Wait(t.Context(), fallback) {
		t.Fatal("Wait returned false on timer fallback")
	}
	if elapsed := time.Since(start); elapsed < 10*time.Millisecond {
		t.Fatalf("Wait returned too early on timer fallback: %v", elapsed)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if w.Wait(ctx, 5*time.Second) {
		t.Fatal("Wait returned true on already-cancelled context")
	}

	wClose := winclient.NewDirWatcher(missing)
	waitDone := make(chan bool, 1)
	go func() {
		waitDone <- wClose.Wait(t.Context(), 5*time.Second)
	}()
	time.Sleep(5 * time.Millisecond)
	closeAt := time.Now()
	wClose.Close()
	select {
	case ok := <-waitDone:
		if ok {
			t.Fatal("fallback Wait returned true after Close")
		}
		if elapsed := time.Since(closeAt); elapsed > 100*time.Millisecond {
			t.Fatalf("fallback Wait took %v to wake on Close", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("fallback Wait did not wake on Close")
	}
}

func TestDirWatcherRapidCancelNoGoroutineLeak(t *testing.T) {
	dir := t.TempDir()

	runtime.GC()
	time.Sleep(15 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	for i := range 20 {
		w := winclient.NewDirWatcher(dir)
		ctx, cancel := context.WithCancel(context.Background())

		done := make(chan bool, 1)
		go func() {
			done <- w.Wait(ctx, 5*time.Second)
		}()

		time.Sleep(time.Millisecond)
		cancelAt := time.Now()
		cancel()

		select {
		case ok := <-done:
			if ok {
				w.Close()
				t.Fatalf("iteration %d: Wait returned true after ctx cancel", i)
			}
			if elapsed := time.Since(cancelAt); elapsed > 100*time.Millisecond {
				w.Close()
				t.Fatalf("iteration %d: cancel wakeup took %v, want immediate", i, elapsed)
			}
		case <-time.After(time.Second):
			w.Close()
			t.Fatalf("iteration %d: Wait did not wake on ctx cancel", i)
		}
		w.Close()
	}

	runtime.GC()
	time.Sleep(25 * time.Millisecond)
	after := runtime.NumGoroutine()
	t.Logf("DirWatcher goroutines: baseline=%d after=%d", baseline, after)
	if after > baseline {
		t.Fatalf("goroutine leak detected: baseline=%d after=%d", baseline, after)
	}
}

func TestDirWatcherConcurrentWaitCancelClose(t *testing.T) {
	dir := t.TempDir()

	runtime.GC()
	time.Sleep(15 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	for i := range 50 {
		w := winclient.NewDirWatcher(dir)
		ctx, cancel := context.WithCancel(context.Background())

		waitDone := make(chan bool, 1)
		closeDone := make(chan struct{})
		go func() {
			waitDone <- w.Wait(ctx, 5*time.Second)
		}()

		if i%2 == 0 {
			go func() {
				defer close(closeDone)
				w.Close()
			}()
			cancel()
		} else {
			time.Sleep(time.Millisecond)
			go func() {
				defer close(closeDone)
				w.Close()
			}()
			if i%4 == 3 || runtime.GOOS != "windows" {
				cancel()
			}
		}

		select {
		case ok := <-waitDone:
			if ok {
				cancel()
				<-closeDone
				t.Fatalf("iteration %d: Wait returned true after concurrent Close/cancel", i)
			}
		case <-time.After(time.Second):
			cancel()
			t.Fatalf("iteration %d: Wait hung on concurrent Close/cancel", i)
		}
		cancel()
		select {
		case <-closeDone:
		case <-time.After(time.Second):
			t.Fatalf("iteration %d: Close hung", i)
		}
	}

	runtime.GC()
	time.Sleep(25 * time.Millisecond)
	after := runtime.NumGoroutine()
	t.Logf("DirWatcher concurrent Wait/cancel/Close goroutines: baseline=%d after=%d", baseline, after)
	if after > baseline {
		t.Fatalf("goroutine leak detected: baseline=%d after=%d", baseline, after)
	}
}
