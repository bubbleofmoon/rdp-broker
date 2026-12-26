package netchange

import (
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestCoalescesNetworkChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done, events := make(chan struct{}), make(chan struct{}, 1)
		var calls atomic.Int32
		exited := make(chan error, 1)
		go func() { exited <- dispatch(done, events, func() { calls.Add(1) }) }()
		for range 10 {
			signal(events)
			time.Sleep(10 * time.Millisecond)
		}
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatal("reacted before the first notification group settled")
		}
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("expected one callback for a burst within 200ms")
		}
		signal(events)
		time.Sleep(time.Second)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("the next switch did not wake the client")
		}
		signal(events)
		synctest.Wait()
		close(done)
		if err := <-exited; err != nil || calls.Load() != 2 {
			t.Fatalf("shutdown did not discard a pending callback: %v", err)
		}
	})
}

// A single switch can trigger updates for several seconds. Replacing
// every dial before it can finish would leave a slow connection offline.
func TestSustainedChangesAllowADialToFinish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done, events := make(chan struct{}), make(chan struct{}, 1)
		var calls atomic.Int32
		exited := make(chan error, 1)
		go func() { exited <- dispatch(done, events, func() { calls.Add(1) }) }()
		for range 30 {
			signal(events)
			time.Sleep(100 * time.Millisecond)
		}
		synctest.Wait()
		during := calls.Load()
		time.Sleep(time.Second)
		synctest.Wait()
		close(done)
		if err := <-exited; err != nil || during != 1 || calls.Load() != 2 {
			t.Fatalf("want one early wake and one after settling, got %d during and %d total: %v", during, calls.Load(), err)
		}
	})
}

func TestNativeSubscriptionLifecycle(t *testing.T) {
	switch runtime.GOOS {
	case "windows", "darwin", "linux":
	default:
		t.Skip("no native event source")
	}
	for range 3 {
		// Also exercise concurrent clients with different lifetimes.
		one, err := subscribe(make(chan struct{}, 1))
		if err != nil {
			t.Fatal(err)
		}
		two, err := subscribe(make(chan struct{}, 1))
		one()
		if err != nil {
			t.Fatal(err)
		}
		two()
		done := make(chan struct{})
		close(done)
		if err := Watch(done, func() { t.Error("callback after stop") }); err != nil {
			t.Fatal(err)
		}
	}
}
