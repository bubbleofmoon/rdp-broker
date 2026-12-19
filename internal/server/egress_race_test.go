package server

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestEgressSlowFirstFamilyAndLateSuccess(t *testing.T) {
	res := newMockEgressResolver()
	res.set("dual.example", "2606:4700:4700::1111", "2001:4860:4860::8888", "93.184.216.34")
	loser, peer := net.Pipe()
	defer peer.Close()
	defer loser.Close()
	var calls atomic.Int32
	d := newEgressDialer(egressDialerOptions{Resolver: res, DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		calls.Add(1)
		switch address {
		case "[2606:4700:4700::1111]:443":
			<-ctx.Done()
			// Simulate a socket that successfully connected just as it lost.
			return loser, nil
		case "93.184.216.34:443":
			c, other := net.Pipe()
			_ = other.Close()
			return c, nil
		default:
			t.Errorf("unexpected attempt %s", address)
			return nil, errors.New("unexpected attempt")
		}
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := d.DialContext(ctx, "dual.example:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("alternate family started after %v", elapsed)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("late success was not closed: %v", err)
	}
	if res.totalCalls() != 1 || calls.Load() != 2 {
		t.Fatal("duplicate DNS or dial")
	}
}

func TestEgressRaceHonorsPolicyAndCancellation(t *testing.T) {
	res := newMockEgressResolver()
	res.set("unsafe.example", "93.184.216.34", "::1")
	res.set("safe.example", "93.184.216.34", "2606:4700:4700::1111")
	var calls atomic.Int32
	started, stopped := make(chan struct{}, 2), make(chan struct{}, 2)
	d := newEgressDialer(egressDialerOptions{Resolver: res, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		calls.Add(1)
		started <- struct{}{}
		<-ctx.Done()
		stopped <- struct{}{}
		return nil, ctx.Err()
	}})
	if _, err := d.DialContext(context.Background(), "unsafe.example:443"); !errors.Is(err, ErrEgressBlocked) || calls.Load() != 0 {
		t.Fatal("unsafe answer was raced")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := d.DialContext(ctx, "safe.example:443"); done <- err }()
	for range 2 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("second family not started")
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel = %v", err)
	}
	for range 2 {
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Fatal("dial leaked after cancellation")
		}
	}
}
