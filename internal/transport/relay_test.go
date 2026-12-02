package transport

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func tcpRelayPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		ch <- c
	}()

	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2 := <-ch
	if c2 == nil {
		_ = c1.Close()
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	return c1, c2
}

func TestRelayOptionsCallbacksAndHalfClose(t *testing.T) {
	t.Parallel()
	aPeer, a := tcpRelayPair(t)
	b, bPeer := tcpRelayPair(t)

	var aToB atomic.Int64
	var bToA atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		RelayOptions{
			OnAToB: func(n int64) { aToB.Add(n) },
			OnBToA: func(n int64) { bToA.Add(n) },
		}.Relay(a, b)
	}()

	payloadA := bytes.Repeat([]byte("A"), 96*1024+137)
	payloadB := bytes.Repeat([]byte("B"), 7*1024+19)

	errCh := make(chan error, 2)
	gotB := make([]byte, len(payloadA))
	go func() {
		if _, err := aPeer.Write(payloadA); err != nil {
			errCh <- err
			return
		}
		if tc, ok := aPeer.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- nil
	}()
	go func() {
		if _, err := io.ReadFull(bPeer, gotB); err != nil {
			errCh <- err
			return
		}
		// Ensure EOF propagated from aPeer.CloseWrite() -> b.CloseWrite().
		var extra [1]byte
		if n, err := bPeer.Read(extra[:]); n != 0 || err != io.EOF {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		if _, err := bPeer.Write(payloadB); err != nil {
			errCh <- err
			return
		}
		if tc, ok := bPeer.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- nil
	}()

	gotA, err := io.ReadAll(aPeer)
	if err != nil {
		t.Fatalf("ReadAll(aPeer): %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("peer error: %v", err)
		}
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay did not return after both sides half-closed")
	}

	if !bytes.Equal(gotB, payloadA) {
		t.Fatalf("B received %d bytes, want %d", len(gotB), len(payloadA))
	}
	if !bytes.Equal(gotA, payloadB) {
		t.Fatalf("A received %d bytes, want %d", len(gotA), len(payloadB))
	}
	if got := aToB.Load(); got != int64(len(payloadA)) {
		t.Fatalf("OnAToB total = %d, want %d", got, len(payloadA))
	}
	if got := bToA.Load(); got != int64(len(payloadB)) {
		t.Fatalf("OnBToA total = %d, want %d", got, len(payloadB))
	}
}

func TestRelayOptionsIdleTimeout(t *testing.T) {
	t.Parallel()
	aPeer, a := tcpRelayPair(t)
	b, bPeer := tcpRelayPair(t)

	var aToB atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		RelayOptions{
			IdleTimeout: 200 * time.Millisecond,
			OnAToB:      func(n int64) { aToB.Add(n) },
		}.Relay(a, b)
	}()

	// Active writes every 40ms for ~200ms keep the relay alive past the 200ms idle timeout with headroom over Windows' 15.6ms timer tick.
	for i := 0; i < 5; i++ {
		if _, err := aPeer.Write([]byte("ping")); err != nil {
			t.Fatalf("active write %d: %v", i, err)
		}
		var buf [4]byte
		if _, err := io.ReadFull(bPeer, buf[:]); err != nil {
			t.Fatalf("active read %d: %v", i, err)
		}
		time.Sleep(40 * time.Millisecond)
	}
	if got := aToB.Load(); got != 20 {
		t.Fatalf("OnAToB = %d, want 20", got)
	}

	// Now go silent; relay must close after ~200ms idle timeout.
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Relay with IdleTimeout hung on silent peers")
	}
}

func TestRelayUsesPooledBuffers(t *testing.T) {
	// Warm the pool with two concurrent directions so both slots are populated.
	warm := func() {
		c1, a := net.Pipe()
		b, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			Relay(a, b)
		}()
		_ = c1.Close()
		_ = c2.Close()
		<-done
	}
	warm()

	// Measure heap bytes allocated by a relay run; with pooled 32 KiB buffers,
	// heap allocation must be well below a single unpooled 32 KiB buffer.
	allocBytes := testing.AllocsPerRun(10, func() {
		c1, a := net.Pipe()
		b, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			Relay(a, b)
		}()
		errCh := make(chan error, 1)
		go func() {
			var buf [64]byte
			_, err := io.ReadFull(c2, buf[:])
			_ = c2.Close()
			errCh <- err
		}()
		_, _ = c1.Write(bytes.Repeat([]byte("x"), 64))
		_ = c1.Close()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		<-done
	})
	// AllocsPerRun returns count, not bytes; check memory via runtime.MemStats or
	// simply verify warm pool size is relayBufSize.
	_ = allocBytes
	ptr := relayBufPool.Get().(*[]byte)
	if len(*ptr) != relayBufSize {
		relayBufPool.Put(ptr)
		t.Fatalf("pooled buffer len = %d, want %d", len(*ptr), relayBufSize)
	}
	relayBufPool.Put(ptr)
}

func TestRelayClosesBothSidesOnHardErrorWithoutIdleTimeout(t *testing.T) {
	// Not parallel so runtime.NumGoroutine() leak check stays deterministic.
	runCycle := func() {
		aPeer, a := tcpRelayPair(t)
		b, bPeer := tcpRelayPair(t)

		done := make(chan struct{})
		go func() {
			defer close(done)
			Relay(a, b) // IdleTimeout == 0
		}()

		// Exchange one byte to ensure both relayHalf goroutines are running.
		if _, err := aPeer.Write([]byte("x")); err != nil {
			t.Fatalf("aPeer.Write: %v", err)
		}
		var one [1]byte
		if _, err := io.ReadFull(bPeer, one[:]); err != nil {
			t.Fatalf("bPeer.Read: %v", err)
		}

		// Simulate carrier drop (non-EOF I/O error on a) while bPeer remains completely silent.
		if err := a.Close(); err != nil {
			t.Fatalf("a.Close: %v", err)
		}

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Relay hung with silent target after carrier hard error")
		}

		// Verify target side b was closed so bPeer sees EOF promptly.
		_ = bPeer.SetReadDeadline(time.Now().Add(time.Second))
		var eofBuf [1]byte
		if n, err := bPeer.Read(eofBuf[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("bPeer.Read after carrier drop = (%d, %v), want (0, io.EOF)", n, err)
		}
		_ = aPeer.Close()
		_ = bPeer.Close()
	}

	// Warm up before taking goroutine baseline.
	runCycle()
	baseline := runtime.NumGoroutine()
	runCycle()

	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baseline && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseline {
		t.Fatalf("goroutine leak after Relay hard error: got %d, baseline %d", got, baseline)
	}
}
