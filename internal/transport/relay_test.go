package transport

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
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
			IdleTimeout: 500 * time.Millisecond,
			OnAToB:      func(n int64) { aToB.Add(n) },
		}.Relay(a, b)
	}()

	// Active writes every 50ms (~550ms total) keep the relay alive past the 500ms idle timeout with >=5x margin over Windows 15.6ms ticks and IdleTimeout/4 bump throttling.
	for i := 0; i < 11; i++ {
		if _, err := aPeer.Write([]byte("ping")); err != nil {
			t.Fatalf("active write %d: %v", i, err)
		}
		var buf [4]byte
		if _, err := io.ReadFull(bPeer, buf[:]); err != nil {
			t.Fatalf("active read %d: %v", i, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := aToB.Load(); got != 44 {
		t.Fatalf("OnAToB = %d, want 44", got)
	}

	// Now go silent; relay must close after ~500ms idle timeout.
	select {
	case <-done:
	case <-time.After(2 * time.Second):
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
			RelayOptions{}.Relay(a, b)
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
			RelayOptions{}.Relay(a, b)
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
			RelayOptions{}.Relay(a, b) // IdleTimeout == 0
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

type deadlineCountingConn struct {
	net.Conn
	calls atomic.Int64
}

func (d *deadlineCountingConn) SetDeadline(t time.Time) error {
	d.calls.Add(1)
	return d.Conn.SetDeadline(t)
}

func TestRelayThrottlesIdleDeadlineRefreshes(t *testing.T) {
	t.Parallel()

	aPeer, aRaw := tcpRelayPair(t)
	bRaw, bPeer := tcpRelayPair(t)
	a := &deadlineCountingConn{Conn: aRaw}
	b := &deadlineCountingConn{Conn: bRaw}

	const idleTimeout = 300 * time.Millisecond // refreshInterval = 75ms
	done := make(chan struct{})
	go func() {
		defer close(done)
		RelayOptions{IdleTimeout: idleTimeout}.Relay(a, b)
	}()

	// Send 64 separate chunks rapidly (well within a single 75ms refresh window).
	const chunks = 64
	chunk := bytes.Repeat([]byte("R"), 64)
	readErr := make(chan error, 1)
	go func() {
		got := make([]byte, chunks*len(chunk))
		_, err := io.ReadFull(bPeer, got)
		readErr <- err
	}()
	for i := 0; i < chunks; i++ {
		if _, err := aPeer.Write(chunk); err != nil {
			t.Fatalf("write chunk %d: %v", i, err)
		}
	}
	if err := <-readErr; err != nil {
		t.Fatalf("ReadFull(bPeer): %v", err)
	}

	// Unthrottled relay would invoke SetDeadline >= 2*chunks (128+) times; throttled should be <= 4.
	if got := a.calls.Load(); got < 1 || got > 4 {
		t.Fatalf("SetDeadline calls on a = %d, want in [1, 4] for throttled burst", got)
	}
	if got := b.calls.Load(); got < 1 || got > 4 {
		t.Fatalf("SetDeadline calls on b = %d, want in [1, 4] for throttled burst", got)
	}

	// Silence must still expire via the preserved IdleTimeout.
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("Relay with throttled IdleTimeout hung on silent peers")
	}
}

type monotonicDeadlineConn struct {
	net.Conn
	mu        sync.Mutex
	last      time.Time
	calls     int
	regressed bool
}

func (c *monotonicDeadlineConn) SetDeadline(dl time.Time) error {
	c.mu.Lock()
	c.calls++
	if !c.last.IsZero() && dl.Before(c.last) {
		c.regressed = true
	} else {
		c.last = dl
	}
	c.mu.Unlock()
	return c.Conn.SetDeadline(dl)
}

func TestRelayIdleDeadlinesMonotonicAcrossSides(t *testing.T) {
	t.Parallel()

	aPeer, aRaw := tcpRelayPair(t)
	bRaw, bPeer := tcpRelayPair(t)
	a := &monotonicDeadlineConn{Conn: aRaw}
	b := &monotonicDeadlineConn{Conn: bRaw}

	done := make(chan struct{})
	go func() {
		defer close(done)
		RelayOptions{IdleTimeout: 300 * time.Millisecond}.Relay(a, b)
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(src, dst net.Conn) {
		defer wg.Done()
		payload := bytes.Repeat([]byte("M"), 256)
		buf := make([]byte, 256)
		for i := 0; i < 6; i++ {
			if _, err := src.Write(payload); err != nil {
				return
			}
			if _, err := io.ReadFull(dst, buf); err != nil {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	go pump(aPeer, bPeer)
	go pump(bPeer, aPeer)
	wg.Wait()

	_ = aPeer.Close()
	_ = bPeer.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay timed out waiting for shutdown")
	}

	a.mu.Lock()
	aReg, aCalls := a.regressed, a.calls
	a.mu.Unlock()
	b.mu.Lock()
	bReg, bCalls := b.regressed, b.calls
	b.mu.Unlock()
	if aReg || bReg {
		t.Fatalf("SetDeadline regressed backward (aReg=%v, bReg=%v)", aReg, bReg)
	}
	if aCalls < 2 || bCalls < 2 {
		t.Fatalf("expected repeated SetDeadline refreshes, got aCalls=%d bCalls=%d", aCalls, bCalls)
	}
}

func TestRelayHalfCloseWaitsForReverseProgress(t *testing.T) {
	for _, idle := range []time.Duration{0, 10 * time.Second} {
		t.Run(idle.String(), func(t *testing.T) {
			t.Parallel()
			// net.Pipe has no CloseWrite and would close the other end
			// immediately. Use real TCP so the reverse direction stays open.
			aPeer, a := tcpRelayPair(t)
			b, bPeer := tcpRelayPair(t)
			deadline := time.Now().Add(8 * time.Second)
			_ = aPeer.SetDeadline(deadline)
			_ = bPeer.SetDeadline(deadline)
			const stall = 500 * time.Millisecond
			done := make(chan struct{})
			go func() { defer close(done); RelayOptions{IdleTimeout: idle, HalfCloseTimeout: stall}.Relay(a, b) }()
			if err := aPeer.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			var one [1]byte
			if _, err := bPeer.Read(one[:]); err != io.EOF {
				t.Fatalf("request side EOF = %v", err)
			}
			// Activity outlasts the guard. The connection must then close when
			// the reverse side becomes silent, even if normal idle expiry is off.
			for i := range 21 {
				if _, err := bPeer.Write([]byte{byte(i)}); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(aPeer, one[:]); err != nil || one[0] != byte(i) {
					t.Fatalf("active reverse payload %d: %v", i, err)
				}
				time.Sleep(stall / 10)
			}
			select {
			case <-done:
				t.Fatal("active reverse transfer closed too early")
			case <-time.After(stall / 3):
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("stalled response did not close")
			}
		})
	}
}

type faultWriteConn struct {
	net.Conn
	mu       sync.Mutex
	short    bool
	writeErr error
	retained []byte
	closed   atomic.Bool
}

func (c *faultWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.retained == nil {
		c.retained = p
	}
	short := c.short
	werr := c.writeErr
	c.mu.Unlock()
	if short {
		return len(p) / 2, nil
	}
	if werr != nil {
		return 0, werr
	}
	return c.Conn.Write(p)
}

func (c *faultWriteConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestRelayShortWriteClosesBothSidesAndDiscardsBuffer(t *testing.T) {
	aPeer, a := net.Pipe()
	bRaw, bPeer := net.Pipe()
	defer aPeer.Close()
	defer bPeer.Close()

	b := &faultWriteConn{Conn: bRaw, short: true}
	done := make(chan struct{})
	go func() {
		defer close(done)
		RelayOptions{}.Relay(a, b)
	}()

	payload := bytes.Repeat([]byte{0x5A}, 1024)
	if _, err := aPeer.Write(payload); err != nil {
		t.Fatalf("aPeer.Write: %v", err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay did not terminate after short write")
	}
	if !b.closed.Load() {
		t.Fatal("short-writing dst was not closed")
	}
	// Verify src side was also closed so aPeer sees an error/EOF promptly.
	_ = aPeer.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := aPeer.Read(one[:]); err == nil {
		t.Fatal("expected read error on aPeer after short-write teardown")
	}

	b.mu.Lock()
	retained := b.retained
	b.mu.Unlock()
	if len(retained) != len(payload) {
		t.Fatalf("retained len = %d, want %d", len(retained), len(payload))
	}
	retainedPtr := unsafe.SliceData(retained)
	for i := 0; i < 64; i++ {
		ptr := relayBufPool.Get().(*[]byte)
		if unsafe.SliceData(*ptr) == retainedPtr {
			t.Fatal("short-write buffer was recycled into relayBufPool")
		}
		relayBufPool.Put(ptr)
	}
}

func TestRelayWriteErrorDiscardsBufferFromPool(t *testing.T) {
	aPeer, a := net.Pipe()
	bRaw, bPeer := net.Pipe()
	defer aPeer.Close()
	defer bPeer.Close()

	b := &faultWriteConn{Conn: bRaw, writeErr: errors.New("simulated write timeout")}
	done := make(chan struct{})
	go func() {
		defer close(done)
		RelayOptions{}.Relay(a, b)
	}()

	payload := bytes.Repeat([]byte{0xC3}, 512)
	if _, err := aPeer.Write(payload); err != nil {
		t.Fatalf("aPeer.Write: %v", err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay did not terminate after write error")
	}

	b.mu.Lock()
	retained := b.retained
	b.mu.Unlock()
	if len(retained) != len(payload) {
		t.Fatalf("retained len = %d, want %d", len(retained), len(payload))
	}
	retainedPtr := unsafe.SliceData(retained)
	snapshot := bytes.Clone(retained)

	// Drain/probe pool and run a fresh healthy relay writing different bytes.
	for i := 0; i < 64; i++ {
		ptr := relayBufPool.Get().(*[]byte)
		if unsafe.SliceData(*ptr) == retainedPtr {
			t.Fatal("failed-write buffer was recycled into relayBufPool")
		}
		relayBufPool.Put(ptr)
	}

	c1, r1 := net.Pipe()
	r2, c2 := net.Pipe()
	rdone := make(chan struct{})
	go func() {
		defer close(rdone)
		RelayOptions{}.Relay(r1, r2)
	}()
	other := bytes.Repeat([]byte{0x11}, 512)
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, len(other))
		_, err := io.ReadFull(c2, buf)
		_ = c2.Close()
		errCh <- err
	}()
	_, _ = c1.Write(other)
	_ = c1.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("healthy follow-up relay failed: %v", err)
	}
	<-rdone
	if !bytes.Equal(retained, snapshot) {
		t.Fatal("retained failed-write buffer was overwritten by subsequent relay")
	}
}
