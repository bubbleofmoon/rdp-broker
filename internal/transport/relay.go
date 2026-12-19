package transport

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const relayBufSize = 32 * 1024

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, relayBufSize)
		return &b
	},
}

// RelayOptions configures optional idle-timeout, post-EOF stall
// timeout, and per-direction byte-count callbacks for bidirectional stream
// relaying.
type RelayOptions struct {
	IdleTimeout time.Duration
	// HalfCloseTimeout limits inactivity after the first EOF. A peer may
	// continue to send a response for longer than this interval.
	HalfCloseTimeout time.Duration
	OnAToB           func(n int64)
	OnBToA           func(n int64)
}

// RelayWithIdleTimeout bidirectionally copies bytes between a and b,
// propagating half-close (CloseWrite) and refreshing a shared read/write idle
// deadline on every chunk when idle > 0.
func RelayWithIdleTimeout(a, b net.Conn, idle time.Duration) {
	RelayOptions{IdleTimeout: idle}.Relay(a, b)
}

// Relay bidirectionally copies bytes between a and b using o's idle-timeout
// and optional per-direction byte-count callbacks while preserving half-close
// (CloseWrite) semantics.
func (o RelayOptions) Relay(a, b net.Conn) {
	bump := func() {}
	if o.IdleTimeout > 0 {
		refreshInterval := min(o.IdleTimeout/4, time.Second)
		if refreshInterval < time.Millisecond {
			refreshInterval = time.Millisecond
		}
		intervalNs := refreshInterval.Nanoseconds()
		var lastBump atomic.Int64
		var dlMu sync.Mutex
		var lastDeadline time.Time

		applyDeadline := func() {
			dlMu.Lock()
			dl := time.Now().Add(o.IdleTimeout)
			if dl.After(lastDeadline) {
				lastDeadline = dl
				_ = a.SetDeadline(dl)
				_ = b.SetDeadline(dl)
			}
			dlMu.Unlock()
		}
		lastBump.Store(time.Now().UnixNano())
		applyDeadline()

		bump = func() {
			nowNs := time.Now().UnixNano()
			prev := lastBump.Load()
			if nowNs-prev < intervalNs {
				return
			}
			if !lastBump.CompareAndSwap(prev, nowNs) {
				return
			}
			applyDeadline()
		}
	}

	onFirstEOF := func() {}
	if o.HalfCloseTimeout > 0 {
		guard := &drainGuard{limit: o.HalfCloseTimeout}
		onFirstEOF = func() { guard.start(a, b) }
		defer guard.stop()
		refreshIdle := bump
		bump = func() {
			refreshIdle()
			guard.progress()
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		relayHalf(b, a, bump, onFirstEOF, o.OnAToB)
	}()
	go func() {
		defer wg.Done()
		relayHalf(a, b, bump, onFirstEOF, o.OnBToA)
	}()
	wg.Wait()
}

// Only pay for the timer after half-close. The callback checks progress
// under the same lock, so an old firing cannot cut off a live response.
type drainGuard struct {
	limit   time.Duration
	started atomic.Bool
	mu      sync.Mutex
	timer   *time.Timer
	last    time.Time
}

func (g *drainGuard) start(a, b net.Conn) {
	if !g.started.CompareAndSwap(false, true) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.last = time.Now()
	g.timer = time.AfterFunc(g.limit, func() {
		g.mu.Lock()
		if g.timer == nil {
			g.mu.Unlock()
			return
		}
		if remaining := g.limit - time.Since(g.last); remaining > 0 {
			g.timer.Reset(remaining)
			g.mu.Unlock()
			return
		}
		g.timer = nil
		g.mu.Unlock()
		_ = a.Close()
		_ = b.Close()
	})
}

func (g *drainGuard) progress() {
	if !g.started.Load() {
		return
	}
	g.mu.Lock()
	g.last = time.Now()
	g.mu.Unlock()
}

func (g *drainGuard) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
}

func relayHalf(dst, src net.Conn, bump, onFirstEOF func(), onBytes func(int64)) {
	bufPtr := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			bump()
			written, werr := dst.Write(buf[:n])
			if written > 0 && onBytes != nil {
				onBytes(int64(written))
			}
			if werr != nil {
				_ = dst.Close()
				_ = src.Close()
				return
			}
			bump()
		}
		if rerr != nil {
			if rerr != io.EOF {
				_ = dst.Close()
				_ = src.Close()
				return
			}
			onFirstEOF()
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				if err := cw.CloseWrite(); err != nil {
					_ = dst.Close()
				}
			} else {
				_ = dst.Close()
			}
			return
		}
	}
}
