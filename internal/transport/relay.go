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
		refreshInterval := max(min(o.IdleTimeout/4, time.Second), time.Nanosecond)
		checkMargin := refreshInterval
		intervalNs := refreshInterval.Nanoseconds()
		var lastBump atomic.Int64
		var lastActivity atomic.Int64
		var dlMu sync.Mutex
		var lastDeadline time.Time
		var stopped bool
		var timer *time.Timer

		scheduleCheckLocked := func(dl time.Time) {
			if stopped || timer == nil {
				return
			}
			delay := max(time.Until(dl)-checkMargin, time.Nanosecond)
			timer.Reset(delay)
		}

		applyDeadline := func(base time.Time) {
			dlMu.Lock()
			if !stopped {
				dl := base.Add(o.IdleTimeout)
				if dl.After(lastDeadline) {
					lastDeadline = dl
					_ = a.SetDeadline(dl)
					_ = b.SetDeadline(dl)
					scheduleCheckLocked(dl)
				}
			}
			dlMu.Unlock()
		}

		now := time.Now()
		lastBump.Store(now.UnixNano())
		lastActivity.Store(now.UnixNano())
		dlMu.Lock()
		lastDeadline = now.Add(o.IdleTimeout)
		_ = a.SetDeadline(lastDeadline)
		_ = b.SetDeadline(lastDeadline)
		timer = time.AfterFunc(max(o.IdleTimeout-checkMargin, time.Nanosecond), func() {
			dlMu.Lock()
			defer dlMu.Unlock()
			if stopped {
				return
			}
			target := time.Unix(0, lastActivity.Load()).Add(o.IdleTimeout)
			if target.After(lastDeadline) {
				lastDeadline = target
				_ = a.SetDeadline(target)
				_ = b.SetDeadline(target)
				scheduleCheckLocked(target)
			}
		})
		dlMu.Unlock()
		defer func() {
			dlMu.Lock()
			stopped = true
			timer.Stop()
			dlMu.Unlock()
		}()

		bump = func() {
			now := time.Now()
			nowNs := now.UnixNano()
			for {
				cur := lastActivity.Load()
				if nowNs <= cur || lastActivity.CompareAndSwap(cur, nowNs) {
					break
				}
			}
			prev := lastBump.Load()
			if nowNs-prev < intervalNs {
				return
			}
			if !lastBump.CompareAndSwap(prev, nowNs) {
				return
			}
			applyDeadline(now)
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
	poisoned := false
	defer func() {
		if !poisoned {
			relayBufPool.Put(bufPtr)
		}
	}()
	buf := *bufPtr

	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			bump()
			written, werr := dst.Write(buf[:n])
			if written > 0 && onBytes != nil {
				onBytes(int64(written))
			}
			if werr == nil && written != n {
				werr = io.ErrShortWrite
			}
			if werr != nil {
				// smux may retain the written slice after an error or timeout;
				// discard the buffer rather than returning it to relayBufPool.
				poisoned = true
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
