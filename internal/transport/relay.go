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

// RelayOptions configures optional idle-timeout and per-direction byte-count
// callbacks for bidirectional stream relaying.
type RelayOptions struct {
	IdleTimeout time.Duration
	OnAToB      func(n int64)
	OnBToA      func(n int64)
}

// Relay bidirectionally copies bytes between a and b, propagating half-close
// (CloseWrite) in each direction when supported by the underlying connection.
func Relay(a, b net.Conn) {
	RelayOptions{}.Relay(a, b)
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

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		relayHalf(b, a, bump, o.OnAToB)
	}()
	go func() {
		defer wg.Done()
		relayHalf(a, b, bump, o.OnBToA)
	}()
	wg.Wait()
}

func relayHalf(dst, src net.Conn, bump func(), onBytes func(int64)) {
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
