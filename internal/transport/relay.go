package transport

import (
	"io"
	"net"
	"sync"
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
	closeOnErr := o.IdleTimeout > 0
	if closeOnErr {
		bump = func() {
			dl := time.Now().Add(o.IdleTimeout)
			_ = a.SetDeadline(dl)
			_ = b.SetDeadline(dl)
		}
		bump()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		relayHalf(b, a, bump, closeOnErr, o.OnAToB)
	}()
	go func() {
		defer wg.Done()
		relayHalf(a, b, bump, closeOnErr, o.OnBToA)
	}()
	wg.Wait()
}

func relayHalf(dst, src net.Conn, bump func(), closeOnWriteErr bool, onBytes func(int64)) {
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
				if closeOnWriteErr {
					_ = dst.Close()
					_ = src.Close()
				}
				return
			}
			bump()
		}
		if rerr != nil {
			if closeOnWriteErr && rerr != io.EOF {
				_ = dst.Close()
				_ = src.Close()
				return
			}
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			return
		}
	}
}
