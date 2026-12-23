package transport

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

// ClassifyServerDialError applies only to the initial TCP dial to the
// configured server. A failure after that stage is never a DNS retry.
func ClassifyServerDialError(err error) proto.ErrorCategory {
	var dns *net.DNSError
	if errors.As(err, &dns) && !errors.Is(err, context.Canceled) {
		return proto.ErrCatServerDNS
	}
	return proto.ErrCatTCPDial
}

// A service can start before the system resolver is ready. Share one
// bounded retry sequence across the pool, even when applications are
// also requesting connections. Protected by Tunnel.mu.
type lookupRecovery struct {
	count  int
	next   time.Time
	cancel context.CancelFunc
}

func (t *Tunnel) resetLookupLocked() {
	if t.lookup.cancel != nil {
		t.lookup.cancel()
	}
	t.lookup = lookupRecovery{}
}

func (t *Tunnel) scheduleLookupLocked() {
	delays := [...]time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second}
	if t.lookup.cancel != nil || t.lookup.count >= len(delays) {
		return
	}
	next := time.Now().Add(delays[t.lookup.count])
	ctx, cancel := context.WithCancel(t.ctx)
	t.lookup.count++
	t.lookup.next, t.lookup.cancel = next, cancel
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		defer cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.closed || ctx.Err() != nil {
			return
		}
		t.lookup.next, t.lookup.cancel = time.Time{}, nil
		// A concurrent request may already be retrying. Its result owns
		// the next decision. Do not replace an active or pending slot.
		for _, slot := range t.slots {
			if slot != nil && (slot.dial != nil || slot.session != nil) {
				return
			}
		}
		t.startDialLocked(0, dialOriginDNSRetry)
	}()
}
