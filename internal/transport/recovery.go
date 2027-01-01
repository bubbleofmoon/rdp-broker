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

// One timer belongs to the whole pool. Closing wake cancels the timer and
// releases callers waiting for the next TCP dial. Its identity also guards
// against a timer that fired just before a manual reconnect or shutdown.
type dialRecovery struct {
	kind       proto.ErrorCategory
	count      int
	next       time.Time
	wake       chan struct{}
	retryWait  *dialResult
	hadSession bool
}

func (r *dialRecovery) stopTimer() {
	if r.wake != nil {
		close(r.wake)
		r.wake = nil
	}
	if r.retryWait != nil {
		close(r.retryWait.done)
		r.retryWait = nil
	}
	r.next = time.Time{}
}

func (r *dialRecovery) reset() {
	r.stopTimer()
	*r = dialRecovery{}
}

func (r *dialRecovery) tcpWait() *dialResult {
	if r.kind == proto.ErrCatTCPDial && r.wake != nil {
		return r.retryWait
	}
	return nil
}

// DNS retains its bounded startup policy. A network outage can last
// indefinitely, so the TCP timer stops growing at 30 seconds.
func retryDelay(kind proto.ErrorCategory, err error, count int) time.Duration {
	switch kind {
	case proto.ErrCatServerDNS:
		if count < 5 {
			return min(15*time.Second, time.Second<<count)
		}
	case proto.ErrCatTCPDial:
		var failure net.Error
		if errors.As(err, &failure) && failure.Timeout() {
			return min(30*time.Second, time.Second<<min(count, 5))
		}
	}
	return 0
}

func (t *Tunnel) scheduleRecoveryLocked(kind proto.ErrorCategory, err error) {
	t.cancelPathWatchLocked()
	r := &t.recovery
	if t.hasHealthySlotLocked() || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
		r.reset()
		return
	}
	if kind != proto.ErrCatServerDNS && kind != proto.ErrCatTCPDial {
		// The last good session is gone. A parallel timeout must not
		// mask a handshake failure or schedule another automatic dial.
		r.reset()
		t.cancelScaleDialsLocked()
		return
	}
	// Parallel scale-up attempts can be the only connections left after
	// the last healthy session drops. Let the final result own recovery.
	if t.hasDialLocked() {
		return
	}
	if r.kind != kind {
		r.reset()
		r.kind = kind
	}
	delay := retryDelay(kind, err, r.count)
	// A failed route or exhausted DNS budget may still recover on a
	// network switch. Keep that eligibility separate from the log text.
	if delay == 0 || r.wake != nil {
		return
	}
	r.count = min(5, r.count+1)
	r.next = time.Now().Add(delay)
	r.wake = make(chan struct{})
	r.retryWait = &dialResult{done: make(chan struct{})}
	t.wg.Add(1)
	go t.waitForRetry(r.wake, r.next)
}

func (t *Tunnel) hasDialLocked() bool {
	for _, slot := range t.slots {
		if slot != nil && slot.dial != nil {
			return true
		}
	}
	return false
}

func (t *Tunnel) cancelScaleDialsLocked() {
	for i, slot := range t.slots {
		if slot != nil && slot.dial != nil && slot.dial.origin == dialOriginScale {
			slot.dial.cancel()
			t.slots[i] = nil
		}
	}
}

func (t *Tunnel) waitForRetry(wake <-chan struct{}, next time.Time) {
	defer t.wg.Done()
	select {
	case <-wake:
		return
	case <-time.After(time.Until(next)):
	}
	t.mu.Lock()
	if t.closed || t.recovery.wake != wake {
		t.mu.Unlock()
		return
	}
	shared := t.recovery.retryWait
	t.recovery.retryWait = nil
	t.recovery.stopTimer()
	stale := t.evictClosedLocked()
	if !t.hasHealthySlotLocked() && !t.hasDialLocked() {
		attempt := t.startDialLocked(0, dialOriginRetry)
		attempt.sharedRetry = shared
	} else if shared != nil {
		close(shared.done)
	}
	t.mu.Unlock()
	t.retireSessions(stale)
}

// NetworkChanged is called after a local interface or route change. Keep
// healthy sessions and any handshake that has already passed the TCP dial.
func (t *Tunnel) NetworkChanged() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.cancelPathWatchLocked()
	stale := t.evictClosedLocked()
	if t.hasHealthySlotLocked() {
		// Windows can announce a route before the old sockets report EOF.
		// Allow two keepalive periods to confirm a loss without sending probes.
		var old []*ClientSession
		for _, slot := range t.slots {
			if slot != nil && slot.session != nil {
				old = append(old, slot.session)
			}
		}
		ctx, cancel := context.WithTimeout(t.ctx, 2*sessionKeepAliveTimeout)
		t.stopPathWatch = cancel
		t.wg.Add(1)
		go t.watchOldPath(ctx, cancel, old)
	} else if t.hasDialLocked() {
		for _, slot := range t.slots {
			if slot != nil && slot.dial != nil && !slot.dial.tcpReady && !slot.dial.restart {
				slot.dial.restart = true
				slot.dial.cancel()
			}
		}
	} else if t.recovery.hadSession || t.recovery.kind != "" {
		t.recovery.reset()
		t.startDialLocked(0, dialOriginRetry)
	}
	t.mu.Unlock()
	t.retireSessions(stale)
}

func (t *Tunnel) cancelPathWatchLocked() {
	if t.stopPathWatch != nil {
		t.stopPathWatch()
		t.stopPathWatch = nil
	}
}

func (t *Tunnel) watchOldPath(ctx context.Context, cancel context.CancelFunc, old []*ClientSession) {
	defer t.wg.Done()
	defer cancel()
	for _, session := range old {
		select {
		case <-ctx.Done():
			return
		case <-session.socket.done:
		case <-session.tcpMux.CloseChan():
		}
	}
	t.mu.Lock()
	if t.closed || ctx.Err() != nil || t.hasDialLocked() || t.hasHealthySlotLocked() {
		t.mu.Unlock()
		return
	}
	stale := t.evictClosedLocked()
	t.startDialLocked(0, dialOriginRetry)
	t.mu.Unlock()
	t.retireSessions(stale)
}
