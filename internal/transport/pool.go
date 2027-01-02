package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

var ErrDatagramsUnsupported = errors.New("TCP only, upgrade the server for application UDP")

const (
	maxParallelScale = 4
	extraSessionIdle = 5 * time.Minute
)

// A slot is allocated once per dial. References held by an old stream can
// never change the counters of a replacement occupying the same index.
// Everything except traffic is protected by the owning Tunnel's mutex.
type poolSlot struct {
	session     *ClientSession
	dial        *dialAttempt
	connectedAt time.Time
	idleSince   time.Time
	assigned    int // includes opens waiting for a dial status
	traffic     recentTraffic
}

// Count payload in two half-second buckets. Recent bulk transfers can
// outweigh up to four quiet streams, but never dominate indefinitely.
type recentTraffic struct {
	mu                sync.Mutex
	start             time.Time
	current, previous int64
}

func (b *recentTraffic) reset() {
	b.mu.Lock()
	b.start = time.Time{}
	b.current, b.previous = 0, 0
	b.mu.Unlock()
}

func (b *recentTraffic) sample(now time.Time, n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch elapsed := now.Sub(b.start); {
	case elapsed >= time.Second:
		b.start, b.current, b.previous = now, 0, 0
	case elapsed >= time.Second/2:
		b.start, b.previous, b.current = b.start.Add(time.Second/2), b.current, 0
	}
	b.current += int64(n)
	return int(min(4, (b.current+b.previous)/(128<<10)))
}

type pooledStream struct {
	net.Conn
	owner *Tunnel
	slot  *poolSlot
	once  sync.Once
}

// SessionForStream returns a stable identity for in-process measurements.
// The caller must not close the session. Only aggregate counts are reported.
func SessionForStream(conn net.Conn) *ClientSession {
	if stream, ok := conn.(*pooledStream); ok {
		return stream.slot.session
	}
	return nil
}

func (c *pooledStream) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.slot.traffic.sample(time.Now(), n)
	}
	return n, err
}

func (c *pooledStream) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.slot.traffic.sample(time.Now(), n)
	}
	return n, err
}

// Keep the relay's half-close semantics. An EOF in one direction does not
// mean the stream is idle or available for collection.
func (c *pooledStream) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func (c *pooledStream) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.owner.release(c.slot) })
	return err
}

func (t *Tunnel) release(slot *poolSlot) {
	t.mu.Lock()
	defer t.mu.Unlock()
	slot.assigned--
	if slot.assigned == 0 {
		slot.idleSince = time.Now()
		// A finished bulk transfer no longer competes for bandwidth.
		// Carrying its weight over would skew the next burst.
		slot.traffic.reset()
	}
}

type poolChoice struct {
	best, free int
	wait       *dialAttempt
	dialing    int
}

// Prefer an empty session, then the lowest recent load with round-robin
// tie breaking. Reserving before unlocking prevents a burst piling onto
// the same apparently empty session.
func (t *Tunnel) inspectPoolLocked(now time.Time, avoid *poolSlot, kind byte) poolChoice {
	choice := poolChoice{best: -1, free: -1}
	bestScore := 0
	skipped := -1
	for i, slot := range t.slots {
		if slot == nil {
			if choice.free < 0 {
				choice.free = i
			}
		} else if slot.dial != nil {
			choice.wait = slot.dial
			choice.dialing++
		}
	}
	for i := range t.slots {
		idx := (i + t.rrCursor) % len(t.slots)
		slot := t.slots[idx]
		if slot == nil || slot.session == nil {
			continue
		}
		if kind == proto.StreamTypeDatagram && !slot.session.supportsUDP {
			continue
		}
		if slot == avoid {
			skipped = idx
			continue
		}
		score := slot.assigned
		if score > 0 {
			score += slot.traffic.sample(now, 0)
		}
		if choice.best < 0 || score < bestScore {
			choice.best, bestScore = idx, score
			if score == 0 {
				break
			}
		}
	}
	if choice.best < 0 {
		choice.best = skipped
	}
	return choice
}

func (t *Tunnel) reserveLocked(idx int) *poolSlot {
	slot := t.slots[idx]
	slot.assigned++
	slot.idleSince = time.Time{}
	t.rrCursor = (idx + 1) % len(t.slots)
	return slot
}

func (t *Tunnel) scaleUpDeadline(now time.Time, ctx context.Context, class AcquireClass, avoid *poolSlot) time.Time {
	if t.opts.SchedulingMode == SchedulingLatencyAware && avoid == nil && (class == AcquireInteractive || class == AcquireDatagram) {
		wait := interactiveScaleUpWait
		if d, ok := ctx.Deadline(); ok {
			rem := d.Sub(now)
			if rem <= 0 {
				wait = 0
			} else if capWait := rem / 4; capWait < wait {
				wait = capWait
			}
		}
		return now.Add(wait)
	}
	until := now.Add(defaultScaleUpWait)
	if d, ok := ctx.Deadline(); ok && d.Before(until) {
		until = now.Add(d.Sub(now) / 2)
	}
	return until
}

// Share the first dial until we know the server is reachable. When a burst
// arrives, waiters re-evaluate load after each dial, within a single short
// scale-up budget. Slow speculative connections may finish in the background.
func (t *Tunnel) acquireSession(ctx, caller context.Context, allowScale bool, avoid *poolSlot, kind byte, class AcquireClass) (*poolSlot, error) {
	var until time.Time
	var failed error
	for {
		if ctx.Err() != nil {
			return nil, t.waitContextError(ctx, caller)
		}
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, net.ErrClosed
		}
		stale := t.evictClosedLocked()
		now := time.Now()
		choice := t.inspectPoolLocked(now, avoid, kind)
		attempt := choice.wait
		scaling := choice.best >= 0
		if !scaling {
			if kind == proto.StreamTypeDatagram && t.hasHealthySlotLocked() {
				t.mu.Unlock()
				t.retireSessions(stale)
				return nil, ErrDatagramsUnsupported
			}
			if attempt == nil {
				if failed != nil {
					t.mu.Unlock()
					t.retireSessions(stale)
					return nil, failed
				}
				if wait := t.recovery.tcpWait(); wait != nil {
					t.mu.Unlock()
					t.retireSessions(stale)
					select {
					case <-ctx.Done():
						return nil, t.waitContextError(ctx, caller)
					case <-wait.done:
						if wait.err != nil {
							return nil, wait.err
						}
						continue
					}
				}
				attempt = t.startDialLocked(0, dialOriginDemand)
			}
		} else {
			if until.IsZero() {
				until = t.scaleUpDeadline(now, ctx, class, avoid)
			}
			busy := t.slots[choice.best].assigned > 0 || t.slots[choice.best] == avoid
			canWait := allowScale && busy && now.Before(until) && !now.Before(t.scaleRetryAt)
			if canWait && choice.free >= 0 && choice.dialing < maxParallelScale {
				attempt = t.startDialLocked(choice.free, dialOriginScale)
			}
			if !canWait || attempt == nil {
				slot := t.reserveLocked(choice.best)
				t.mu.Unlock()
				t.retireSessions(stale)
				return slot, nil
			}
		}
		// Waiters joining multiple existing dials must wake on the first
		// completion, even if the last established session just died.
		wait := &attempt.dialResult
		if choice.dialing > 1 && attempt == choice.wait {
			if t.nextDial == nil {
				t.nextDial = &dialResult{done: make(chan struct{})}
			}
			wait = t.nextDial
		}
		t.mu.Unlock()
		t.retireSessions(stale)

		var timeout <-chan time.Time
		var timer *time.Timer
		if scaling {
			timer = time.NewTimer(time.Until(until))
			timeout = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return nil, t.waitContextError(ctx, caller)
		case <-timeout:
			allowScale = false
		case <-wait.done:
			if timer != nil {
				timer.Stop()
			}
			if wait.err != nil {
				if wait.ctxCanceled || (!scaling && wait == &attempt.dialResult) {
					return nil, wait.err
				}
				// Recheck successes and remaining attempts first. If the whole
				// group failed, do not launch another round for this request.
				failed, allowScale = wait.err, false
			}
		}
	}
}

func (t *Tunnel) notifyPoolLocked(err error, canceled bool) {
	if wait := t.nextDial; wait != nil {
		wait.err, wait.ctxCanceled = err, canceled
		close(wait.done)
		t.nextDial = nil
	}
}

func (t *Tunnel) runPoolMaintenance() {
	defer t.wg.Done()
	timer := time.NewTimer(extraSessionIdle)
	defer timer.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-timer.C:
			timer.Reset(t.pruneIdle(time.Now()))
		}
	}
}

// pruneIdle runs even when there is no dashboard and no new traffic. Keep
// one healthy session, preferring an active or most recently used one.
func (t *Tunnel) pruneIdle(now time.Time) time.Duration {
	t.mu.Lock()
	stale := t.evictClosedLocked()
	var keep *poolSlot
	for _, slot := range t.slots {
		if slot == nil || slot.session == nil {
			continue
		}
		if keep == nil || slot.assigned > 0 || (keep.assigned == 0 && slot.idleSince.After(keep.idleSince)) {
			keep = slot
		}
	}
	next := extraSessionIdle
	for i, slot := range t.slots {
		if slot == nil || slot == keep || slot.session == nil || slot.assigned != 0 {
			continue
		}
		remaining := extraSessionIdle - now.Sub(slot.idleSince)
		if remaining > 0 {
			next = min(next, remaining)
			continue
		}
		stale = append(stale, slot.session)
		t.slots[i] = nil
	}
	t.mu.Unlock()
	t.retireSessions(stale)
	return next
}
