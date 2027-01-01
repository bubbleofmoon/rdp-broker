package usage

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const checkpointInterval = 5 * time.Second

// The on-disk format intentionally cannot express identities, connections,
// logs or software versions. Changed anchors the next scheduled reset.
type record struct {
	Schema  int       `json:"schema"`
	Day     int       `json:"reset_day"`
	Since   time.Time `json:"since"`
	Changed time.Time `json:"schedule_changed"`
	Bytes
}

// localStart returns the first instant on the requested civil date. Some
// zones skip midnight or repeat it. Go may otherwise normalize 00:00 into
// the previous evening, which would clear an hour of the wrong day.
func localStart(year int, month time.Month, day int, loc *time.Location) time.Time {
	date := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	y, m, d := date.Date()
	start := time.Date(y, m, d, 0, 0, 0, 0, loc)
	if start.Day() == d && start.Hour() == 0 && start.Add(-time.Second).Day() != d {
		return start
	}
	lo, hi := date.Add(-36*time.Hour).Unix(), date.Add(36*time.Hour).Unix()
	for lo+1 < hi {
		mid := lo + (hi-lo)/2
		y, m, d := time.Unix(mid, 0).In(loc).Date()
		if time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Before(date) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return time.Unix(hi, 0).In(loc)
}

func boundary(now time.Time, monthOffset, day int) time.Time {
	y, month, _ := now.Date()
	month += time.Month(monthOffset)
	last := time.Date(y, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
	return localStart(y, month, min(day, last), now.Location())
}

func (r *record) advance(now, floor time.Time) {
	if r.Day == 0 {
		return
	}
	last := boundary(now, 0, r.Day)
	if last.After(now) {
		last = boundary(now, -1, r.Day)
	}
	if floor.After(last) {
		last = floor
	}
	if last.After(r.Changed) && last.After(r.Since) {
		r.Since = last.UTC()
		r.Bytes = Bytes{}
	}
}

func (r record) next(now time.Time) time.Time {
	if r.Day == 0 {
		return time.Time{}
	}
	for _, anchor := range []time.Time{r.Since, r.Changed} {
		if anchor.After(now) {
			now = anchor.In(now.Location())
		}
	}
	for offset := range 3 {
		if candidate := boundary(now, offset, r.Day); candidate.After(now) {
			return candidate
		}
	}
	return boundary(now, 3, r.Day)
}

const maxPendingDeltas = 2048

type delta struct {
	at    time.Time
	bytes Bytes
}
type deltas []delta

func foldOldestSameSlot(list []delta, same func(a, b time.Time) bool) ([]delta, bool) {
	for i := range len(list) - 1 {
		if same(list[i].at, list[i+1].at) {
			list[i+1].bytes.merge(list[i].bytes)
			return append(list[:i], list[i+1:]...), true
		}
	}
	return list, false
}

func (p *deltas) add(now time.Time, b Bytes) {
	list := *p
	utc := now.UTC()
	if n := len(list); n > 0 && utc.Unix() == list[n-1].at.Unix() {
		list[n-1].bytes.merge(b)
		return
	}
	if len(list) >= maxPendingDeltas {
		var folded bool
		list, folded = foldOldestSameSlot(list, func(a, b time.Time) bool {
			return a.Unix()/900 == b.Unix()/900
		})
		if !folded {
			loc := now.Location()
			list, folded = foldOldestSameSlot(list, func(a, b time.Time) bool {
				y1, m1, d1 := a.In(loc).Date()
				y2, m2, d2 := b.In(loc).Date()
				return y1 == y2 && m1 == m2 && d1 == d2
			})
		}
		if !folded {
			list[1].bytes.merge(list[0].bytes)
			list = list[1:]
		}
	}
	*p = append(list, delta{at: utc, bytes: b})
}
func (p deltas) include(r *record) {
	for _, block := range p {
		if !block.at.Before(r.Since) {
			r.Bytes.merge(block.bytes)
		}
	}
}

type ledger struct {
	path              string
	base              record
	highDay           int
	highChanged       time.Time
	highSince         time.Time
	pending, flushing deltas
	failed            bool

	diskMu               sync.Mutex
	startOnce, closeOnce sync.Once
	stop, done           chan struct{}
	closeErr             error
}

func (l *ledger) floorFor(r record) time.Time {
	if r.Day != 0 && r.Day == l.highDay && r.Changed.Equal(l.highChanged) {
		return l.highSince
	}
	return time.Time{}
}

func (l *ledger) observeReset(now time.Time) {
	tmp := l.base
	tmp.advance(now, l.floorFor(tmp))
	if tmp.Since.After(l.base.Since) && (l.highDay != tmp.Day || !l.highChanged.Equal(tmp.Changed) || tmp.Since.After(l.highSince)) {
		l.highDay = tmp.Day
		l.highChanged = tmp.Changed
		l.highSince = tmp.Since
	}
}

// Start is called only by a successfully bound server. A failed read or
// write remains visible in status and is retried, never replaced by zero.
func (m *Meter) Start() error {
	l := &m.ledger
	if l.path == "" {
		return nil
	}
	var err error
	l.startOnce.Do(func() {
		err = m.Flush()
		l.stop, l.done = make(chan struct{}), make(chan struct{})
		go func() {
			defer close(l.done)
			timer := time.NewTicker(checkpointInterval)
			defer timer.Stop()
			for {
				select {
				case <-l.stop:
					return
				case <-timer.C:
					_ = m.Flush()
				}
			}
		}()
	})
	return err
}

// Close joins the checkpoint loop after the server has drained all streams.
func (m *Meter) Close() error {
	l := &m.ledger
	l.closeOnce.Do(func() {
		if l.stop != nil {
			close(l.stop)
			<-l.done
			l.closeErr = m.Flush()
		}
	})
	return l.closeErr
}

func (m *Meter) SetResetDay(day int) error {
	if day < 0 || day > 31 {
		return ErrInvalidDay
	}
	return m.checkpoint(&day)
}

func (m *Meter) Flush() error { return m.checkpoint(nil) }

func (m *Meter) checkpoint(day *int) (err error) {
	l := &m.ledger
	l.diskMu.Lock()
	defer l.diskMu.Unlock()
	defer func() {
		m.mu.Lock()
		l.failed = err != nil
		m.mu.Unlock()
	}()

	var before record
	var existed bool
	if l.path != "" {
		if _, err = securefile.ValidateExistingSafeDir(securefile.RawParentDir(l.path)); err != nil {
			return err
		}
		lock, lockErr := securefile.AcquireFileLockWait(l.path+".lock", time.Second, 10*time.Millisecond, nil)
		if lockErr != nil {
			return lockErr
		}
		defer lock.ReleaseWithoutRemove()
		if same, checkErr := lock.SameTarget(l.path); checkErr != nil {
			return checkErr
		} else if same {
			return errors.New("traffic record aliases its lock file")
		}
		before, existed, err = loadRecord(l.path)
		if err != nil {
			return err
		}
	}

	// Never hold the live accounting mutex during disk I/O. New writes go
	// to a fresh batch. Snapshots keep both batches visible until commit.
	m.mu.Lock()
	next := before
	if !existed {
		next = l.base
	}
	now := m.nowLocked()
	next.advance(now, l.floorFor(next))
	l.flushing, l.pending = l.pending, nil
	l.flushing.include(&next)
	if day != nil && *day != next.Day {
		next.Day = *day
		next.Changed = now.UTC()
	}
	m.mu.Unlock()

	if l.path != "" && (!existed || before != next) {
		var data []byte
		data, err = json.Marshal(next)
		if err == nil {
			err = securefile.WriteOwnerOnlyFile(l.path, append(data, '\n'))
		}
		// An error syncing the directory may occur after the rename.
		// Do not add the same delta a second time in that case.
		if err != nil {
			rec, ok, readErr := loadRecord(l.path)
			if readErr == nil && ok && rec == next {
				err = nil
			}
		}
	}
	m.mu.Lock()
	if err == nil {
		l.base = next
	} else {
		retry := l.flushing
		for _, d := range l.pending {
			retry.add(d.at, d.bytes)
		}
		l.pending = retry
	}
	l.flushing = nil
	m.mu.Unlock()
	return err
}

func loadRecord(file string) (record, bool, error) {
	raw, err := securefile.ReadOwnerOnlyFile(file, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return record{}, false, nil
	}
	if err != nil {
		return record{}, false, err
	}
	var r record
	if err = json.Unmarshal(raw, &r); err == nil && r.Schema == 1 && r.Day >= 0 && r.Day <= 31 && !r.Since.IsZero() && !r.Changed.IsZero() {
		// Reject partial, duplicate and unknown fields before overwriting.
		canonical, e := json.Marshal(r)
		if e == nil && bytes.Equal(bytes.TrimSpace(raw), canonical) {
			return r, true, nil
		}
	}
	return record{}, false, errors.New("invalid traffic totals file, preserving original")
}
