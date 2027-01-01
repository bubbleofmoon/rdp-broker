// Package usage tracks anonymous live client instances and the server's
// reporting period. Only aggregate payload counters and the calendar go to disk.
package usage

import (
	"errors"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

// Bytes uses the client perspective. A relay reports only bytes written
// successfully to the other end, never protocol headers.
type Bytes struct {
	Upload   uint64 `json:"upload_bytes"`
	Download uint64 `json:"download_bytes"`
}

func add(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func (b *Bytes) merge(delta Bytes) {
	b.Upload = add(b.Upload, delta.Upload)
	b.Download = add(b.Download, delta.Download)
}

func (b Bytes) Total() uint64 { return add(b.Upload, b.Download) }

// Client is a row for one continuously connected instance. The number is
// assigned locally and is unrelated to the private instance nonce.
type Client struct {
	Number   uint64 `json:"number"`
	Sessions int    `json:"sessions"`
	App      string `json:"app_version,omitempty"`
	System   string `json:"system_version,omitempty"`
	Bytes
}

type Snapshot struct {
	Clients      []Client  `json:"clients,omitempty"`
	Unclassified int       `json:"unclassified_sessions"`
	Period       Bytes     `json:"period"`
	Since        time.Time `json:"since"`
	ResetDay     int       `json:"reset_day"`
	NextReset    time.Time `json:"next_reset,omitzero"`
	Persistent   bool      `json:"persistent"`
	StorageError bool      `json:"storage_error,omitempty"`
}

func (s Snapshot) Sessions() int64 {
	n := int64(s.Unclassified)
	for _, c := range s.Clients {
		n += int64(c.Sessions)
	}
	return n
}

var ErrInvalidDay = errors.New("reset day must be 0 (off) or 1 through 31")

// Meter serializes membership and successful writes. A separate checkpoint
// lock keeps file operations out of the forwarding path.
type Meter struct {
	mu         sync.Mutex
	clock      func() time.Time
	lastSeen   time.Time
	rows       map[[16]byte]*Client
	nextNumber uint64
	unknown    int
	ledger     ledger
}

// A backward wall-clock correction must not discard newly forwarded bytes
// or revive a previous reporting period. Keep the current server time zone.
func (m *Meter) nowLocked() time.Time {
	now := m.clock()
	if m.ledger.base.Since.After(m.lastSeen) {
		m.lastSeen = m.ledger.base.Since
	}
	if now.Before(m.lastSeen) {
		clamped := m.lastSeen.In(now.Location())
		m.ledger.observeReset(clamped)
		return clamped
	}
	m.lastSeen = now.UTC()
	m.ledger.observeReset(now)
	return now
}

func New(file string, clock func() time.Time) *Meter {
	if clock == nil {
		clock = time.Now
	}
	now := clock()
	return &Meter{clock: clock, rows: make(map[[16]byte]*Client),
		ledger: ledger{path: strings.TrimSpace(file), base: record{Schema: 1, Since: now.UTC(), Changed: now.UTC(), Day: 1}}}
}

// Session starts unclassified so a legacy peer can always deliver traffic.
// Both a late report and close synchronize with payload accounting under mu.
type Session struct {
	m        *Meter
	instance [16]byte
	pending  Bytes
	closed   bool
}

func (m *Meter) Open() *Session {
	m.mu.Lock()
	m.unknown++
	m.mu.Unlock()
	return &Session{m: m}
}

func (s *Session) Identify(info proto.ClientInfo) {
	if !info.Valid() {
		return
	}
	m := s.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.closed || s.instance != [16]byte{} {
		return
	}
	row := m.rows[info.Instance]
	if row == nil {
		m.nextNumber++
		row = &Client{Number: m.nextNumber, App: info.App, System: info.System}
		m.rows[info.Instance] = row
	} else if row.App != info.App || row.System != info.System {
		// An inconsistency cannot transfer the session to another row.
		return
	}
	s.instance = info.Instance
	row.Sessions++
	row.Bytes.merge(s.pending)
	s.pending = Bytes{}
	m.unknown--
}

func (s *Session) Upload(n int64) {
	if n > 0 {
		s.count(Bytes{Upload: uint64(n)})
	}
}
func (s *Session) Download(n int64) {
	if n > 0 {
		s.count(Bytes{Download: uint64(n)})
	}
}

func (s *Session) count(b Bytes) {
	m := s.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.closed {
		return
	}
	if row := m.rows[s.instance]; row != nil {
		row.Bytes.merge(b)
	} else {
		s.pending.merge(b)
	}
	m.ledger.pending.add(m.nowLocked(), b)
}

func (s *Session) Close() {
	m := s.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if row := m.rows[s.instance]; row != nil {
		row.Sessions--
		if row.Sessions == 0 {
			delete(m.rows, s.instance)
		}
	} else {
		m.unknown--
	}
	s.instance = [16]byte{}
	s.pending = Bytes{}
}

func (m *Meter) Snapshot() Snapshot {
	m.mu.Lock()
	now := m.nowLocked()
	rec := m.ledger.base
	rec.advance(now, m.ledger.floorFor(rec))
	m.ledger.flushing.include(&rec)
	m.ledger.pending.include(&rec)
	snap := Snapshot{
		Unclassified: m.unknown,
		Clients:      make([]Client, 0, len(m.rows)),
		Period:       rec.Bytes, Since: rec.Since.In(now.Location()), ResetDay: rec.Day,
		NextReset: rec.next(now), Persistent: m.ledger.path != "", StorageError: m.ledger.failed,
	}
	for _, row := range m.rows {
		snap.Clients = append(snap.Clients, *row)
	}
	m.mu.Unlock()
	sort.Slice(snap.Clients, func(i, j int) bool { return snap.Clients[i].Number < snap.Clients[j].Number })
	return snap
}
