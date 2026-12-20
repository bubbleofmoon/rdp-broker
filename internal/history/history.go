// Package history records bounded operational events. It deliberately
// accepts no addresses, command lines, log messages or error strings.
package history

import (
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const (
	Limit     = 128
	MaxBytes  = 48 << 10
	retention = 7 * 24 * time.Hour
	schema    = "rdp-broker-history-v1"
)

type Action string

const (
	Show    Action = "show"
	Enable  Action = "enable"
	Disable Action = "disable"
	Clear   Action = "clear"
)

type Mode string

const (
	Foreground Mode = "foreground"
	Daemon     Mode = "daemon"
	Service    Mode = "windows-service"
)

type Kind string

const (
	Enabled       Kind = "enabled"
	Started       Kind = "started"
	Stopped       Kind = "stopped"
	Reconnect     Kind = "reconnect"
	Connected     Kind = "connected"
	ConnectFailed Kind = "connection_failed"
	Busy          Kind = "port_unavailable"
	Failed        Kind = "stream_error"
	Refused       Kind = "target_unreachable"
	Handshake     Kind = "local_handshake_error"
	Slow          Kind = "slow_setup"
	Retried       Kind = "retry"
)

type Event struct {
	When  time.Time             `json:"at"`
	Mode  Mode                  `json:"mode"`
	Kind  Kind                  `json:"event"`
	Setup transport.StreamSetup `json:"setup,omitzero"`
}

func (e Event) valid(now time.Time) bool {
	switch e.Kind {
	case Enabled, Started, Stopped, Reconnect, Connected, ConnectFailed, Busy, Failed, Refused, Handshake, Slow, Retried:
	default:
		return false
	}
	if e.Mode != Foreground && e.Mode != Daemon && e.Mode != Service {
		return false
	}
	return !e.When.Before(now.Add(-retention)) && !e.When.After(now.Add(time.Minute))
}

type Report struct {
	Enabled bool    `json:"enabled"`
	Service bool    `json:"service,omitempty"`
	Events  []Event `json:"events,omitempty"`
}

// Validated also handles data received from an older or malformed peer.
func (r Report) Validated() Report {
	now := time.Now()
	entries := r.Events[max(0, len(r.Events)-Limit):]
	r.Events = nil
	for _, e := range entries {
		if e.valid(now) {
			e.Setup = e.Setup.Validated()
			r.Events = append(r.Events, e)
		}
	}
	return r
}

type record struct {
	Format   string `json:"format"`
	Revision uint64 `json:"revision"`
	Report
}

// Storage holds one owner-only document. A store shared between processes
// must reject a stale previous document on Save.
type Storage interface {
	Load() ([]byte, error)
	Save(previous, data []byte) error
}

var ErrUnavailable = errors.New("private diagnostic history unavailable. Check storage permissions or reopen the client")

// Record never performs I/O. A short timer coalesces bursts. The writer
// lock serializes commits, preference changes, clearing and final flush.
type Recorder struct {
	store          Storage
	mode           Mode
	writer         sync.Mutex
	previous       []byte
	rev            uint64
	mu             sync.Mutex
	report         Report
	failed, closed bool
	timer          *time.Timer
}

func New(store Storage, mode Mode) *Recorder {
	if store == nil {
		return nil
	}
	r := &Recorder{store: store, mode: mode}
	data, err := store.Load()
	r.previous = data
	if err != nil {
		r.failed = true
		return r
	}
	if data != nil {
		var db record
		if len(data) > MaxBytes || json.Unmarshal(data, &db) != nil || db.Format != schema {
			r.failed = true
			return r
		}
		r.rev = db.Revision
		r.report = db.Report.Validated()
		if len(r.report.Events) != len(db.Events) {
			_ = r.save(r.report)
		}
	}
	r.report.Service = mode == Service
	return r
}

func (r *Recorder) Record(kind Kind, setup transport.StreamSetup) {
	if r == nil {
		return
	}
	now := time.Now().UTC()
	event := Event{When: now, Mode: r.mode, Kind: kind, Setup: setup.Validated()}
	if !event.valid(now) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.failed || !r.report.Enabled {
		return
	}
	entries := r.report.Events
	if len(entries) == Limit {
		entries = entries[1:]
	}
	r.report.Events = append(entries, event)
	if r.timer == nil {
		r.timer = time.AfterFunc(time.Second, func() { r.flush(false) })
	}
}

// Status is memory-only, also when used by the dashboard poller.
func (r *Recorder) Status() (enabled, failed bool) {
	if r == nil {
		return false, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.report.Enabled && !r.failed, r.failed
}

func (r *Recorder) Snapshot() Report {
	if r == nil {
		return Report{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.report.Validated()
}

func (r *Recorder) save(rep Report) error {
	raw, err := json.Marshal(record{Format: schema, Revision: r.rev + 1, Report: rep})
	if err != nil || len(raw) > MaxBytes || r.store.Save(r.previous, raw) != nil {
		r.mu.Lock()
		r.failed = true
		r.mu.Unlock()
		return ErrUnavailable
	}
	r.rev++
	r.previous = raw
	return nil
}

func (r *Recorder) flush(closing bool) {
	if r == nil {
		return
	}
	r.writer.Lock()
	defer r.writer.Unlock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = closing
	if r.timer == nil || r.failed {
		r.mu.Unlock()
		return
	}
	r.timer.Stop()
	r.timer = nil
	r.report = r.report.Validated()
	rep := r.report
	r.mu.Unlock()
	_ = r.save(rep)
}

func (r *Recorder) Close() { r.flush(true) }

// Manage is used from a background command or an authenticated admin
// handler. A clear or disable drains queued writes before returning.
func (r *Recorder) Manage(action Action) (Report, error) {
	if r == nil {
		return Report{}, ErrUnavailable
	}
	r.writer.Lock()
	defer r.writer.Unlock()
	r.mu.Lock()
	if r.closed || r.failed {
		r.mu.Unlock()
		return Report{}, ErrUnavailable
	}
	switch action {
	case Show:
		rep := r.report.Validated()
		r.mu.Unlock()
		return rep, nil
	case Enable:
		if !r.report.Enabled {
			r.report.Enabled = true
			r.report.Events = []Event{{When: time.Now().UTC(), Kind: Enabled, Mode: r.mode}}
		}
	case Disable:
		r.report.Enabled = false
		r.report.Events = nil
	case Clear:
		r.report.Events = nil
	default:
		r.mu.Unlock()
		return Report{}, errors.New("unknown diagnostic history action")
	}
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	rep := r.report.Validated()
	r.mu.Unlock()
	if err := r.save(rep); err != nil {
		return Report{}, err
	}
	return rep, nil
}
