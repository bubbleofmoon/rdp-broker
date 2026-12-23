// Package obs provides structured log/slog observability, a thread-safe
// bounded log ring buffer, dynamic level switching, non-blocking live log
// subscriptions, and secret/privacy redaction helpers.
package obs

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// DefaultRingCapacity is the default number of recent structured log entries
// retained in a LogStore ring buffer.
const DefaultRingCapacity = 1000

// ParseLogLevel validates and parses a CLI/config log level ("info" or "debug").
func ParseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	default:
		return 0, fmt.Errorf("invalid log level %q (want info or debug)", raw)
	}
}

// LogAttr represents a single structured key-value attribute on a LogEntry.
type LogAttr struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// LogEntry represents one structured log event stored in the ring buffer.
type LogEntry struct {
	Seq       uint64    `json:"seq"`
	Time      time.Time `json:"time"`
	Level     string    `json:"level"`
	Component string    `json:"component,omitempty"`
	Message   string    `json:"msg"`
	Attrs     []LogAttr `json:"attrs,omitempty"`
}

// Clone returns a deep copy of the LogEntry so callers cannot mutate shared slices.
func (e LogEntry) Clone() LogEntry {
	out := e
	if len(e.Attrs) == 0 {
		out.Attrs = nil
	} else {
		out.Attrs = slices.Clone(e.Attrs)
	}
	return out
}

// FormatPlain renders the entry as a single plain-text line preserving key=value
// tokens without adding extra quoting around token strings such as cert pins.
func (e LogEntry) FormatPlain() string {
	var b strings.Builder
	ts := e.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	b.WriteString(ts.UTC().Format("2006-01-02T15:04:05.000Z"))
	b.WriteByte(' ')
	b.WriteString(SanitizeTerminal(e.Level))
	b.WriteByte(' ')
	b.WriteString(e.FormatBody())
	return b.String()
}

// FormatBody renders "[component] message k=v..." without a leading timestamp
// or level, suitable for legacy *log.Logger sinks that already add prefixes.
func (e LogEntry) FormatBody() string {
	var b strings.Builder
	if e.Component != "" && !strings.HasPrefix(e.Message, "[") {
		b.WriteByte('[')
		b.WriteString(SanitizeTerminal(e.Component))
		b.WriteString("] ")
	}
	b.WriteString(SanitizeTerminal(e.Message))
	for _, a := range e.Attrs {
		if a.Key == "" {
			continue
		}
		b.WriteByte(' ')
		b.WriteString(SanitizeTerminal(a.Key))
		b.WriteByte('=')
		b.WriteString(formatAttrValue(SanitizeTerminal(a.Value)))
	}
	return b.String()
}

func formatAttrValue(v string) string {
	if v == "" || strings.ContainsAny(v, " \t\r\n\"") {
		return strconv.Quote(v)
	}
	return v
}

// LogStoreOptions configures a LogStore instance.
type LogStoreOptions struct {
	Capacity    int
	Level       slog.Level
	LevelString string
	PlainWriter io.Writer
	PlainLogger *log.Logger
	Redactor    *Redactor
}

type subscriber struct {
	ch      chan LogEntry
	dropped atomic.Uint64
}

const (
	// DefaultMaxRetainedBytes bounds total buffered LogStore string/attr memory.
	DefaultMaxRetainedBytes = 8 * 1024 * 1024

	maxLogLevelBytes     = 32
	maxLogComponentBytes = 128
	maxLogMessageBytes   = 4096
	maxLogAttrsCount     = 32
	maxLogAttrKeyBytes   = 128
	maxLogAttrValBytes   = 1024
)

// LogStore is a thread-safe bounded log ring buffer with dynamic level control,
// non-blocking subscriber fan-out, and optional plain-text output.
type LogStore struct {
	levelVar slog.LevelVar
	redactor *Redactor

	mu               sync.RWMutex
	buf              []LogEntry
	entryBytes       []int
	retainedBytes    int
	maxRetainedBytes int
	cap              int
	head             int
	count            int
	nextSeq          uint64
	revision         uint64
	monotonic        bool
	subs             map[uint64]*subscriber
	nextSubID        uint64
	plainWriter      io.Writer
	plainLogger      *log.Logger

	outMu   sync.Mutex
	dropped atomic.Uint64
}

// NewLogStore creates a LogStore with the given options.
func NewLogStore(opts LogStoreOptions) *LogStore {
	capacity := opts.Capacity
	if capacity <= 0 {
		capacity = DefaultRingCapacity
	}
	red := opts.Redactor
	if red == nil {
		red = &Redactor{}
	}
	lvl := opts.Level
	if strings.TrimSpace(opts.LevelString) != "" {
		if parsed, err := ParseLogLevel(opts.LevelString); err == nil {
			lvl = parsed
		}
	}
	s := &LogStore{
		redactor:         red,
		buf:              make([]LogEntry, capacity),
		entryBytes:       make([]int, capacity),
		maxRetainedBytes: DefaultMaxRetainedBytes,
		cap:              capacity,
		monotonic:        true,
		subs:             make(map[uint64]*subscriber),
		plainWriter:      opts.PlainWriter,
		plainLogger:      opts.PlainLogger,
	}
	s.levelVar.Set(lvl)
	return s
}

// ResolveLogStore returns existing (updating its level when levelStr is
// non-empty) or creates a new LogStore configured from levelStr and
// plainLogger (defaulting to log.Default() when nil).
func ResolveLogStore(existing *LogStore, levelStr string, plainLogger *log.Logger) *LogStore {
	if existing != nil {
		if strings.TrimSpace(levelStr) != "" {
			_ = existing.SetLevelString(levelStr)
		}
		return existing
	}
	if plainLogger == nil {
		plainLogger = log.Default()
	}
	return NewLogStore(LogStoreOptions{
		LevelString: levelStr,
		PlainLogger: plainLogger,
	})
}

// Redactor returns the secret/privacy redactor attached to this store.
func (s *LogStore) Redactor() *Redactor {
	return s.redactor
}

// Level returns the current minimum enabled slog.Level.
func (s *LogStore) Level() slog.Level {
	return s.levelVar.Level()
}

// SetLevel updates the minimum enabled slog.Level dynamically.
func (s *LogStore) SetLevel(lvl slog.Level) {
	s.levelVar.Set(lvl)
}

// SetLevelString parses ("info"|"debug") and updates the dynamic level.
func (s *LogStore) SetLevelString(raw string) error {
	lvl, err := ParseLogLevel(raw)
	if err != nil {
		return err
	}
	s.SetLevel(lvl)
	return nil
}

// SetPlainWriter updates or disables (when nil) plain-text writer output.
func (s *LogStore) SetPlainWriter(w io.Writer) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	s.mu.Lock()
	s.plainWriter = w
	s.mu.Unlock()
}

// Cap returns the ring buffer capacity.
func (s *LogStore) Cap() int {
	return s.cap
}

// Len returns the number of entries currently retained in the ring buffer.
func (s *LogStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.count
}

// Dropped returns the cumulative count of entries dropped due to slow subscribers.
func (s *LogStore) Dropped() uint64 {
	return s.dropped.Load()
}

// Handler returns the root slog.Handler backed by this LogStore.
func (s *LogStore) Handler() slog.Handler {
	return &slogHandler{store: s}
}

// Logger returns a *slog.Logger tagged with the given component name.
func (s *LogStore) Logger(component string) *slog.Logger {
	return slog.New(&slogHandler{
		store:     s,
		component: component,
	})
}

// StdLogger returns a *log.Logger that routes legacy Printf/Println calls into
// this LogStore while preserving plain-text tokens and component attribution.
func (s *LogStore) StdLogger(component string) *log.Logger {
	return log.New(&stdLogBridge{
		store:     s,
		component: component,
	}, "", 0)
}

// Entries returns all retained log entries in chronological order.
func (s *LogStore) Entries() []LogEntry {
	entries, _ := s.EntriesIfChanged(LogRevision{})
	return entries
}

// LogRevision identifies a particular snapshot, independently of remote
// sequence numbers, which may be reused after a daemon restart.
type LogRevision struct {
	store *LogStore
	value uint64
}

// EntriesIfChanged returns a detached chronological snapshot and its revision.
// When the returned revision equals previous, keep the existing snapshot.
func (s *LogStore) EntriesIfChanged(previous LogRevision) ([]LogEntry, LogRevision) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	current := LogRevision{store: s, value: s.revision}
	if previous == current || s.count == 0 {
		return nil, current
	}
	out := make([]LogEntry, s.count)
	for i := 0; i < s.count; i++ {
		idx := (s.head + i) % s.cap
		out[i] = s.buf[idx].Clone()
	}
	return out, current
}

// Query returns retained entries matching minimum level (if non-empty) capped
// to the most recent limit entries (when limit > 0).
func (s *LogStore) Query(minLevel string, limit int) []LogEntry {
	return s.QuerySince(minLevel, 0, limit)
}

// QuerySince returns retained entries with Seq > sinceSeq matching minimum
// level (if non-empty). When limit > 0, sinceSeq == 0 returns the most recent
// limit entries while sinceSeq > 0 returns the earliest limit entries after
// sinceSeq so cursor polling never skips entries.
func (s *LogStore) QuerySince(minLevel string, sinceSeq uint64, limit int) []LogEntry {
	var minLvl slog.Level
	filterLevel := strings.TrimSpace(minLevel) != ""
	if filterLevel {
		minLvl = parseLevelString(minLevel)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.count == 0 {
		return nil
	}
	tailIdx := (s.head + s.count - 1) % s.cap
	if sinceSeq > 0 && s.monotonic && s.buf[tailIdx].Seq <= sinceSeq {
		return nil
	}

	if sinceSeq == 0 && limit > 0 {
		capHint := limit
		if s.count < capHint {
			capHint = s.count
		}
		var out []LogEntry
		for i := s.count - 1; i >= 0; i-- {
			idx := (s.head + i) % s.cap
			e := s.buf[idx]
			if filterLevel && parseLevelString(e.Level) < minLvl {
				continue
			}
			if out == nil {
				out = make([]LogEntry, 0, capHint)
			}
			out = append(out, e.Clone())
			if len(out) == limit {
				break
			}
		}
		slices.Reverse(out)
		return out
	}

	startOffset := 0
	if sinceSeq > 0 && s.monotonic {
		// Scan backward from tail to locate the earliest entry with Seq > sinceSeq.
		startOffset = s.count
		for i := s.count - 1; i >= 0; i-- {
			idx := (s.head + i) % s.cap
			if s.buf[idx].Seq <= sinceSeq {
				break
			}
			startOffset = i
		}
	}

	capHint := s.count - startOffset
	if limit > 0 && limit < capHint {
		capHint = limit
	}
	var out []LogEntry
	for i := startOffset; i < s.count; i++ {
		idx := (s.head + i) % s.cap
		e := s.buf[idx]
		if sinceSeq > 0 && e.Seq <= sinceSeq {
			continue
		}
		if filterLevel && parseLevelString(e.Level) < minLvl {
			continue
		}
		if out == nil {
			out = make([]LogEntry, 0, capHint)
		}
		out = append(out, e.Clone())
		if limit > 0 && len(out) == limit {
			break
		}
	}
	return out
}

// Subscribe registers a non-blocking live subscriber channel with the given
// buffer size and returns an idempotent cancel function.
func (s *LogStore) Subscribe(buffer int) (<-chan LogEntry, func()) {
	if buffer <= 0 {
		buffer = 64
	}
	sub := &subscriber{
		ch: make(chan LogEntry, buffer),
	}
	s.mu.Lock()
	s.nextSubID++
	id := s.nextSubID
	s.subs[id] = sub
	s.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			s.mu.Lock()
			if cur, ok := s.subs[id]; ok {
				delete(s.subs, id)
				close(cur.ch)
			}
			s.mu.Unlock()
		})
	}
	return sub.ch, cancel
}

// IngestRemote appends one or more pre-formed LogEntry values (typically polled
// from a remote Admin API) into the ring buffer and notifies live subscribers
// while preserving non-zero remote Seq values (or assigning monotonic Seq values
// when Seq == 0), Time, Level, Component, Message, and Attrs. It runs secret
// redaction and does not write to PlainWriter.
func (s *LogStore) IngestRemote(entries ...LogEntry) {
	for _, entry := range entries {
		var clean LogEntry
		if s.redactor != nil {
			clean = s.redactor.RedactEntry(entry, false)
		} else {
			clean = entry.Clone()
		}
		s.mu.Lock()
		if clean.Seq == 0 {
			s.nextSeq++
			clean.Seq = s.nextSeq
		} else if clean.Seq > s.nextSeq {
			s.nextSeq = clean.Seq
		}
		if s.count > 0 {
			tailIdx := (s.head + s.count - 1) % s.cap
			if clean.Seq <= s.buf[tailIdx].Seq {
				s.monotonic = false
			}
		}
		s.appendLocked(clean)
		s.mu.Unlock()
	}
}

func clampUTF8String(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.Clone(s[:cut])
}

func boundLogEntry(entry LogEntry) LogEntry {
	entry.Level = clampUTF8String(entry.Level, maxLogLevelBytes)
	entry.Component = clampUTF8String(entry.Component, maxLogComponentBytes)
	entry.Message = clampUTF8String(entry.Message, maxLogMessageBytes)
	if len(entry.Attrs) == 0 {
		entry.Attrs = nil
	} else if len(entry.Attrs) > maxLogAttrsCount {
		trimmed := make([]LogAttr, maxLogAttrsCount)
		copy(trimmed, entry.Attrs[:maxLogAttrsCount])
		entry.Attrs = trimmed
	} else if cap(entry.Attrs) > len(entry.Attrs) {
		exact := make([]LogAttr, len(entry.Attrs))
		copy(exact, entry.Attrs)
		entry.Attrs = exact
	}
	for i := range entry.Attrs {
		if len(entry.Attrs[i].Key) > maxLogAttrKeyBytes {
			entry.Attrs[i].Key = clampUTF8String(entry.Attrs[i].Key, maxLogAttrKeyBytes)
		}
		if len(entry.Attrs[i].Value) > maxLogAttrValBytes {
			entry.Attrs[i].Value = clampUTF8String(entry.Attrs[i].Value, maxLogAttrValBytes)
		}
	}
	return entry
}

func computeLogEntryBytes(entry LogEntry) int {
	n := len(entry.Level) + len(entry.Component) + len(entry.Message) + 64
	for _, a := range entry.Attrs {
		n += len(a.Key) + len(a.Value) + 32
	}
	return n
}

func (s *LogStore) appendLocked(entry LogEntry) {
	s.revision++
	entry = boundLogEntry(entry)
	nb := computeLogEntryBytes(entry)
	if s.count == s.cap {
		s.retainedBytes -= s.entryBytes[s.head]
		s.buf[s.head] = LogEntry{}
		s.entryBytes[s.head] = 0
		s.head = (s.head + 1) % s.cap
		s.count--
	}
	budget := s.maxRetainedBytes
	if budget <= 0 {
		budget = DefaultMaxRetainedBytes
	}
	for s.retainedBytes+nb > budget && s.count > 0 {
		s.retainedBytes -= s.entryBytes[s.head]
		s.buf[s.head] = LogEntry{}
		s.entryBytes[s.head] = 0
		s.head = (s.head + 1) % s.cap
		s.count--
	}
	idx := (s.head + s.count) % s.cap
	s.buf[idx] = entry
	s.entryBytes[idx] = nb
	s.retainedBytes += nb
	s.count++
	for _, sub := range s.subs {
		select {
		case sub.ch <- entry.Clone():
		default:
			sub.dropped.Add(1)
			s.dropped.Add(1)
		}
	}
}

func (s *LogStore) recordEntry(entry LogEntry) {
	s.mu.Lock()
	s.nextSeq++
	entry.Seq = s.nextSeq
	s.appendLocked(entry)
	hasOut := s.plainWriter != nil || s.plainLogger != nil
	s.mu.Unlock()

	if !hasOut {
		return
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	s.mu.RLock()
	pw := s.plainWriter
	pl := s.plainLogger
	s.mu.RUnlock()
	if pl != nil {
		pl.Print(entry.FormatBody())
		return
	}
	if pw != nil {
		_, _ = io.WriteString(pw, entry.FormatPlain()+"\n")
	}
}

type slogHandler struct {
	store     *LogStore
	component string
	groups    []string
	attrs     []slog.Attr
}

func (h *slogHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= h.store.levelVar.Level()
}

func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	next := &slogHandler{
		store:     h.store,
		component: h.component,
		groups:    slices.Clone(h.groups),
		attrs:     slices.Clone(h.attrs),
	}
	prefix := strings.Join(h.groups, ".")
	for _, a := range attrs {
		if len(h.groups) == 0 && a.Key == "component" {
			if c := strings.TrimSpace(a.Value.String()); c != "" {
				next.component = c
				continue
			}
		}
		next.attrs = append(next.attrs, prefixAttr(prefix, a))
	}
	return next
}

func (h *slogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	next := &slogHandler{
		store:     h.store,
		component: h.component,
		groups:    append(slices.Clone(h.groups), name),
		attrs:     slices.Clone(h.attrs),
	}
	return next
}

func (h *slogHandler) Handle(_ context.Context, r slog.Record) error {
	if !h.Enabled(context.Background(), r.Level) {
		return nil
	}
	ts := r.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	component := h.component
	flat := make([]LogAttr, 0, len(h.attrs)+r.NumAttrs())
	for _, a := range h.attrs {
		h.appendAttr(&flat, "", a)
	}
	prefix := strings.Join(h.groups, ".")
	r.Attrs(func(a slog.Attr) bool {
		if len(h.groups) == 0 && a.Key == "component" {
			if c := strings.TrimSpace(a.Value.String()); c != "" {
				component = c
				return true
			}
		}
		h.appendAttr(&flat, prefix, a)
		return true
	})

	msg := h.store.redactor.StripSecrets(r.Message)
	entry := LogEntry{
		Time:      ts,
		Level:     levelLabel(r.Level),
		Component: component,
		Message:   msg,
		Attrs:     flat,
	}
	h.store.recordEntry(entry)
	return nil
}

func (h *slogHandler) appendAttr(dst *[]LogAttr, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	key := a.Key
	if prefix != "" {
		if key != "" {
			key = prefix + "." + key
		} else {
			key = prefix
		}
	}
	if a.Value.Kind() == slog.KindGroup {
		for _, sub := range a.Value.Group() {
			h.appendAttr(dst, key, sub)
		}
		return
	}
	valStr := formatSlogValue(a.Value)
	valStr = h.store.redactor.StripAttrValue(key, valStr)
	*dst = append(*dst, LogAttr{Key: key, Value: valStr})
}

func prefixAttr(prefix string, a slog.Attr) slog.Attr {
	if prefix == "" {
		return a
	}
	return slog.Attr{Key: prefix + "." + a.Key, Value: a.Value}
}

func formatSlogValue(v slog.Value) string {
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return strconv.FormatInt(v.Int64(), 10)
	case slog.KindUint64:
		return strconv.FormatUint(v.Uint64(), 10)
	case slog.KindFloat64:
		return strconv.FormatFloat(v.Float64(), 'g', -1, 64)
	case slog.KindBool:
		return strconv.FormatBool(v.Bool())
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().UTC().Format(time.RFC3339Nano)
	default:
		return fmt.Sprint(v.Any())
	}
}

func levelLabel(lvl slog.Level) string {
	switch {
	case lvl < slog.LevelInfo:
		return "DEBUG"
	case lvl < slog.LevelWarn:
		return "INFO"
	case lvl < slog.LevelError:
		return "WARN"
	default:
		return "ERROR"
	}
}

func parseLevelString(s string) slog.Level {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DEBUG":
		return slog.LevelDebug
	case "INFO":
		return slog.LevelInfo
	case "WARN", "WARNING":
		return slog.LevelWarn
	case "ERROR":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

type stdLogBridge struct {
	store     *LogStore
	component string
}

func (b *stdLogBridge) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\r\n")
	if msg == "" {
		return len(p), nil
	}
	lvl := inferStdLogLevel(msg)
	if lvl < b.store.levelVar.Level() {
		return len(p), nil
	}
	comp := inferStdLogComponent(msg, b.component)
	rec := slog.NewRecord(time.Now(), lvl, msg, 0)
	_ = (&slogHandler{store: b.store, component: comp}).Handle(context.Background(), rec)
	return len(p), nil
}

func inferStdLogLevel(msg string) slog.Level {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "warning:"):
		return slog.LevelWarn
	case strings.HasPrefix(lower, "[debug]") || strings.Contains(lower, " debug:"):
		return slog.LevelDebug
	default:
		return slog.LevelInfo
	}
}

func inferStdLogComponent(msg, fallback string) string {
	if strings.HasPrefix(msg, "[") {
		if idx := strings.IndexByte(msg, ']'); idx > 1 && idx <= 24 {
			tag := strings.TrimSpace(msg[1:idx])
			if tag != "" && !strings.EqualFold(tag, "debug") {
				return tag
			}
		}
	}
	return fallback
}
