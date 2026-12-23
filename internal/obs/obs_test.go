package obs

import (
	"bytes"
	"context"
	"log"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestLogRevisionsTrackRolloverAndRemoteRestarts(t *testing.T) {
	s := NewLogStore(LogStoreOptions{Capacity: 1})
	var cursor LogRevision
	for _, seq := range []uint64{10, 11, 11, 1} {
		s.IngestRemote(LogEntry{Seq: seq, Message: "current", Attrs: []LogAttr{{Key: "k", Value: "original"}}})
		rows, next := s.EntriesIfChanged(cursor)
		if next == cursor || len(rows) != 1 || rows[0].Seq != seq {
			t.Fatalf("missed a change at remote sequence %d", seq)
		}
		rows[0].Attrs[0].Value = "edited"
		if s.Entries()[0].Attrs[0].Value != "original" {
			t.Fatal("snapshot shared mutable attributes with the log store")
		}
		cursor = next
	}
	if n := testing.AllocsPerRun(20, func() {
		if rows, same := s.EntriesIfChanged(cursor); rows != nil || same != cursor {
			t.Fatal("unchanged revision returned a new snapshot")
		}
	}); n != 0 {
		t.Fatalf("unchanged log allocated %.0f times", n)
	}
	other := NewLogStore(LogStoreOptions{})
	if rows, next := other.EntriesIfChanged(cursor); next == cursor || len(rows) != 0 {
		t.Fatal("did not clear snapshot when switching to an empty store")
	}
	for range 4 {
		other.Logger("test").Info("other store")
	}
	if rows, next := other.EntriesIfChanged(cursor); next == cursor || len(rows) != 4 {
		t.Fatal("different log stores shared a revision")
	}
}

func TestParseLogLevel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw     string
		want    slog.Level
		wantErr bool
	}{
		{raw: "info", want: slog.LevelInfo},
		{raw: "INFO", want: slog.LevelInfo},
		{raw: " debug ", want: slog.LevelDebug},
		{raw: "DEBUG", want: slog.LevelDebug},
		{raw: "", wantErr: true},
		{raw: "warn", wantErr: true},
		{raw: "error", wantErr: true},
		{raw: "trace", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseLogLevel(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseLogLevel(%q) succeeded (%v), want error", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseLogLevel(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParseLogLevel(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestLogStoreRingBufferWraparoundAndQuery(t *testing.T) {
	t.Parallel()

	store := NewLogStore(LogStoreOptions{
		Capacity: 5,
		Level:    slog.LevelDebug,
	})
	if store.Cap() != 5 {
		t.Fatalf("Cap() = %d, want 5", store.Cap())
	}

	logger := store.Logger("server")
	for i := 1; i <= 12; i++ {
		if i%3 == 0 {
			logger.Debug("msg", "idx", i)
		} else {
			logger.Info("msg", "idx", i)
		}
	}

	if store.Len() != 5 {
		t.Fatalf("Len() = %d, want 5", store.Len())
	}
	entries := store.Entries()
	if len(entries) != 5 {
		t.Fatalf("len(Entries()) = %d, want 5", len(entries))
	}
	for i, e := range entries {
		wantSeq := uint64(8 + i)
		if e.Seq != wantSeq {
			t.Fatalf("entries[%d].Seq = %d, want %d", i, e.Seq, wantSeq)
		}
		if e.Component != "server" {
			t.Fatalf("entries[%d].Component = %q, want server", i, e.Component)
		}
		if e.Message != "msg" {
			t.Fatalf("entries[%d].Message = %q, want msg", i, e.Message)
		}
		if e.Time.IsZero() {
			t.Fatalf("entries[%d].Time is zero", i)
		}
	}

	// Query filtered by info level and limited to 2 most recent.
	infoOnly := store.Query("info", 2)
	if len(infoOnly) != 2 {
		t.Fatalf("len(Query(info, 2)) = %d, want 2", len(infoOnly))
	}
	if infoOnly[0].Seq != 10 || infoOnly[1].Seq != 11 {
		t.Fatalf("Query(info, 2) seqs = [%d, %d], want [10, 11]", infoOnly[0].Seq, infoOnly[1].Seq)
	}

	// QuerySince returns entries strictly after sinceSeq in chronological order.
	since9 := store.QuerySince("", 9, 0)
	if len(since9) != 3 || since9[0].Seq != 10 || since9[1].Seq != 11 || since9[2].Seq != 12 {
		t.Fatalf("QuerySince('', 9, 0) = %+v, want seqs [10, 11, 12]", since9)
	}
	// With sinceSeq > 0 and limit > 0, return oldest up to limit so cursor polling never skips entries.
	since8Lim2 := store.QuerySince("", 8, 2)
	if len(since8Lim2) != 2 || since8Lim2[0].Seq != 9 || since8Lim2[1].Seq != 10 {
		t.Fatalf("QuerySince('', 8, 2) = %+v, want seqs [9, 10]", since8Lim2)
	}
	// Level filtering combined with sinceSeq.
	since8Info := store.QuerySince("info", 8, 0)
	if len(since8Info) != 2 || since8Info[0].Seq != 10 || since8Info[1].Seq != 11 {
		t.Fatalf("QuerySince('info', 8, 0) = %+v, want seqs [10, 11]", since8Info)
	}
	// Cursor at or past latest sequence returns empty slice.
	if tail := store.QuerySince("", 12, 10); len(tail) != 0 {
		t.Fatalf("QuerySince('', 12, 10) = %+v, want empty", tail)
	}
}

func TestLogStoreDynamicLevelSwitching(t *testing.T) {
	t.Parallel()

	store := NewLogStore(LogStoreOptions{
		Capacity: 32,
		Level:    slog.LevelInfo,
	})
	logger := store.Logger("client")

	logger.Debug("hidden-1")
	logger.Info("visible-1")

	if store.Level() != slog.LevelInfo {
		t.Fatalf("Level() = %v, want INFO", store.Level())
	}
	if got := len(store.Entries()); got != 1 || store.Entries()[0].Message != "visible-1" {
		t.Fatalf("initial entries = %+v, want [visible-1]", store.Entries())
	}

	if err := store.SetLevelString("debug"); err != nil {
		t.Fatalf("SetLevelString(debug): %v", err)
	}
	if store.Level() != slog.LevelDebug {
		t.Fatalf("Level() after switch = %v, want DEBUG", store.Level())
	}
	logger.Debug("visible-2")

	if err := store.SetLevelString("info"); err != nil {
		t.Fatalf("SetLevelString(info): %v", err)
	}
	logger.Debug("hidden-2")
	logger.Info("visible-3")

	entries := store.Entries()
	if len(entries) != 3 {
		t.Fatalf("len(Entries()) = %d, want 3: %+v", len(entries), entries)
	}
	wantMsgs := []string{"visible-1", "visible-2", "visible-3"}
	for i, want := range wantMsgs {
		if entries[i].Message != want {
			t.Fatalf("entries[%d].Message = %q, want %q", i, entries[i].Message, want)
		}
	}
	if err := store.SetLevelString("trace"); err == nil {
		t.Fatal("SetLevelString(trace) succeeded, want error")
	}
}

func TestLogStoreNonBlockingSubscribersUnderSlowReader(t *testing.T) {
	t.Parallel()

	store := NewLogStore(LogStoreOptions{
		Capacity: 64,
		Level:    slog.LevelInfo,
	})

	slowCh, cancelSlow := store.Subscribe(1)
	defer cancelSlow()
	fastCh, cancelFast := store.Subscribe(64)
	defer cancelFast()

	logger := store.Logger("transport")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 40; i++ {
			logger.Info("burst", "i", i)
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("logging blocked on slow subscriber")
	}

	if store.Dropped() == 0 {
		t.Fatal("expected Dropped() > 0 for undrained slow subscriber")
	}

	var fastCount int
	for len(fastCh) > 0 {
		<-fastCh
		fastCount++
	}
	if fastCount != 40 {
		t.Fatalf("fast subscriber received %d entries, want 40", fastCount)
	}

	if len(slowCh) != 1 {
		t.Fatalf("slow subscriber buffered %d entries, want 1", len(slowCh))
	}

	// Unsubscribe is idempotent and closes channel cleanly.
	cancelSlow()
	cancelSlow()
	<-slowCh
	if _, ok := <-slowCh; ok {
		t.Fatal("expected slowCh to be closed after unsubscribe")
	}

	// Logging after unsubscribe must not panic.
	logger.Info("after-unsub")
	select {
	case e := <-fastCh:
		if e.Message != "after-unsub" {
			t.Fatalf("fastCh got %q, want after-unsub", e.Message)
		}
	case <-time.After(time.Second):
		t.Fatal("fastCh did not receive after-unsub")
	}
}

func TestLogStorePlainWriterAndLegacyLoggerBridge(t *testing.T) {
	t.Parallel()

	t.Run("plain_writer_preserves_smoke_tokens_and_can_mute", func(t *testing.T) {
		var buf bytes.Buffer
		store := NewLogStore(LogStoreOptions{
			Level:       slog.LevelInfo,
			PlainWriter: &buf,
		})

		std := store.StdLogger("server")
		std.Printf("[server] listening on TCP+UDP 127.0.0.1:3389 (cert_pin=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef)")
		store.Logger("client").Info("session ready", "primary", "UDP")

		out := buf.String()
		for _, tok := range []string{
			"cert_pin=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"primary=UDP",
		} {
			if !strings.Contains(out, tok) {
				t.Fatalf("plain output missing %q:\n%s", tok, out)
			}
		}

		store.SetPlainWriter(nil)
		before := buf.Len()
		store.Logger("client").Info("muted-on-tty")
		if buf.Len() != before {
			t.Fatalf("PlainWriter still wrote after SetPlainWriter(nil): %q", buf.String()[before:])
		}
		if entries := store.Entries(); entries[len(entries)-1].Message != "muted-on-tty" {
			t.Fatalf("ring buffer did not retain muted message: %+v", entries)
		}
	})

	t.Run("plain_logger_bridge_preserves_legacy_test_buffers", func(t *testing.T) {
		var mu sync.Mutex
		var buf bytes.Buffer
		legacy := log.New(syncBufWriter{mu: &mu, buf: &buf}, "", 0)

		store := NewLogStore(LogStoreOptions{
			Level:       slog.LevelInfo,
			PlainLogger: legacy,
		})
		std := store.StdLogger("probe")
		std.Printf("[probe] unauthenticated/replayed connection from 127.0.0.1:1234 (bad) -> fallback")
		store.Logger("server").Warn("egress blocked for non-public IP 127.0.0.1")

		mu.Lock()
		out := buf.String()
		mu.Unlock()
		if !strings.Contains(out, "unauthenticated/replayed connection") {
			t.Fatalf("legacy logger missing token:\n%s", out)
		}
		if !strings.Contains(out, "egress blocked for non-public IP") {
			t.Fatalf("legacy logger missing egress token:\n%s", out)
		}
		if got := len(store.Entries()); got != 2 {
			t.Fatalf("len(Entries()) = %d, want 2", got)
		}
	})

	t.Run("with_group_and_with_attrs", func(t *testing.T) {
		store := NewLogStore(LogStoreOptions{Level: slog.LevelInfo})
		l := store.Logger("control").WithGroup("tls").With("alpn", "none")
		l.LogAttrs(context.Background(), slog.LevelInfo, "handshake", slog.Int("port", 3389))

		entries := store.Entries()
		if len(entries) != 1 {
			t.Fatalf("len(Entries()) = %d, want 1", len(entries))
		}
		if entries[0].Component != "control" {
			t.Fatalf("Component = %q, want control", entries[0].Component)
		}
		if len(entries[0].Attrs) != 2 || entries[0].Attrs[0].Key != "tls.alpn" || entries[0].Attrs[1].Key != "tls.port" {
			t.Fatalf("Attrs = %+v", entries[0].Attrs)
		}
	})
	t.Run("resolve_log_store_and_query_warn_level", func(t *testing.T) {
		var buf bytes.Buffer
		created := ResolveLogStore(nil, "debug", log.New(&buf, "", 0))
		if created.Level() != slog.LevelDebug {
			t.Fatalf("ResolveLogStore created level = %v, want DEBUG", created.Level())
		}
		created.Logger("obs").Warn("warn-msg")
		created.Logger("obs").Info("info-msg")
		if got := len(created.Query("warn", 0)); got != 1 {
			t.Fatalf("Query(warn) = %d, want 1", got)
		}

		reused := ResolveLogStore(created, "info", nil)
		if reused != created {
			t.Fatal("ResolveLogStore did not return existing store")
		}
		if reused.Level() != slog.LevelInfo {
			t.Fatalf("ResolveLogStore updated level = %v, want INFO", reused.Level())
		}
	})
}

func TestLogStoreIngestRemotePreservesSeqNotifiesSubscribersAndRedacts(t *testing.T) {
	t.Parallel()

	var plain bytes.Buffer
	store := NewLogStore(LogStoreOptions{
		Capacity:    2,
		Level:       slog.LevelInfo,
		PlainWriter: &plain,
	})
	store.Redactor().RegisterSecretString("super-secret-psk")

	subCh, cancel := store.Subscribe(4)
	defer cancel()

	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	store.IngestRemote(LogEntry{
		Seq:       42,
		Time:      ts,
		Level:     "INFO",
		Component: "client",
		Message:   "connected psk=super-secret-psk",
		Attrs:     []LogAttr{{Key: "token", Value: "raw-token"}},
	})
	store.IngestRemote(LogEntry{
		Seq:       43,
		Time:      ts.Add(time.Second),
		Level:     "DEBUG",
		Component: "client",
		Message:   "second entry",
	})
	store.IngestRemote(LogEntry{
		Seq:       44,
		Time:      ts.Add(2 * time.Second),
		Level:     "WARN",
		Component: "client",
		Message:   "third entry wraps ring",
	})

	if plain.Len() != 0 {
		t.Fatalf("expected IngestRemote not to emit to PlainWriter, got %q", plain.String())
	}

	entries := store.Entries()
	if len(entries) != 2 || entries[0].Seq != 43 || entries[1].Seq != 44 {
		t.Fatalf("unexpected ring entries after wrap: %+v", entries)
	}

	var got []LogEntry
	for i := 0; i < 3; i++ {
		select {
		case e := <-subCh:
			got = append(got, e)
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for subscriber entry %d", i)
		}
	}
	if got[0].Seq != 42 || strings.Contains(got[0].Message, "super-secret-psk") {
		t.Fatalf("unexpected first subscriber entry: %+v", got[0])
	}
	if len(got[0].Attrs) != 1 || got[0].Attrs[0].Value != "[REDACTED]" {
		t.Fatalf("expected token attr redacted, got %+v", got[0].Attrs)
	}
}

type syncBufWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w syncBufWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestLogStoreIngestRemoteAssignsSeqAndNotifiesSubscribers(t *testing.T) {
	t.Parallel()

	store := NewLogStore(LogStoreOptions{Level: slog.LevelInfo})
	store.Redactor().RegisterSecretString("super-secret-bearer")

	subCh, cancel := store.Subscribe(8)
	defer cancel()

	store.IngestRemote(
		LogEntry{
			Time:      time.Date(2026, 12, 2, 1, 2, 3, 0, time.UTC),
			Level:     "DEBUG",
			Component: "server",
			Message:   "remote log with super-secret-bearer",
			Attrs: []LogAttr{
				{Key: "token", Value: "abc"},
				{Key: "peer", Value: "198.51.100.5:3389"},
			},
		},
		LogEntry{
			Time:      time.Date(2026, 12, 2, 1, 2, 4, 0, time.UTC),
			Level:     "INFO",
			Component: "server",
			Message:   "second entry",
		},
	)

	entries := store.Entries()
	if len(entries) != 2 {
		t.Fatalf("len(Entries()) = %d, want 2", len(entries))
	}
	if entries[0].Seq != 1 || entries[1].Seq != 2 {
		t.Fatalf("seqs = [%d, %d], want [1, 2]", entries[0].Seq, entries[1].Seq)
	}
	if strings.Contains(entries[0].Message, "super-secret-bearer") {
		t.Fatalf("IngestRemote did not strip secret from message: %q", entries[0].Message)
	}
	if entries[0].Attrs[0].Value != RedactedPlaceholder {
		t.Fatalf("token attr = %q, want %q", entries[0].Attrs[0].Value, RedactedPlaceholder)
	}
	if entries[0].Attrs[1].Value != "198.51.100.5:3389" {
		t.Fatalf("peer attr = %q, want unmasked host when privacy=false", entries[0].Attrs[1].Value)
	}

	for i := 0; i < 2; i++ {
		select {
		case got := <-subCh:
			if got.Seq != uint64(i+1) {
				t.Fatalf("subscriber entry[%d].Seq = %d, want %d", i, got.Seq, i+1)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for subscriber entry %d", i)
		}
	}
}

func TestQuerySinceZeroAllocsWhenAtTailOnFullRing(t *testing.T) {
	store := NewLogStore(LogStoreOptions{
		Capacity: DefaultRingCapacity,
		Level:    slog.LevelInfo,
	})
	logger := store.Logger("server")
	for i := 0; i < DefaultRingCapacity; i++ {
		logger.Info("tick", "idx", i)
	}
	if store.Len() != DefaultRingCapacity {
		t.Fatalf("Len() = %d, want %d", store.Len(), DefaultRingCapacity)
	}

	// Polling at or past the newest Seq on a full 1,000-entry ring must perform zero allocations.
	for _, since := range []uint64{DefaultRingCapacity, DefaultRingCapacity + 50} {
		allocs := testing.AllocsPerRun(50, func() {
			if got := store.QuerySince("", since, 200); len(got) != 0 {
				t.Fatalf("QuerySince('', %d, 200) len = %d, want 0", since, len(got))
			}
		})
		if allocs != 0 {
			t.Fatalf("QuerySince('', %d, 200) allocs = %.1f, want 0", since, allocs)
		}
	}

	// Small delta near tail must clone only the returned entries, not the full ring.
	var delta []LogEntry
	deltaAllocs := testing.AllocsPerRun(50, func() {
		delta = store.QuerySince("", DefaultRingCapacity-2, 200)
	})
	if len(delta) != 2 || delta[0].Seq != DefaultRingCapacity-1 || delta[1].Seq != DefaultRingCapacity {
		t.Fatalf("delta = %+v, want seqs [%d, %d]", delta, DefaultRingCapacity-1, DefaultRingCapacity)
	}
	if deltaAllocs > 5 {
		t.Fatalf("QuerySince small delta allocs = %.1f, want <= 5 (no full-ring clone)", deltaAllocs)
	}
}

func TestQuerySinceNonMonotonicIngestRemote(t *testing.T) {
	t.Parallel()

	store := NewLogStore(LogStoreOptions{Capacity: 8, Level: slog.LevelInfo})
	ts := time.Date(2026, 12, 2, 1, 2, 3, 0, time.UTC)
	store.IngestRemote(
		LogEntry{Seq: 10, Time: ts, Level: "INFO", Message: "seq-10"},
		LogEntry{Seq: 5, Time: ts, Level: "INFO", Message: "seq-5"},
		LogEntry{Seq: 8, Time: ts, Level: "INFO", Message: "seq-8"},
	)

	// Newest entry is Seq=8 <= 9, yet Seq=10 > 9 is present because IngestRemote was non-monotonic.
	gotAfter9 := store.QuerySince("", 9, 10)
	if len(gotAfter9) != 1 || gotAfter9[0].Seq != 10 {
		t.Fatalf("QuerySince('', 9, 10) = %+v, want [seq 10]", gotAfter9)
	}

	gotRecent2 := store.QuerySince("", 0, 2)
	if len(gotRecent2) != 2 || gotRecent2[0].Seq != 5 || gotRecent2[1].Seq != 8 {
		t.Fatalf("QuerySince('', 0, 2) = %+v, want [seq 5, seq 8]", gotRecent2)
	}

	gotEarliest2 := store.QuerySince("", 4, 2)
	if len(gotEarliest2) != 2 || gotEarliest2[0].Seq != 10 || gotEarliest2[1].Seq != 5 {
		t.Fatalf("QuerySince('', 4, 2) = %+v, want [seq 10, seq 5]", gotEarliest2)
	}
}

func TestLogStoreTruncatesFieldsAndEvictsOverRetainedBudget(t *testing.T) {
	t.Parallel()

	store := NewLogStore(LogStoreOptions{Capacity: DefaultRingCapacity, Level: slog.LevelInfo})
	logger := store.Logger("client")
	longMsg := strings.Repeat("m", 8192)
	longVal := strings.Repeat("v", 2048)
	logger.Info(longMsg, "k1", longVal, "k2", longVal)

	entries := store.Entries()
	if len(entries) != 1 {
		t.Fatalf("len(Entries) = %d, want 1", len(entries))
	}
	if len(entries[0].Message) >= len(longMsg) {
		t.Fatalf("oversized log message was not truncated (len=%d)", len(entries[0].Message))
	}
	if len(entries[0].Attrs) != 2 || len(entries[0].Attrs[0].Value) >= len(longVal) {
		t.Fatalf("oversized log attr was not truncated: %+v", entries[0].Attrs)
	}

	// Fill > DefaultMaxRetainedBytes using ~3.5 KiB messages so eviction kicks in well before 1,000 entries.
	bigMsg := strings.Repeat("A", 3500)
	for i := 0; i < 3000; i++ {
		logger.Info(bigMsg, "idx", i)
	}
	store.mu.RLock()
	retained := store.retainedBytes
	store.mu.RUnlock()
	if retained > DefaultMaxRetainedBytes {
		t.Fatalf("retainedBytes = %d > DefaultMaxRetainedBytes (%d)", retained, DefaultMaxRetainedBytes)
	}

	storeBudget := NewLogStore(LogStoreOptions{Capacity: DefaultRingCapacity, Level: slog.LevelInfo})
	logger2 := storeBudget.Logger("server")
	attrVal := strings.Repeat("z", 1024)
	args := make([]any, 0, 32)
	for k := 0; k < 16; k++ {
		args = append(args, "k"+string(rune('a'+k)), attrVal)
	}
	for i := 0; i < 700; i++ {
		logger2.Info(bigMsg, args...)
	}
	storeBudget.mu.RLock()
	retained2 := storeBudget.retainedBytes
	storeBudget.mu.RUnlock()
	if retained2 > DefaultMaxRetainedBytes {
		t.Fatalf("retainedBytes with attrs = %d > %d", retained2, DefaultMaxRetainedBytes)
	}
	if storeBudget.Len() >= 700 {
		t.Fatalf("expected budget eviction before 700 large entries; Len=%d retained=%d", storeBudget.Len(), retained2)
	}
}

func TestEmptyLogAttrsReleaseBackingArray(t *testing.T) {
	t.Parallel()
	entry := LogEntry{Attrs: make([]LogAttr, 0, 1024)}
	if got := entry.Clone(); got.Attrs != nil || cap(got.Attrs) != 0 {
		t.Fatalf("Clone retained empty attributes with capacity %d", cap(got.Attrs))
	}
	if got := boundLogEntry(entry); got.Attrs != nil || cap(got.Attrs) != 0 {
		t.Fatalf("boundLogEntry retained empty attributes with capacity %d", cap(got.Attrs))
	}
}

func TestClampUTF8StringClonesBackingArray(t *testing.T) {
	t.Parallel()

	huge := strings.Repeat("A", 1<<20)
	clamped := clampUTF8String(huge, 32)
	if len(clamped) != 32 {
		t.Fatalf("len(clamped) = %d, want 32", len(clamped))
	}
	if unsafe.StringData(clamped) == unsafe.StringData(huge) {
		t.Fatal("clampUTF8String returned substring aliasing huge backing array")
	}
}
