package usage_test

import (
	"testing"
	"time"
	_ "time/tzdata"

	"github.com/bubbleofmoon/rdp-broker/internal/usage"
)

func TestResetInsidePendingBatchWithTimezoneChange(t *testing.T) {
	reset := time.Date(2028, 6, 30, 16, 0, 0, 0, time.UTC)
	now := reset.Add(-2 * time.Second)
	m := usage.New("", func() time.Time { return now })
	s := m.Open()
	defer s.Close()
	s.Upload(11)
	now = reset.Add(time.Second)
	s.Upload(5)
	now = now.Add(time.Second).In(time.FixedZone("server", 8*3600))
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	snap := m.Snapshot()
	if !snap.Since.Equal(reset) || snap.Period.Upload != 5 {
		t.Fatalf("since=%v upload=%d, want since=%v upload=5", snap.Since.UTC(), snap.Period.Upload, reset)
	}
}

func TestPendingDeltaCompactionPreservesNonUTCMidnight(t *testing.T) {
	loc := time.FixedZone("server", 8*3600)
	reset := time.Date(2028, 6, 30, 16, 0, 0, 0, time.UTC)
	now := reset.Add(-2050 * time.Second).In(loc)
	m := usage.New("", func() time.Time { return now })
	s := m.Open()
	defer s.Close()
	for i := range 2050 {
		now = reset.Add(time.Duration(i-2050) * time.Second).In(loc)
		s.Upload(1)
	}
	now = reset.Add(time.Second).In(loc)
	s.Upload(7)
	snap := m.Snapshot()
	if !snap.Since.Equal(reset) || snap.Period.Upload != 7 {
		t.Fatalf("after compaction across non-UTC midnight: since=%v upload=%d, want since=%v upload=7", snap.Since.UTC(), snap.Period.Upload, reset)
	}
}

func TestMidnightFallbackKeepsResetMonotonic(t *testing.T) {
	loc, err := time.LoadLocation("America/St_Johns")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2009, 11, 1, 2, 30, 0, 0, time.UTC).In(loc)
	now := start.Add(-time.Minute)
	m := usage.New("", func() time.Time { return now })
	s := m.Open()
	defer s.Close()
	s.Upload(80)
	now = start
	s.Upload(7)
	if snap := m.Snapshot(); !snap.Since.Equal(start) || snap.Period.Upload != 7 {
		t.Fatalf("first midnight: since=%v upload=%d, want since=%v upload=7", snap.Since, snap.Period.Upload, start)
	}
	now = start.Add(2 * time.Minute)
	s.Upload(5)
	snap := m.Snapshot()
	if !snap.Since.Equal(start) || snap.Period.Upload != 12 {
		t.Fatalf("after fallback: since=%v upload=%d, want since=%v upload=12", snap.Since, snap.Period.Upload, start)
	}
	if !snap.NextReset.After(now) {
		t.Fatalf("next reset %v is not after now %v", snap.NextReset, now)
	}
}
