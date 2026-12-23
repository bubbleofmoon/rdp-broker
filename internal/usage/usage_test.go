package usage_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/usage"
)

func instance(i byte) proto.ClientInfo {
	return proto.ClientInfo{Instance: [16]byte{i}, App: "v0.7.4", System: "Debian 13"}
}

func TestOnlineLifetimeAndLateReports(t *testing.T) {
	m := usage.New("", nil)
	one, two := instance(1), instance(2)
	sessions := make([]*usage.Session, 8)
	for i := range sessions {
		s := m.Open()
		sessions[i] = s
		s.Upload(3)
		s.Identify(one)
		s.Identify(two)
		s.Download(5)
	}
	other := m.Open()
	other.Identify(two)
	legacy := m.Open()
	legacy.Upload(7)
	legacy.Identify(proto.ClientInfo{})
	snap := m.Snapshot()
	if snap.Sessions() != 10 || len(snap.Clients) != 2 || snap.Unclassified != 1 || snap.Clients[0].Sessions != 8 || snap.Clients[0].Bytes != (usage.Bytes{Upload: 24, Download: 40}) || snap.Period.Total() != 71 {
		t.Fatalf("unexpected initial counters %+v", snap)
	}
	for _, s := range sessions[:7] {
		s.Close()
		s.Close()
	}
	if got := m.Snapshot(); len(got.Clients) != 2 || got.Clients[0].Sessions != 1 || got.Clients[0].Total() != 64 {
		t.Fatal("pool shrink lost the open instance or prior payload")
	}
	sessions[7].Close()
	sessions[7].Identify(one)
	sessions[7].Upload(12)
	other.Close()
	legacy.Close()
	if snap = m.Snapshot(); len(snap.Clients) != 0 || snap.Sessions() != 0 || snap.Period.Total() != 71 {
		t.Fatal("last disconnect must remove the row and keep period totals")
	}
	fresh := m.Open()
	fresh.Identify(one)
	if row := m.Snapshot().Clients[0]; row.Total() != 0 || row.Number == 1 {
		t.Fatal("a new online lifetime inherited the old counters")
	}
}

func TestCalendarAcrossShortMonthsAndPolicyChanges(t *testing.T) {
	loc := time.FixedZone("server", 8*3600)
	for _, y := range []int{2027, 2028} {
		now := time.Date(y, 1, 31, 17, 0, 0, 0, loc)
		m := usage.New("", func() time.Time { return now })
		s := m.Open()
		s.Identify(instance(1))
		s.Upload(20)
		if err := m.SetResetDay(31); err != nil {
			t.Fatal(err)
		}
		feb := time.Date(y, 3, 0, 0, 0, 0, 0, loc)
		if snap := m.Snapshot(); snap.Period.Total() != 20 || !snap.NextReset.Equal(feb) {
			t.Fatalf("next reset = %v", snap.NextReset)
		}
		now = feb.Add(-time.Nanosecond)
		s.Upload(80)
		if got := m.Snapshot().Period.Upload; got != 100 {
			t.Fatalf("early reset %d", got)
		}
		now = feb
		s.Download(9)
		if err := m.Flush(); err != nil {
			t.Fatal(err)
		}
		snap := m.Snapshot()
		if snap.Period.Total() != 9 || snap.Clients[0].Total() != 109 || snap.NextReset.Day() != 31 || snap.NextReset.Month() != 3 || !snap.Since.Equal(feb) {
			t.Fatalf("bad reset %+v", snap)
		}
		if err := m.SetResetDay(0); err != nil {
			t.Fatal(err)
		}
		now = now.AddDate(1, 0, 0)
		s.Upload(2)
		if got := m.Snapshot(); !got.NextReset.IsZero() || got.Period.Total() != 11 {
			t.Fatal("disabled schedule reset usage")
		}
		if err := m.SetResetDay(2); err != nil {
			t.Fatal(err)
		}
		if got := m.Snapshot(); got.NextReset.Day() != 2 || got.Period.Total() != 11 || !got.NextReset.After(now) {
			t.Fatal("editing day cleared the period")
		}
		for _, day := range []int{-1, 32} {
			if !errors.Is(m.SetResetDay(day), usage.ErrInvalidDay) || m.Snapshot().ResetDay != 2 {
				t.Fatalf("invalid day %d applied", day)
			}
		}
		s.Close()
	}
}

func TestPersistentTrafficRestartHandoffAndDowntime(t *testing.T) {
	file := filepath.Join(testutil.ExecutableDir(t), "totals.json")
	zone := time.FixedZone("local", -5*3600)
	now := time.Date(2028, 2, 20, 11, 0, 0, 0, zone)
	clock := func() time.Time { return now }
	first := usage.New(file, clock)
	a := first.Open()
	a.Identify(instance(7))
	a.Upload(11)
	if err := first.Flush(); err != nil {
		t.Fatal(err)
	}
	second := usage.New(file, clock)
	if err := second.Flush(); err != nil {
		t.Fatal(err)
	}
	if second.Snapshot().Period.Upload != 11 || second.Snapshot().ResetDay != 1 {
		t.Fatal("restart lost usage")
	}
	b := second.Open()
	b.Download(17)
	if err := second.SetResetDay(31); err != nil {
		t.Fatal(err)
	}
	a.Upload(5)
	if err := first.Flush(); err != nil {
		t.Fatal(err)
	}
	if snap := first.Snapshot(); snap.Period.Total() != 33 || snap.ResetDay != 31 {
		t.Fatalf("wrong merged totals %+v", snap)
	}
	// The old process has not observed the new day yet. Its batch spans
	// midnight on the new schedule and must not resurrect earlier bytes.
	if err := second.SetResetDay(24); err != nil {
		t.Fatal(err)
	}
	a.Upload(42)
	now = time.Date(2028, 2, 24, 0, 0, 0, 0, zone)
	b.Download(500)
	a.Upload(300)
	for _, m := range []*usage.Meter{second, first, second} {
		if err := m.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	if snap := second.Snapshot(); snap.Period != (usage.Bytes{Upload: 300, Download: 500}) || snap.ResetDay != 24 {
		t.Fatalf("cross-boundary merge %+v", snap)
	}
	raw, err := securefile.ReadOwnerOnlyFile(file, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(file)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("unprotected counter record")
		}
	}
	var fields map[string]any
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 6 || bytes.Contains(raw, []byte("Debian")) || bytes.Contains(raw, []byte("v0.7.4")) {
		t.Fatal("persistent data contains more than totals/calendar")
	}
	now = now.AddDate(0, 3, 1)
	resumed := usage.New(file, clock)
	if err = resumed.Flush(); err != nil {
		t.Fatal(err)
	}
	if snap := resumed.Snapshot(); snap.Period.Total() != 0 || snap.Since.Month() != 5 || snap.Since.Day() != 24 || snap.NextReset.Month() != 6 || len(snap.Clients) != 0 {
		t.Fatalf("wrong missed reset %+v", snap)
	}
}

func TestTrafficConcurrentWritersAndShutdown(t *testing.T) {
	path := filepath.Join(testutil.ExecutableDir(t), "usage.json")
	writers := []*usage.Meter{usage.New(path, nil), usage.New(path, nil)}
	for _, m := range writers {
		if err := m.Start(); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for _, m := range writers {
		for range 8 {
			wg.Go(func() {
				session := m.Open()
				defer session.Close()
				session.Identify(instance(1))
				for i := range 2000 {
					session.Upload(11)
					session.Download(23)
					if i%100 == 0 {
						_ = m.Snapshot()
					}
				}
			})
		}
		wg.Go(func() {
			for range 4 {
				if err := m.Flush(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	for _, m := range writers {
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
	}
	next := usage.New(path, nil)
	if err := next.Start(); err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	const size = 2 * 8 * 2000
	if snap := next.Snapshot(); snap.Period.Upload != size*11 || snap.Period.Download != size*23 || snap.Sessions() != 0 {
		t.Fatalf("concurrent flush lost or repeated bytes %+v", snap)
	}
}

func TestBadRecordPreservedAndRecovery(t *testing.T) {
	dir := testutil.ExecutableDir(t)
	file := filepath.Join(dir, "traffic.json")
	bad := []byte(`{"schema":1,"reset_day":1}`)
	if err := securefile.WriteOwnerOnlyFile(file, bad); err != nil {
		t.Fatal(err)
	}
	m := usage.New(file, nil)
	s := m.Open()
	s.Upload(8)
	if err := m.SetResetDay(30); err == nil || !m.Snapshot().StorageError || m.Snapshot().ResetDay != 1 {
		t.Fatal("accepted invalid stored totals")
	}
	if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, bad) {
		t.Fatal("overwrote a damaged file")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := m.Flush(); err != nil || m.Snapshot().StorageError || m.Snapshot().Period.Total() != 8 {
		t.Fatalf("recovery failed: %v", err)
	}
}
