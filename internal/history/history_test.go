package history_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

func TestDiagnosticHistoryLifecycle(t *testing.T) {
	path := filepath.Join(testutil.ExecutableDir(t), "private", history.FileName)
	rec := history.New(history.File(path), history.Foreground)
	rec.Record(history.Started, transport.StreamSetup{})
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("unrequested history created a file")
	}
	if _, err := rec.Manage("enable"); err != nil {
		t.Fatal(err)
	}
	for i := range 260 {
		rec.Record(history.Failed, transport.StreamSetup{Attempts: 1, SessionID: uint32(i + 1), Stage: "status", Status: time.Second})
	}
	rec.Record("secret-freeform", transport.StreamSetup{})
	rec.Record(history.Failed, transport.StreamSetup{Stage: "sensitive.example", Retry: "credential"})
	rec.Close()
	data, err := securefile.ReadOwnerOnlyFile(path, history.MaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"sensitive.example", "secret-freeform", "credential"} {
		if bytes.Contains(data, []byte(bad)) {
			t.Fatal("unapproved diagnostic field reached disk")
		}
	}
	next := history.New(history.File(path), history.Daemon)
	rep, err := next.Manage("show")
	if err != nil || !rep.Enabled || len(rep.Events) != history.Limit || rep.Events[0].Setup.SessionID < 100 {
		t.Fatalf("reopen or rotation failed: count=%d err=%v", len(rep.Events), err)
	}
	if _, err := next.Manage("clear"); err != nil {
		t.Fatal(err)
	}
	next.Close()
	final := history.New(history.File(path), history.Daemon)
	defer final.Close()
	report, err := final.Manage("show")
	if err != nil || !report.Enabled || len(report.Events) != 0 {
		t.Fatal("clear changed preference or restored prior events")
	}
	if _, err := final.Manage("disable"); err != nil {
		t.Fatal(err)
	}
	final.Record(history.Failed, transport.StreamSetup{})
	final.Close()
	off := history.New(history.File(path), history.Foreground)
	defer off.Close()
	if r, err := off.Manage("show"); err != nil || r.Enabled || len(r.Events) != 0 {
		t.Fatal("disable did not survive restart")
	}
}

func TestRejectForeignOrUnsafeHistory(t *testing.T) {
	dir := testutil.ExecutableDir(t)
	path := filepath.Join(dir, history.FileName)
	raw := []byte("unrelated personal data")
	if err := securefile.WriteOwnerOnlyFile(path, raw); err != nil {
		t.Fatal(err)
	}
	rec := history.New(history.File(path), history.Foreground)
	if _, err := rec.Manage("enable"); err == nil {
		t.Fatal("overwrote unknown history")
	}
	rec.Close()
	if got, _ := os.ReadFile(path); !bytes.Equal(raw, got) {
		t.Fatal("modified foreign file")
	}
	if runtime.GOOS != "windows" {
		sym := filepath.Join(dir, "link")
		if err := os.Symlink(path, sym); err != nil {
			t.Fatal(err)
		}
		linked := history.New(history.File(sym), history.Foreground)
		defer linked.Close()
		if _, err := linked.Manage("enable"); err == nil {
			t.Fatal("followed a symbolic link")
		}
	}
}

func TestHistoryExpiryAndStaleWriters(t *testing.T) {
	path := filepath.Join(testutil.ExecutableDir(t), history.FileName)
	first := history.New(history.File(path), history.Foreground)
	if _, err := first.Manage("enable"); err != nil {
		t.Fatal(err)
	}
	first.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var db map[string]any
	if err := json.Unmarshal(raw, &db); err != nil {
		t.Fatal(err)
	}
	db["events"] = []history.Event{{When: time.Now().Add(-8 * 24 * time.Hour), Mode: history.Foreground, Kind: history.Started}}
	raw, _ = json.Marshal(db)
	if err := securefile.WriteOwnerOnlyFile(path, raw); err != nil {
		t.Fatal(err)
	}
	a := history.New(history.File(path), history.Foreground)
	if rep, err := a.Manage("show"); err != nil || len(rep.Events) != 0 {
		t.Fatal("expired records survived")
	}
	b := history.New(history.File(path), history.Daemon)
	a.Record(history.Failed, transport.StreamSetup{Stage: "open"})
	if _, err := b.Manage("disable"); err != nil {
		t.Fatal(err)
	}
	b.Close()
	a.Close()
	data, err := securefile.ReadOwnerOnlyFile(path, history.MaxBytes)
	if err != nil || strings.Contains(string(data), "open") {
		t.Fatal("old writer restored cleared data")
	}
}

func TestHistoryClearSerializesWithBackgroundFlush(t *testing.T) {
	path := filepath.Join(testutil.ExecutableDir(t), history.FileName)
	r := history.New(history.File(path), history.Foreground)
	if _, err := r.Manage("enable"); err != nil {
		t.Fatal(err)
	}
	var writers sync.WaitGroup
	for range 6 {
		writers.Go(func() {
			for range 200 {
				r.Record(history.Retried, transport.StreamSetup{Stage: "ready", Attempts: 2, SessionID: 41, Retry: "queue", Open: 2 * time.Second})
				r.Status()
			}
		})
	}
	writers.Wait()
	// Confirm that a running client persists a batch before shutdown.
	for until := time.Now().Add(8 * time.Second); ; {
		data, err := securefile.ReadOwnerOnlyFile(path, history.MaxBytes)
		if err == nil && bytes.Contains(data, []byte("queue")) {
			break
		}
		if time.Now().After(until) {
			t.Fatal("background flush missing")
		}
		time.Sleep(25 * time.Millisecond)
	}
	r.Record(history.Refused, transport.StreamSetup{})
	if _, err := r.Manage("clear"); err != nil {
		t.Fatal(err)
	}
	r.Close()
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte("queue")) || bytes.Contains(raw, []byte("target_unreachable")) {
		t.Fatal("cleared events returned after flush")
	}
}
