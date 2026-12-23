package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
)

// An idle redraw should scale with visible rows. Include Tick so changes
// to how dashboards take log snapshots cannot hide behind a View-only test.
func BenchmarkDashboardLogRefresh(b *testing.B) {
	for _, n := range []int{8, 100, 1000} {
		for _, private := range []bool{false, true} {
			b.Run(fmt.Sprintf("entries%d/privacy%t", n, private), func(b *testing.B) {
				c := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, ServerAddr: "host.invalid:443", SOCKSAddr: "127.0.0.1:1090"})
				log := c.LogStore().Logger("client")
				for i := 0; i < n; i++ {
					log.Info("stream closed", "stream", i, "target", "server.invalid:443", "bytes", 32768)
				}
				m := NewModel(c, Options{NoUpdateCheck: true})
				if private {
					next, _ := m.Update(setupKey("x"))
					m = next.(Model)
				}
				b.ReportAllocs()
				for b.Loop() {
					next, _ := m.Update(tickMsg(time.Now()))
					m = next.(Model)
					if !strings.Contains(m.View(), "Logs") {
						b.Fatal("missing logs")
					}
				}
			})
		}
	}
}

func TestIdleLogRefreshBoundedByVisibleRows(t *testing.T) {
	measure := func(count int) float64 {
		c := newFakeClient(client.ClientStatusSnapshot{})
		logger := c.LogStore().Logger("client")
		for i := 0; i < count; i++ {
			logger.Info("received", "target", "private.invalid:443", "bytes", 1024)
		}
		m := NewModel(c, Options{NoUpdateCheck: true})
		m = applyKey(t, m, setupKey("x"))
		return testing.AllocsPerRun(5, func() {
			next, _ := m.Update(tickMsg(time.Now()))
			m = next.(Model)
			if view := m.View(); strings.Contains(view, "private.invalid") || !strings.Contains(view, "received") {
				t.Fatal("private view lost its redaction or rows")
			}
		})
	}
	sparse, full := measure(64), measure(1000)
	if full > sparse*2 {
		t.Fatalf("unchanged screen scales with history: %.0f allocations for 64 entries, %.0f for 1000", sparse, full)
	}
}

func TestLogWindowAndPrivacyAfterPause(t *testing.T) {
	c := newFakeClient(client.ClientStatusSnapshot{})
	logger := c.LogStore().Logger("client")
	logger.Info("first-sample", "target", "private.invalid:443")
	for i := 0; i < 60; i++ {
		logger.Info("tail-sample", "index", i)
	}
	m := NewModel(c, Options{NoUpdateCheck: true})
	if strings.Contains(m.View(), "first-sample") {
		t.Fatal("old entry should be outside the viewport")
	}
	m = applyKey(t, m, setupKey("p"))
	logger.Info("new-sample")
	next, _ := m.Update(logEventMsg{})
	m = next.(Model)
	if strings.Contains(m.View(), "new-sample") {
		t.Fatal("paused rows changed")
	}
	m = applyKey(t, m, setupKey("p"))
	if !strings.Contains(m.View(), "new-sample") {
		t.Fatal("missing recent log after resuming")
	}
	m = applyKey(t, m, setupKey("x"))
	m = applyKey(t, m, setupKey("/"))
	m = applyKey(t, m, setupKey("private.invalid"))
	if strings.Contains(m.View(), "first-sample") {
		t.Fatal("filter matched a hidden host")
	}
	m = applyKey(t, m, keyFor("esc"))
	m = applyKey(t, m, setupKey("/"))
	m = applyKey(t, m, setupKey("first-sample"))
	if view := m.View(); !strings.Contains(view, "target=") || strings.Contains(view, "private.invalid") {
		t.Fatal("filtered log window lost a hidden row or leaked a host")
	}
}
