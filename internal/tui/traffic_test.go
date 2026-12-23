package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/usage"
	tea "github.com/charmbracelet/bubbletea"
)

type trafficBackend struct {
	*fakeServerBackend
	writes int
	fail   bool
}

func (b *trafficBackend) SetTrafficResetDay(_ context.Context, day int) error {
	b.writes++
	if b.fail {
		return errors.New("arbitrary secret in backend error")
	}
	snap := *b.snap.Traffic
	snap.ResetDay = day
	b.snap.Traffic = &snap
	return nil
}

func trafficFixture(rows int) *trafficBackend {
	snap := testServerSnapshot()
	snap.ActiveSessions = int64(4 * rows)
	snap.SessionLimit = 64
	now := time.Date(2028, 2, 1, 0, 0, 0, 0, time.FixedZone("local", 8*3600))
	info := &usage.Snapshot{Since: now, NextReset: now.AddDate(0, 1, 0), ResetDay: 1, Persistent: true,
		Period: usage.Bytes{Upload: 1024, Download: 2048}}
	for i := 1; i <= rows; i++ {
		info.Clients = append(info.Clients, usage.Client{
			Number: uint64(i), Sessions: 4, App: "v0.7.4", System: fmt.Sprintf("Windows 11 %d", 22000+i),
			Bytes: usage.Bytes{Upload: 123, Download: 567},
		})
	}
	snap.Traffic = info
	return &trafficBackend{fakeServerBackend: newFakeServerBackend(snap, "")}
}

func sendTraffic(t *testing.T, m ServerModel, msg tea.Msg) ServerModel {
	t.Helper()
	next, cmd := m.Update(msg)
	if cmd != nil {
		r := cmd()
		if _, ok := r.(trafficSavedMsg); !ok {
			t.Fatalf("unexpected traffic action %T", r)
		}
		next, _ = next.Update(r)
	}
	return next.(ServerModel)
}

func TestTrafficPanelCountsAndFlatTrend(t *testing.T) {
	b := trafficFixture(2)
	m := NewServerModel(b, Options{NoUpdateCheck: true})
	for range 35 {
		m = sendTraffic(t, m, serverPollMsg{snap: b.snap})
	}
	for _, width := range []int{64, 80, 140} {
		m = sendTraffic(t, m, tea.WindowSizeMsg{Width: width, Height: 26})
		view := m.View()
		for _, part := range []string{"Clients 2", "Sessions 8/64", "Steady", "Upload 1.00 KiB", "Download 2.00 KiB", "[t] clients"} {
			if !strings.Contains(view, part) {
				t.Fatalf("missing %q at width %d\n%s", part, width, view)
			}
		}
		if strings.Contains(view, "██") {
			t.Fatal("constant samples rendered as a solid bar")
		}
	}
	b.snap.ActiveSessions = 11
	b.snap.Traffic.Unclassified = 3
	m = sendTraffic(t, m, serverPollMsg{snap: b.snap})
	for _, want := range []string{"Known clients 2", "3 unclassified", "Sessions 11/64", "Recent 8–11"} {
		if !strings.Contains(m.View(), want) {
			t.Fatalf("missing %q in %s", want, m.View())
		}
	}
	b.snap.Traffic = nil
	b.snap.SessionLimit = 0
	m = sendTraffic(t, m, serverPollMsg{snap: b.snap})
	if strings.Contains(m.View(), "Sessions 11/64") || !strings.Contains(m.View(), "Clients unavailable") {
		t.Fatal("invented a legacy capacity")
	}
	m = sendTraffic(t, m, setupKey("t"))
	if !strings.Contains(m.View(), "Update the server") {
		t.Fatal("missing older server notice")
	}
	m = sendTraffic(t, m, setupKey("r"))
	if b.writes != 0 {
		t.Fatal("changed legacy backend")
	}
}

func TestTrafficPanelKeyboardAndApproval(t *testing.T) {
	b := trafficFixture(2)
	m := NewServerModel(b, Options{NoUpdateCheck: true})
	press := func(k string) { t.Helper(); m = sendTraffic(t, m, keyFor(k)) }
	press("t")
	for _, want := range []string{"Clients & traffic", "Windows 11 22001", "v0.7.4", "123 B", "567 B", "2028-03-01 00:00 +08:00"} {
		if !strings.Contains(m.View(), want) {
			t.Fatalf("missing %s\n%s", want, m.View())
		}
	}
	press("x")
	if strings.Contains(m.View(), "Windows") || strings.Contains(m.View(), "v0.7.4") || !strings.Contains(m.View(), "123 B") {
		t.Fatal("privacy failed or usage was lost")
	}
	press("x")
	press("r")
	press("32")
	press("enter")
	if !strings.Contains(m.View(), "between 0 and 31") {
		t.Fatal("invalid date accepted")
	}
	press("31")
	press("enter")
	m = sendTraffic(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y"), Paste: true})
	press("enter")
	if b.writes != 0 || !strings.Contains(m.View(), "cancelled") {
		t.Fatal("schedule change was not opt-in")
	}
	press("r")
	press("3")
	press("1")
	press("enter")
	m = sendTraffic(t, m, tea.KeyMsg{Type: tea.KeyRight})
	press("enter")
	if b.writes != 1 || b.snap.Traffic.ResetDay != 31 || !strings.Contains(m.View(), "Schedule saved") || !strings.Contains(m.View(), "3.00 KiB") {
		t.Fatal("save did not preserve traffic")
	}
	press("r")
	press("0")
	press("enter")
	press("y")
	if b.writes != 2 || !strings.Contains(m.View(), "Monthly reset off") {
		t.Fatal("could not disable reset")
	}
	press("r")
	press("1")
	press("enter")
	b.fail = true
	press("y")
	if !strings.Contains(m.View(), "Could not confirm") || strings.Contains(m.View(), "arbitrary secret") {
		t.Fatal("failure not safely presented")
	}
	press("esc")
	m = sendTraffic(t, m, tea.KeyMsg{Type: tea.KeyDown})
	press("traffic")
	press("enter")
	if !strings.Contains(m.View(), "Clients & traffic") {
		t.Fatal("actions menu cannot open usage")
	}
}

func TestTrafficPanelMouseAndResizing(t *testing.T) {
	b := trafficFixture(16)
	m := NewServerModel(b, Options{NoUpdateCheck: true})
	click := func(label string) { t.Helper(); m = sendTraffic(t, m, pointAt(t, m, label, tea.MouseButtonLeft)) }
	click("[t] clients")
	m = sendTraffic(t, m, tea.WindowSizeMsg{Width: 60, Height: 20})
	if !strings.Contains(m.View(), "Windows 11 22001") || strings.Contains(m.View(), "Windows 11 22016") {
		t.Fatal("initial narrow window incorrect")
	}
	m = sendTraffic(t, m, tea.MouseMsg{Action: tea.MouseActionPress, Button: tea.MouseButtonWheelDown})
	if strings.Contains(m.View(), "Windows 11 22001") {
		t.Fatal("wheel did not scroll")
	}
	m = sendTraffic(t, m, tea.KeyMsg{Type: tea.KeyEnd})
	if !strings.Contains(m.View(), "Windows 11 22016") {
		t.Fatal("final item unreachable")
	}
	click("[r] monthly reset")
	click("[→] later")
	click("[Enter] review")
	click("[y] Apply")
	if b.snap.Traffic.ResetDay != 2 || b.writes != 1 {
		t.Fatal("mouse did not set reset day")
	}
	click("[Esc] back")
	if strings.Contains(m.View(), "Clients & traffic") {
		t.Fatal("failed to return to dashboard")
	}
}

func TestTrafficLifecycleLabels(t *testing.T) {
	b := trafficFixture(2)
	b.snap.ActiveSessions++
	b.snap.Traffic.Unclassified++
	b.snap.Traffic.Clients[0].System = "Windows Server 10.0.26100"
	b.snap.Traffic.Clients[1].App = "v12345.12345.12345"
	m := NewServerModel(b, Options{NoUpdateCheck: true})
	m = sendTraffic(t, m, keyFor("t"))
	for _, width := range []int{48, 64, 80, 112} {
		m = sendTraffic(t, m, tea.WindowSizeMsg{Width: width, Height: 25})
		view := m.View()
		for _, text := range []string{"Windows Server 10.0.26100", "v12345.12345.12345", "1 unclassified", "3.00 KiB", "since connected"} {
			if !strings.Contains(view, text) {
				t.Errorf("missing %q at width %d", text, width)
			}
		}
	}
	m = sendTraffic(t, m, keyFor("r"))
	m = sendTraffic(t, m, keyFor("3"))
	m = sendTraffic(t, m, keyFor("enter"))
	m = sendTraffic(t, m, serverPollMsg{disconnected: true})
	if strings.Contains(m.View(), "[y] Apply") {
		t.Error("disconnected view still offers confirmation")
	}
	m = sendTraffic(t, m, keyFor("x"))
	if strings.Contains(m.View(), "Windows") || !strings.Contains(m.View(), "PRIVACY ON") {
		t.Error("cannot hide stale version labels during reconnect")
	}
	m = sendTraffic(t, m, serverPollMsg{snap: b.snap})
	m = sendTraffic(t, m, keyFor("y"))
	if b.writes != 0 {
		t.Error("stale confirmation survived disconnect")
	}
}
