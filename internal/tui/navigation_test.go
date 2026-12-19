package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
)

// Click the text a user sees, without consulting the layout's hit targets.
func pointAt(t *testing.T, m tea.Model, text string, button tea.MouseButton) tea.MouseMsg {
	t.Helper()
	for y, row := range strings.Split(m.View(), "\n") {
		if i := strings.Index(row, text); i >= 0 {
			return tea.MouseMsg{X: lipgloss.Width(row[:i]) + lipgloss.Width(text)/2, Y: y, Button: button, Action: tea.MouseActionPress}
		}
	}
	t.Fatalf("missing control %q in\n%s", text, m.View())
	return tea.MouseMsg{}
}

func navigateUI(t *testing.T, m tea.Model, inputs ...any) tea.Model {
	t.Helper()
	for _, input := range inputs {
		var msg tea.Msg = input
		switch x := input.(type) {
		case tea.KeyType:
			msg = tea.KeyMsg{Type: x}
		case string:
			msg = setupKey(x)
		}
		next, cmd := m.Update(msg)
		if cmd != nil {
			t.Fatalf("unexpected command for %T (%v)", input, input)
		}
		m = next
	}
	return m
}

func TestSearchableActionsOnBothDashboards(t *testing.T) {
	opts := Options{Settings: &SetupSession{}, NoUpdateCheck: true}
	for _, original := range []tea.Model{
		NewModel(newFakeClient(client.ClientStatusSnapshot{}), opts),
		NewServerModel(newFakeServerBackend(testServerSnapshot(), "demo"), opts),
	} {
		for _, dir := range []tea.KeyType{tea.KeyUp, tea.KeyDown, tea.KeyLeft, tea.KeyRight} {
			m := navigateUI(t, original, dir)
			if !strings.Contains(m.View(), "Actions") || !strings.Contains(m.View(), "Filter logs") {
				t.Fatalf("%T: arrow did not open menu\n%s", original, m.View())
			}
			m = navigateUI(t, m, "seTT", tea.KeyRight)
			if !strings.Contains(m.View(), "Settings") || !strings.Contains(m.View(), "Import a connection link") {
				t.Fatal("right did not open filtered settings")
			}
			m = navigateUI(t, m, tea.KeyEsc, dir, tea.KeyDown, tea.KeyUp, tea.KeyLeft)
			if strings.Contains(m.View(), "Filter logs") {
				t.Fatal("left did not close menu")
			}
		}
		m := navigateUI(t, original, pointAt(t, original, "Actions", tea.MouseButtonLeft))
		m = navigateUI(t, m, "privacy")
		m = navigateUI(t, m, pointAt(t, m, "Toggle privacy", tea.MouseButtonLeft))
		if !strings.Contains(m.View(), "PRIVACY ON") {
			t.Fatalf("click failed:\n%s", m.View())
		}
		m = navigateUI(t, m, "/", "ab界", tea.KeyLeft, tea.KeyBackspace, "c")
		if !strings.Contains(m.View(), "filter: /ac_界") {
			t.Fatalf("filter caret:\n%s", m.View())
		}
	}
}

func TestSetupPointerResizeAndConfirm(t *testing.T) {
	for _, size := range []tea.WindowSizeMsg{{Width: 38, Height: 36}, {Width: 121, Height: 35}} {
		m := navigateUI(t, newSetup(SetupOptions{Installed: true}), size)
		m = navigateUI(t, m, pointAt(t, m, "Create a link", tea.MouseButtonLeft))
		m = navigateUI(t, m, "localhost")
		m = navigateUI(t, m, pointAt(t, m, "TCP port", tea.MouseButtonLeft), "409", tea.KeyLeft, "8")
		if m.(setupModel).port != "4089" {
			t.Fatalf("field edit failed\n%s", m.View())
		}
		m = navigateUI(t, m, pointAt(t, m, "review", tea.MouseButtonLeft))
		m = navigateUI(t, m, tea.KeyRight, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y"), Paste: true}, tea.KeyEsc, tea.KeyEnter, tea.KeyEnter)
		if m.(setupModel).page != chooseMode {
			t.Fatal("returning to a confirmation must reset to cancel")
		}
		m = navigateUI(t, m, pointAt(t, m, "uninstall", tea.MouseButtonLeft))
		m = navigateUI(t, m, tea.KeyRight, tea.KeyLeft, tea.KeyEnter, "D")
		confirmed, cmd := m.Update(pointAt(t, m, "uninstall", tea.MouseButtonLeft))
		if cmd == nil || confirmed.(setupModel).result.Action != RemoveInstallation {
			t.Fatal("confirmation click failed")
		}
	}
}

func TestLogWheelFollowsOnlyAutomaticPause(t *testing.T) {
	m := NewModel(newFakeClient(client.ClientStatusSnapshot{}), Options{NoUpdateCheck: true})
	for i := 0; i < 80; i++ {
		m.logs = append(m.logs, obs.LogEntry{Message: fmt.Sprintf("[Q] stop daemon %d", i)})
	}
	wheel := func(m Model, b tea.MouseButton) Model {
		return navigateUI(t, m, pointAt(t, m, "Logs", b)).(Model)
	}
	m = wheel(m, tea.MouseButtonWheelUp)
	if !m.logsPaused || m.logScrollBack == 0 {
		t.Fatal("wheel-up should freeze log view")
	}
	m = wheel(m, tea.MouseButtonWheelDown)
	if m.logsPaused || m.logScrollBack != 0 {
		t.Fatal("wheel-down should resume following")
	}
	m = navigateUI(t, m, "p", tea.KeyUp).(Model)
	m = wheel(m, tea.MouseButtonWheelDown)
	if !m.logsPaused {
		t.Fatal("manual pause was lost")
	}
}

func TestKeyboardAndClickNetworkSettings(t *testing.T) {
	m := navigateUI(t, newSetup(SetupOptions{HasSavedLink: true, Installed: true}), tea.KeyRight, tea.KeyDown, tea.KeyDown)
	if !strings.Contains(m.View(), "‹ 8 ›") {
		t.Fatal("pool default missing")
	}
	m = navigateUI(t, m, "1", "6")
	if m.(setupModel).pool != 16 {
		t.Fatal("typed limit 16 did not work")
	}
	m = navigateUI(t, m, tea.KeyRight)
	if m.(setupModel).pool != 1 {
		t.Fatal("pool did not wrap")
	}
	m = navigateUI(t, m, pointAt(t, m, "‹ 1", tea.MouseButtonLeft))
	if m.(setupModel).pool != 16 {
		t.Fatal("pool left control did not wrap")
	}
	m = navigateUI(t, m, tea.KeyDown, tea.KeyRight, tea.KeyEnter)
	m = navigateUI(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y"), Paste: true})
	if m.(setupModel).page != review {
		t.Fatal("pasted confirmation")
	}
	confirmed, cmd := m.Update(pointAt(t, m, "save & connect", tea.MouseButtonLeft))
	result := confirmed.(setupModel).result
	if cmd == nil || result.Settings.PoolSize != 16 || result.Settings.StreamIdle != "1h" || !result.Save {
		t.Fatalf("network settings lost: %+v", result.Settings)
	}
}

func TestSetupRemovalByArrowKeys(t *testing.T) {
	m := navigateUI(t, newSetup(SetupOptions{Installed: true}), tea.KeyUp, tea.KeyRight)
	if m.(setupModel).page != confirmRemove {
		t.Fatal("no keyboard route to removal")
	}
	n := navigateUI(t, m, tea.KeyEnter)
	if n.(setupModel).page != chooseMode {
		t.Fatal("enter should cancel")
	}
	m = navigateUI(t, m, tea.KeyRight)
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil || next.(setupModel).result.Action != RemoveInstallation {
		t.Fatal("right + enter should confirm")
	}
}

func TestDashboardConfirmationTargets(t *testing.T) {
	m := NewServerModel(newFakeServerBackend(testServerSnapshot(), "demo"), Options{NoUpdateCheck: true, Updater: &fakeUpdateService{}})
	m.update.phase = updateConfirming
	m.update.latestVersion = "v1.2.3"
	m.logs = []obs.LogEntry{{Message: "[y] Confirm injected"}}
	pasted := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y"), Paste: true}
	ignored := pointAt(t, m, "Confirm injected", tea.MouseButtonLeft)
	ignored.X = 22
	step := navigateUI(t, m, ignored, pasted)
	button := pointAt(t, step, "[y] Confirm", tea.MouseButtonLeft)
	// The first match is in the log. Only click the actual footer.
	button.Y = len(strings.Split(step.View(), "\n")) - 2
	button.X = 17
	release := button
	release.Action = tea.MouseActionRelease
	step = navigateUI(t, step, release)
	if !strings.Contains(step.View(), "Update to v1.2.3?") {
		t.Fatal("accidental confirmation")
	}
	cancelled := navigateUI(t, step, tea.KeyEnter)
	if !strings.Contains(cancelled.View(), "Update cancelled") {
		t.Fatal("enter must cancel")
	}
	for _, mode := range []string{"mouse", "keyboard"} {
		current := step
		var key tea.Msg = button
		if mode == "keyboard" {
			current = navigateUI(t, current, tea.KeyRight)
			key = tea.KeyMsg{Type: tea.KeyEnter}
		}
		after, cmd := current.Update(key)
		if cmd == nil || after.(ServerModel).update.phase != updateInstalling {
			t.Fatalf("%s failed to confirm", mode)
		}
	}
}

func TestSettingsUseLivePoolWhenEditingPort(t *testing.T) {
	options := &SetupSession{Options: SetupOptions{HasSavedLink: true, Current: profile.Settings{Mode: profile.Client, Port: 1080, PoolSize: 4}}}
	m := NewModel(newFakeClient(client.ClientStatusSnapshot{PoolSize: 13, StreamIdle: "0"}), Options{Settings: options, NoUpdateCheck: true})
	page := navigateUI(t, m, ",", tea.KeyEnter, tea.KeyDown, "2080", tea.KeyEnter, tea.KeyRight)
	_, cmd := page.Update(tea.KeyMsg{Type: tea.KeyEnter})
	got := options.Result.Settings
	if cmd == nil || got.Port != 2080 || got.PoolSize != 13 || got.StreamIdle != "0" {
		t.Fatalf("lost attached settings: %+v", got)
	}
}

type restartCounter struct {
	*fakeAttachClient
	checks int
}

func (c *restartCounter) CanRestartDaemon() bool {
	c.checks++
	return true
}

func TestDashboardDefersRestartEligibilityUntilUpdate(t *testing.T) {
	c := &restartCounter{fakeAttachClient: newFakeAttachClient(client.ClientStatusSnapshot{})}
	m := NewModel(c, Options{NoUpdateCheck: true})
	_ = m.View()
	_ = navigateUI(t, m, tea.KeyRight, "restart", tea.KeyEsc, "R")
	if c.checks != 0 {
		t.Fatal("normal renders or navigation checked executable identity")
	}
	m.update.phase = updateSucceeded
	found := navigateUI(t, m, tea.KeyRight, "restart")
	if !strings.Contains(found.View(), "Restart updated daemon") || c.checks == 0 {
		t.Fatal("missing restart action after successful update")
	}
}

func TestDashboardComparisonIsManual(t *testing.T) {
	for _, action := range []string{"regular", "shift-s", "click"} {
		t.Run(action, func(t *testing.T) {
			c := newFakeClient(client.ClientStatusSnapshot{SupportsUploadComparison: true})
			r := client.ThroughputResult{Bytes: 5000000, Mbps: 10, MBps: 1.25, HTTPConnections: 1, TunnelSessions: 1}
			c.speedTestReport = client.SpeedTestReport{Latency: client.LatencyResult{ColdTTFB: time.Millisecond}, SingleDownload: r, MultiDownload: r, SingleUpload: r, MultiStreams: 4}
			compare := action != "regular"
			if compare {
				c.speedTestReport.MultiUpload = &client.ThroughputResult{Bytes: r.Bytes, HTTPConnections: 4, TunnelSessions: 2, Mbps: 20, MBps: 2.5}
			}
			var m tea.Model = NewModel(c, Options{NoUpdateCheck: true})
			m = navigateUI(t, m, tea.WindowSizeMsg{Width: 98, Height: 38}, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("S"), Paste: true})
			var key tea.Msg = setupKey("s")
			if action == "shift-s" {
				key = setupKey("S")
			}
			if action == "click" {
				m = navigateUI(t, m, tea.KeyRight, "upload")
				key = pointAt(t, m, "Compare uploads (+5 MB)", tea.MouseButtonLeft)
			}
			next, cmd := m.Update(key)
			if cmd == nil || c.speedTestCalls != 0 {
				t.Fatal("must wait for explicit action and run asynchronously")
			}
			for cmd != nil {
				msg := cmd()
				if msg == nil {
					break
				}
				next, cmd = next.Update(msg)
			}
			if c.speedTestCalls != 1 || c.lastSpeedOptions.CompareUploads != compare {
				t.Fatalf("unexpected speed options %+v", c.lastSpeedOptions)
			}
			view := next.View()
			if strings.Contains(view, "5. 4-Stream UL") != compare || compare && !strings.Contains(view, "HTTP 4 · TCP sessions 2") {
				t.Fatalf("missing or unexpected comparison\n%s", view)
			}
		})
	}
	legacy := newFakeAttachClient(client.ClientStatusSnapshot{})
	m := navigateUI(t, NewModel(legacy, Options{NoUpdateCheck: true}), "S")
	if legacy.speedTestCalls != 0 || !strings.Contains(m.View(), "Update the background client") {
		t.Fatal("legacy daemon must not start a partial test")
	}
}
