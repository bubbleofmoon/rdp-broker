package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestWindowsInstallChoices(t *testing.T) {
	for _, tc := range []struct {
		key  string
		want InstallChoice
	}{{"i", InstallAndOpen}, {"o", RunOnce}, {"esc", CancelInstall}} {
		m := installPrompt{width: 75, height: 24}
		if !strings.Contains(m.View(), "PATH") || !strings.Contains(m.View(), "Run once") {
			t.Fatal("missing install details")
		}
		_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune(tc.key)})
		if cmd != nil {
			t.Fatal("a paste started an action")
		}
		got, cmd := m.Update(keyFor(tc.key))
		if cmd == nil || got.(installPrompt).choice != tc.want {
			t.Fatalf("unexpected result for %s", tc.key)
		}
	}
	m := installPrompt{width: 50, height: 22, upgrade: true}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	got, _ := next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got.(installPrompt).choice != RunOnce {
		t.Fatal("keyboard selected the wrong action")
	}
	got, _ = m.Update(pointAt(t, m, "Update and open", tea.MouseButtonLeft))
	if got.(installPrompt).choice != InstallAndOpen {
		t.Fatal("mouse did not select update")
	}
}
