package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func setupKey(text string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text)} }

func setupKeys(t *testing.T, opts SetupOptions, keys ...tea.KeyMsg) setupModel {
	t.Helper()
	m := newSetup(opts)
	for _, key := range keys {
		next, _ := m.Update(key)
		m = next.(setupModel)
		for _, width := range []int{38, 100} {
			m.width = width
			if got := m.View(); strings.Contains(got, "sensitive-test-key") {
				t.Fatal("setup rendered a secret")
			}
		}
	}
	return m
}

func TestConnectionSetupPrivateImport(t *testing.T) {
	const link = "rdpbroker://sensitive-test-key@127.0.0.1:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	confirm := tea.KeyMsg{Type: tea.KeyEnter}
	paste := tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("\ufeff" + link + "\n")}
	opts := SetupOptions{LinkPath: "/private/client.link"}
	once := setupKeys(t, opts, paste, confirm, confirm)
	if once.result.Link != link || once.result.Save || once.result.Settings.Address() != "127.0.0.1:1080" {
		t.Fatal("one-time import did not stay in memory")
	}
	saved := setupKeys(t, opts, paste, tea.KeyMsg{Type: tea.KeyTab}, setupKey("2080"), confirm, setupKey("y"))
	if !saved.result.Save || saved.result.Link != link || saved.result.Settings.Port != 2080 {
		t.Fatal("save or custom port failed")
	}
	for _, invalid := range []string{"rdpbroker://sensitive-test-key@127.0.0.1:3389", link + "\n" + link, strings.Repeat("a", proto.MaxLinkFileBytes)} {
		m := setupKeys(t, opts, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(invalid), Paste: true}, confirm)
		if m.page != configure || m.problem == "" || m.result.Save {
			t.Fatal("invalid input escaped validation")
		}
	}
	cancel := setupKeys(t, opts, paste, confirm, tea.KeyMsg{Type: tea.KeyEsc}, tea.KeyMsg{Type: tea.KeyEsc})
	if cancel.input != "" || cancel.page != chooseMode || cancel.result.Link != "" {
		t.Fatal("cancel retained a link")
	}
	noPasteConfirm := setupKeys(t, opts, paste, confirm, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y"), Paste: true})
	if noPasteConfirm.result.Save || noPasteConfirm.page != review {
		t.Fatal("paste confirmed a private write")
	}
}

func TestConnectionSetupServerAndRemoval(t *testing.T) {
	enter := tea.KeyMsg{Type: tea.KeyEnter}
	options := SetupOptions{CanInstallService: true, Installed: true}
	for _, item := range []struct {
		choice string
		mode   profile.Mode
	}{{"2", profile.Service}, {"3", profile.Server}} {
		m := setupKeys(t, options, setupKey(item.choice), setupKey("vpn.example.test"), enter, setupKey("y"))
		if m.result.Settings.Mode != item.mode || m.result.Settings.Host != "vpn.example.test" || !m.result.Save {
			t.Fatalf("unexpected setup result %+v", m.result)
		}
	}
	for _, key := range []tea.KeyMsg{enter, setupKey("n"), {Type: tea.KeyEsc}, {Type: tea.KeyRunes, Runes: []rune{'y'}, Paste: true}} {
		m := setupKeys(t, options, setupKey("D"), key)
		if m.result.Action == RemoveInstallation {
			t.Fatal("unexpected removal")
		}
	}
	m := setupKeys(t, options, setupKey("D"), setupKey("y"))
	if m.result.Action != RemoveInstallation {
		t.Fatal("confirmed removal not returned")
	}
}

func TestDashboardSettingsCancelAndEdit(t *testing.T) {
	s := &SetupSession{Options: SetupOptions{Current: profile.Settings{Mode: profile.Server, Port: 3389, Host: "example.test"}}}
	model := NewServerModel(newFakeServerBackend(testServerSnapshot(), "private"), Options{Settings: s, Unified: true})
	if !strings.Contains(model.View(), "[,] settings") {
		t.Fatal("missing visible shortcut")
	}
	for _, key := range []tea.KeyMsg{setupKey(","), {Type: tea.KeyEsc}} {
		next, cmd := model.Update(key)
		if cmd != nil {
			t.Fatal("cancel should leave the server running")
		}
		model = next.(ServerModel)
	}
	if model.menu != nil || model.quitting || s.Result.Settings.Mode != "" {
		t.Fatal("cancel changed the current server")
	}
	keys := []tea.KeyMsg{setupKey(","), {Type: tea.KeyEnter}, {Type: tea.KeyTab}, setupKey("4443"), {Type: tea.KeyEnter}, setupKey("y")}
	for i, key := range keys {
		next, cmd := model.Update(key)
		model = next.(ServerModel)
		if (cmd != nil) != (i == len(keys)-1) {
			t.Fatalf("unexpected command at %d", i)
		}
	}
	if s.Result.Settings.Port != 4443 || !s.Result.Save || !model.quitting {
		t.Fatal("settings were not submitted")
	}
}
