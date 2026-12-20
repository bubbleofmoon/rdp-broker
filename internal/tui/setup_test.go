package tui

import (
	"runtime"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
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

func TestEditServiceBBRWithoutRequiringPublicHost(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux server setting")
	}
	for _, host := range []string{"", "example.test", "[2001:db8::1]:443"} {
		current := profile.Settings{Mode: profile.Service, Port: 4443, Host: host, StreamIdle: "2h", ManagedService: true}
		opts := SetupOptions{Editing: true, ExistingService: true, Current: current}
		enter := tea.KeyMsg{Type: tea.KeyEnter}
		down := tea.KeyMsg{Type: tea.KeyDown}
		right := tea.KeyMsg{Type: tea.KeyRight}
		editor := setupKeys(t, opts, enter)
		if !strings.Contains(editor.View(), "BBR") || !strings.Contains(editor.View(), "4443") {
			t.Errorf("missing BBR or original port in editor for %q", host)
		}
		reviewed := setupKeys(t, opts, enter, down, down, right, enter)
		if reviewed.page != review || reviewed.problem != "" || !strings.Contains(reviewed.View(), "restart") {
			t.Fatalf("review for %q: %s", host, reviewed.problem)
		}
		next, cmd := reviewed.Update(enter)
		if cmd != nil || next.(setupModel).result.Save {
			t.Fatal("Enter must cancel the restart by default")
		}
		next, cmd = reviewed.Update(setupKey("y"))
		got := next.(setupModel).result
		if cmd == nil || !got.Save || !got.Settings.BBR || got.Settings.Port != 4443 || got.Settings.Host != host || got.Settings.StreamIdle != "2h" {
			t.Fatalf("unrelated settings changed for %q: %+v", host, got.Settings)
		}
	}
	empty := setupKeys(t, SetupOptions{CanInstallService: true}, setupKey("2"), tea.KeyMsg{Type: tea.KeyEnter})
	if empty.page != configure || empty.problem == "" {
		t.Fatal("new link creation should require a host")
	}
}

func TestBBRSearchOpensServerSettings(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux server setting")
	}
	m := NewServerModel(newFakeServerBackend(testServerSnapshot(), "test"), Options{Settings: &SetupSession{External: true}})
	open, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	found, _ := open.Update(setupKey("bbr"))
	if !strings.Contains(found.View(), "BBR") {
		t.Fatal("BBR not discoverable from Actions")
	}
	next, cmd := found.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil || next.(ServerModel).settings.Result.Action != OpenSettings {
		t.Fatal("did not return to the settings owner")
	}
}

func TestServerDashboardShowsBBRPolicyAtRest(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux server setting")
	}
	for _, tc := range []struct {
		request, unavailable bool
		want                 string
	}{
		{false, false, "BBR   System default"},
		{true, false, "BBR   Requested"},
		{true, true, "BBR unavailable"},
	} {
		snapshot := testServerSnapshot()
		snapshot.BBRRequested, snapshot.BBRUnavailable = tc.request, tc.unavailable
		model := NewServerModel(newFakeServerBackend(snapshot, "demo"), Options{NoUpdateCheck: true})
		if !strings.Contains(model.View(), tc.want) {
			t.Errorf("missing %q before opening Actions", tc.want)
		}
	}
}

func TestBBRShowsEffectiveStateAndActionableFallback(t *testing.T) {
	for _, tc := range []struct {
		reason server.BBRIssue
		active int64
		want   string
	}{
		{server.BBRMissing, 0, "tcp_bbr"},
		{server.BBRDenied, 0, "permissions"},
		{server.BBRSocketError, 0, "socket check failed"},
		{"untrusted-remote-value", 0, "system TCP"},
		{"", 3, "Active on 3"},
		{server.BBRDenied, 2, "unavailable for new sessions"},
	} {
		snap := testServerSnapshot()
		snap.BBRRequested = true
		snap.BBRUnavailable = tc.reason != ""
		snap.BBRReason = tc.reason
		snap.BBRActive = tc.active
		view := NewServerModel(newFakeServerBackend(snap, "demo"), Options{NoUpdateCheck: true}).View()
		if !strings.Contains(view, tc.want) || strings.Contains(view, "untrusted-remote-value") {
			t.Errorf("BBR status missing %q in %q", tc.want, view)
		}
	}
	if runtime.GOOS != "linux" {
		return
	}
	opts := SetupOptions{ExistingService: true, Editing: true, Current: profile.Settings{Mode: profile.Service, Port: 4443, ManagedService: true}, BBRIssue: server.BBRMissing}
	enter, down := tea.KeyMsg{Type: tea.KeyEnter}, tea.KeyMsg{Type: tea.KeyDown}
	m := setupKeys(t, opts, enter, down, down, tea.KeyMsg{Type: tea.KeyRight})
	if !strings.Contains(m.View(), "tcp_bbr") {
		t.Fatal("missing preflight warning in settings")
	}
	next, _ := m.Update(enter)
	if !strings.Contains(next.View(), "tcp_bbr") {
		t.Fatal("missing BBR warning on review")
	}
}

func TestStoppedLoginTaskChoice(t *testing.T) {
	opts := SetupOptions{LoginAddress: "127.0.0.1:3180"}
	m := newSetup(opts)
	if !strings.Contains(m.View(), "login task is stopped") || !strings.Contains(m.View(), "3180") {
		t.Fatal("missing stopped-task notice")
	}
	enter := tea.KeyMsg{Type: tea.KeyEnter}
	for _, tc := range []struct {
		keys   []tea.KeyMsg
		action SetupAction
	}{
		{[]tea.KeyMsg{enter}, ResumeLoginTask},
		{[]tea.KeyMsg{{Type: tea.KeyDown}, enter}, ForegroundOnce},
		{[]tea.KeyMsg{{Type: tea.KeyEsc}}, OpenProfile},
		{[]tea.KeyMsg{{Type: tea.KeyRunes, Runes: []rune("1"), Paste: true}}, OpenProfile},
	} {
		got := setupKeys(t, opts, tc.keys...)
		if got.result.Action != tc.action || got.result.Save || got.result.Link != "" {
			t.Fatal("choice changed settings or selected an unexpected action")
		}
	}
}

func TestClientRuntimeBadges(t *testing.T) {
	snap := client.ClientStatusSnapshot{State: client.StateConnected}
	for _, tc := range []struct {
		app     Client
		options Options
		badge   string
	}{
		{newFakeClient(snap), Options{}, "FOREGROUND"},
		{newFakeAttachClient(snap), Options{}, "ATTACH"},
		{newFakeAttachClient(snap), Options{ServiceUpdate: true}, "WINDOWS SERVICE"},
		{newFakeAttachClient(snap), Options{LoginTaskUpdate: true}, "LOGIN TASK"},
	} {
		view := NewModel(tc.app, tc.options).View()
		if !strings.Contains(view, tc.badge) {
			t.Fatalf("missing %s", tc.badge)
		}
	}
}

func TestLoginTaskChoiceFromMouse(t *testing.T) {
	m := newSetup(SetupOptions{LoginAddress: "127.0.0.1:3456"})
	next, cmd := m.Update(pointAt(t, m, "Use the foreground once", tea.MouseButtonLeft))
	if cmd == nil || next.(setupModel).result.Action != ForegroundOnce {
		t.Fatal("wrong login choice")
	}
}
