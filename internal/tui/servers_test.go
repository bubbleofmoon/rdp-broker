package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	tea "github.com/charmbracelet/bubbletea"
)

const (
	pickerPin    = "?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	pickerFirst  = "rdpbroker://one-hidden-key@first.example:3389" + pickerPin
	pickerSecond = "rdpbroker://two-hidden-key@second.example:443" + pickerPin
)

func pickerDashboard(t *testing.T) (tea.Model, *SetupSession) {
	t.Helper()
	s := &profile.Store{Dir: filepath.Join(testutil.ExecutableDir(t), "client")}
	current := profile.Settings{Mode: profile.Client, Port: 1080}
	if err := s.Save(current, pickerFirst); err != nil {
		t.Fatal(err)
	}
	if err := s.AddServer("第二台", pickerSecond); err != nil {
		t.Fatal(err)
	}
	session := &SetupSession{Options: SetupOptions{Current: current, HasSavedLink: true, Servers: s}}
	m := NewModel(newFakeClient(client.ClientStatusSnapshot{ServerAddr: "first.example:3389", SOCKSAddr: "127.0.0.1:3092", PoolSize: 13, StreamIdle: "1h"}), Options{Settings: session, NoUpdateCheck: true, Unified: true})
	return m, session
}

// Drive exactly the public messages emitted by an interactive program.
func pickerInput(t *testing.T, m tea.Model, inputs ...any) tea.Model {
	t.Helper()
	for _, input := range inputs {
		switch key := input.(type) {
		case string:
			input = setupKey(key)
		case tea.KeyType:
			input = tea.KeyMsg{Type: key}
		}
		next, cmd := m.Update(input)
		if cmd != nil {
			msg := cmd()
			if _, quit := msg.(tea.QuitMsg); quit {
				t.Fatal("unexpected exit while managing saved servers")
			}
			next, cmd = next.Update(msg)
			if cmd != nil {
				t.Fatal("unexpected follow-up command")
			}
		}
		m = next
		if strings.Contains(m.View(), "hidden-key") || strings.Contains(m.View(), pickerPin) {
			t.Fatal("a saved link appeared in the TUI")
		}
	}
	return m
}

func TestDashboardSavedServerSwitch(t *testing.T) {
	m, session := pickerDashboard(t)
	if !strings.Contains(m.View(), "[c] servers") {
		t.Fatal("missing server list shortcut")
	}
	m = pickerInput(t, m, "c")
	if !strings.Contains(m.View(), "Saved servers") || !strings.Contains(m.View(), "第二台") || !strings.Contains(m.View(), "current") {
		t.Fatalf("missing connections:\n%s", m.View())
	}
	m = pickerInput(t, m, tea.KeyDown, tea.KeyEnter)
	if !strings.Contains(m.View(), "Switch") || !strings.Contains(m.View(), "second.example:443") {
		t.Fatal("missing review target")
	}
	m = pickerInput(t, m, tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune{'y'}}, tea.KeyEnter, tea.KeyEsc)
	if session.Result.Save || !strings.Contains(m.View(), "[c] servers") {
		t.Fatal("default confirmation did not cancel")
	}
	m = pickerInput(t, m, tea.KeyRight, "saved serv", tea.KeyEnter, tea.KeyDown, tea.KeyRight, tea.KeyRight)
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	out := session.Result
	if cmd == nil || out.Action != SwitchServer || out.Server.Address != "second.example:443" || out.Link != "" || !out.Save {
		t.Fatal("no confirmed manual selection")
	}
	if out.Settings.Address() != "127.0.0.1:3092" || out.Settings.PoolSize != 13 || out.Settings.StreamIdle != "1h" {
		t.Fatalf("did not reuse live options: %+v", out.Settings)
	}
}

func TestSavedServersMouseManagementDoesNotInterruptClient(t *testing.T) {
	m, session := pickerDashboard(t)
	click := func(label string) { t.Helper(); m = pickerInput(t, m, pointAt(t, m, label, tea.MouseButtonLeft)) }
	click("[,] settings")
	click("Saved servers")
	click("[a] add")
	paste := tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune("rdpbroker://new-hidden-key@third.example:443" + pickerPin)}
	m = pickerInput(t, m, paste, tea.KeyTab, "第三台", tea.KeyEnter)
	m = pickerInput(t, m, tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune{'y'}})
	if !strings.Contains(m.View(), "Save server") {
		t.Fatalf("missing save review:\n%s", m.View())
	}
	click("[y] save")
	if !strings.Contains(m.View(), "第三台") {
		t.Fatal("new server not visible")
	}
	click("[r] rename")
	m = pickerInput(t, m, tea.KeyCtrlU, "旅行", tea.KeyEnter)
	if !strings.Contains(m.View(), "旅行") {
		t.Fatal("rename missing")
	}
	click("旅行")
	if !strings.Contains(m.View(), "Switch to") {
		t.Fatal("click did not select server")
	}
	click("[N] cancel")
	click("[d] delete")
	m = pickerInput(t, m, tea.KeyEnter)
	if !strings.Contains(m.View(), "旅行") {
		t.Fatal("default action deleted a server")
	}
	click("[d] delete")
	click("[y] delete")
	m = pickerInput(t, m, tea.KeyEsc, tea.KeyEsc)
	list, err := session.Options.Servers.Servers()
	if err != nil || len(list) != 2 || !list[0].Current || session.Result.Save || !strings.Contains(m.View(), "[c] servers") {
		t.Fatal("editing the list switched servers or stopped the client")
	}
}

func TestCurrentNameFollowsRenameAndRespectsPrivacy(t *testing.T) {
	m, _ := pickerDashboard(t)
	m = pickerInput(t, m, "c", "r", "Shanghai", tea.KeyEnter, tea.KeyEsc)
	if !strings.Contains(m.View(), "Shanghai") {
		t.Fatal("client header did not show the saved name")
	}
	m = pickerInput(t, m, "x")
	if strings.Contains(m.View(), "Shanghai") || strings.Contains(m.View(), "first.example") {
		t.Fatal("private dashboard showed server details")
	}
}

func TestLiveClientCanReturnToDifferentSavedDefault(t *testing.T) {
	_, session := pickerDashboard(t)
	session.Options.CurrentServer = mustCurrentServer(t, session)
	live := newFakeClient(client.ClientStatusSnapshot{
		ServerAddr: "temporary.example:443", SOCKSAddr: "127.0.0.1:1080", PoolSize: 8,
	})
	m := pickerInput(t, NewModel(live, Options{Unified: true, Settings: session, NoUpdateCheck: true}), "c")
	if strings.Contains(m.View(), "• current") || !strings.Contains(m.View(), "• default") {
		t.Fatal("a different running connection was labeled as the saved default")
	}
	m = pickerInput(t, m, tea.KeyEnter)
	if !strings.Contains(m.View(), "Switch to") {
		t.Fatal("cannot return from a temporary connection")
	}
	_, cmd := m.Update(setupKey("y"))
	if cmd == nil || session.Result.Action != SwitchServer {
		t.Fatal("selection not confirmed")
	}
	if err := session.Options.Servers.SwitchServer(session.Result.Server, session.Result.Settings, nil); err != nil {
		t.Fatal(err)
	}
	servers, err := session.Options.Servers.Servers()
	if err != nil || len(servers) != 2 || profile.CurrentServer(servers).Address != "first.example:3389" {
		t.Fatal("saved a temporary connection")
	}
}

func TestUnreadableServerListKeepsLiveHeader(t *testing.T) {
	m, session := pickerDashboard(t)
	m = pickerInput(t, m, "c", "r", "Office", tea.KeyEnter, tea.KeyEsc)
	if !strings.Contains(m.View(), "Office") {
		t.Fatal("missing initial alias")
	}
	if err := os.WriteFile(filepath.Join(session.Options.Servers.Dir, "servers.json"), []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	m = pickerInput(t, m, "c")
	if !strings.Contains(m.View(), "Cannot access saved servers") {
		t.Fatal("unreadable list not reported")
	}
	m = pickerInput(t, m, tea.KeyEsc)
	if !strings.Contains(m.View(), "Office") {
		t.Fatal("failed list lookup lost the current server name")
	}
}

func TestSavedServerIdentityAndLocalPortSurviveLongBuildName(t *testing.T) {
	snap := client.ClientStatusSnapshot{ServerAddr: "first.example:3389", SOCKSAddr: "127.0.0.1:19818", HistoryEnabled: true}
	_, session := pickerDashboard(t)
	if err := session.Options.Servers.RenameServer(mustCurrentServer(t, session), "Office"); err != nil {
		t.Fatal(err)
	}
	session.Options.CurrentServer = mustCurrentServer(t, session)
	for _, width := range []int{80, 100, 112} {
		m := NewModel(newFakeClient(snap), Options{Unified: true, Settings: session, Version: "v0.7.1+savedservers", NoUpdateCheck: true})
		view := pickerInput(t, m, tea.WindowSizeMsg{Width: width, Height: 24}).View()
		for _, text := range []string{"Office", "server=" + snap.ServerAddr, "socks=" + snap.SOCKSAddr} {
			if !strings.Contains(view, text) {
				t.Fatalf("missing %s at width %d", text, width)
			}
		}
	}
}

func mustCurrentServer(t *testing.T, session *SetupSession) profile.SavedServer {
	t.Helper()
	list, err := session.Options.Servers.Servers()
	if err != nil {
		t.Fatal(err)
	}
	return profile.CurrentServer(list)
}

func TestSavedServersPrivacyLongListAndNoAccidentalInputs(t *testing.T) {
	m, session := pickerDashboard(t)
	for i := 0; i < 12; i++ {
		if err := session.Options.Servers.AddServer(fmt.Sprintf("备用-%02d", i), fmt.Sprintf("rdpbroker://hidden-key-%d@host%d.example:3389", i, i)+pickerPin); err != nil {
			t.Fatal(err)
		}
	}
	m = pickerInput(t, m, tea.WindowSizeMsg{Width: 42, Height: 19}, "x", "c", tea.KeyEnd)
	for _, k := range []any{tea.KeyEnter, tea.KeyEsc, "r", tea.KeyEsc, "d", tea.KeyEsc, "a", tea.KeyTab, tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune(pickerSecond)}, tea.KeyEsc} {
		m = pickerInput(t, m, k)
		if strings.Contains(m.View(), ".example") || strings.Contains(m.View(), "备用") || strings.Contains(m.View(), "第二台") {
			t.Fatal("server or alias visible with privacy enabled")
		}
	}
	m = pickerInput(t, m, tea.KeyEsc, "x", "c", tea.KeyEnd)
	if !strings.Contains(m.View(), "备用-11") {
		t.Fatalf("last profile not visible after resize:\n%s", m.View())
	}
	m = pickerInput(t, m, pointAt(t, m, "备用-11", tea.MouseButtonWheelUp), tea.KeyEnter)
	if !strings.Contains(m.View(), "host10.example") {
		t.Fatal("wheel did not select the previous server")
	}
	m = pickerInput(t, m, tea.KeyEsc, tea.KeyHome, "d")
	if !strings.Contains(m.View(), "Switch to another server") {
		t.Fatalf("no current server guard visible:\n%s", m.View())
	}
	m = pickerInput(t, m, "a", tea.KeyTab, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(pickerFirst), Paste: true})
	if !strings.Contains(m.View(), "display name") {
		t.Fatal("misplaced link accepted in a visible field")
	}
	m = pickerInput(t, m, tea.KeyEsc, tea.KeyEsc)
	if session.Result.Save || !strings.Contains(m.View(), "[c] servers") {
		t.Fatal("cancel changed the active connection")
	}
}
