package tui

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	tea "github.com/charmbracelet/bubbletea"
)

func pasteMsg(s string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s), Paste: true}
}

func TestReviewTargetAndWarningVisibleAtNarrowSizes(t *testing.T) {
	opts := SetupOptions{Current: profile.Settings{Mode: profile.Client, Port: 1080}, Editing: true, HasSavedLink: true, LinkPath: `C:\Users\User\AppData\Roaming\rdp-broker\client.link`}
	for _, w := range []int{80, 60, 48, 40} {
		m := navigateUI(t, newSetup(opts), tea.WindowSizeMsg{Width: w, Height: 24}, pasteMsg(pickerSecond), tea.KeyEnter)
		if m.(setupModel).page != review {
			t.Fatalf("%dx24 missed review", w)
		}
		compact := strings.NewReplacer(" ", "", "\n", "", "│", "").Replace(m.View())
		if !strings.Contains(compact, "second.example:443") || !strings.Contains(compact, "Applyingchanges") {
			t.Fatalf("%dx24 clipped target or warning:\n%s", w, m.View())
		}
	}
}

func TestSameAddressDifferentPinNotTreatedAsActive(t *testing.T) {
	live, err := proto.ParseConnectionLink(pickerFirst)
	if err != nil {
		t.Fatal(err)
	}
	otherLink := strings.Replace(pickerFirst, pickerPin, "?pin="+strings.Repeat("ab", 32), 1)
	other, err := proto.ParseConnectionLink(otherLink)
	if err != nil {
		t.Fatal(err)
	}
	store := &profile.Store{Dir: filepath.Join(testutil.ExecutableDir(t), "client")}
	if err := store.Save(profile.Settings{Mode: profile.Client, Port: 1080}, pickerFirst); err != nil {
		t.Fatal(err)
	}
	if err := store.AddServer("Same", otherLink); err != nil {
		t.Fatal(err)
	}
	items, err := store.Servers()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RenameServer(items[0], "Same"); err != nil {
		t.Fatal(err)
	}
	items, err = store.Servers()
	if err != nil || len(items) != 2 {
		t.Fatalf("Servers() = %d, %v", len(items), err)
	}
	if !items[0].MatchesPins([]string{live.CertPins[0].String()}) {
		t.Fatal("positive pin match failed for sha256:-prefixed live pin")
	}
	if items[1].MatchesPins([]string{live.CertPins[0].String()}) {
		t.Fatal("negative pin match falsely matched different pin")
	}

	sess := &SetupSession{Options: SetupOptions{Current: profile.Settings{Mode: profile.Client, Port: 1080}, CurrentServer: items[0], HasSavedLink: true, Servers: store}}
	backend := newFakeAttachClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080", ServerAddr: live.ServerAddr, CertPins: []string{live.CertPins[0].String()}})
	dashboard := NewModel(backend, Options{Settings: sess, Unified: true, NoUpdateCheck: true})
	m, cmd := dashboard.Update(setupKey("c"))
	if cmd == nil {
		t.Fatal("missing server list request")
	}
	items[0].Current = false
	items[1].Current = true
	m = navigateUI(t, m, serverListMsg{request: m.(Model).menu.servers.pending, items: items}, tea.KeyEnter)
	if m.(Model).menu.page != serverReview {
		t.Fatalf("expected serverReview when live pin differs with identical name/address, got page=%v problem=%q", m.(Model).menu.page, m.(Model).menu.problem)
	}
	_ = other
}

func TestReplaceLinkAfterReviewEsc(t *testing.T) {
	m := navigateUI(t, newSetup(SetupOptions{}), pasteMsg(pickerFirst+"#Office"), tea.KeyEnter, tea.KeyEsc,
		pasteMsg(pickerSecond), tea.KeyEnter)
	if m.(setupModel).page != review {
		t.Fatal("missed review")
	}
	next, cmd := m.Update(setupKey("y"))
	out := next.(setupModel).result
	if cmd == nil || !out.Save || out.Link != pickerSecond {
		t.Fatalf("unexpected result: save=%t link=%q", out.Save, out.Link)
	}
}

func TestServerNameRejectsPSKAndNonBracketedPaste(t *testing.T) {
	const fixtureName = "two-hidden-key"
	m, cmd := newSetup(SetupOptions{Servers: &profile.Store{Dir: t.TempDir()}}).Update(setupKey("c"))
	m = navigateUI(t, m, cmd(), "a", pasteMsg(pickerSecond), tea.KeyTab, pasteMsg(fixtureName))
	if strings.Contains(m.View(), fixtureName) {
		t.Fatalf("name view leaked PSK:\n%s", m.View())
	}
	m = navigateUI(t, m, tea.KeyEnter)
	if m.(setupModel).page == serverReview {
		t.Fatal("accepted PSK-bearing name for review")
	}

	const (
		psk  = "SuperSecretPSK987654321"
		link = "rdpbroker://" + psk + "@vpn.example.test:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)
	sm := newSetup(SetupOptions{})
	next, _ := sm.Update(setupKey("2"))
	sm = next.(setupModel)
	for _, r := range link {
		next, _ = sm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		sm = next.(setupModel)
	}
	if strings.Contains(sm.View(), psk) {
		t.Fatalf("setup Public host leaked PSK:\n%s", sm.View())
	}

	s := &profile.Store{Dir: filepath.Join(testutil.ExecutableDir(t), "client")}
	nm := newSetup(SetupOptions{Servers: s})
	next, cmd = nm.Update(setupKey("c"))
	nm = next.(setupModel)
	if cmd != nil {
		next, _ = nm.Update(cmd())
		nm = next.(setupModel)
	}
	next, _ = nm.Update(setupKey("a"))
	nm = next.(setupModel)
	next, _ = nm.Update(tea.KeyMsg{Type: tea.KeyTab})
	nm = next.(setupModel)
	for _, r := range link {
		next, _ = nm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		nm = next.(setupModel)
	}
	if strings.Contains(nm.View(), psk) {
		t.Fatalf("serverForm Name leaked PSK:\n%s", nm.View())
	}

	backend := newFakeServerBackend(testServerSnapshot(), psk)
	backend.LogStore().Redactor().RegisterSecretString(psk)
	var tm tea.Model = NewServerModel(backend, Options{NoUpdateCheck: true})
	tm, cmd = tm.Update(setupKey("v"))
	if cmd != nil {
		tm, _ = tm.Update(cmd())
	}
	tm, _ = tm.Update(setupKey("h"))
	tm, _ = tm.Update(pasteMsg(psk))
	if strings.Contains(tm.View(), psk) {
		t.Fatalf("renderLinkDrawer leaked registered PSK:\n%s", tm.View())
	}
}

func TestCtrlCInMenuAndNarrowDashboardAndLogFilterRedaction(t *testing.T) {
	m, _ := pickerDashboard(t)
	next, _ := m.Update(setupKey(","))
	afterCtrlC, cmd := next.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil || !afterCtrlC.(Model).quitting {
		t.Fatal("Ctrl+C swallowed in dashboard menu")
	}

	fc := newFakeAttachClient(client.ClientStatusSnapshot{State: client.StateConnected, ServerAddr: "vpn.example:3389", SOCKSAddr: "127.0.0.1:1080"})
	var tm tea.Model = NewModel(fc, Options{Unified: true, NoUpdateCheck: true, Version: "v0.9.1"})
	tm, _ = tm.Update(tea.WindowSizeMsg{Width: 32, Height: 20})
	if strings.Contains(tm.View(), "()") {
		t.Fatalf("width 32 header rendered empty parens:\n%s", strings.Split(tm.View(), "\n")[0])
	}
	tm, _ = tm.Update(tea.WindowSizeMsg{Width: 26, Height: 20})
	tm, _ = tm.Update(setupKey("Q"))
	if !strings.Contains(tm.View(), "[N] Cancel") || !strings.Contains(tm.View(), "[y] Confirm") {
		t.Fatalf("width 26 confirm prompt dropped button:\n%s", tm.View())
	}

	const psk = "SuperSecretPSK987654321"
	fcl := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, ServerAddr: "vpn.example:3389", SOCKSAddr: "127.0.0.1:1080"})
	fcl.LogStore().Redactor().RegisterSecretString(psk)
	var fm tea.Model = NewModel(fcl, Options{NoUpdateCheck: true, Unified: true})
	fm, _ = fm.Update(setupKey("/"))
	fm, _ = fm.Update(pasteMsg(psk))
	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyLeft})
	if strings.Contains(fm.View(), strings.Repeat("*", len(psk)-1)) {
		t.Fatalf("log filter leaked secret length:\n%s", fm.View())
	}
	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyRight})
	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	if strings.Contains(fm.View(), psk[:len(psk)-1]) {
		t.Fatalf("log filter Backspace revealed secret prefix:\n%s", fm.View())
	}

	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	fm, _ = fm.Update(pasteMsg(psk))
	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyLeft})
	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	if strings.Contains(fm.View(), psk[:len(psk)-1]) {
		t.Fatalf("log filter insertion inside secret revealed prefix:\n%s", fm.View())
	}

	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	fm, _ = fm.Update(pasteMsg(psk))
	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyLeft})
	fm, _ = fm.Update(pasteMsg(psk))
	if strings.Contains(fm.View(), psk[:len(psk)-1]) {
		t.Fatalf("log filter pasting same secret inside secret leaked fragments:\n%s", fm.View())
	}

	const sameEndPSK = "aSuperSecretPSKa"
	fcl.LogStore().Redactor().RegisterSecretString(sameEndPSK)
	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	fm, _ = fm.Update(pasteMsg(sameEndPSK))
	fm, _ = fm.Update(tea.KeyMsg{Type: tea.KeyLeft})
	fm, _ = fm.Update(pasteMsg(sameEndPSK))
	if strings.Contains(fm.View(), "SuperSecretPSK") {
		t.Fatalf("overlapping paste inside same-boundary secret leaked fragment:\n%s", fm.View())
	}
}
