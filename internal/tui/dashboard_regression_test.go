package tui

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/updateapi"
)

const filterSamplePrefix = "example-"
const filterSample = filterSamplePrefix + "string"

func dashboardFixture(role string, svc UpdateService) tea.Model {
	opts := Options{Unified: true, NoUpdateCheck: true, Version: "v1.0.0", Updater: svc}
	seed := func(store *obs.LogStore) {
		store.Redactor().RegisterSecretString(filterSample)
		log := store.Logger(role)
		log.Info("first-entry")
		log.Info("older-entry")
		log.Info("latest-entry")
	}
	if role == "client" {
		c := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"})
		seed(c.LogStore())
		return NewModel(c, opts)
	}
	s := trafficFixture(2)
	seed(s.LogStore())
	return NewServerModel(s, opts)
}

func requireDashboardText(t *testing.T, m tea.Model, parts ...string) {
	t.Helper()
	view := m.View()
	for _, part := range parts {
		if !strings.Contains(view, part) {
			t.Fatalf("%T missing %q:\n%s", m, part, view)
		}
	}
}

func TestDashboardUpdateWhileViewingPanel(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		for _, panel := range []struct{ key, title string }{{"i", "Details"}, {"?", "Keybindings"}} {
			t.Run(role+"/"+panel.title, func(t *testing.T) {
				svc := &fakeUpdateService{
					checkRes:  updateapi.CheckResult{LatestVersion: "v1.0.1", UpdateAvailable: true},
					updateRes: updateapi.UpdateResult{LatestVersion: "v1.0.1", Updated: true},
				}
				m, check := dashboardFixture(role, svc).Update(setupKey("u"))
				if check == nil {
					t.Fatal("manual update check did not start")
				}
				m = navigateUI(t, m, panel.key)
				requireDashboardText(t, m, panel.title)
				prompt := navigateUI(t, m, check())
				requireDashboardText(t, prompt, "Update to v1.0.1?", "[y/N]")
				if svc.checkCount() != 1 || !svc.checkCalls[0].force {
					t.Fatal("expected a single forced check")
				}
				cancelled := navigateUI(t, prompt, tea.KeyEnter)
				requireDashboardText(t, cancelled, "Update cancelled")
				if svc.updateCount() != 0 {
					t.Fatal("default choice installed an update")
				}
				progress, install := prompt.Update(setupKey("y"))
				if install == nil {
					t.Fatal("confirmation did not start installation")
				}
				if !strings.Contains(progress.View(), "UPDATING") {
					t.Error("installation progress hidden after confirmation")
				}
				during := navigateUI(t, progress, panel.key)
				requireDashboardText(t, during, panel.title)
				if !strings.Contains(during.View(), "UPDATING") {
					t.Error("installation progress hidden on opening a panel")
				}
				completed := install()
				done := navigateUI(t, progress, completed)
				requireDashboardText(t, done, "UPDATE COMPLETE", "Reopen rdp-broker")
				requireDashboardText(t, navigateUI(t, during, completed), "UPDATE COMPLETE", "Reopen rdp-broker")
				if svc.updateCount() != 1 {
					t.Fatalf("got %d installs, want 1", svc.updateCount())
				}
			})
		}
	}
}

func TestDashboardCaretAroundMaskedFilter(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		t.Run(role, func(t *testing.T) {
			m := navigateUI(t, dashboardFixture(role, nil), "x", "/", "ok edge.example:3389")
			edit := func(want string, keys ...any) {
				t.Helper()
				m = navigateUI(t, m, keys...)
				requireDashboardText(t, m, want)
				if strings.Contains(m.View(), "edge.example") || strings.Contains(m.View(), filterSample) {
					t.Fatal("private filter displayed an unmasked value")
				}
			}
			edit("/_ok <redacted-host>:3389", tea.KeyHome)
			edit("/_k <redacted-host>:3389", tea.KeyDelete)
			edit("/k_ <redacted-host>:3389", tea.KeyRight)
			edit(":338_9", tea.KeyEnd, tea.KeyLeft)
			edit("/_ok "+obs.RedactedPlaceholder, tea.KeyCtrlU, "ok "+filterSample, tea.KeyHome)
			edit("/_k "+obs.RedactedPlaceholder, tea.KeyDelete)
			edit("*_*", tea.KeyEnd, tea.KeyLeft)
			if strings.Contains(m.View(), filterSamplePrefix) {
				t.Fatal("moving inside a masked value exposed part of the filter")
			}
			edit(obs.RedactedPlaceholder+"_", tea.KeyEnd)
		})
	}
}

func TestDashboardPausedHelpNavigation(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		t.Run(role, func(t *testing.T) {
			checkScrolled := func(screen tea.Model) {
				t.Helper()
				requireDashboardText(t, screen, "[PAUSED]", "older-entry")
				if strings.Contains(screen.View(), "latest-entry") {
					t.Fatal("paused logs should end at older-entry")
				}
			}
			m := navigateUI(t, dashboardFixture(role, nil), tea.WindowSizeMsg{Width: 90, Height: 17}, "p", "?")
			requireDashboardText(t, m, "Keybindings", "1/", "[PAUSED]", "latest-entry")
			m = navigateUI(t, m, tea.KeyUp)
			requireDashboardText(t, m, "Keybindings")
			checkScrolled(m)
			m = navigateUI(t, m, tea.KeyDown)
			requireDashboardText(t, m, "Keybindings", "[PAUSED]", "latest-entry")
			m = navigateUI(t, m, tea.KeyPgDown)
			requireDashboardText(t, m, "Keybindings", "2/", "latest-entry")
			m = navigateUI(t, m, tea.KeyPgUp)
			requireDashboardText(t, m, "Keybindings", "1/", "latest-entry")
			for _, key := range []tea.KeyType{tea.KeyLeft, tea.KeyRight} {
				requireDashboardText(t, navigateUI(t, m, key), "Type to filter")
			}
			m = navigateUI(t, m, tea.KeyUp)
			checkScrolled(m)
			details := navigateUI(t, m, "i")
			requireDashboardText(t, details, "Details")
			for _, key := range []tea.KeyType{tea.KeyUp, tea.KeyDown} {
				menu := navigateUI(t, details, key)
				requireDashboardText(t, menu, "Type to filter")
				back := navigateUI(t, menu, tea.KeyEsc)
				requireDashboardText(t, back, "Details")
				checkScrolled(navigateUI(t, back, tea.KeyEsc))
			}
		})
	}
}

func TestDashboardLongFilterEditing(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		for _, width := range []int{48, 60, 80} {
			t.Run(fmt.Sprintf("%s/%d", role, width), func(t *testing.T) {
				m := navigateUI(t, dashboardFixture(role, nil), tea.WindowSizeMsg{Width: width, Height: 32}, "/")
				edit := func(want string, keys ...any) {
					t.Helper()
					m = navigateUI(t, m, keys...)
					requireDashboardText(t, m, want)
					if lipgloss.Width(m.View()) > width {
						t.Fatalf("filter overflowed %d columns:\n%s", width, m.View())
					}
				}
				prefix := strings.Repeat("a", width)
				if width == 48 {
					prefix = strings.Repeat("界", 32)
				}
				edit("末_", prefix, "末")
				edit("末Z_", "Z")
				edit("末_Z", tea.KeyLeft)
				edit("末中_Z", "中")
				edit("末_Z", tea.KeyBackspace)
				edit("末_", tea.KeyDelete)
				edit("_始", tea.KeyHome, "始", tea.KeyLeft)
				edit("始_", tea.KeyRight)
				edit("末_", tea.KeyEnd)
				edit(obs.RedactedPlaceholder+"_", " "+filterSample)
				if strings.Contains(m.View(), filterSample) {
					t.Fatal("filter exposed a registered secret")
				}
				edit(":3389_", tea.KeyEsc, "x", "/", prefix, " edge.example:3389")
				if strings.Contains(m.View(), "edge.example") {
					t.Fatal("private filter exposed a host")
				}
			})
		}
	}
}

func TestDashboardDetailsPageOnRefresh(t *testing.T) {
	opts := Options{NoUpdateCheck: true}
	c := newFakeAttachClient(client.ClientStatusSnapshot{State: client.StateConnected, ServerAddr: "server.example:3389", Timestamp: time.Unix(100, 0)})
	cm := NewModel(c, opts)
	snap := c.Snapshot()
	snap.Timestamp = snap.Timestamp.Add(time.Second)
	for id := uint64(1); id <= 4; id++ {
		snap.Streams = append(snap.Streams, client.StreamSnapshot{ID: id, Target: "resource.example:443"})
	}
	c.setSnapshot(snap)
	server := testServerSnapshot()
	server.EgressBlocked = 0
	s := newFakeServerBackend(server, "")
	s.attachMode = true
	sm := NewServerModel(s, opts)
	server.EgressBlocked = 1
	errText := strings.Repeat("sync failed ", 85)
	for _, tc := range []struct {
		role                 string
		model                tea.Model
		online, disconnected tea.Msg
	}{
		{"client", cm, remoteSyncMsg{}, remoteSyncMsg{disconnected: true, err: errors.New(errText)}},
		{"server", sm, serverPollMsg{snap: server}, serverPollMsg{disconnected: true, errMsg: errText}},
	} {
		t.Run(tc.role, func(t *testing.T) {
			m := navigateUI(t, tc.model, tea.WindowSizeMsg{Width: 80, Height: 16}, "i")
			requireDashboardText(t, m, "Details", "pin=")
			if strings.Contains(m.View(), "[Tab]") {
				t.Fatal("expected one page before refresh")
			}
			for _, key := range []any{pointAt(t, m, "pin=", tea.MouseButtonWheelDown), tea.KeyTab} {
				requireDashboardText(t, navigateUI(t, m, key, tc.online), "Details", "1/2", "pin=")
			}
			m = navigateUI(t, m, tc.online, tea.KeyTab)
			requireDashboardText(t, m, "Details", "2/2")
			m = navigateUI(t, m, tea.KeyTab)
			requireDashboardText(t, m, "1/2", "pin=")
			m = navigateUI(t, m, tc.disconnected)
			requireDashboardText(t, m, "1/3", "pin=")
			m = navigateUI(t, m, tea.KeyTab, tea.KeyTab)
			requireDashboardText(t, m, "3/3")
			wide := navigateUI(t, m, tea.WindowSizeMsg{Width: 120, Height: 40})
			if strings.Contains(wide.View(), "[Tab]") {
				t.Fatal("expected one page after enlarging the window")
			}
			restored := navigateUI(t, wide, tea.WindowSizeMsg{Width: 80, Height: 16})
			requireDashboardText(t, restored, "1/3", "pin=")
			m = navigateUI(t, m, tc.online)
			requireDashboardText(t, m, "2/2")
			requireDashboardText(t, navigateUI(t, m, tc.disconnected), "2/3")
		})
	}
}

func TestDashboardUnassignedPanelKeys(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		for _, panel := range []struct{ key, title string }{{"i", "Details"}, {"?", "Keybindings"}} {
			t.Run(role+"/"+panel.title, func(t *testing.T) {
				m := navigateUI(t, dashboardFixture(role, nil), panel.key)
				for _, key := range []any{tea.KeyEnter, tea.KeySpace, "z"} {
					requireDashboardText(t, navigateUI(t, m, key), panel.title)
				}
				m = navigateUI(t, m, tea.KeyRight, "privacy", tea.KeyEnter)
				requireDashboardText(t, m, panel.title, "PRIVACY ON")
				m = navigateUI(t, m, "/", "i", tea.KeySpace, "?", tea.KeyEnter)
				requireDashboardText(t, m, `filter="i ?"`)
			})
		}
	}
}
