package tui

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/updateapi"
)

func TestClientAndServerShellParity(t *testing.T) {
	t.Parallel()

	type dashboardTarget struct {
		name      string
		newModel  func(fu *fakeUpdateService) (tea.Model, *obs.LogStore, func(error))
		wantTitle string
	}

	targets := []dashboardTarget{
		{
			name: "client",
			newModel: func(fu *fakeUpdateService) (tea.Model, *obs.LogStore, func(error)) {
				fc := newFakeClient(client.ClientStatusSnapshot{
					State:      client.StateConnected,
					ServerAddr: "203.0.113.10:3389",
					SOCKSAddr:  "127.0.0.1:1080",
				})
				m := NewModel(fc, Options{
					Version:       "v1.0.0",
					NoUpdateCheck: true,
					Updater:       fu,
				})
				setErr := func(err error) {
					fc.mu.Lock()
					fc.setLogLevelErr = err
					fc.mu.Unlock()
				}
				return m, fc.LogStore(), setErr
			},
			wantTitle: "rdp-broker-client",
		},
		{
			name: "server",
			newModel: func(fu *fakeUpdateService) (tea.Model, *obs.LogStore, func(error)) {
				fb := newFakeServerBackend(testServerSnapshot(), "secret-psk")
				m := NewServerModel(fb, Options{
					Version:       "v1.0.0",
					NoUpdateCheck: true,
					Updater:       fu,
				})
				setErr := func(err error) {
					fb.mu.Lock()
					fb.setLogLevelErr = err
					fb.mu.Unlock()
				}
				return m, fb.LogStore(), setErr
			},
			wantTitle: "rdp-broker-server",
		},
	}

	step := func(t *testing.T, model tea.Model, msg tea.Msg) (tea.Model, tea.Cmd) {
		t.Helper()
		return model.Update(msg)
	}

	stepRunCmd := func(t *testing.T, model tea.Model, msg tea.Msg) tea.Model {
		t.Helper()
		next, cmd := model.Update(msg)
		if cmd != nil {
			if out := cmd(); out != nil {
				next, _ = next.Update(out)
			}
		}
		return next
	}

	t0 := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	for _, tgt := range targets {
		tgt := tgt
		t.Run(tgt.name, func(t *testing.T) {
			t.Parallel()

			fu := &fakeUpdateService{
				checkRes: updateapi.CheckResult{
					CurrentVersion:  "v1.0.0",
					LatestVersion:   "v2.0.0",
					UpdateAvailable: true,
				},
				updateRes: updateapi.UpdateResult{
					CurrentVersion: "v1.0.0",
					LatestVersion:  "v2.0.0",
					Updated:        true,
				},
			}
			model, store, setLogErr := tgt.newModel(fu)
			for i := 1; i <= 10; i++ {
				store.Logger("dash").Info(fmt.Sprintf("seed-%02d", i))
			}
			store.Logger("dash").Info("noise entry alpha")
			store.Logger("dash").Info("proxy tunnel ok")
			store.Logger("dash").Info("noise entry omega")

			// Resize and advance initial tick.
			model, _ = step(t, model, tea.WindowSizeMsg{Width: 110, Height: 22})
			var tickFollowup tea.Cmd
			model, tickFollowup = step(t, model, tickMsg(t0))
			if tickFollowup == nil {
				t.Fatalf("%s: expected non-nil tick follow-up cmd", tgt.name)
			}
			if !strings.Contains(model.View(), tgt.wantTitle) {
				t.Fatalf("%s: missing title %q in view:\n%s", tgt.name, tgt.wantTitle, model.View())
			}

			// 0. Log scroll works when paused ('p' + Up/Down), and is blocked during filter edit.
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyUp})
			if strings.Contains(model.View(), "noise entry omega") {
				t.Fatalf("%s: expected Up while paused to scroll newest entry off bottom:\n%s", tgt.name, model.View())
			}
			// Entering filter edit while paused must route Up to text editing (not scroll back to bottom).
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyDown})
			if strings.Contains(model.View(), "noise entry omega") {
				t.Fatalf("%s: expected filter editing to take precedence over log scroll Down:\n%s", tgt.name, model.View())
			}
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyEsc})
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyDown})
			if !strings.Contains(model.View(), "noise entry omega") {
				t.Fatalf("%s: expected Down after leaving filter edit to scroll back to newest entry:\n%s", tgt.name, model.View())
			}
			// Keep logs paused while opening update prompt in step 1 to verify confirm prompt precedes log scroll.
			model, _ = step(t, model, tea.WindowSizeMsg{Width: 110, Height: 34})

			// 1. Trigger update check ('u'), enter filter edit ('/') before check completes,
			// deliver check result while editing filter.
			model, checkCmd := step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
			if checkCmd == nil {
				t.Fatalf("%s: expected manual update check cmd on 'u'", tgt.name)
			}
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
			model, _ = step(t, model, checkCmd())
			if !strings.Contains(footerToastLine(model.View()), "Update to v2.0.0? [y/N]") {
				t.Fatalf("%s: expected update confirm prompt in footer:\n%s", tgt.name, model.View())
			}

			// 2. Typing "proxy" (including 'y') edits filter, does NOT confirm update.
			for _, r := range "proxy" {
				var cmd tea.Cmd
				model, cmd = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
				if cmd != nil {
					t.Fatalf("%s: typing %q in filter edit returned unexpected cmd", tgt.name, r)
				}
			}
			if fu.updateCount() != 0 {
				t.Fatalf("%s: typing 'proxy' during filter edit triggered Update (%d)", tgt.name, fu.updateCount())
			}
			view := model.View()
			if !strings.Contains(view, "filter: /proxy_") || !strings.Contains(view, "proxy tunnel ok") || strings.Contains(view, "noise entry alpha") {
				t.Fatalf("%s: expected active filter 'proxy' while editing:\n%s", tgt.name, view)
			}

			// 3. First Esc exits filter edit & clears filter while update prompt stays pending.
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyEsc})
			view = model.View()
			if strings.Contains(view, "filter: /") || strings.Contains(view, "filter=") {
				t.Fatalf("%s: expected Esc in filter edit to clear filter:\n%s", tgt.name, view)
			}
			if !strings.Contains(view, "noise entry alpha") {
				t.Fatalf("%s: expected cleared filter to show all logs:\n%s", tgt.name, view)
			}
			if !strings.Contains(footerToastLine(view), "Update to v2.0.0? [y/N]") {
				t.Fatalf("%s: expected update confirm prompt to remain pending after Esc:\n%s", tgt.name, view)
			}

			// 4. Confirm prompt absorbs single-key actions (like 'p') and log scroll (Up), and cancels on Esc.
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyUp})
			if !strings.Contains(model.View(), "noise entry omega") {
				t.Fatalf("%s: confirm prompt must precede log scroll Up:\n%s", tgt.name, model.View())
			}
			// Unpause now only after cancelling confirm prompt? First verify confirm absorbs 'p' (stays paused).
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
			if !strings.Contains(model.View(), "[PAUSED]") {
				t.Fatalf("%s: confirm prompt must precede single-key 'p':\n%s", tgt.name, model.View())
			}
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyEsc})
			if !strings.Contains(footerToastLine(model.View()), "✓ Update cancelled") {
				t.Fatalf("%s: expected Esc on confirm prompt to cancel update:\n%s", tgt.name, model.View())
			}
			// Resume logs before continuing.
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})

			// 5. Re-open filter, type "proxy", press Enter, trigger cached update prompt, confirm 'y' at t0+10s.
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
			for _, r := range "proxy" {
				model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
			}
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyEnter})
			if !strings.Contains(model.View(), `filter="proxy"`) {
				t.Fatalf("%s: expected Enter to apply filter:\n%s", tgt.name, model.View())
			}

			model, _ = step(t, model, tickMsg(t0.Add(10*time.Second)))
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
			if !strings.Contains(footerToastLine(model.View()), "Update to v2.0.0? [y/N]") {
				t.Fatalf("%s: expected cached update confirm prompt:\n%s", tgt.name, model.View())
			}
			model, updCmd := step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
			if updCmd == nil {
				t.Fatalf("%s: expected install cmd after confirming 'y'", tgt.name)
			}

			// Advance injected clock +2s before install finishes -> inline banner shows "(2s)".
			model, _ = step(t, model, tickMsg(t0.Add(12*time.Second)))
			if !strings.Contains(model.View(), "Updating to v2.0.0") || !strings.Contains(model.View(), "(2s)") {
				t.Fatalf("%s: expected inline updating banner with injected-clock elapsed (2s):\n%s", tgt.name, model.View())
			}
			model, _ = step(t, model, updCmd())
			if fu.updateCount() != 1 || !strings.Contains(model.View(), "✓ UPDATE COMPLETE") {
				t.Fatalf("%s: expected UPDATE COMPLETE banner after install (count=%d):\n%s", tgt.name, fu.updateCount(), model.View())
			}

			// 6. Help overlay -> Esc closes help while preserving filter & pinned error toast;
			// next Esc clears filter; next Esc dismisses error toast.
			setLogErr(errors.New("boom"))
			model = stepRunCmd(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
			if !strings.Contains(footerToastLine(model.View()), "✖ SetLogLevel failed: boom") {
				t.Fatalf("%s: expected pinned error toast:\n%s", tgt.name, model.View())
			}
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
			if !strings.Contains(model.View(), "Keybindings") {
				t.Fatalf("%s: expected help overlay after '?':\n%s", tgt.name, model.View())
			}
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyEsc})
			view = model.View()
			if strings.Contains(view, "Keybindings") {
				t.Fatalf("%s: expected first Esc to close help overlay:\n%s", tgt.name, view)
			}
			if !strings.Contains(view, `filter="proxy"`) || !strings.Contains(footerToastLine(view), "✖ SetLogLevel failed: boom") {
				t.Fatalf("%s: expected closing help to preserve filter and error toast:\n%s", tgt.name, view)
			}

			// Next Esc clears filter.
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyEsc})
			if strings.Contains(model.View(), `filter="proxy"`) || !strings.Contains(footerToastLine(model.View()), "✓ Log filter cleared") {
				t.Fatalf("%s: expected Esc on base dashboard to clear active filter:\n%s", tgt.name, model.View())
			}

			// Re-pin error toast, then Esc on clean base dashboard dismisses error toast.
			model = stepRunCmd(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
			if !strings.Contains(footerToastLine(model.View()), "✖ SetLogLevel failed: boom") {
				t.Fatalf("%s: expected re-pinned error toast:\n%s", tgt.name, model.View())
			}
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyEsc})
			if footerToastLine(model.View()) != "" {
				t.Fatalf("%s: expected Esc on clean base dashboard to dismiss error toast, got %q", tgt.name, footerToastLine(model.View()))
			}

			// 7. Pause info toast auto-dismisses at +6s via tickMsg.
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
			if !strings.Contains(footerToastLine(model.View()), "✓ Log scroll paused") {
				t.Fatalf("%s: expected pause info toast:\n%s", tgt.name, model.View())
			}
			model, _ = step(t, model, tickMsg(t0.Add(17*time.Second)))
			if !strings.Contains(footerToastLine(model.View()), "✓ Log scroll paused") {
				t.Fatalf("%s: expected info toast before +6s:\n%s", tgt.name, model.View())
			}
			model, _ = step(t, model, tickMsg(t0.Add(18*time.Second)))
			if footerToastLine(model.View()) != "" {
				t.Fatalf("%s: expected info toast auto-dismissed at +6s, got %q", tgt.name, footerToastLine(model.View()))
			}
			// Resume logs ('p').
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})

			// 8. 4-line log floor: even when terminal is small and help + update complete banner are open,
			// Logs box still renders with at least 1 log row (4-line box floor).
			model, _ = step(t, model, tea.WindowSizeMsg{Width: 90, Height: 20})
			model, _ = step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
			floorView := model.View()
			if !strings.Contains(floorView, "Logs") || !strings.Contains(floorView, "noise entry omega") {
				t.Fatalf("%s: expected 4-line log floor to keep Logs panel and latest entry visible:\n%s", tgt.name, floorView)
			}

			// 9. Quit stops follow-up ticks.
			model, quitCmd := step(t, model, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
			if quitCmd == nil {
				t.Fatalf("%s: expected tea.Quit cmd on 'q'", tgt.name)
			}
			if _, ok := quitCmd().(tea.QuitMsg); !ok {
				t.Fatalf("%s: expected tea.QuitMsg on 'q'", tgt.name)
			}
			_, postQuitTick := step(t, model, tickMsg(t0.Add(20*time.Second)))
			if postQuitTick != nil {
				t.Fatalf("%s: expected nil tick follow-up after quit", tgt.name)
			}
		})
	}
}
