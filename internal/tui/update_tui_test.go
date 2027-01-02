package tui

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/updateapi"
)

type checkCall struct {
	socksAddr string
	force     bool
}

type updateCall struct {
	socksAddr       string
	expectedVersion string
}

type fakeUpdateService struct {
	mu          sync.Mutex
	checkCalls  []checkCall
	updateCalls []updateCall

	checkRes  updateapi.CheckResult
	checkErr  error
	updateRes updateapi.UpdateResult
	updateErr error

	checkHook  func(call checkCall) (updateapi.CheckResult, error)
	updateHook func(call updateCall) (updateapi.UpdateResult, error)
}

func (f *fakeUpdateService) Check(ctx context.Context, socksAddr string, force bool) (updateapi.CheckResult, error) {
	call := checkCall{socksAddr: socksAddr, force: force}
	f.mu.Lock()
	f.checkCalls = append(f.checkCalls, call)
	hook := f.checkHook
	res := f.checkRes
	err := f.checkErr
	f.mu.Unlock()
	if hook != nil {
		return hook(call)
	}
	return res, err
}

func (f *fakeUpdateService) Update(ctx context.Context, socksAddr, expectedVersion string) (updateapi.UpdateResult, error) {
	call := updateCall{socksAddr: socksAddr, expectedVersion: expectedVersion}
	f.mu.Lock()
	f.updateCalls = append(f.updateCalls, call)
	hook := f.updateHook
	res := f.updateRes
	err := f.updateErr
	f.mu.Unlock()
	if hook != nil {
		return hook(call)
	}
	return res, err
}

func (f *fakeUpdateService) checkCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.checkCalls)
}

func (f *fakeUpdateService) updateCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.updateCalls)
}

func runInitCmd(t *testing.T, model tea.Model, cmd tea.Cmd) tea.Model {
	t.Helper()
	if cmd == nil {
		return model
	}
	var dispatch func(tea.Cmd)
	dispatch = func(c tea.Cmd) {
		if c == nil {
			return
		}
		msg := c()
		if msg == nil {
			return
		}
		switch m := msg.(type) {
		case tea.BatchMsg:
			for _, sub := range m {
				dispatch(sub)
			}
		case tickMsg:
			// Do not loop ticks in unit test init driver.
		default:
			var nextCmd tea.Cmd
			model, nextCmd = model.Update(m)
			if nextCmd != nil {
				dispatch(nextCmd)
			}
		}
	}
	dispatch(cmd)
	return model
}

func TestStartupUpdateCheckClientAndServer(t *testing.T) {
	// The init driver drains tick commands synchronously. These cases
	// supply their own ticks and do not depend on the display refresh rate.
	startupOptions := func(service *fakeUpdateService) Options {
		return Options{Version: "v1.0.0", Updater: service, TickInterval: time.Millisecond}
	}
	t.Run("client_runs_at_most_once_routes_socks5_when_connected_and_shows_normalized_badge", func(t *testing.T) {
		fu := &fakeUpdateService{
			checkRes: updateapi.CheckResult{
				CurrentVersion:  "v1.0.0",
				LatestVersion:   "vv1.4.2",
				UpdateAvailable: true,
			},
		}
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "198.51.100.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		m := NewModel(fc, startupOptions(fu))
		// Call Init twice on copies + send tickMsg; Check must still execute at most once.
		m = runInitCmd(t, m, m.Init()).(Model)
		m = runInitCmd(t, m, m.Init()).(Model)
		next, _ := m.Update(tickMsg{})
		m = next.(Model)

		if fu.checkCount() != 1 {
			t.Fatalf("startup Check count = %d, want 1", fu.checkCount())
		}
		if fu.checkCalls[0].socksAddr != "127.0.0.1:1080" || fu.checkCalls[0].force {
			t.Fatalf("unexpected startup check call: %+v", fu.checkCalls[0])
		}
		view := m.View()
		if !strings.Contains(view, "update v1.4.2 [u]") {
			t.Fatalf("expected header badge 'update v1.4.2 [u]', got:\n%s", view)
		}
		if strings.Contains(view, "vv1.4.2") {
			t.Fatalf("header badge double-prefixed vv:\n%s", view)
		}
	})

	t.Run("disconnected_client_waits_for_a_local_connection", func(t *testing.T) {
		fu := &fakeUpdateService{}
		fc := newFakeClient(client.ClientStatusSnapshot{State: client.StateDisconnected, SOCKSAddr: "127.0.0.1:1080"})
		m := NewModel(fc, startupOptions(fu))
		m = runInitCmd(t, m, m.Init()).(Model)
		next, cmd := m.Update(setupKey("u"))
		if cmd != nil || fu.checkCount() != 0 || !strings.Contains(next.View(), "retry") {
			t.Fatal("a disconnected client should prompt for retry without a direct request")
		}
	})

	t.Run("client_waits_for_initial_connect_then_routes_socks5", func(t *testing.T) {
		fu := &fakeUpdateService{
			checkRes: updateapi.CheckResult{
				CurrentVersion:  "v1.0.0",
				LatestVersion:   "v1.6.0",
				UpdateAvailable: true,
			},
		}
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnecting,
			ServerAddr: "198.51.100.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		m := NewModel(fc, startupOptions(fu))
		m = runInitCmd(t, m, m.Init()).(Model)
		if fu.checkCount() != 0 {
			t.Fatalf("expected startup Check to defer while StateConnecting, got %d calls", fu.checkCount())
		}

		// Transition client to connected and trigger tick: check now routes through SOCKS5.
		fc.mu.Lock()
		fc.snap.State = client.StateConnected
		fc.mu.Unlock()
		next, tickCmd := m.Update(tickMsg(time.Now()))
		m = runInitCmd(t, next.(Model), tickCmd).(Model)

		if fu.checkCount() != 1 {
			t.Fatalf("startup Check count = %d, want 1", fu.checkCount())
		}
		if fu.checkCalls[0].socksAddr != "127.0.0.1:1080" {
			t.Fatalf("expected SOCKS5 startup check after connect, got %q", fu.checkCalls[0].socksAddr)
		}
		if !strings.Contains(m.View(), "update v1.6.0 [u]") {
			t.Fatalf("expected header badge 'update v1.6.0 [u]', got:\n%s", m.View())
		}
	})

	t.Run("slow_client_never_falls_back_to_direct", func(t *testing.T) {
		fu := &fakeUpdateService{}
		fc := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnecting, SOCKSAddr: "127.0.0.1:1080"})
		m := NewModel(fc, startupOptions(fu))
		m = runInitCmd(t, m, m.Init()).(Model)
		next, cmd := m.Update(tickMsg(time.Now().Add(time.Minute)))
		m = runInitCmd(t, next.(Model), cmd).(Model)
		if fu.checkCount() != 0 {
			t.Fatal("used a direct check after waiting for a connection")
		}
		fc.mu.Lock()
		fc.snap.State = client.StateConnected
		fc.mu.Unlock()
		next, cmd = m.Update(tickMsg(time.Now().Add(2 * time.Minute)))
		runInitCmd(t, next.(Model), cmd)
		if fu.checkCount() != 1 || fu.checkCalls[0].socksAddr != "127.0.0.1:1080" {
			t.Fatal("startup did not use the connected listener")
		}
	})

	t.Run("server_runs_direct_at_most_once_and_shows_badge", func(t *testing.T) {
		fu := &fakeUpdateService{
			checkRes: updateapi.CheckResult{
				CurrentVersion:  "v1.0.0",
				LatestVersion:   "v2.0.1",
				UpdateAvailable: true,
			},
		}
		fb := newFakeServerBackend(server.ServerStatusSnapshot{
			ListenAddr: ":3389",
			PublicHost: "vpn.example.test",
			LogLevel:   "info",
		}, "secret")
		m := NewServerModel(fb, startupOptions(fu))
		m = runInitCmd(t, m, m.Init()).(ServerModel)
		m = runInitCmd(t, m, m.Init()).(ServerModel)
		next, _ := m.Update(tickMsg{})
		m = next.(ServerModel)

		if fu.checkCount() != 1 {
			t.Fatalf("server startup Check count = %d, want 1", fu.checkCount())
		}
		if fu.checkCalls[0].socksAddr != "" {
			t.Fatalf("server check SOCKSAddr = %q, want empty", fu.checkCalls[0].socksAddr)
		}
		if !strings.Contains(m.View(), "update v2.0.1 [u]") {
			t.Fatalf("expected server header badge 'update v2.0.1 [u]', got:\n%s", m.View())
		}
	})

	t.Run("skipped_when_no_update_check_or_dev_version", func(t *testing.T) {
		cases := []struct {
			name string
			opts Options
		}{
			{name: "no_update_check", opts: Options{Version: "v1.0.0", NoUpdateCheck: true}},
			{name: "dev_version", opts: Options{Version: "dev"}},
			{name: "empty_defaults_to_dev", opts: Options{Version: ""}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fu := &fakeUpdateService{
					checkRes: updateapi.CheckResult{LatestVersion: "v9.9.9", UpdateAvailable: true},
				}
				opts := tc.opts
				opts.Updater = fu
				opts.TickInterval = time.Millisecond

				cm := NewModel(newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"}), opts)
				cm = runInitCmd(t, cm, cm.Init()).(Model)

				sm := NewServerModel(newFakeServerBackend(server.ServerStatusSnapshot{ListenAddr: ":3389"}, "secret"), opts)
				sm = runInitCmd(t, sm, sm.Init()).(ServerModel)

				if fu.checkCount() != 0 {
					t.Fatalf("%s: expected 0 startup checks, got %d", tc.name, fu.checkCount())
				}
				if strings.Contains(cm.View(), "update v") || strings.Contains(sm.View(), "update v") {
					t.Fatalf("%s: unexpected update badge in view", tc.name)
				}
			})
		}
	})

	t.Run("client_retry_badge_without_startup_toast", func(t *testing.T) {
		fu := &fakeUpdateService{
			checkErr: errors.New("network unreachable"),
		}
		cm := NewModel(newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"}), startupOptions(fu))
		cm = runInitCmd(t, cm, cm.Init()).(Model)
		if ft := footerToastLine(cm.View()); ft != "" {
			t.Fatalf("client startup error should be silent, got toast=%q", ft)
		}
		if !strings.Contains(cm.View(), "retry update [u]") {
			t.Fatal("startup check did not offer retry")
		}

		sm := NewServerModel(newFakeServerBackend(server.ServerStatusSnapshot{ListenAddr: ":3389"}, "secret"), startupOptions(fu))
		sm = runInitCmd(t, sm, sm.Init()).(ServerModel)
		if ft := footerToastLine(sm.View()); ft != "" {
			t.Fatalf("server startup error should be silent, got toast=%q", ft)
		}
	})
}

func TestUpdateHotkeyConfirmationProgressAndPostUpdateUX(t *testing.T) {
	t.Run("client_foreground_u_cancel_then_confirm_routes_socks5_and_prompts_restart", func(t *testing.T) {
		releaseCh := make(chan struct{})
		fu := &fakeUpdateService{
			checkRes: updateapi.CheckResult{
				CurrentVersion:  "v1.0.0",
				LatestVersion:   "v1.3.0",
				UpdateAvailable: true,
			},
			updateHook: func(call updateCall) (updateapi.UpdateResult, error) {
				<-releaseCh
				return updateapi.UpdateResult{
					CurrentVersion: "v1.0.0",
					LatestVersion:  "v1.3.0",
					Updated:        true,
					TargetPath:     "/tmp/rdp-broker-client",
				}, nil
			},
		}
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "198.51.100.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		m := NewModel(fc, Options{
			Version: "v1.0.0",
			Updater: fu,
		})
		m = runInitCmd(t, m, m.Init()).(Model)

		// Press 'u' -> prompts [y/N], does not start Update yet.
		next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		m = next.(Model)
		if cmd != nil {
			t.Fatal("expected nil cmd on initial 'u' confirmation prompt")
		}
		if !strings.Contains(m.View(), "Update to v1.3.0? [y/N]") {
			t.Fatalf("expected confirmation prompt, got:\n%s", m.View())
		}

		// Cancel with 'n' -> header badge remains.
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
		m = next.(Model)
		if strings.Contains(m.View(), "Update to v1.3.0? [y/N]") {
			t.Fatalf("expected confirmation prompt to close on 'n'")
		}
		if !strings.Contains(m.View(), "update v1.3.0 [u]") {
			t.Fatalf("expected header badge to persist after cancel, got:\n%s", m.View())
		}

		// Press 'u' then 'y' -> enters installing state, ignores duplicate 'u' while in flight.
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		m = next.(Model)
		next, updCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		m = next.(Model)
		if updCmd == nil {
			t.Fatal("expected async update cmd on 'y'")
		}
		if !strings.Contains(m.View(), "Updating to v1.3.0") {
			t.Fatalf("expected in-progress toast, got:\n%s", m.View())
		}

		// Duplicate 'u' while in flight is ignored.
		next, dupCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		m = next.(Model)
		if dupCmd != nil {
			t.Fatal("duplicate 'u' while update in flight must be ignored")
		}

		close(releaseCh)
		resMsg := updCmd()
		next, postCmd := m.Update(resMsg)
		m = next.(Model)
		if postCmd != nil {
			t.Fatal("foreground client update should not auto-quit")
		}
		if fu.updateCount() != 1 || fu.updateCalls[0].socksAddr != "127.0.0.1:1080" {
			t.Fatalf("unexpected Update calls: %+v", fu.updateCalls)
		}

		view := m.View()
		if !strings.Contains(view, "Updated to v1.3.0 — quit & restart rdp-broker-client to run new version") {
			t.Fatalf("missing foreground post-update guidance:\n%s", view)
		}
		if strings.Contains(view, "update v1.3.0 [u]") {
			t.Fatalf("stale header badge should clear after update:\n%s", view)
		}
	})

	t.Run("client_attach_u_manual_check_and_R_stops_daemon", func(t *testing.T) {
		fu := &fakeUpdateService{
			checkRes: updateapi.CheckResult{
				CurrentVersion:  "v1.0.0",
				LatestVersion:   "v1.6.0",
				UpdateAvailable: true,
			},
			updateRes: updateapi.UpdateResult{
				CurrentVersion: "v1.0.0",
				LatestVersion:  "v1.6.0",
				Updated:        true,
			},
		}
		fc := newFakeAttachClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1089",
		})
		m := NewModel(fc, Options{
			Version:       "v1.0.0",
			NoUpdateCheck: true,
			Updater:       fu,
		})
		m = runInitCmd(t, m, m.Init()).(Model)
		if fu.checkCount() != 0 {
			t.Fatalf("expected 0 startup checks with -no-update-check, got %d", fu.checkCount())
		}

		// Pressing 'R' before update succeeds does nothing.
		next, rBeforeCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
		m = next.(Model)
		if rBeforeCmd != nil || fc.shutdownCalls != 0 {
			t.Fatal("R must not stop daemon before an update completes")
		}

		// Manual 'u' runs forced check routed via daemon's live SOCKSAddr and prompts [y/N].
		next, checkCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		m = next.(Model)
		if checkCmd == nil {
			t.Fatal("expected manual check cmd on 'u'")
		}
		next, _ = m.Update(checkCmd())
		m = next.(Model)
		if fu.checkCount() != 1 || !fu.checkCalls[0].force || fu.checkCalls[0].socksAddr != "127.0.0.1:1089" {
			t.Fatalf("unexpected manual check call: %+v", fu.checkCalls)
		}
		if !strings.Contains(m.View(), "Update to v1.6.0? [y/N]") {
			t.Fatalf("expected confirmation prompt after manual check, got:\n%s", m.View())
		}

		// Confirm with 'Y' -> downloads via SOCKS5 and shows [R] supervisor stop prompt.
		next, updCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'Y'}})
		m = next.(Model)
		next, _ = m.Update(updCmd())
		m = next.(Model)
		if fu.updateCount() != 1 || fu.updateCalls[0].socksAddr != "127.0.0.1:1089" || fu.updateCalls[0].expectedVersion != "v1.6.0" {
			t.Fatalf("unexpected attach Update calls: %+v", fu.updateCalls)
		}
		if !strings.Contains(m.View(), "Updated to v1.6.0 — press [R] to stop daemon for supervisor restart") {
			t.Fatalf("missing attach post-update [R] prompt:\n%s", m.View())
		}
		if fc.shutdownCalls != 0 {
			t.Fatalf("daemon must not be silently stopped before user presses R (shutdownCalls=%d)", fc.shutdownCalls)
		}

		// Explicit 'R' calls Shutdown and exits TUI cleanly.
		next, rCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
		m = next.(Model)
		if rCmd == nil {
			t.Fatal("expected Shutdown cmd when pressing R after attach update")
		}
		next, quitCmd := m.Update(rCmd())
		m = next.(Model)
		if fc.shutdownCalls != 1 || len(fc.shutdownRestarts) != 1 || !fc.shutdownRestarts[0] {
			t.Fatalf("shutdownCalls=%d restarts=%v, want 1/[true]", fc.shutdownCalls, fc.shutdownRestarts)
		}
		if quitCmd == nil {
			t.Fatal("expected tea.Quit after daemon shutdown")
		}
		if _, ok := quitCmd().(tea.QuitMsg); !ok {
			t.Fatal("expected tea.QuitMsg after daemon shutdown")
		}

		// When daemon binary differs (CanRestartDaemon=false), [R] must NOT be offered or stop daemon.
		canRestart := false
		fcDiff := newFakeAttachClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1089",
		})
		fcDiff.canRestart = &canRestart
		fuDiff := &fakeUpdateService{
			checkRes: updateapi.CheckResult{
				CurrentVersion:  "v1.5.0",
				LatestVersion:   "v1.6.0",
				UpdateAvailable: true,
			},
			updateRes: updateapi.UpdateResult{
				CurrentVersion: "v1.5.0",
				LatestVersion:  "v1.6.0",
				Updated:        true,
			},
		}
		mDiff := NewModel(fcDiff, Options{
			Version:       "v1.5.0",
			NoUpdateCheck: true,
			Updater:       fuDiff,
		})
		next, _ = mDiff.Update(tea.WindowSizeMsg{Width: 120, Height: 34})
		mDiff = next.(Model)
		next, checkCmd = mDiff.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		mDiff = next.(Model)
		next, _ = mDiff.Update(checkCmd())
		mDiff = next.(Model)
		next, updCmd = mDiff.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		mDiff = next.(Model)
		next, _ = mDiff.Update(updCmd())
		mDiff = next.(Model)
		if strings.Contains(mDiff.View(), "press [R]") {
			t.Fatalf("must not offer [R] when CanRestartDaemon=false:\n%s", mDiff.View())
		}
		next, rCmd = mDiff.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
		_ = next.(Model)
		if rCmd != nil || fcDiff.shutdownCalls != 0 {
			t.Fatalf("R must be ignored when CanRestartDaemon=false (cmd=%v, shutdowns=%d)", rCmd, fcDiff.shutdownCalls)
		}
	})

	t.Run("server_foreground_and_attach_show_systemctl_restart_guidance_and_ignore_R", func(t *testing.T) {
		for _, attach := range []bool{false, true} {
			fu := &fakeUpdateService{
				checkRes: updateapi.CheckResult{
					CurrentVersion:  "v1.0.0",
					LatestVersion:   "v2.1.0",
					UpdateAvailable: true,
				},
				updateRes: updateapi.UpdateResult{
					CurrentVersion: "v1.0.0",
					LatestVersion:  "v2.1.0",
					Updated:        true,
				},
			}
			fb := newFakeServerBackend(server.ServerStatusSnapshot{
				ListenAddr: ":3389",
				PublicHost: "vpn.example.test",
				LogLevel:   "info",
			}, "secret")
			fb.attachMode = attach
			m := NewServerModel(fb, Options{
				Version: "v1.0.0",
				Updater: fu,
			})
			m = runInitCmd(t, m, m.Init()).(ServerModel)
			if !strings.Contains(m.View(), "update v2.1.0 [u]") {
				t.Fatalf("attach=%v: missing header badge:\n%s", attach, m.View())
			}

			next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
			m = next.(ServerModel)
			if !strings.Contains(m.View(), "Update to v2.1.0? [y/N]") {
				t.Fatalf("attach=%v: missing confirmation prompt:\n%s", attach, m.View())
			}

			next, updCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
			m = next.(ServerModel)
			next, _ = m.Update(updCmd())
			m = next.(ServerModel)

			if fu.updateCount() != 1 || fu.updateCalls[0].socksAddr != "" {
				t.Fatalf("attach=%v: server update must use direct empty SOCKSAddr, got %+v", attach, fu.updateCalls)
			}
			view := m.View()
			if !strings.Contains(view, "Updated to v2.1.0 — restart service: sudo systemctl restart rdp-broker-server") {
				t.Fatalf("attach=%v: missing server restart guidance:\n%s", attach, view)
			}

			// Pressing 'R' on server must be a no-op (never escalates or quits).
			next, rCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'R'}})
			m = next.(ServerModel)
			if rCmd != nil || m.quitting {
				t.Fatalf("attach=%v: server R must be no-op", attach)
			}
		}
	})

	t.Run("manual_u_handles_up_to_date_and_errors_cleanly", func(t *testing.T) {
		fu := &fakeUpdateService{
			checkRes: updateapi.CheckResult{
				CurrentVersion:  "v1.0.0",
				LatestVersion:   "v1.0.0",
				UpdateAvailable: false,
			},
		}
		cm := NewModel(newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"}), Options{
			Version:       "v1.0.0",
			NoUpdateCheck: true,
			Updater:       fu,
		})
		next, cmd := cm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		cm = next.(Model)
		next, _ = cm.Update(cmd())
		cm = next.(Model)
		if !strings.Contains(cm.View(), "Already up to date (v1.0.0)") {
			t.Fatalf("expected up-to-date toast, got:\n%s", cm.View())
		}

		fuErr := &fakeUpdateService{
			checkRes:  updateapi.CheckResult{LatestVersion: "v2.0.0", UpdateAvailable: true},
			updateErr: errors.New("checksum mismatch"),
		}
		cm2 := NewModel(newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"}), Options{
			Version: "v1.0.0",
			Updater: fuErr,
		})
		cm2 = runInitCmd(t, cm2, cm2.Init()).(Model)
		next, _ = cm2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		cm2 = next.(Model)
		next, updCmd := cm2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		cm2 = next.(Model)
		next, _ = cm2.Update(updCmd())
		cm2 = next.(Model)
		if !strings.Contains(footerToastLine(cm2.View()), "✖ Update failed: checksum mismatch") {
			t.Fatalf("expected error toast with checksum mismatch:\n%s", cm2.View())
		}
	})

	t.Run("live_canRestart_and_startup_check_ignored_while_confirming", func(t *testing.T) {
		canRestart := true
		fc := newFakeAttachClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"})
		fc.canRestart = &canRestart
		fu := &fakeUpdateService{
			checkRes:  updateapi.CheckResult{LatestVersion: "v2.0.0", UpdateAvailable: true},
			updateRes: updateapi.UpdateResult{CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0", Updated: true},
		}
		m := NewModel(fc, Options{Version: "v1.0.0", NoUpdateCheck: true, Updater: fu})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
		m = next.(Model)
		next, chkCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		m = next.(Model)
		next, _ = m.Update(chkCmd())
		m = next.(Model)
		next, _ = m.Update(updateCheckResultMsg{manual: false, res: updateapi.CheckResult{LatestVersion: "v9.9.9", UpdateAvailable: true}})
		m = next.(Model)
		if !strings.Contains(m.View(), "Update to v2.0.0? [y/N]") {
			t.Fatalf("background startup check overwrote confirming version:\n%s", m.View())
		}

		next, updCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		m = next.(Model)
		next, _ = m.Update(updCmd())
		m = next.(Model)
		if !strings.Contains(m.View(), "press [R]") {
			t.Fatalf("expected [R] prompt when CanRestartDaemon=true:\n%s", m.View())
		}
		canRestart = false
		if strings.Contains(m.View(), "press [R]") {
			t.Fatalf("stale cached CanRestartDaemon offered [R] after ExecID mismatch:\n%s", m.View())
		}
	})
}

func TestModelUpdateSOCKSAddrRejectsNonLoopback(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw  string
		want string
	}{
		{raw: "127.0.0.1:1080", want: "127.0.0.1:1080"},
		{raw: "0.0.0.0:1080", want: ""},
		{raw: "127.0.0.1:0", want: ""},
		{raw: "198.51.100.20:1080", want: ""},
		{raw: "evil.example:1080", want: ""},
		{raw: "bad-addr", want: ""},
	} {
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:     client.StateConnected,
			SOCKSAddr: tc.raw,
		})
		m := NewModel(fc, Options{NoUpdateCheck: true})
		if got := m.updateSOCKSAddr(); got != tc.want {
			t.Fatalf("updateSOCKSAddr(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestClientUpdateRefusesRouteLossDuringConfirmation(t *testing.T) {
	for _, endpoint := range []string{"", "127.0.0.1:21080"} {
		fu := &fakeUpdateService{checkRes: updateapi.CheckResult{LatestVersion: "v2.0.0", UpdateAvailable: true}}
		if endpoint != "" {
			fu.checkRes.LatestVersion, fu.checkRes.LauncherRepair = "v1.0.0", true
		}
		fc := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"})
		m := NewModel(fc, Options{Version: "v1.0.0", Updater: fu, NoUpdateCheck: true})
		next, cmd := m.Update(setupKey("u"))
		next, _ = next.Update(cmd())
		fc.mu.Lock()
		fc.snap.SOCKSAddr = endpoint
		fc.mu.Unlock()
		next, _ = next.Update(tickMsg(time.Now()))
		next, cmd = next.Update(setupKey("y"))
		if cmd != nil || fu.updateCount() != 0 || !strings.Contains(next.View(), "retry") {
			t.Fatal("installed after losing the checked endpoint")
		}
		if endpoint != "" {
			fu.checkRes = updateapi.CheckResult{LatestVersion: "v2.0.0", UpdateAvailable: true}
			retry := applyKey(t, next.(Model), setupKey("u"))
			if !strings.Contains(retry.View(), "Update to v2.0.0") || strings.Contains(retry.View(), "Repair Windows launcher") {
				t.Fatal("the previous route's launcher repair leaked into a new offer")
			}
		}
	}
}

type serviceFixture struct {
	fakeUpdateService
	from, to string
	calls    int
	err      error
}

func (f *serviceFixture) SyncService(_ context.Context, from, to string) error {
	f.calls++
	f.from, f.to = from, to
	return f.err
}

func TestAttachedWindowsServiceVersionMismatch(t *testing.T) {
	for _, state := range []client.ConnectionState{client.StateConnected, client.StateError} {
		t.Run(string(state), func(t *testing.T) {
			service := &serviceFixture{}
			service.checkRes = updateapi.CheckResult{CurrentVersion: "v0.7.2", LatestVersion: "v0.7.2"}
			snap := client.ClientStatusSnapshot{Version: "v0.6.4", State: state, SOCKSAddr: "127.0.0.1:1080"}
			c := newFakeAttachClient(snap)
			m := NewModel(c, Options{Version: "v0.7.2", Unified: true, ServiceUpdate: true, Updater: service, NoUpdateCheck: true})
			m = applyKey(t, m, setupKey("u"))
			view := m.View()
			if strings.Contains(view, "Already up to date") || !strings.Contains(view, "v0.6.4") || !strings.Contains(view, "v0.7.2") || !strings.Contains(view, "Sync") {
				t.Fatalf("attached v0.6.4, local v0.7.2, u reported %q", footerToastLine(view))
			}
			m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Paste: true, Runes: []rune{'y'}})
			m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
			if service.calls != 0 || !strings.Contains(m.View(), "cancelled") {
				t.Fatal("sync needs explicit confirmation and defaults to cancel")
			}
			service.err = errors.New("administrator declined")
			m = applyKey(t, m, setupKey("u"))
			m = applyKey(t, m, setupKey("y"))
			if service.calls != 1 || !strings.Contains(m.View(), "declined") {
				t.Fatal("a failed service sync needs a visible retry")
			}
			service.err = nil
			m = applyKey(t, m, setupKey("u"))
			m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRight})
			m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
			if service.calls != 2 || service.from != "v0.6.4" || service.to != "v0.7.2" ||
				service.checkCount() != 0 || service.updateCount() != 0 || c.shutdownCalls != 0 {
				t.Fatal("local sync should only activate the installed release once per confirmation")
			}
			snap.Version = "v0.7.2"
			c.setSnapshot(snap)
			next, _ := m.Update(remoteSyncMsg{})
			m = next.(Model)
			if strings.Contains(m.View(), "v0.6.4") || !strings.Contains(m.View(), "v0.7.2") {
				t.Fatal("dashboard did not follow the new service version")
			}
			if state == client.StateConnected {
				m = applyKey(t, m, setupKey("u"))
				if !strings.Contains(m.View(), "Already up to date (v0.7.2)") || service.checkCount() != 1 {
					t.Fatal("regular release checks did not resume")
				}
			}
		})
	}
}

func TestWindowsSyncRefusesChangedOrNewerService(t *testing.T) {
	f := &serviceFixture{}
	f.checkRes = updateapi.CheckResult{CurrentVersion: "v0.7.2", LatestVersion: "v0.7.2"}
	snap := client.ClientStatusSnapshot{Version: "v0.6.4", State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"}
	c := newFakeAttachClient(snap)
	m := NewModel(c, Options{Version: "v0.7.2", Unified: true, ServiceUpdate: true, Updater: f, NoUpdateCheck: true})
	m = applyKey(t, m, setupKey("u"))
	snap.Version = "v0.7.10"
	c.setSnapshot(snap)
	next, _ := m.Update(remoteSyncMsg{})
	m = applyKey(t, next.(Model), setupKey("y"))
	m = applyKey(t, m, setupKey("u"))
	if !strings.Contains(m.View(), "v0.7.2") || !strings.Contains(m.View(), "v0.7.10") {
		t.Fatal("a newer service still needs separate app and service versions")
	}
	if f.calls != 0 || strings.Contains(m.View(), "Sync service") || strings.Contains(m.View(), "Already up to date") {
		t.Fatal("a newer service must not be downgraded or reported as matching")
	}
}

func TestLoginTaskUpdateRequiresConsentAndAvoidsDoubleRestart(t *testing.T) {
	service := &fakeUpdateService{
		checkRes:  updateapi.CheckResult{CurrentVersion: "v0.6.3", LatestVersion: "v0.6.4", UpdateAvailable: true},
		updateRes: updateapi.UpdateResult{LatestVersion: "v0.6.4", Updated: true},
	}
	c := newFakeAttachClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"})
	m := NewModel(c, Options{Version: "v0.6.3", Unified: true, LoginTaskUpdate: true, Updater: service})
	m = runInitCmd(t, m, m.Init()).(Model)
	m = applyKey(t, m, setupKey("u"))
	if !strings.Contains(m.View(), "restart your login task") {
		t.Fatal("missing task restart confirmation")
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	if service.updateCount() != 0 {
		t.Fatal("default answer started update")
	}
	m = applyKey(t, m, setupKey("u"))
	m = applyKey(t, m, setupKey("y"))
	if service.updateCount() != 1 || !strings.Contains(m.View(), "Login task updated") {
		t.Fatal("update result did not report a managed restart")
	}
	_, cmd := m.Update(setupKey("R"))
	if cmd != nil || c.shutdownCalls != 0 {
		t.Fatal("unexpected duplicate task restart")
	}
}

func TestSameVersionLauncherRepair(t *testing.T) {
	const v = "v0.7.5"
	svc := &serviceFixture{}
	svc.checkRes = updateapi.CheckResult{CurrentVersion: v, LatestVersion: v, LauncherRepair: true, UpdateAvailable: true}
	svc.updateRes = updateapi.UpdateResult{CurrentVersion: v, LatestVersion: v, Updated: true, LauncherOnly: true}
	c := newFakeAttachClient(client.ClientStatusSnapshot{Version: v, State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"})
	m := NewModel(c, Options{Version: v, Unified: true, ServiceUpdate: true, Updater: svc, NoUpdateCheck: true})
	m = applyKey(t, m, setupKey("u"))
	if view := m.View(); !strings.Contains(view, "Repair Windows launcher") || strings.Contains(view, "restart the Windows service") {
		t.Fatalf("missing launcher-only prompt: %s", footerToastLine(view))
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}, Paste: true})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	if svc.updateCount() != 0 || svc.calls != 0 {
		t.Fatal("repair must default to cancel")
	}
	m = applyKey(t, m, setupKey("u"))
	m = applyKey(t, m, setupKey("y"))
	if view := m.View(); !strings.Contains(view, "Windows launcher repaired") || svc.calls != 0 || svc.updateCount() != 1 || c.shutdownCalls != 0 {
		t.Fatalf("repair should leave the service alone: %s", footerToastLine(view))
	}
	svc.checkRes = updateapi.CheckResult{CurrentVersion: v, LatestVersion: v}
	m = applyKey(t, m, setupKey("u"))
	if !strings.Contains(m.View(), "Already up to date") || svc.updateCount() != 1 {
		t.Fatal("next manual check should see a current pair")
	}
}
