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
)

type fakeAutostartService struct {
	mu          sync.Mutex
	info        AutostartInfo
	statusErr   error
	enableErr   error
	disableErr  error
	statusCnt   int
	enableCalls []bool
	disableCnt  int
}

func (f *fakeAutostartService) Status(context.Context) (AutostartInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusCnt++
	if f.statusErr != nil {
		return AutostartInfo{}, f.statusErr
	}
	return f.info, nil
}

func (f *fakeAutostartService) Enable(_ context.Context, saveLink bool) (AutostartInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enableCalls = append(f.enableCalls, saveLink)
	if f.enableErr != nil {
		return f.info, f.enableErr
	}
	f.info.Enabled = true
	f.info.NeedsSaveLink = false
	return f.info, nil
}

func (f *fakeAutostartService) Disable(context.Context) (AutostartInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disableCnt++
	if f.disableErr != nil {
		return f.info, f.disableErr
	}
	f.info.Enabled = false
	return f.info, nil
}

func driveAutostartCmd(t *testing.T, m Model, cmd tea.Cmd) Model {
	t.Helper()
	var step func(tea.Cmd)
	step = func(c tea.Cmd) {
		if c == nil {
			return
		}
		msg := c()
		if msg == nil {
			return
		}
		switch v := msg.(type) {
		case tea.BatchMsg:
			for _, sub := range v {
				step(sub)
			}
		case tickMsg:
			// Ignore periodic ticks in autostart unit tests.
		default:
			next, nextCmd := m.Update(v)
			m = next.(Model)
			step(nextCmd)
		}
	}
	step(cmd)
	return m
}

func newAutostartTestModel(fc *fakeClient, svc AutostartService) Model {
	return NewModel(fc, Options{
		TickInterval:  time.Millisecond,
		NoUpdateCheck: true,
		Autostart:     svc,
	})
}

func TestAutostartTUIBadgeAndToggle(t *testing.T) {
	t.Parallel()

	t.Run("preloaded_init_badge_enable_and_disable", func(t *testing.T) {
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		svc := &fakeAutostartService{
			info: AutostartInfo{
				Supported:  true,
				Enabled:    false,
				Backend:    "launchd",
				ConfigPath: "/Users/alice/Library/LaunchAgents/com.bubbleofmoon.rdp-broker-client.plist",
			},
		}
		m := newAutostartTestModel(fc, svc)
		m = driveAutostartCmd(t, m, m.Init())
		if svc.statusCnt != 1 {
			t.Fatalf("expected Init to call Status once, got %d", svc.statusCnt)
		}
		if strings.Contains(m.View(), "BOOT ON") {
			t.Fatalf("unexpected BOOT ON badge when disabled:\n%s", m.View())
		}

		// Press 'b' to enable directly when link file is already ready.
		next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
		m = driveAutostartCmd(t, next.(Model), cmd)
		if len(svc.enableCalls) != 1 || svc.enableCalls[0] {
			t.Fatalf("expected Enable(false), got %v", svc.enableCalls)
		}
		if !strings.Contains(m.View(), "BOOT ON") {
			t.Fatalf("expected BOOT ON badge after enable:\n%s", m.View())
		}
		if !strings.Contains(footerToastLine(m.View()), "Start on boot ON (launchd") {
			t.Fatalf("unexpected enable toast:\n%s", m.View())
		}

		// Press 'b' again to disable.
		next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
		m = driveAutostartCmd(t, next.(Model), cmd)
		if svc.disableCnt != 1 {
			t.Fatalf("expected Disable count 1, got %d", svc.disableCnt)
		}
		if strings.Contains(m.View(), "BOOT ON") {
			t.Fatalf("BOOT ON badge should be cleared after disable:\n%s", m.View())
		}
		if !strings.Contains(footerToastLine(m.View()), "Start on boot OFF (launchd)") {
			t.Fatalf("unexpected disable toast:\n%s", m.View())
		}
	})

	t.Run("unpreloaded_b_refreshes_status_before_toggling", func(t *testing.T) {
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		svc := &fakeAutostartService{
			info: AutostartInfo{
				Supported:  true,
				Enabled:    false,
				Backend:    "systemd --user",
				ConfigPath: "/home/alice/.config/systemd/user/rdp-broker-client.service",
			},
		}
		m := newAutostartTestModel(fc, svc)

		next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
		m = next.(Model)
		if !strings.Contains(footerToastLine(m.View()), "Checking start on boot...") {
			t.Fatalf("expected checking progress toast before status refresh:\n%s", m.View())
		}
		m = driveAutostartCmd(t, m, cmd)
		if svc.statusCnt != 1 {
			t.Fatalf("expected Status count 1, got %d", svc.statusCnt)
		}
		if len(svc.enableCalls) != 1 || svc.enableCalls[0] {
			t.Fatalf("expected Enable(false), got %v", svc.enableCalls)
		}
		if !strings.Contains(m.View(), "BOOT ON") {
			t.Fatalf("expected BOOT ON badge after unpreloaded enable:\n%s", m.View())
		}
	})
}

func TestAutostartTUISaveLinkConfirmAndBlocked(t *testing.T) {
	t.Parallel()

	fc := newFakeClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})

	for _, preload := range []bool{true, false} {
		mode := "unpreloaded"
		if preload {
			mode = "preloaded"
		}

		t.Run("save_link_confirm_and_cancel/"+mode, func(t *testing.T) {
			svc := &fakeAutostartService{
				info: AutostartInfo{
					Supported:     true,
					Enabled:       false,
					Backend:       "systemd --user",
					ConfigPath:    "/home/alice/.config/systemd/user/rdp-broker-client.service",
					NeedsSaveLink: true,
					SaveLinkPath:  "/home/alice/.config/rdp-broker/client.link",
				},
			}
			m := newAutostartTestModel(fc, svc)
			if preload {
				m = driveAutostartCmd(t, m, m.Init())
			}

			// Press 'b' -> enters ADR-0009 Condition 6 confirmation prompt without calling Enable yet.
			next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			if len(svc.enableCalls) != 0 {
				t.Fatalf("expected confirmation prompt before calling Enable, got %v", svc.enableCalls)
			}
			const wantPrompt = "Save link (0600) to /home/alice/.config/rdp-broker/client.link & enable start on boot? [y/N]"
			if !strings.Contains(footerToastLine(m.View()), wantPrompt) {
				t.Fatalf("missing confirm prompt in view:\n%s", m.View())
			}

			// Cancel with 'n'.
			next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			if len(svc.enableCalls) != 0 {
				t.Fatalf("expected cancel not to call Enable, got %v", svc.enableCalls)
			}
			if !strings.Contains(footerToastLine(m.View()), "✓ Start on boot cancelled") {
				t.Fatalf("expected cancelled toast:\n%s", m.View())
			}

			// Press 'b', cancel with Esc.
			next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
			m = driveAutostartCmd(t, next.(Model), cmd)
			if len(svc.enableCalls) != 0 {
				t.Fatalf("expected Esc not to call Enable, got %v", svc.enableCalls)
			}
			if !strings.Contains(footerToastLine(m.View()), "✓ Start on boot cancelled") {
				t.Fatalf("expected cancelled toast on Esc:\n%s", m.View())
			}

			// Press 'b' then 'y' -> calls Enable(true).
			next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			if len(svc.enableCalls) != 1 || !svc.enableCalls[0] {
				t.Fatalf("expected Enable(true), got %v", svc.enableCalls)
			}
			if !strings.Contains(m.View(), "BOOT ON") {
				t.Fatalf("expected BOOT ON badge after save+enable:\n%s", m.View())
			}
		})

		t.Run("unsupported_platform_same_toast/"+mode, func(t *testing.T) {
			svc := &fakeAutostartService{
				info: AutostartInfo{
					Supported:     false,
					Enabled:       true,
					BlockedReason: "should not be reached",
					NeedsSaveLink: true,
				},
			}
			m := newAutostartTestModel(fc, svc)
			if preload {
				m = driveAutostartCmd(t, m, m.Init())
			}
			next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			if len(svc.enableCalls) != 0 || svc.disableCnt != 0 {
				t.Fatalf("unsupported must not call Enable/Disable, got enable=%v disable=%d", svc.enableCalls, svc.disableCnt)
			}
			if !strings.Contains(footerToastLine(m.View()), "✖ Start on boot unsupported on this platform") {
				t.Fatalf("unexpected unsupported toast:\n%s", m.View())
			}
		})

		t.Run("blocked_reason_redacted_and_sanitized/"+mode, func(t *testing.T) {
			const secretPSK = "super-secret-psk-999"
			fcSec := newFakeClient(client.ClientStatusSnapshot{
				State:      client.StateConnected,
				ServerAddr: "203.0.113.10:3389",
				SOCKSAddr:  "127.0.0.1:1080",
			})
			fcSec.LogStore().Redactor().RegisterSecretString(secretPSK)

			svc := &fakeAutostartService{
				info: AutostartInfo{
					Supported:     true,
					Enabled:       false,
					NeedsSaveLink: true,
					BlockedReason: "bad \x1b[31mrdpbroker://" + secretPSK + "@203.0.113.10:3389?pin=abcd\nfor 203.0.113.10:3389",
				},
			}
			m := newAutostartTestModel(fcSec, svc)
			if preload {
				m = driveAutostartCmd(t, m, m.Init())
			}
			next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			if len(svc.enableCalls) != 0 || svc.disableCnt != 0 {
				t.Fatalf("blocked must not call Enable/Disable, got enable=%v disable=%d", svc.enableCalls, svc.disableCnt)
			}
			toast := footerToastLine(m.View())
			if !strings.Contains(toast, "✖ Start on boot failed: ") {
				t.Fatalf("expected failed prefix in blocked toast, got %q", toast)
			}
			if strings.Contains(toast, secretPSK) || !strings.Contains(toast, "[REDACTED]") {
				t.Fatalf("blocked toast leaked secret or missed [REDACTED]: %q", toast)
			}
			if strings.ContainsRune(toast, '\x1b') || strings.ContainsRune(toast, '\n') {
				t.Fatalf("blocked toast contained raw terminal escape/newline: %q", toast)
			}

			// Privacy mode ('x') additionally masks IP/host in the toast.
			next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
			m = next.(Model)
			// Re-trigger 'b' so blocked toast replaces privacy-toggle toast.
			next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			privToast := footerToastLine(m.View())
			if strings.Contains(privToast, "203.0.113.10") || !strings.Contains(privToast, "<redacted-host>") {
				t.Fatalf("expected privacy mode to mask host in blocked toast, got %q", privToast)
			}
		})

		t.Run("enabled_precedes_blocked_and_save_link/"+mode, func(t *testing.T) {
			svc := &fakeAutostartService{
				info: AutostartInfo{
					Supported:     true,
					Enabled:       true,
					Backend:       "schtasks",
					BlockedReason: "should not block disable",
					NeedsSaveLink: true,
				},
			}
			m := newAutostartTestModel(fc, svc)
			if preload {
				m = driveAutostartCmd(t, m, m.Init())
			}
			next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			if svc.disableCnt != 1 || len(svc.enableCalls) != 0 {
				t.Fatalf("expected Disable once when Enabled=true, got disable=%d enable=%v", svc.disableCnt, svc.enableCalls)
			}
			if !strings.Contains(footerToastLine(m.View()), "Start on boot OFF (schtasks)") {
				t.Fatalf("unexpected disable toast:\n%s", m.View())
			}
		})
	}

	t.Run("enable_error_status_error_and_help", func(t *testing.T) {
		svc := &fakeAutostartService{
			info: AutostartInfo{
				Supported: true,
				Enabled:   false,
			},
			enableErr: errors.New("systemctl unavailable"),
		}
		m := newAutostartTestModel(fc, svc)
		m = driveAutostartCmd(t, m, m.Init())
		next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
		m = driveAutostartCmd(t, next.(Model), cmd)
		if !strings.Contains(footerToastLine(m.View()), "✖ Start on boot failed: systemctl unavailable") {
			t.Fatalf("expected enable failure toast:\n%s", m.View())
		}

		// Status error on unpreloaded 'b'.
		errSvc := &fakeAutostartService{statusErr: errors.New("schtasks denied")}
		mErr := newAutostartTestModel(fc, errSvc)
		next, cmd = mErr.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
		mErr = driveAutostartCmd(t, next.(Model), cmd)
		if !strings.Contains(footerToastLine(mErr.View()), "✖ Start on boot failed: schtasks denied") {
			t.Fatalf("expected status failure toast:\n%s", mErr.View())
		}

		// Verify footer & help mention 'boot'.
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
		m = next.(Model)
		view := m.View()
		if !strings.Contains(view, "[b] boot") || !strings.Contains(view, "Toggle start on boot") {
			t.Fatalf("missing boot binding in help/footer:\n%s", view)
		}
	})
}
