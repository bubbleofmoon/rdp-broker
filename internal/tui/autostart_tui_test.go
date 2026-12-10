package tui

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
)

type fakeAutostartManager struct {
	mu          sync.Mutex
	status      autostart.Status
	statusErr   error
	enableErr   error
	disableErr  error
	statusCnt   int
	enableCalls []bool
	disableCnt  int
	calls       []autostart.Config
}

func (f *fakeAutostartManager) Apply(_ context.Context, cfg autostart.Config) (autostart.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, cfg)
	switch cfg.Mode {
	case autostart.ModeStatus:
		f.statusCnt++
		if f.statusErr != nil {
			return autostart.Status{}, f.statusErr
		}
		return f.status, nil
	case autostart.ModeOn:
		f.enableCalls = append(f.enableCalls, cfg.AllowSave)
		if f.enableErr != nil {
			return f.status, f.enableErr
		}
		f.status.Enabled = true
		f.status.NeedsSaveLink = false
		return f.status, nil
	case autostart.ModeOff:
		f.disableCnt++
		if f.disableErr != nil {
			return f.status, f.disableErr
		}
		f.status.Enabled = false
		return f.status, nil
	default:
		return f.status, nil
	}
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

func newAutostartTestModel(fc *fakeClient, mgr AutostartManager) Model {
	return NewModel(fc, Options{
		TickInterval:  time.Millisecond,
		NoUpdateCheck: true,
		Autostart: AutostartOptions{
			Manager: mgr,
		},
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
		svc := &fakeAutostartManager{
			status: autostart.Status{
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
		svc := &fakeAutostartManager{
			status: autostart.Status{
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
			svc := &fakeAutostartManager{
				status: autostart.Status{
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
			svc := &fakeAutostartManager{
				status: autostart.Status{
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

			svc := &fakeAutostartManager{
				status: autostart.Status{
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
			svc := &fakeAutostartManager{
				status: autostart.Status{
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
		svc := &fakeAutostartManager{
			status: autostart.Status{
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
		errSvc := &fakeAutostartManager{statusErr: errors.New("schtasks denied")}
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

func TestAutostartTUIAttachLiveSnapshotInvalidation(t *testing.T) {
	t.Parallel()

	fc := newFakeAttachClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
		Insecure:   false,
	})
	mgr := &fakeAutostartManager{
		status: autostart.Status{
			Supported:     true,
			Enabled:       false,
			Backend:       "systemd --user",
			NeedsSaveLink: true,
			SaveLinkPath:  "/home/alice/.config/rdp-broker/client.link",
		},
	}
	m := NewModel(fc, Options{
		TickInterval:  time.Millisecond,
		NoUpdateCheck: true,
		Autostart: AutostartOptions{
			Manager: mgr,
		},
	})
	m = driveAutostartCmd(t, m, m.Init())

	// Pressing 'b' opens confirm-save prompt using initial snapshot.
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	m = driveAutostartCmd(t, next.(Model), cmd)
	if !strings.Contains(footerToastLine(m.View()), "Save link (0600)") {
		t.Fatalf("expected save-link confirm prompt, got:\n%s", m.View())
	}

	// Daemon snapshot changes SOCKSAddr + Insecure on live attach sync.
	fc.setSnapshot(client.ClientStatusSnapshot{
		State:                 client.StateConnected,
		ServerAddr:            "203.0.113.10:3389",
		SOCKSAddr:             "0.0.0.0:1085",
		AllowNonLoopbackSOCKS: true,
		Insecure:              true,
	})
	m = applyAttachTick(t, m)

	// Stale confirm prompt must be invalidated and subsequent 'b' must query
	// Manager.Apply with live Insecure=true and SOCKSAddr="0.0.0.0:1085".
	if strings.Contains(footerToastLine(m.View()), "Save link (0600)") {
		t.Fatalf("expected stale save-link prompt invalidated after snapshot change:\n%s", m.View())
	}
	prevCalls := len(mgr.calls)
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	m = driveAutostartCmd(t, next.(Model), cmd)
	if len(mgr.calls) <= prevCalls {
		t.Fatalf("expected invalidated autostart cache to re-query Manager.Apply")
	}
	last := mgr.calls[len(mgr.calls)-1]
	if !last.Insecure || last.SOCKSAddr != "0.0.0.0:1085" || !last.AllowNonLoopbackSOCKS {
		t.Fatalf("unexpected live autostart.Config = %+v, want Insecure=true SOCKSAddr=0.0.0.0:1085 AllowNonLoopbackSOCKS=true", last)
	}
}

func TestAutostartTUIStaleStatusAfterSnapshotChangeDoesNotWedgeBusy(t *testing.T) {
	t.Parallel()

	fc := newFakeAttachClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})
	mgr := &fakeAutostartManager{
		status: autostart.Status{
			Supported: true,
			Enabled:   false,
			Backend:   "systemd --user",
		},
	}
	m := NewModel(fc, Options{
		TickInterval:  time.Millisecond,
		NoUpdateCheck: true,
		Autostart:     AutostartOptions{Manager: mgr},
	})

	// User triggers 'b' before Init status completes -> dispatches seq=1 status check.
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	m = next.(Model)
	staleMsg := cmd()

	// Before staleMsg is delivered, attach snapshot updates SOCKSAddr -> statusSeq bumps.
	fc.setSnapshot(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.10:3389",
		SOCKSAddr:  "127.0.0.1:1099",
	})
	m = applyAttachTick(t, m)

	// Delivering staleMsg must re-dispatch with current live config rather than wedging busy.
	next, reCmd := m.Update(staleMsg)
	m = driveAutostartCmd(t, next.(Model), reCmd)

	if m.autostart.phase != autostartIdle {
		t.Fatalf("autostart.phase = %v, want autostartIdle after stale status refresh", m.autostart.phase)
	}
	last := mgr.calls[len(mgr.calls)-1]
	if last.Mode != autostart.ModeOn || last.SOCKSAddr != "127.0.0.1:1099" {
		t.Fatalf("expected re-dispatched toggle with updated SOCKSAddr=127.0.0.1:1099, got %+v", last)
	}
}

func TestAutostartTUIAttachUsesSnapshotAllowNonLoopbackSOCKS(t *testing.T) {
	t.Parallel()

	fc := newFakeAttachClient(client.ClientStatusSnapshot{
		State:                 client.StateConnected,
		ServerAddr:            "203.0.113.10:3389",
		SOCKSAddr:             "0.0.0.0:1085",
		AllowNonLoopbackSOCKS: false,
	})
	mgr := &fakeAutostartManager{
		status: autostart.Status{
			Supported: true,
			Enabled:   false,
			Backend:   "systemd --user",
		},
	}
	m := NewModel(fc, Options{
		TickInterval:  time.Millisecond,
		NoUpdateCheck: true,
		Autostart: AutostartOptions{
			Manager:               mgr,
			AllowNonLoopbackSOCKS: true, // local CLI opt-in must NOT leak onto attach snapshot
		},
	})
	m = driveAutostartCmd(t, m, m.Init())

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	m = driveAutostartCmd(t, next.(Model), cmd)
	if len(mgr.calls) == 0 {
		t.Fatal("expected Manager.Apply call on 'b'")
	}
	first := mgr.calls[len(mgr.calls)-1]
	if first.AllowNonLoopbackSOCKS {
		t.Fatalf("attach mode inferred AllowNonLoopbackSOCKS=true from non-loopback SOCKSAddr: %+v", first)
	}

	// Flipping AllowNonLoopbackSOCKS on the live daemon snapshot (with unchanged SOCKSAddr)
	// must invalidate cached status and propagate AllowNonLoopbackSOCKS=true.
	fc.setSnapshot(client.ClientStatusSnapshot{
		State:                 client.StateConnected,
		ServerAddr:            "203.0.113.10:3389",
		SOCKSAddr:             "0.0.0.0:1085",
		AllowNonLoopbackSOCKS: true,
	})
	m = applyAttachTick(t, m)

	prevCalls := len(mgr.calls)
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	m = driveAutostartCmd(t, next.(Model), cmd)
	newCalls := mgr.calls[prevCalls:]
	if len(newCalls) != 2 || newCalls[0].Mode != autostart.ModeStatus || newCalls[1].Mode != autostart.ModeOff {
		t.Fatalf("expected live AllowNonLoopbackSOCKS change to invalidate cache and dispatch [status, off], got %+v", newCalls)
	}
	if !newCalls[0].AllowNonLoopbackSOCKS || !newCalls[1].AllowNonLoopbackSOCKS || newCalls[1].SOCKSAddr != "0.0.0.0:1085" {
		t.Fatalf("expected AllowNonLoopbackSOCKS=true on refreshed status and action, got %+v", newCalls)
	}
}

func TestAutostartTUIAttachPromptsBeforePersistingNonLoopbackSOCKS(t *testing.T) {
	t.Parallel()

	for _, needsSave := range []bool{false, true} {
		name := "nonloopback_only"
		if needsSave {
			name = "save_and_nonloopback"
		}
		t.Run(name, func(t *testing.T) {
			fc := newFakeAttachClient(client.ClientStatusSnapshot{
				State:                 client.StateConnected,
				ServerAddr:            "203.0.113.10:3389",
				SOCKSAddr:             "0.0.0.0:1085",
				AllowNonLoopbackSOCKS: true,
			})
			mgr := &fakeAutostartManager{
				status: autostart.Status{
					Supported:     true,
					Enabled:       false,
					Backend:       "systemd --user",
					NeedsSaveLink: needsSave,
					SaveLinkPath:  "/home/alice/.config/rdp-broker/client.link",
				},
			}
			m := NewModel(fc, Options{
				TickInterval:  time.Millisecond,
				NoUpdateCheck: true,
				Autostart:     AutostartOptions{Manager: mgr},
			})
			m = driveAutostartCmd(t, m, m.Init())

			prevCalls := len(mgr.calls)
			next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			m = driveAutostartCmd(t, next.(Model), cmd)
			if len(mgr.calls) != prevCalls {
				t.Fatalf("ModeOn ran before [y/N] confirmation: %+v", mgr.calls[prevCalls:])
			}
			if !m.autostart.isConfirming() {
				t.Fatalf("expected confirming phase, got %v", m.autostart.phase)
			}
			view := m.View()
			if !strings.Contains(view, "0.0.0.0:1085") || !strings.Contains(view, "[y/N]") {
				t.Fatalf("confirmation prompt missing bind address 0.0.0.0:1085 or [y/N]:\n%s", view)
			}

			// Confirm 'y' proceeds with ModeOn and sets AllowSave == needsSave.
			next, yCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
			m = driveAutostartCmd(t, next.(Model), yCmd)
			after := mgr.calls[prevCalls:]
			if len(after) != 1 || after[0].Mode != autostart.ModeOn || !after[0].AllowNonLoopbackSOCKS || after[0].AllowSave != needsSave {
				t.Fatalf("unexpected confirmed Apply call: %+v", after)
			}
		})
	}
}
