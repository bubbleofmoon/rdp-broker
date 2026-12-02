package tui

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
)

func firstSpinnerIn(s string) string {
	for _, frame := range []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"} {
		if strings.Contains(s, frame) {
			return frame
		}
	}
	return ""
}

func footerToastLine(view string) string {
	lines := strings.Split(strings.TrimRight(view, "\n"), "\n")
	if len(lines) == 0 {
		return ""
	}
	last := lines[len(lines)-1]
	// Footer keybindings always start with '['; if the last line does not, it is the toast/prompt line.
	if strings.HasPrefix(strings.TrimSpace(last), "[") {
		return ""
	}
	return last
}

func TestAdaptiveThemeAndNOCOLOR(t *testing.T) {
	t.Run("no_color_renders_cleanly_without_ansi_sgr_colors", func(t *testing.T) {
		t.Setenv("NO_COLOR", "1")

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		var clientOut bytes.Buffer
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		if err := Run(ctx, fc, Options{
			Version:       "v1.0.0",
			NoAltScreen:   true,
			NoUpdateCheck: true,
			Input:         strings.NewReader("q"),
			Output:        &clientOut,
			TickInterval:  20 * time.Millisecond,
		}); err != nil {
			t.Fatalf("Run under NO_COLOR failed: %v", err)
		}
		cText := clientOut.String()
		if strings.Contains(cText, "\x1b[38;") || strings.Contains(cText, "\x1b[48;") {
			t.Fatalf("client TUI emitted ANSI color codes under NO_COLOR:\n%q", cText)
		}
		if !strings.Contains(cText, "● CONNECTED (TCP)") {
			t.Fatalf("client TUI missing connected banner under NO_COLOR:\n%s", cText)
		}

		var serverOut bytes.Buffer
		fb := newFakeServerBackend(testServerSnapshot(), "secret-psk")
		fb.attachMode = true
		if err := RunServer(ctx, fb, Options{
			Version:       "v1.0.0",
			NoAltScreen:   true,
			NoUpdateCheck: true,
			Input:         strings.NewReader("q"),
			Output:        &serverOut,
			TickInterval:  20 * time.Millisecond,
		}); err != nil {
			t.Fatalf("RunServer under NO_COLOR failed: %v", err)
		}
		sText := serverOut.String()
		if strings.Contains(sText, "\x1b[38;") || strings.Contains(sText, "\x1b[48;") {
			t.Fatalf("server TUI emitted ANSI color codes under NO_COLOR:\n%q", sText)
		}
		if !strings.Contains(sText, "ATTACH") || !strings.Contains(sText, "● LISTENING") {
			t.Fatalf("server TUI missing expected badges under NO_COLOR:\n%s", sText)
		}
	})

	t.Run("preserves_client_and_server_badge_contracts", func(t *testing.T) {
		t.Parallel()

		fu := &fakeUpdateService{
			checkRes: updater.CheckResult{
				CurrentVersion:  "v1.0.0",
				LatestVersion:   "v1.9.0",
				UpdateAvailable: true,
			},
		}

		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		cm := NewModel(fc, Options{Version: "v1.0.0", Updater: fu})
		cm = runInitCmd(t, cm, cm.Init()).(Model)
		cm = applyKey(t, cm, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
		cView := cm.View()
		for _, want := range []string{"PRIVACY ON", "update v1.9.0 [u]", "● CONNECTED (TCP)"} {
			if !strings.Contains(cView, want) {
				t.Fatalf("client view missing %q:\n%s", want, cView)
			}
		}

		snap := testServerSnapshot()
		snap.StartedAt = time.Now().Add(-time.Minute)
		fb := newFakeServerBackend(snap, "secret-psk")
		fb.attachMode = true
		sm := NewServerModel(fb, Options{Version: "v1.0.0", Updater: fu})
		sm = runInitCmd(t, sm, sm.Init()).(ServerModel)
		sm = applyServerKey(t, sm, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
		sView := sm.View()
		for _, want := range []string{"ATTACH", "PRIVACY ON", "update v1.9.0 [u]", "● LISTENING"} {
			if !strings.Contains(sView, want) {
				t.Fatalf("server view missing %q:\n%s", want, sView)
			}
		}
	})
}

func TestToastLifecycleAutoDismissErrorPersistenceAndEsc(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC)

	t.Run("client_info_auto_dismisses_at_6s_and_error_persists_until_esc", func(t *testing.T) {
		fc := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected})
		m := NewModel(fc, Options{NoUpdateCheck: true})
		next, _ := m.Update(tickMsg(t0))
		m = next.(Model)

		// Trigger info toast via 'l' log toggle.
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
		if !strings.Contains(m.View(), "✓ Log level -> debug") {
			t.Fatalf("expected ✓ prefix on info toast:\n%s", m.View())
		}

		// At +5s, info toast stays visible.
		next, _ = m.Update(tickMsg(t0.Add(5 * time.Second)))
		m = next.(Model)
		if !strings.Contains(m.View(), "✓ Log level -> debug") {
			t.Fatalf("expected info toast to remain visible at +5s:\n%s", m.View())
		}

		// At +6s, info toast auto-dismisses.
		next, _ = m.Update(tickMsg(t0.Add(6 * time.Second)))
		m = next.(Model)
		if strings.Contains(m.View(), "Log level -> debug") {
			t.Fatalf("expected info toast to auto-dismiss at +6s:\n%s", m.View())
		}

		// Trigger error toast via Reconnect error.
		fc.mu.Lock()
		fc.reconnectErr = errors.New("dial error")
		fc.mu.Unlock()
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
		if !strings.Contains(m.View(), "✖ Reconnect failed: dial error") {
			t.Fatalf("expected ✖ prefix on error toast:\n%s", m.View())
		}

		// Error toast persists well past +10s.
		next, _ = m.Update(tickMsg(t0.Add(20 * time.Second)))
		m = next.(Model)
		if !strings.Contains(m.View(), "✖ Reconnect failed: dial error") {
			t.Fatalf("expected error toast to persist past +10s:\n%s", m.View())
		}

		// Esc closes help overlay first without clearing the pinned error toast.
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
		if !strings.Contains(m.View(), "✖ Reconnect failed: dial error") {
			t.Fatalf("expected Esc closing help overlay to preserve error toast:\n%s", m.View())
		}

		// Esc on base dashboard dismisses the pinned error toast.
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
		if strings.Contains(m.View(), "Reconnect failed") || footerToastLine(m.View()) != "" {
			t.Fatalf("expected Esc on base dashboard to dismiss error toast:\n%s", m.View())
		}
	})

	t.Run("server_info_auto_dismisses_and_error_persists_until_esc", func(t *testing.T) {
		fb := newFakeServerBackend(testServerSnapshot(), "secret-psk")
		m := NewServerModel(fb, Options{NoUpdateCheck: true})
		next, _ := m.Update(tickMsg(t0))
		m = next.(ServerModel)

		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
		if !strings.Contains(m.View(), "✓ Log level -> debug") {
			t.Fatalf("expected ✓ prefix on server info toast:\n%s", m.View())
		}

		next, _ = m.Update(tickMsg(t0.Add(5 * time.Second)))
		m = next.(ServerModel)
		if !strings.Contains(m.View(), "✓ Log level -> debug") {
			t.Fatalf("expected server info toast visible at +5s:\n%s", m.View())
		}

		next, _ = m.Update(tickMsg(t0.Add(6 * time.Second)))
		m = next.(ServerModel)
		if strings.Contains(m.View(), "Log level -> debug") {
			t.Fatalf("expected server info toast to auto-dismiss at +6s:\n%s", m.View())
		}

		// Error toast via SetLogLevel failure persists past +10s, Esc closes link drawer first, then dismisses toast.
		fb.mu.Lock()
		fb.setLogLevelErr = errors.New("read-only")
		fb.mu.Unlock()
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
		if !strings.Contains(m.View(), "✖ SetLogLevel failed: read-only") {
			t.Fatalf("expected ✖ prefix on server error toast:\n%s", m.View())
		}
		next, _ = m.Update(tickMsg(t0.Add(20 * time.Second)))
		m = next.(ServerModel)
		if !strings.Contains(m.View(), "✖ SetLogLevel failed: read-only") {
			t.Fatalf("expected server error toast to persist past +10s:\n%s", m.View())
		}

		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
		if !strings.Contains(m.View(), "✖ SetLogLevel failed: read-only") {
			t.Fatalf("expected Esc closing link drawer to preserve server error toast:\n%s", m.View())
		}
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
		if strings.Contains(m.View(), "SetLogLevel failed") || footerToastLine(m.View()) != "" {
			t.Fatalf("expected Esc on base server dashboard to dismiss error toast:\n%s", m.View())
		}
	})
}

func TestProgressToastSpinnerElapsedAndSanitization(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 3, 1, 5, 0, 0, time.UTC)
	fu := &fakeUpdateService{
		checkRes: updater.CheckResult{CurrentVersion: "v1.0.0", LatestVersion: "v1.0.0", UpdateAvailable: false},
	}
	fc := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected})
	m := NewModel(fc, Options{Version: "v1.0.0", NoUpdateCheck: true, Updater: fu})
	next, _ := m.Update(tickMsg(t0))
	m = next.(Model)

	// Press 'u' to enter updateChecking progress toast; zero elapsed suppressed under 1s.
	next, checkCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
	m = next.(Model)
	if checkCmd == nil {
		t.Fatal("expected async check cmd")
	}
	v0 := m.View()
	spin0 := firstSpinnerIn(footerToastLine(v0))
	if spin0 == "" || !strings.Contains(v0, "Checking for updates...") {
		t.Fatalf("expected spinner progress toast:\n%s", v0)
	}
	if strings.Contains(v0, "(0s)") {
		t.Fatalf("unexpected sub-second elapsed counter in toast:\n%s", v0)
	}

	// +2s tick shows (2s) and advances spinner; +11s keeps progress toast alive conditionally.
	next, _ = m.Update(tickMsg(t0.Add(2 * time.Second)))
	m = next.(Model)
	v2 := m.View()
	if !strings.Contains(v2, "Checking for updates... (2s)") {
		t.Fatalf("expected (2s) elapsed suffix on progress toast:\n%s", v2)
	}
	if spin2 := firstSpinnerIn(footerToastLine(v2)); spin2 == "" || spin2 == spin0 {
		t.Fatalf("expected spinner glyph to advance on tick (was %q, now %q)", spin0, spin2)
	}
	next, _ = m.Update(tickMsg(t0.Add(11 * time.Second)))
	m = next.(Model)
	if !strings.Contains(m.View(), "Checking for updates... (11s)") {
		t.Fatalf("expected progress toast to persist past 6s until check finishes:\n%s", m.View())
	}

	// Completing check replaces progress toast with info toast.
	next, _ = m.Update(checkCmd())
	m = next.(Model)
	if !strings.Contains(m.View(), "✓ Already up to date (v1.0.0)") {
		t.Fatalf("expected ✓ completion toast after check:\n%s", m.View())
	}

	// Zero tickMsg{} never panics or breaks clock.
	next, _ = m.Update(tickMsg{})
	m = next.(Model)

	// Direct error paths sanitize raw ANSI/OSC escape sequences.
	next, _ = m.Update(shutdownResultMsg{err: errors.New("stop \x1b]52;c;evil\x07 fail")})
	m = next.(Model)
	vEsc := m.View()
	for _, raw := range []string{"\x1b]52", "\x07"} {
		if strings.Contains(vEsc, raw) {
			t.Fatalf("shutdownResultMsg toast leaked raw escape %q:\n%s", raw, vEsc)
		}
	}
	if !strings.Contains(vEsc, `\x1b`) {
		t.Fatalf("expected escaped \\x1b in shutdown error toast:\n%s", vEsc)
	}

	// Server privacy reveal warning routes through setToast cleanly.
	fb := newFakeServerBackend(testServerSnapshot(), "secret-psk")
	sm := NewServerModel(fb, Options{NoUpdateCheck: true})
	sm = applyServerKey(t, sm, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	sm = applyServerKey(t, sm, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	sm = applyServerKey(t, sm, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'m'}})
	if !strings.Contains(sm.View(), "✖ Privacy mode ON") {
		t.Fatalf("expected ✖ privacy reveal warning toast:\n%s", sm.View())
	}
}

func TestNarrowWidthWrappedErrorsAndHeightSafety(t *testing.T) {
	t.Parallel()

	longPin := "sha256:" + strings.Repeat("ab12cd34", 8) // 71 chars unspaced
	longReason := "TLS cert verification failed because presented server certificate fingerprint mismatched pin " + longPin + " reason-tail-token"
	longFix := "Run rdp-broker-server -print-link on the VPS and update your connection link fix-tail-token"

	fc := newFakeClient(client.ClientStatusSnapshot{
		State:             client.StateError,
		ServerAddr:        "203.0.113.10:3389",
		SOCKSAddr:         "127.0.0.1:1080",
		StateReason:       longReason,
		LastError:         longReason,
		LastErrorCategory: "cert_pin",
	})
	fc.preflightReport = client.PreflightReport{
		ServerAddr: "203.0.113.10:3389",
		Stages: []client.PreflightStage{
			{
				Number:      3,
				Name:        "uTLS + Cert Pin",
				Status:      client.PreflightFail,
				Duration:    5 * time.Millisecond,
				Detail:      "presented fingerprint did not match configured pin preflight-detail-tail",
				Remediation: longFix,
			},
		},
	}
	fc.speedTestReport = client.SpeedTestReport{
		ServerAddr: "203.0.113.10:3389",
		Latency:    client.LatencyResult{Error: "HTTPS probe timed out after 5000ms through tunnel speed-latency-tail"},
		SingleDownload: client.ThroughputResult{
			Error: "stream reset by peer during download speed-dl-tail",
		},
	}

	m := NewModel(fc, Options{Version: "v1.0.0", NoUpdateCheck: true})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 64, Height: 24})
	m = next.(Model)

	// Client banner wraps Reason and Hint without dropping tail words, and splits long unspaced pin cleanly.
	bannerView := m.View()
	if !strings.Contains(bannerView, "reason-tail-token") {
		t.Fatalf("narrow banner truncated Reason tail:\n%s", bannerView)
	}
	if !strings.Contains(bannerView, "rotated.") {
		t.Fatalf("narrow banner truncated Hint tail:\n%s", bannerView)
	}
	if !strings.Contains(bannerView, "ERROR / BLOCKED") {
		t.Fatalf("narrow banner missing ERROR / BLOCKED:\n%s", bannerView)
	}
	compact := strings.NewReplacer("│", "", " ", "", "\n", "").Replace(bannerView)
	if !strings.Contains(compact, longPin) {
		t.Fatalf("narrow banner dropped part of unspaced SHA-256 pin:\n%s", bannerView)
	}

	// Preflight drawer wraps Detail and fix: without truncation.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	pfView := m.View()
	for _, want := range []string{"[FAIL] 3. uTLS + Cert Pin", "preflight-detail-tail", "fix-tail-token"} {
		if !strings.Contains(pfView, want) {
			t.Fatalf("narrow preflight drawer missing %q:\n%s", want, pfView)
		}
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})

	// Speed test drawer wraps latency and DL error descriptions.
	next, sCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = next.(Model)
	for sCmd != nil {
		msg := sCmd()
		if msg == nil {
			break
		}
		next, sCmd = m.Update(msg)
		m = next.(Model)
	}
	stView := m.View()
	for _, want := range []string{"speed-latency-tail", "speed-dl-tail"} {
		if !strings.Contains(stView, want) {
			t.Fatalf("narrow speedtest drawer missing %q:\n%s", want, stView)
		}
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})

	// Server disconnected Last error and link drawer Error wrap at narrow width via external Update/Key seams.
	badSnap := testServerSnapshot()
	badSnap.CertPin = "invalid-pin-format"
	fb := newFakeServerBackend(badSnap, "secret-psk")
	fb.attachMode = true
	sm := NewServerModel(fb, Options{Version: "v1.0.0", NoUpdateCheck: true})
	nextS, _ := sm.Update(tea.WindowSizeMsg{Width: 64, Height: 24})
	sm = nextS.(ServerModel)
	nextS, _ = sm.Update(serverPollMsg{
		disconnected: true,
		errMsg:       "loopback admin socket refused connection after daemon restart server-err-tail",
	})
	sm = nextS.(ServerModel)
	if !strings.Contains(sm.View(), "server-err-tail") {
		t.Fatalf("narrow server disconnect banner truncated Last error:\n%s", sm.View())
	}

	// Open link drawer via 'v' key; invalid cert pin surfaces wrapped Error inside drawer.
	sm = applyServerKey(t, sm, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	if !strings.Contains(sm.View(), "Error:") || !strings.Contains(sm.View(), "cert pin") {
		t.Fatalf("narrow server link drawer missing wrapped Error:\n%s", sm.View())
	}

	// Update complete banner wraps cleanly on narrow terminal without losing restart command.
	fu := &fakeUpdateService{
		checkRes:  updater.CheckResult{CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0", UpdateAvailable: true},
		updateRes: updater.UpdateResult{CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0", Updated: true},
	}
	smUpd := NewServerModel(newFakeServerBackend(testServerSnapshot(), "secret-psk"), Options{Version: "v1.0.0", Updater: fu})
	smUpd = runInitCmd(t, smUpd, smUpd.Init()).(ServerModel)
	nextS, _ = smUpd.Update(tea.WindowSizeMsg{Width: 64, Height: 24})
	smUpd = nextS.(ServerModel)
	nextS, _ = smUpd.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
	smUpd = nextS.(ServerModel)
	nextS, updCmd := smUpd.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	smUpd = nextS.(ServerModel)
	nextS, _ = smUpd.Update(updCmd())
	smUpd = nextS.(ServerModel)
	if !strings.Contains(smUpd.View(), "rdp-broker-server") || !strings.Contains(smUpd.View(), "systemctl") {
		t.Fatalf("narrow update banner truncated restart command:\n%s", smUpd.View())
	}

	// Extreme unspaced error (guarantees line 4 hits exact width) + multiple log entries stays <= 24 rows on 80x24 and shows '…'.
	unspacedHuge := strings.Repeat("Z", 360)
	fcHuge := newFakeClient(client.ClientStatusSnapshot{
		State:             client.StateError,
		ServerAddr:        "203.0.113.10:3389",
		SOCKSAddr:         "127.0.0.1:1080",
		StateReason:       unspacedHuge,
		LastErrorCategory: "cert_pin",
	})
	for i := 0; i < 4; i++ {
		fcHuge.LogStore().Logger("client").Info("seed log entry", "seq", i)
	}
	mHuge := NewModel(fcHuge, Options{Version: "v1.0.0", NoUpdateCheck: true})
	next, _ = mHuge.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	mHuge = next.(Model)
	hugeView := mHuge.View()
	if !strings.Contains(hugeView, "rdp-broker-client (v1.0.0)") {
		t.Fatalf("extreme error pushed header off-screen:\n%s", hugeView)
	}
	if !strings.Contains(hugeView, "[r] reconn") {
		t.Fatalf("extreme error pushed footer off-screen:\n%s", hugeView)
	}
	if lineCount := len(strings.Split(hugeView, "\n")); lineCount > 24 {
		t.Fatalf("extreme error view with multiple logs exceeded 24 terminal rows (got %d):\n%s", lineCount, hugeView)
	}
	if !strings.Contains(hugeView, "ZZZZ…") {
		t.Fatalf("expected trailing ellipsis on exact-width capped 4th line:\n%s", hugeView)
	}
}

func TestWaitUXProgressBarsSpinnersElapsedTimersAndInlineUpdateBanner(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 3, 1, 20, 0, 0, time.UTC)

	t.Run("speedtest_and_preflight_drawers_no_toast_duplication", func(t *testing.T) {
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		fc.speedTestBlock = make(chan struct{})
		defer close(fc.speedTestBlock)

		m := NewModel(fc, Options{NoUpdateCheck: true})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
		m = next.(Model)
		next, _ = m.Update(tickMsg(t0))
		m = next.(Model)

		// Trigger an info toast via 'l' key, then press 's' -> drawer opens, stale info toast clears, no duplicate progress toast.
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
		if !strings.Contains(footerToastLine(m.View()), "✓ Log level -> debug") {
			t.Fatalf("expected info toast from 'l':\n%s", m.View())
		}
		next, sCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
		m = next.(Model)
		if ft := footerToastLine(m.View()); ft != "" {
			t.Fatalf("expected stale non-error toast to clear on opening speedtest drawer, got %q", ft)
		}
		if sCmd != nil {
			next, _ = m.Update(sCmd())
			m = next.(Model)
		}
		if ft := footerToastLine(m.View()); ft != "" {
			t.Fatalf("expected zero duplicate footer toast during open speedtest drawer, got %q", ft)
		}
		v0 := m.View()
		spin0 := firstSpinnerIn(v0)
		if spin0 == "" || !strings.Contains(v0, "[") || !strings.Contains(v0, "Phase 1/4:") {
			t.Fatalf("expected spinner + determinate progress bar + Phase 1/4 in speedtest drawer:\n%s", v0)
		}
		if strings.Contains(v0, "(0s)") {
			t.Fatalf("unexpected sub-second elapsed timer in speedtest drawer:\n%s", v0)
		}

		// Tick +2s advances spinner and reveals (2s).
		next, _ = m.Update(tickMsg(t0.Add(2 * time.Second)))
		m = next.(Model)
		v2 := m.View()
		spin2 := firstSpinnerIn(v2)
		if !strings.Contains(v2, "(2s)") || spin2 == "" || spin2 == spin0 {
			t.Fatalf("expected (2s) elapsed timer and advanced spinner in speedtest drawer (was %q, now %q):\n%s", spin0, spin2, v2)
		}

		// Zero tickMsg{} handled safely via Update seam.
		next, _ = m.Update(tickMsg{})
		m = next.(Model)
		if strings.Contains(m.View(), "(-") {
			t.Fatalf("zero tickMsg produced negative elapsed duration:\n%s", m.View())
		}

		// Cancel speedtest and open preflight ('d').
		next, cancelCmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
		m = next.(Model)
		if cancelCmd != nil {
			next, _ = m.Update(cancelCmd())
			m = next.(Model)
		}
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
		m = next.(Model)
		if ft := footerToastLine(m.View()); ft != "" {
			t.Fatalf("expected zero duplicate footer toast during open preflight drawer, got %q", ft)
		}
		pf0 := m.View()
		if firstSpinnerIn(pf0) == "" || !strings.Contains(pf0, "Running 5-stage preflight check...") {
			t.Fatalf("expected spinner running preflight status:\n%s", pf0)
		}
		if strings.Contains(pf0, "(0s)") {
			t.Fatalf("unexpected sub-second elapsed timer in preflight drawer:\n%s", pf0)
		}
		// Base clock is t0+2s; advancing to t0+5s shows (3s) elapsed.
		next, _ = m.Update(tickMsg(t0.Add(5 * time.Second)))
		m = next.(Model)
		if !strings.Contains(m.View(), "(3s)") {
			t.Fatalf("expected (3s) elapsed timer in preflight drawer:\n%s", m.View())
		}
	})

	t.Run("inline_updating_banner_client_and_server_transitions_and_error", func(t *testing.T) {
		releaseCh := make(chan struct{})
		fu := &fakeUpdateService{
			checkRes: updater.CheckResult{CurrentVersion: "v1.0.0", LatestVersion: "v1.8.0", UpdateAvailable: true},
			updateHook: func(call updateCall) (updater.UpdateResult, error) {
				<-releaseCh
				return updater.UpdateResult{CurrentVersion: "v1.0.0", LatestVersion: "v1.8.0", Updated: true}, nil
			},
		}

		// Client inline banner -> complete.
		fc := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, SOCKSAddr: "127.0.0.1:1080"})
		cm := NewModel(fc, Options{Version: "v1.0.0", Updater: fu})
		cm = runInitCmd(t, cm, cm.Init()).(Model)
		nextC, _ := cm.Update(tickMsg(t0))
		cm = nextC.(Model)
		nextC, _ = cm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		cm = nextC.(Model)
		nextC, updCmd := cm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		cm = nextC.(Model)
		if ft := footerToastLine(cm.View()); ft != "" {
			t.Fatalf("expected empty footer toast while inline UPDATING banner is active, got %q", ft)
		}
		if !strings.Contains(cm.View(), "UPDATING") || !strings.Contains(cm.View(), "Updating to v1.8.0") {
			t.Fatalf("expected inline UPDATING banner on client:\n%s", cm.View())
		}
		nextC, _ = cm.Update(tickMsg(t0.Add(4 * time.Second)))
		cm = nextC.(Model)
		if !strings.Contains(cm.View(), "(4s)") {
			t.Fatalf("expected (4s) elapsed timer inside client UPDATING banner:\n%s", cm.View())
		}

		close(releaseCh)
		nextC, _ = cm.Update(updCmd())
		cm = nextC.(Model)
		if ft := footerToastLine(cm.View()); ft != "" {
			t.Fatalf("expected footer toast to stay clear after inline ✓ UPDATE COMPLETE banner, got %q", ft)
		}
		if !strings.Contains(cm.View(), "✓ UPDATE COMPLETE") || !strings.Contains(cm.View(), "Updated to v1.8.0") {
			t.Fatalf("expected ✓ UPDATE COMPLETE banner on client:\n%s", cm.View())
		}

		// Server inline banner -> failure surfaces persistent ✖ error toast.
		fuErr := &fakeUpdateService{
			checkRes:  updater.CheckResult{CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0", UpdateAvailable: true},
			updateErr: errors.New("sha256 mismatch"),
		}
		fb := newFakeServerBackend(testServerSnapshot(), "secret-psk")
		sm := NewServerModel(fb, Options{Version: "v1.0.0", Updater: fuErr})
		sm = runInitCmd(t, sm, sm.Init()).(ServerModel)
		nextS, _ := sm.Update(tickMsg(t0))
		sm = nextS.(ServerModel)
		nextS, _ = sm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		sm = nextS.(ServerModel)
		nextS, sUpdCmd := sm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		sm = nextS.(ServerModel)
		if !strings.Contains(sm.View(), "UPDATING") || !strings.Contains(sm.View(), "Updating to v2.0.0") {
			t.Fatalf("expected inline UPDATING banner on server:\n%s", sm.View())
		}
		nextS, _ = sm.Update(sUpdCmd())
		sm = nextS.(ServerModel)
		if strings.Contains(sm.View(), "UPDATING") {
			t.Fatalf("expected UPDATING banner to clear after error:\n%s", sm.View())
		}
		if !strings.Contains(sm.View(), "✖ Update failed: sha256 mismatch") {
			t.Fatalf("expected persistent ✖ error toast after server update failure:\n%s", sm.View())
		}
	})
}
