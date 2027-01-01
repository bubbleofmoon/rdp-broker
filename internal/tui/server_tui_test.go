package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aymanbagabas/go-osc52/v2"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

type fakeServerBackend struct {
	mu       sync.Mutex
	snap     server.ServerStatusSnapshot
	logStore *obs.LogStore

	psk              string
	attachMode       bool
	setLogLevelCalls []string
	buildLinkCalls   []string
	setLogLevelErr   error
	buildLinkErr     error
}

func newFakeServerBackend(snap server.ServerStatusSnapshot, psk string) *fakeServerBackend {
	lvl := slog.LevelInfo
	if strings.EqualFold(snap.LogLevel, "debug") {
		lvl = slog.LevelDebug
	}
	store := obs.NewLogStore(obs.LogStoreOptions{Level: lvl})
	store.Redactor().RegisterSecretString(psk)
	return &fakeServerBackend{
		snap:     snap,
		logStore: store,
		psk:      psk,
	}
}

func (f *fakeServerBackend) Snapshot() server.ServerStatusSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap
}

func (f *fakeServerBackend) LogStore() *obs.LogStore {
	return f.logStore
}

func (f *fakeServerBackend) SetLogLevel(level string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setLogLevelCalls = append(f.setLogLevelCalls, level)
	if f.setLogLevelErr != nil {
		return f.setLogLevelErr
	}
	if err := f.logStore.SetLevelString(level); err != nil {
		return err
	}
	f.snap.LogLevel = strings.ToLower(strings.TrimSpace(level))
	return nil
}

func (f *fakeServerBackend) BuildConnectionLink(hostOverride string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.buildLinkCalls = append(f.buildLinkCalls, hostOverride)
	if f.buildLinkErr != nil {
		return "", f.buildLinkErr
	}
	host := strings.TrimSpace(hostOverride)
	if host == "" {
		host = strings.TrimSpace(f.snap.PublicHost)
	}
	if host == "" {
		return "", server.ErrPublicHostUnresolved
	}
	serverAddr, err := proto.ResolvePublicServerAddr(host, f.snap.ListenAddr)
	if err != nil {
		return "", err
	}
	pin, err := proto.ParseCertPin(f.snap.CertPin)
	if err != nil {
		return "", err
	}
	link, err := proto.FormatConnectionLink(proto.ConnectionLink{
		ServerAddr: serverAddr,
		PSK:        []byte(f.psk),
		CertPins:   []proto.CertPin{pin},
	})
	if err != nil {
		return "", err
	}
	f.logStore.Redactor().RegisterLink(link, []byte(f.psk))
	return link, nil
}

func (f *fakeServerBackend) AttachMode() bool           { return f.attachMode }
func (*fakeServerBackend) Sync(context.Context) error   { return nil }
func (*fakeServerBackend) Disconnected() (bool, string) { return false, "" }

func applyServerKey(t *testing.T, m ServerModel, msg tea.KeyMsg) ServerModel {
	t.Helper()
	next, cmd := m.Update(msg)
	model := next.(ServerModel)
	for i := 0; i < 8 && cmd != nil; i++ {
		res := cmd()
		if res == nil {
			break
		}
		if _, isTick := res.(tickMsg); isTick {
			break
		}
		var nextModel tea.Model
		nextModel, cmd = model.Update(res)
		model = nextModel.(ServerModel)
	}
	return model
}

func testServerSnapshot() server.ServerStatusSnapshot {
	return server.ServerStatusSnapshot{
		Version:        version.Version,
		ListenAddr:     "0.0.0.0:3389",
		PublicHost:     "203.0.113.10",
		LinkAvailable:  true,
		LogLevel:       "info",
		CertPin:        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		CertNotAfter:   time.Date(2027, 6, 15, 12, 0, 0, 0, time.UTC),
		UptimeSeconds:  3725,
		StartedAt:      time.Now().Add(-3725 * time.Second),
		ActiveSessions: 4,
		PendingConns:   server.SemaphoreUsage{InUse: 2, Capacity: 64},
		FallbackConns:  server.SemaphoreUsage{InUse: 5, Capacity: 128},
		DecoySplices: server.DecoySpliceStats{
			NonTLSX224:     3,
			MalformedHello: 1,
			FailedKnock:    7,
			Total:          11,
		},
		Knocks: server.KnockStats{
			OK:           9,
			InvalidHMAC:  4,
			ClockSkew:    2,
			Replay:       1,
			PersistError: 0,
		},
		EgressBlocked: 6,
	}
}

func TestServerTUIDashboardMetricsAndTelemetry(t *testing.T) {
	t.Parallel()

	const psk = "server-tui-secret-psk-01"
	fb := newFakeServerBackend(testServerSnapshot(), psk)
	fb.LogStore().Logger("server").Info("accepted session", "remote", "198.51.100.2:44321")

	m := NewServerModel(fb, Options{Version: "v1.4.0"})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = next.(ServerModel)

	view := m.View()
	if !strings.Contains(view, "accepted session") || strings.Contains(view, psk) {
		t.Fatalf("server log missing or leaked PSK:\n%s", view)
	}
	view = applyServerKey(t, m, setupKey("i")).View()
	for _, want := range []string{
		"rdp-broker-server (v1.4.0)",
		"0.0.0.0:3389",
		"203.0.113.10",
		"log=info",
		"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		"2027-06-15",
		"1h2m5s",
		"4",
		"2/64",
		"5/128",
		"non_tls=3",
		"malformed=1",
		"failed_knock=7",
		"ok=9",
		"hmac=4",
		"skew=2",
		"replay=1",
		"persist=0",
		"egress_blocked=6",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("server TUI view missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, psk) {
		t.Fatalf("server TUI view leaked PSK:\n%s", view)
	}
}

type failingWriter struct {
	err error
}

func (f failingWriter) Write([]byte) (int, error) {
	return 0, f.err
}

func TestServerTUICopyLinkEmitsOSC52(t *testing.T) {
	t.Parallel()

	const psk = "osc52-copy-secret-psk"
	fb := newFakeServerBackend(testServerSnapshot(), psk)
	var out bytes.Buffer
	m := NewServerModel(fb, Options{Output: &out})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = next.(ServerModel)

	next, cmdLink := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m = next.(ServerModel)
	if cmdLink == nil {
		t.Fatal("expected async BuildConnectionLink command on 'c'")
	}
	if len(fb.buildLinkCalls) != 0 || out.Len() != 0 {
		t.Fatalf("expected no sync link build or OSC 52 write on 'c'; calls=%d out=%q", len(fb.buildLinkCalls), out.String())
	}

	next, cmdWrite := m.Update(cmdLink())
	m = next.(ServerModel)
	if len(fb.buildLinkCalls) != 1 {
		t.Fatalf("BuildConnectionLink calls = %d, want 1", len(fb.buildLinkCalls))
	}
	if cmdWrite == nil {
		t.Fatal("expected async OSC 52 write command after linkCopyMsg")
	}
	if out.Len() != 0 {
		t.Fatalf("expected OSC 52 write to be offloaded off Update(), got sync output %q", out.String())
	}

	writtenMsg := cmdWrite()
	if _, ok := writtenMsg.(linkCopyWrittenMsg); !ok {
		t.Fatalf("expected linkCopyWrittenMsg, got %T", writtenMsg)
	}
	next, _ = m.Update(writtenMsg)
	m = next.(ServerModel)

	wantLink, err := fb.BuildConnectionLink("")
	if err != nil {
		t.Fatal(err)
	}
	wantSeq := osc52.New(wantLink).String()
	if !strings.Contains(out.String(), wantSeq) {
		t.Fatalf("output %q missing expected OSC 52 sequence %q", out.String(), wantSeq)
	}
	if m.toastKind != toastInfo || !strings.Contains(m.View(), "Copied connection link to clipboard (OSC 52)") {
		t.Fatalf("expected info toast after linkCopyWrittenMsg, got kind=%v view:\n%s", m.toastKind, m.View())
	}
	view := m.View()
	if strings.Contains(view, psk) || strings.Contains(view, "rdpbroker://") {
		t.Fatalf("copy toast/view leaked secret or link:\n%s", view)
	}
}

func TestServerTUICopyLinkWriteFailureSetsRedactedErrorToast(t *testing.T) {
	t.Parallel()

	const psk = "osc52-write-fail-secret-psk"
	fb := newFakeServerBackend(testServerSnapshot(), psk)
	m := NewServerModel(fb, Options{
		Output:        failingWriter{err: fmt.Errorf("broken pipe %s \x1b]52;c;evil\x07", psk)},
		NoUpdateCheck: true,
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 160, Height: 38})
	m = next.(ServerModel)

	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if m.toastKind != toastError {
		t.Fatalf("expected toastError on failing oscOut, got %v", m.toastKind)
	}
	if strings.Contains(m.toast, "Copied connection link") {
		t.Fatalf("failing oscOut must not claim success, got toast %q", m.toast)
	}
	if !strings.Contains(m.toast, "Copy connection link failed:") {
		t.Fatalf("expected failure prefix in toast, got %q", m.toast)
	}
	if strings.Contains(m.toast, psk) || strings.Contains(m.toast, "\x1b") || strings.Contains(m.toast, "\x07") {
		t.Fatalf("error toast leaked secret or raw control bytes: %q", m.toast)
	}
	if !strings.Contains(m.toast, `\x1b`) {
		t.Fatalf("expected escaped control byte in error toast: %q", m.toast)
	}

	// Nil backend fallback must also sanitize without panicking.
	mNilBackend := m
	mNilBackend.backend = nil
	next, _ = mNilBackend.Update(linkCopyWrittenMsg{
		seq: mNilBackend.linkCopySeq,
		err: errors.New("write failed for rdpbroker://nil-backend-secret@203.0.113.10:3389"),
	})
	mNilBackend = next.(ServerModel)
	if mNilBackend.toastKind != toastError || strings.Contains(mNilBackend.toast, "nil-backend-secret") {
		t.Fatalf("nil-backend SanitizeError failed: kind=%v toast=%q", mNilBackend.toastKind, mNilBackend.toast)
	}
}

func TestServerTUICopyLinkRespectsPrivacyAndSequenceGuards(t *testing.T) {
	t.Parallel()

	const psk = "privacy-osc52-secret-psk"

	t.Run("privacy_on_blocks_copy_and_sets_error_toast", func(t *testing.T) {
		fb := newFakeServerBackend(testServerSnapshot(), psk)
		var out bytes.Buffer
		m := NewServerModel(fb, Options{Output: &out, NoUpdateCheck: true})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
		m = next.(ServerModel)

		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})

		if out.Len() != 0 {
			t.Fatalf("expected no OSC 52 output while privacy mode is ON, got %q", out.String())
		}
		if len(fb.buildLinkCalls) != 0 {
			t.Fatalf("expected no BuildConnectionLink call while privacy mode is ON, got %d", len(fb.buildLinkCalls))
		}
		if m.toastKind != toastError {
			t.Fatalf("expected toastKind = toastError, got %v", m.toastKind)
		}
		if !strings.Contains(m.View(), "Privacy mode ON — press x before copying link") {
			t.Fatalf("expected privacy error toast in view:\n%s", m.View())
		}
	})

	t.Run("stale_sequence_suppresses_osc52", func(t *testing.T) {
		fb := newFakeServerBackend(testServerSnapshot(), psk)
		var out bytes.Buffer
		m := NewServerModel(fb, Options{Output: &out, NoUpdateCheck: true})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
		m = next.(ServerModel)

		next, cmdCopy := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
		m = next.(ServerModel)
		if cmdCopy == nil {
			t.Fatal("expected async command on 'c'")
		}
		if out.Len() != 0 {
			t.Fatalf("expected no OSC 52 output before linkCopyMsg is processed, got %q", out.String())
		}

		// Opening the link drawer advances linkCopySeq, making cmdCopy stale.
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
		next, _ = m.Update(cmdCopy())
		m = next.(ServerModel)

		if out.Len() != 0 {
			t.Fatalf("expected stale linkCopyMsg to write no OSC 52 output, got %q", out.String())
		}
		if strings.Contains(m.View(), "Copied connection link") {
			t.Fatalf("stale linkCopyMsg unexpectedly set copied toast:\n%s", m.View())
		}
	})

	t.Run("toggling_privacy_on_before_async_completion_suppresses_osc52", func(t *testing.T) {
		fb := newFakeServerBackend(testServerSnapshot(), psk)
		var out bytes.Buffer
		m := NewServerModel(fb, Options{Output: &out, NoUpdateCheck: true})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
		m = next.(ServerModel)

		next, cmdCopy := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
		m = next.(ServerModel)
		if cmdCopy == nil {
			t.Fatal("expected async command on 'c'")
		}

		// Toggle Privacy Mode ON before the in-flight copy command finishes.
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
		next, _ = m.Update(cmdCopy())
		m = next.(ServerModel)

		if out.Len() != 0 {
			t.Fatalf("expected no OSC 52 output after privacy mode toggled ON, got %q", out.String())
		}
		if strings.Contains(m.View(), "Copied connection link") {
			t.Fatalf("in-flight linkCopyMsg unexpectedly set copied toast while privacy ON:\n%s", m.View())
		}
	})

	t.Run("stale_written_msg_ignored", func(t *testing.T) {
		fb := newFakeServerBackend(testServerSnapshot(), psk)
		var out bytes.Buffer
		m := NewServerModel(fb, Options{Output: &out, NoUpdateCheck: true})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
		m = next.(ServerModel)

		next, cmdLink := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
		m = next.(ServerModel)
		next, cmdWrite := m.Update(cmdLink())
		m = next.(ServerModel)
		if cmdWrite == nil {
			t.Fatal("expected linkCopyWrittenMsg command")
		}

		// Toggling privacy ON advances linkCopySeq and invalidates pending copyGuard before cmdWrite executes.
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
		prevToast := m.toast
		next, _ = m.Update(cmdWrite())
		m = next.(ServerModel)

		if out.Len() != 0 {
			t.Fatalf("expected no OSC 52 bytes written after privacy toggled ON, got %q", out.String())
		}
		if m.toast != prevToast || strings.Contains(m.View(), "Copied connection link") {
			t.Fatalf("stale linkCopyWrittenMsg unexpectedly overwrote toast: %q -> %q", prevToast, m.toast)
		}
	})
}

func TestServerTUILinkDrawerMaskedRevealAndInlineHostPrompt(t *testing.T) {
	t.Parallel()

	const psk = "reveal-drawer-secret-psk"
	t.Run("resolved_host_drawer_is_masked_by_default", func(t *testing.T) {
		fb := newFakeServerBackend(testServerSnapshot(), psk)
		m := NewServerModel(fb, Options{})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 160, Height: 38})
		m = next.(ServerModel)

		// Press 'v' -> opens masked-by-default drawer.
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
		vMasked := m.View()
		if !strings.Contains(vMasked, "Connection Link") {
			t.Fatalf("expected Connection Link drawer:\n%s", vMasked)
		}
		if strings.Contains(vMasked, psk) {
			t.Fatalf("masked drawer leaked raw PSK:\n%s", vMasked)
		}

		// Press 'm' -> reveals full rdpbroker:// link.
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'m'}})
		vRevealed := m.View()
		if !strings.Contains(vRevealed, "rdpbroker://"+psk+"@203.0.113.10:3389") {
			t.Fatalf("revealed drawer missing full connection link:\n%s", vRevealed)
		}

		// Closing via 'v' and reopening via 'v' resets mask state to masked-by-default.
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
		if strings.Contains(m.View(), "Connection Link") {
			t.Fatalf("expected second 'v' to close drawer:\n%s", m.View())
		}
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
		if strings.Contains(m.View(), psk) {
			t.Fatalf("reopened drawer leaked PSK instead of defaulting to masked:\n%s", m.View())
		}
	})

	t.Run("unresolved_host_opens_inline_host_prompt", func(t *testing.T) {
		snap := testServerSnapshot()
		snap.PublicHost = ""
		snap.LinkAvailable = false
		fb := newFakeServerBackend(snap, psk)
		var out bytes.Buffer
		m := NewServerModel(fb, Options{Output: &out})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
		m = next.(ServerModel)

		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
		if !strings.Contains(m.View(), "Public host[:port]:") {
			t.Fatalf("expected inline host prompt when PublicHost unresolved:\n%s", m.View())
		}

		// Typing 'q' or 'c' inside host prompt inserts runes rather than quitting/copying.
		for _, r := range "q.vpn.example:8443" {
			next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
			if cmd != nil {
				t.Fatalf("unexpected cmd while typing %q in host prompt", r)
			}
			m = next.(ServerModel)
		}
		callsBeforeEnter := len(fb.buildLinkCalls)
		nextAfterEnter, enterCmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		if enterCmd == nil {
			t.Fatal("expected KeyEnter in host edit mode to return an async tea.Cmd")
		}
		if len(fb.buildLinkCalls) != callsBeforeEnter {
			t.Fatalf("expected BuildConnectionLink not to run synchronously inside Update(): calls=%d->%d", callsBeforeEnter, len(fb.buildLinkCalls))
		}
		nextResolved, _ := nextAfterEnter.(ServerModel).Update(enterCmd())
		m = nextResolved.(ServerModel)
		if len(fb.buildLinkCalls) == 0 || fb.buildLinkCalls[len(fb.buildLinkCalls)-1] != "q.vpn.example:8443" {
			t.Fatalf("BuildConnectionLink calls = %v, want q.vpn.example:8443", fb.buildLinkCalls)
		}
		// After Enter, link is generated and masked by default.
		afterEnter := m.View()
		if !strings.Contains(afterEnter, "q.vpn.example:8443") || strings.Contains(afterEnter, psk) {
			t.Fatalf("unexpected view after host prompt submit:\n%s", afterEnter)
		}

		// Pressing 'c' copies the newly generated link with the supplied host via OSC 52.
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
		wantLink, err := fb.BuildConnectionLink("q.vpn.example:8443")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), osc52.New(wantLink).String()) {
			t.Fatalf("expected OSC 52 for custom host link, got %q", out.String())
		}
	})
}

func TestServerTUIControlsFilterPausePrivacyHelpQuitAndRunServer(t *testing.T) {
	t.Parallel()

	const psk = "controls-secret-psk"
	fb := newFakeServerBackend(testServerSnapshot(), psk)
	fb.LogStore().Logger("server").Info("alpha server log", "remote", "198.51.100.7:1234")
	fb.LogStore().Logger("server").Info("beta server log", "cert_pin", fb.snap.CertPin)

	m := NewServerModel(fb, Options{})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = next.(ServerModel)

	// 'l' toggles info <-> debug.
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if len(fb.setLogLevelCalls) != 2 || fb.setLogLevelCalls[0] != "debug" || fb.setLogLevelCalls[1] != "info" {
		t.Fatalf("SetLogLevel calls = %v, want [debug info]", fb.setLogLevelCalls)
	}

	// '/' filters logs, Esc clears filter.
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	for _, r := range "beta" {
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	if v := m.View(); !strings.Contains(v, "beta server log") || strings.Contains(v, "alpha server log") {
		t.Fatalf("filter failed:\n%s", v)
	}
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if !strings.Contains(m.View(), "alpha server log") {
		t.Fatalf("Esc did not clear filter:\n%s", m.View())
	}

	// 'p' pauses logs; new logs hidden until resumed.
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	fb.LogStore().Logger("server").Info("gamma paused log")
	next, _ = m.Update(logEventMsg{})
	m = next.(ServerModel)
	if v := m.View(); !strings.Contains(v, "[PAUSED]") || strings.Contains(v, "gamma paused log") {
		t.Fatalf("paused logs unexpected:\n%s", v)
	}
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if !strings.Contains(m.View(), "gamma paused log") {
		t.Fatalf("resumed logs missing gamma:\n%s", m.View())
	}

	// 'x' toggles privacy redaction across listen_addr, public_host, cert_pin, and logs.
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	privView := m.View()
	if !strings.Contains(privView, "PRIVACY ON") {
		t.Fatalf("expected PRIVACY ON badge:\n%s", privView)
	}
	for _, sensitive := range []string{"203.0.113.10", "198.51.100.7", "ba7816bf8f01cfea"} {
		if strings.Contains(privView, sensitive) {
			t.Fatalf("privacy view leaked %q:\n%s", sensitive, privView)
		}
	}

	// '?' toggles help overlay.
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	helpView := m.View()
	for _, key := range []string{"Keybindings", "  c ", "  v ", "  l ", "  / ", "  p ", "  x ", "  ? ", "  q "} {
		if !strings.Contains(helpView, key) {
			t.Fatalf("help overlay missing %q:\n%s", key, helpView)
		}
	}
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})

	// 'q' and Ctrl+C return tea.Quit.
	_, qCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if qCmd == nil {
		t.Fatal("expected tea.Quit on 'q'")
	}
	if _, ok := qCmd().(tea.QuitMsg); !ok {
		t.Fatal("expected tea.QuitMsg on 'q'")
	}
	_, cCmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cCmd == nil {
		t.Fatal("expected tea.Quit on Ctrl+C")
	}
	if _, ok := cCmd().(tea.QuitMsg); !ok {
		t.Fatal("expected tea.QuitMsg on Ctrl+C")
	}

	// RunServer headless loop suppresses PlainWriter and emits OSC 52 on 'c' before quitting on 'q'.
	var plain bytes.Buffer
	store := obs.NewLogStore(obs.LogStoreOptions{Level: slog.LevelInfo, PlainWriter: &plain})
	fb2 := newFakeServerBackend(testServerSnapshot(), psk)
	fb2.logStore = store

	var tuiOut syncBuffer
	pr, pw := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	wantLink, _ := fb2.BuildConnectionLink("")
	wantOSC := osc52.New(wantLink).String()

	go func() {
		defer pw.Close()
		_, _ = io.WriteString(pw, "c")
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(tuiOut.String(), wantOSC) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		_, _ = io.WriteString(pw, "q")
	}()

	if err := RunServer(ctx, fb2, Options{
		NoAltScreen:  true,
		Input:        pr,
		Output:       &tuiOut,
		TickInterval: 20 * time.Millisecond,
	}); err != nil {
		t.Fatalf("RunServer: %v", err)
	}
	store.Logger("server").Info("after server tui")
	if strings.Contains(plain.String(), "after server tui") {
		t.Fatalf("expected PlainWriter to remain suppressed, got %q", plain.String())
	}
	if !strings.Contains(tuiOut.String(), wantOSC) {
		t.Fatalf("RunServer output missing OSC 52 sequence; got %q", tuiOut.String())
	}
	if !strings.Contains(tuiOut.String(), fmt.Sprintf("rdp-broker-server (%s)", version.Version)) {
		t.Fatalf("RunServer output missing server header")
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func runServerTickAndPoll(t *testing.T, m ServerModel) ServerModel {
	t.Helper()
	next, cmd := m.Update(tickMsg(time.Now()))
	model := next.(ServerModel)
	if cmd == nil {
		return model
	}
	msg := cmd()
	switch v := msg.(type) {
	case tea.BatchMsg:
		for _, subCmd := range v {
			if subCmd == nil {
				continue
			}
			subMsg := subCmd()
			if _, isTick := subMsg.(tickMsg); isTick {
				continue
			}
			if subMsg != nil {
				n2, _ := model.Update(subMsg)
				model = n2.(ServerModel)
			}
		}
	case tickMsg:
	default:
		if v != nil {
			n2, _ := model.Update(v)
			model = n2.(ServerModel)
		}
	}
	return model
}

func TestServerTUIAttachModeFooterDisconnectBannerAndAutoReattach(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), adminapi.ServerStateFile)
	snap1 := testServerSnapshot()
	snap1.Version = "v2.1.0"
	snap1.StartedAt = time.Now().Add(-time.Minute).UTC()
	const token1 = "tui-attach-token-1"
	mock1 := newMockAdminServer(snap1, token1)
	mock1.requireRead = true
	mock1.logStore.Logger("server").Info("attach-initial-log")
	ts1 := httptest.NewTLSServer(mock1.handler())
	addr1 := strings.TrimPrefix(ts1.URL, "https://")
	pin1 := proto.CertPinFromDER(ts1.Certificate().Raw).String()

	lease1, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr1,
		CertPin:   pin1,
		Token:     token1,
		StartedAt: snap1.StartedAt,
	})
	if err != nil {
		ts1.Close()
		t.Fatal(err)
	}
	defer func() { _ = lease1.Release() }()

	remote, err := NewRemoteServerBackend(adminapi.ClientConfig{
		AdminAddr:        addr1,
		CertPin:          pin1,
		Token:            token1,
		StateFile:        statePath,
		AllowStateReload: true,
		Timeout:          500 * time.Millisecond,
	})
	if err != nil {
		ts1.Close()
		t.Fatal(err)
	}
	defer remote.Close()

	var out bytes.Buffer
	m := NewServerModel(remote, Options{
		Output: &out,
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = next.(ServerModel)

	m = runServerTickAndPoll(t, m)
	vConnected := m.View()
	if !strings.Contains(vConnected, "[q] detach") || strings.Contains(vConnected, "[q] quit") {
		t.Fatalf("attach footer should show [q] detach instead of [q] quit:\n%s", vConnected)
	}
	if !strings.Contains(vConnected, "attach-initial-log") {
		t.Fatalf("expected polled remote log in attach view:\n%s", vConnected)
	}
	if strings.Contains(vConnected, "SERVER DISCONNECTED") {
		t.Fatalf("unexpected disconnect banner while connected:\n%s", vConnected)
	}

	// Help overlay reflects detach semantics.
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if !strings.Contains(m.View(), "Detach TUI without stopping the server") {
		t.Fatalf("help overlay missing detach description:\n%s", m.View())
	}
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})

	// 'c' copies connection link via OSC 52 in attach mode.
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if !strings.Contains(out.String(), "rdpbroker://") && !strings.Contains(out.String(), "\x1b]52;") {
		t.Fatalf("expected OSC 52 clipboard output on 'c', got %q", out.String())
	}

	// Simulate server shutdown -> next tick renders SERVER DISCONNECTED (retrying...).
	ts1.Close()
	_ = lease1.Release()

	m = runServerTickAndPoll(t, m)
	vDisc := m.View()
	if !strings.Contains(vDisc, "SERVER DISCONNECTED (retrying...)") {
		t.Fatalf("expected SERVER DISCONNECTED (retrying...) banner:\n%s", vDisc)
	}

	// Restart server on new port + token -> next tick auto-reattaches and clears banner.
	snap2 := testServerSnapshot()
	snap2.Version = "v2.2.0"
	snap2.StartedAt = time.Now().UTC()
	snap2.ActiveSessions = 11
	const token2 = "tui-attach-token-2"
	mock2 := newMockAdminServer(snap2, token2)
	mock2.requireRead = true
	mock2.logStore.Logger("server").Info("attach-restarted-log")
	ts2 := httptest.NewTLSServer(mock2.handler())
	defer ts2.Close()

	lease2, err := adminapi.AcquireRuntimeState(statePath, adminapi.RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: strings.TrimPrefix(ts2.URL, "https://"),
		CertPin:   proto.CertPinFromDER(ts2.Certificate().Raw).String(),
		Token:     token2,
		StartedAt: snap2.StartedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease2.Release() }()

	m = runServerTickAndPoll(t, m)
	vReattached := m.View()
	if strings.Contains(vReattached, "SERVER DISCONNECTED") {
		t.Fatalf("disconnect banner did not clear after auto-reattach:\n%s", vReattached)
	}
	if !strings.Contains(vReattached, "active_sessions=11") || !strings.Contains(vReattached, "attach-restarted-log") {
		t.Fatalf("reattached view missing Server 2 telemetry/logs:\n%s", vReattached)
	}

	// 'q' and Ctrl+C quit TUI cleanly.
	_, qCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if qCmd == nil {
		t.Fatal("expected tea.Quit on 'q' in attach mode")
	}
	if _, ok := qCmd().(tea.QuitMsg); !ok {
		t.Fatal("expected tea.QuitMsg on 'q' in attach mode")
	}
}

func TestServerTUIAttachFooterVisibleAtDefaultWidth(t *testing.T) {
	fb := newFakeServerBackend(testServerSnapshot(), "secret-psk")
	fb.attachMode = true
	m := NewServerModel(fb, Options{})
	v := m.View()
	if !strings.Contains(v, "[q] detach") {
		t.Fatalf("expected [q] detach in default-width attach view:\n%s", v)
	}
}

func TestServerTUILinkDrawerSanitizesControlSequences(t *testing.T) {
	t.Parallel()

	fb := newFakeServerBackend(testServerSnapshot(), "secret-psk")
	fb.buildLinkErr = errors.New("link err \x1b]52;c;evil\x07 and \x1b[31;99m and \x1b[2J")
	m := NewServerModel(fb, Options{NoUpdateCheck: true})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(ServerModel)
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})

	view := m.View()
	for _, seq := range []string{"\x1b]52", "\x1b[31;99m", "\x1b[2J", "\x07"} {
		if strings.Contains(view, seq) {
			t.Fatalf("server link drawer View() contained raw escape %q:\n%s", seq, view)
		}
	}
	if !strings.Contains(view, `\x1b`) {
		t.Fatalf("expected escaped \\x1b in server link drawer View():\n%s", view)
	}
}

func TestServerTUILinkDrawerIgnoresStaleAndOverlappingPrompts(t *testing.T) {
	t.Parallel()

	// 1. Closing the drawer before an unresolved 'v' command completes must not leave
	// invisible hostEditing active and trap subsequent keys.
	snapUnresolved := testServerSnapshot()
	snapUnresolved.PublicHost = ""
	fb1 := newFakeServerBackend(snapUnresolved, "secret-psk")
	m1 := NewServerModel(fb1, Options{NoUpdateCheck: true})
	next, _ := m1.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m1 = next.(ServerModel)

	next, cmdV := m1.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	m1 = next.(ServerModel)
	if cmdV == nil {
		t.Fatal("expected BuildConnectionLink cmd on 'v'")
	}
	// Close drawer before cmdV completes.
	m1 = applyServerKey(t, m1, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	staleMsg := cmdV()
	next, _ = m1.Update(staleMsg)
	m1 = next.(ServerModel)
	m1 = applyServerKey(t, m1, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if !strings.Contains(m1.View(), "Keybindings") {
		t.Fatalf("stale linkDrawerMsg trapped keyboard input instead of allowing '?':\n%s", m1.View())
	}

	// 2. Out-of-order 'v' result arriving after a newer 'h' host submission must not
	// overwrite the newer generated link.
	fb2 := newFakeServerBackend(testServerSnapshot(), "secret-psk")
	m2 := NewServerModel(fb2, Options{NoUpdateCheck: true})
	next, _ = m2.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m2 = next.(ServerModel)

	next, cmdOpenV := m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	m2 = next.(ServerModel)
	staleOpenMsg := cmdOpenV() // old host ("vpn.example.com:3389")

	m2 = applyServerKey(t, m2, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	for _, r := range "new.example:4443" {
		m2 = applyServerKey(t, m2, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	m2 = applyServerKey(t, m2, tea.KeyMsg{Type: tea.KeyEnter})
	// Deliver stale open message out of order; reveal with 'm' and verify new host remains.
	next, _ = m2.Update(staleOpenMsg)
	m2 = next.(ServerModel)
	m2 = applyServerKey(t, m2, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'m'}})
	if !strings.Contains(m2.View(), "new.example:4443") {
		t.Fatalf("stale linkDrawerMsg overwrote newer host override link:\n%s", m2.View())
	}

	// 3. Unresolved 'c' result arriving while filterEditing is active must not steal
	// focus into hostEditing.
	fb3 := newFakeServerBackend(snapUnresolved, "secret-psk")
	m3 := NewServerModel(fb3, Options{NoUpdateCheck: true})
	next, _ = m3.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m3 = next.(ServerModel)

	next, cmdCopy := m3.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m3 = next.(ServerModel)
	m3 = applyServerKey(t, m3, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	copyMsg := cmdCopy()
	next, _ = m3.Update(copyMsg)
	m3 = next.(ServerModel)
	m3 = applyServerKey(t, m3, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'z'}})
	if !strings.Contains(m3.View(), "filter: /z") {
		t.Fatalf("linkCopyMsg{needsHost} stole keystrokes from active filter prompt:\n%s", m3.View())
	}

	// 4. Stale 'v' result arriving after pressing 'h' must not wipe typed hostInput
	// or close hostEditing.
	fb4 := newFakeServerBackend(snapUnresolved, "secret-psk")
	m4 := NewServerModel(fb4, Options{NoUpdateCheck: true})
	next, _ = m4.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m4 = next.(ServerModel)

	next, cmdSlowV := m4.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	m4 = next.(ServerModel)
	m4 = applyServerKey(t, m4, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	for _, r := range "typed.example" {
		m4 = applyServerKey(t, m4, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	next, _ = m4.Update(cmdSlowV())
	m4 = next.(ServerModel)
	if !strings.Contains(m4.View(), "Public host[:port]: typed.example_") {
		t.Fatalf("stale 'v' result clobbered active hostInput:\n%s", m4.View())
	}

	// 5. Stale pre-override 'c' result arriving during 'h' edit or after 'h -> Enter'
	// submit must not overwrite typed input or newer override link.
	fb5 := newFakeServerBackend(snapUnresolved, "secret-psk")
	m5 := NewServerModel(fb5, Options{NoUpdateCheck: true})
	next, _ = m5.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m5 = next.(ServerModel)

	next, cmdSlowCopy := m5.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m5 = next.(ServerModel)
	m5 = applyServerKey(t, m5, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	for _, r := range "sub.example:3389" {
		m5 = applyServerKey(t, m5, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	staleCopyMsg := cmdSlowCopy()
	next, _ = m5.Update(staleCopyMsg)
	m5 = next.(ServerModel)
	if !strings.Contains(m5.View(), "Public host[:port]: sub.example:3389_") {
		t.Fatalf("stale 'c' result clobbered active hostInput:\n%s", m5.View())
	}
	m5 = applyServerKey(t, m5, tea.KeyMsg{Type: tea.KeyEnter})
	next, _ = m5.Update(staleCopyMsg)
	m5 = next.(ServerModel)
	m5 = applyServerKey(t, m5, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'m'}})
	if !strings.Contains(m5.View(), "sub.example:3389") {
		t.Fatalf("stale 'c' result overwrote submitted override link:\n%s", m5.View())
	}
}

func TestServerTUIEscHostEditRestoresExistingLink(t *testing.T) {
	t.Parallel()

	fb := newFakeServerBackend(testServerSnapshot(), "secret-psk")
	m := NewServerModel(fb, Options{NoUpdateCheck: true})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(ServerModel)

	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	// Submit empty host to trigger linkError, then press Esc to restore generated link cleanly.
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(m.View(), "enter a non-empty host") {
		t.Fatalf("expected empty-host error in drawer:\n%s", m.View())
	}
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	view := m.View()
	if strings.Contains(view, "enter a non-empty host") || !strings.Contains(view, "rdpbroker://") {
		t.Fatalf("expected Esc to clear linkError and restore masked link:\n%s", view)
	}
}

func TestServerTUIOSC52ValidationAndPrivacyBlocksHostEdit(t *testing.T) {
	t.Parallel()

	// 1. Privacy ON must block 'h' host editor (even when PublicHost is unresolved) and clear any open host edit on 'x'.
	snapUnresolved := testServerSnapshot()
	snapUnresolved.PublicHost = ""
	fb := newFakeServerBackend(snapUnresolved, "secret-psk")
	m := NewServerModel(fb, Options{NoUpdateCheck: true})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(ServerModel)

	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}}) // privacy ON
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'v'}})
	if m.hostEditing {
		t.Fatal("unresolved 'v' entered hostEditing while privacy mode was ON")
	}
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if m.hostEditing {
		t.Fatal("'h' entered hostEditing while privacy mode was ON")
	}
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}}) // privacy OFF
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'h'}})
	if !m.hostEditing {
		t.Fatal("'h' did not open hostEditing when privacy mode was OFF")
	}
	for _, r := range "secret-host" {
		m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	m.privacy = true
	if strings.Contains(m.View(), "secret-host") {
		t.Fatalf("privacy mode did not mask active hostInput in View():\n%s", m.View())
	}
	m.privacy = false
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	m = applyServerKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}}) // toggle privacy ON clears hostInput
	if m.hostEditing || m.hostInput != "" {
		t.Fatal("'x' toggling privacy ON did not clear host editor")
	}

	// 2. OSC 52 copy handler refuses invalid connection link payloads.
	var oscOut bytes.Buffer
	m.oscOut = &oscOut
	m.privacy = false
	m.linkCopySeq = 7
	next, copyCmd := m.Update(linkCopyMsg{seq: 7, link: "not-a-valid-link\x1b]52;c;evil\x07"})
	m = next.(ServerModel)
	if copyCmd != nil {
		_ = copyCmd()
	}
	if oscOut.Len() != 0 {
		t.Fatalf("OSC 52 output written for invalid link: %q", oscOut.String())
	}
}
