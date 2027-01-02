package tui

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
	"github.com/bubbleofmoon/rdp-broker/internal/updateapi"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

type fakeClient struct {
	mu       sync.Mutex
	snap     client.ClientStatusSnapshot
	logStore *obs.LogStore

	reconnectCalls   int
	setLogLevelCalls []string
	preflightCalls   int
	speedTestCalls   int
	lastSpeedOptions client.SpeedTestOptions
	exportCalls      []client.DiagnosticBundleOptions

	reconnectErr         error
	setLogLevelErr       error
	exportErr            error
	exportPath           string
	preflightReport      client.PreflightReport
	speedTestReport      client.SpeedTestReport
	speedTestBlock       chan struct{}
	speedTestProgressMsg string
}

func newFakeClient(snap client.ClientStatusSnapshot) *fakeClient {
	store := obs.NewLogStore(obs.LogStoreOptions{
		Level: slog.LevelInfo,
	})
	return &fakeClient{
		snap:       snap,
		logStore:   store,
		exportPath: "rdp-broker-diag-20261130T120000Z.json",
	}
}

func (f *fakeClient) Snapshot() client.ClientStatusSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap
}

func (f *fakeClient) setSnapshot(snap client.ClientStatusSnapshot) {
	f.mu.Lock()
	f.snap = snap
	f.mu.Unlock()
}

func (f *fakeClient) LogStore() *obs.LogStore {
	return f.logStore
}

func (f *fakeClient) Reconnect() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconnectCalls++
	return f.reconnectErr
}

func (f *fakeClient) SetLogLevel(level string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setLogLevelCalls = append(f.setLogLevelCalls, level)
	if f.setLogLevelErr != nil {
		return f.setLogLevelErr
	}
	return f.logStore.SetLevelString(level)
}

func (f *fakeClient) RunPreflight(_ context.Context, _ client.PreflightOptions) client.PreflightReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.preflightCalls++
	return f.preflightReport
}

func (f *fakeClient) RunSpeedTest(ctx context.Context, opts client.SpeedTestOptions, onProgress func(client.SpeedTestProgress)) client.SpeedTestReport {
	f.mu.Lock()
	f.speedTestCalls++
	f.lastSpeedOptions = opts
	block := f.speedTestBlock
	rep := f.speedTestReport
	progMsg := f.speedTestProgressMsg
	f.mu.Unlock()
	if progMsg == "" {
		progMsg = "Latency probe..."
	}

	if onProgress != nil {
		onProgress(client.SpeedTestProgress{Phase: 1, Total: opts.PhaseCount(), Message: progMsg})
	}
	if block != nil {
		select {
		case <-ctx.Done():
			return client.SpeedTestReport{ServerAddr: rep.ServerAddr, Cancelled: true}
		case <-block:
		}
	}
	return rep
}

func (f *fakeClient) ExportDiagnosticBundle(path string, opts client.DiagnosticBundleOptions) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exportCalls = append(f.exportCalls, opts)
	if f.exportErr != nil {
		return "", f.exportErr
	}
	if path != "" {
		return path, nil
	}
	return f.exportPath, nil
}

func (*fakeClient) AttachMode() bool           { return false }
func (*fakeClient) CanRestartDaemon() bool     { return false }
func (*fakeClient) Sync(context.Context) error { return nil }
func (*fakeClient) Disconnected() bool         { return false }
func (*fakeClient) Shutdown(context.Context, bool) error {
	return errors.New("daemon shutdown unsupported")
}

func applyKey(t *testing.T, m Model, msg tea.KeyMsg) Model {
	t.Helper()
	next, cmd := m.Update(msg)
	model := next.(Model)
	if cmd != nil {
		res := cmd()
		if res != nil {
			next2, _ := model.Update(res)
			model = next2.(Model)
		}
	}
	return model
}

func TestServerDNSFailureVisibleDuringRetry(t *testing.T) {
	for _, state := range []client.ConnectionState{client.StateError, client.StateConnecting} {
		snap := client.ClientStatusSnapshot{
			State: state, ServerAddr: "private.invalid:3389", LastErrorCategory: "server_dns",
			LastError: "dial tcp: lookup private.invalid: no such host",
		}
		m := NewModel(newFakeAttachClient(snap), Options{Unified: true, NoUpdateCheck: true})
		m = applyKey(t, m, setupKey("x"))
		if view := m.View(); !strings.Contains(view, "DNS") || !strings.Contains(view, "[r]") || strings.Contains(view, "private.invalid") {
			t.Fatalf("state %s: missing DNS guidance or exposed name in privacy mode", state)
		}
	}
}

func TestServerTCPRetryVisibleAndPrivate(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		state client.ConnectionState
		next  time.Time
		want  string
	}{
		{client.StateError, now.Add(8 * time.Second), "Retry in 8s"},
		{client.StateConnecting, time.Time{}, "Retrying the server connection"},
		{client.StateError, time.Time{}, "ERROR / BLOCKED"},
	} {
		snap := client.ClientStatusSnapshot{
			State: tc.state, Timestamp: now, TCPRetryAt: tc.next, LastErrorCategory: "tcp_dial",
			ServerAddr: "private.invalid:3389", LastError: "dial tcp private.invalid:3389: i/o timeout",
		}
		m := NewModel(newFakeAttachClient(snap), Options{Unified: true, NoUpdateCheck: true})
		m = applyKey(t, m, setupKey("x"))
		view := m.View()
		if !strings.Contains(view, tc.want) || strings.Contains(view, "private.invalid") || strings.Contains(view, "SERVER DNS") {
			t.Fatalf("want %q in private TCP failure banner, got %s", tc.want, view)
		}
	}
}

func TestModeParseAndShouldEnableTUI(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw  string
		want Mode
	}{
		{"auto", ModeAuto},
		{" AUTO ", ModeAuto},
		{"on", ModeOn},
		{"ON", ModeOn},
		{"off", ModeOff},
		{"Off", ModeOff},
	} {
		got, err := ParseMode(tc.raw)
		if err != nil {
			t.Fatalf("ParseMode(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParseMode(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	for _, bad := range []string{"", "yes", "true", "tty", "interactive"} {
		if _, err := ParseMode(bad); err == nil {
			t.Fatalf("ParseMode(%q) succeeded, want error", bad)
		}
	}

	var buf bytes.Buffer
	if ShouldEnableTUI(ModeAuto, &buf, &buf) {
		t.Fatal("ShouldEnableTUI(ModeAuto, non-TTY) = true, want false")
	}
	if ShouldEnableTUI(ModeOff, &buf, &buf) {
		t.Fatal("ShouldEnableTUI(ModeOff, non-TTY) = true, want false")
	}
	if !ShouldEnableTUI(ModeOn, &buf, &buf) {
		t.Fatal("ShouldEnableTUI(ModeOn, non-TTY) = false, want true")
	}
}

func TestShouldEnableTUIRespectsInvocationIDAndDumbTerm(t *testing.T) {
	t.Run("invocation_id_disables_auto_even_on_tty", func(t *testing.T) {
		t.Setenv("INVOCATION_ID", "systemd-unit-1234")
		t.Setenv("TERM", "xterm-256color")
		if shouldEnableTUI(ModeAuto, true) {
			t.Fatal("shouldEnableTUI(ModeAuto, tty=true) with INVOCATION_ID = true, want false")
		}
		if !shouldEnableTUI(ModeOn, true) {
			t.Fatal("shouldEnableTUI(ModeOn, tty=true) with INVOCATION_ID = false, want true")
		}
	})

	t.Run("term_dumb_disables_auto_even_on_tty", func(t *testing.T) {
		t.Setenv("INVOCATION_ID", "")
		t.Setenv("TERM", "dumb")
		if shouldEnableTUI(ModeAuto, true) {
			t.Fatal("shouldEnableTUI(ModeAuto, tty=true) with TERM=dumb = true, want false")
		}
		if !shouldEnableTUI(ModeOn, true) {
			t.Fatal("shouldEnableTUI(ModeOn, tty=true) with TERM=dumb = false, want true")
		}
	})

	t.Run("interactive_tty_enables_auto", func(t *testing.T) {
		t.Setenv("INVOCATION_ID", "")
		t.Setenv("TERM", "xterm-256color")
		if !shouldEnableTUI(ModeAuto, true) {
			t.Fatal("shouldEnableTUI(ModeAuto, tty=true) = false, want true")
		}
		if shouldEnableTUI(ModeAuto, false) {
			t.Fatal("shouldEnableTUI(ModeAuto, tty=false) = true, want false")
		}
	})
}

func TestTUIModelFourStateBannerAndMetrics(t *testing.T) {
	t.Parallel()

	baseSnap := client.ClientStatusSnapshot{
		Timestamp:     time.Now(),
		State:         client.StateConnected,
		StateReason:   "TCP control channel active",
		ServerAddr:    "203.0.113.10:3389",
		SOCKSAddr:     "127.0.0.1:1080",
		CertPins:      []string{"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		SessionIDHex:  "deadbeef",
		ConnectedAt:   time.Now().Add(-30 * time.Second),
		TCPRTT:        22 * time.Millisecond,
		ActiveStreams: 1,
		TotalStreams:  5,
		Streams: []client.StreamSnapshot{
			{
				ID:       1,
				Target:   "example.org:443",
				Duration: 4 * time.Second,
				BytesTX:  2048,
				BytesRX:  8192,
			},
		},
		BytesTX: 2048,
		BytesRX: 8192,
	}

	fc := newFakeClient(baseSnap)
	m := NewModel(fc, Options{})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = next.(Model)

	// Feed a second tick with increased bytes so sparklines record samples.
	snap2 := baseSnap
	snap2.Timestamp = baseSnap.Timestamp.Add(500 * time.Millisecond)
	snap2.BytesTX = 102048
	snap2.BytesRX = 208192
	snap2.TCPRTT = 24 * time.Millisecond
	fc.setSnapshot(snap2)
	next, _ = m.Update(tickMsg(snap2.Timestamp))
	m = next.(Model)

	if view := m.View(); !strings.Contains(view, "CONNECTED (TCP)") || !strings.Contains(view, "4.80 Mbps") {
		t.Fatalf("missing connection or throughput:\n%s", view)
	}
	viewTCP := applyKey(t, m, setupKey("i")).View()
	for _, want := range []string{
		"transport=TCP",
		"TCP control channel active",
		"203.0.113.10:3389",
		"deadbeef",
		"24ms",
		"example.org:443",
	} {
		if !strings.Contains(viewTCP, want) {
			t.Fatalf("TCP view missing %q:\n%s", want, viewTCP)
		}
	}

	// State 2: Connecting.
	snapConn := baseSnap
	snapConn.State = client.StateConnecting
	snapConn.StateReason = "connecting to 203.0.113.10:3389"
	fc.setSnapshot(snapConn)
	next, _ = m.Update(tickMsg(time.Now()))
	m = next.(Model)
	if !strings.Contains(m.View(), "CONNECTING") {
		t.Fatalf("Connecting view missing CONNECTING:\n%s", m.View())
	}

	// State 3: Error / blocked with remediation guidance.
	snapErr := baseSnap
	snapErr.State = client.StateError
	snapErr.LastErrorCategory = "cert_pin"
	snapErr.LastError = "pin mismatch: got sha256:aaaa"
	snapErr.StateReason = "pin mismatch: got sha256:aaaa"
	fc.setSnapshot(snapErr)
	next, _ = m.Update(tickMsg(time.Now()))
	m = next.(Model)
	viewErr := m.View()
	if !strings.Contains(viewErr, "ERROR") || !strings.Contains(viewErr, "pin mismatch") || !strings.Contains(viewErr, "preflight") {
		t.Fatalf("Error view missing status/error/remediation:\n%s", viewErr)
	}

	// State 4: Disconnected.
	snapDisc := baseSnap
	snapDisc.State = client.StateDisconnected
	snapDisc.StateReason = "disconnected"
	fc.setSnapshot(snapDisc)
	next, _ = m.Update(tickMsg(time.Now()))
	m = next.(Model)
	if !strings.Contains(m.View(), "DISCONNECTED") {
		t.Fatalf("Disconnected view missing DISCONNECTED:\n%s", m.View())
	}
}

func TestTUIModelHotkeysControls(t *testing.T) {
	t.Parallel()

	fc := newFakeClient(client.ClientStatusSnapshot{
		State: client.StateConnected,
	})
	m := NewModel(fc, Options{})

	// 'r' triggers Reconnect.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	if fc.reconnectCalls != 1 {
		t.Fatalf("Reconnect calls = %d, want 1", fc.reconnectCalls)
	}

	// 'l' toggles info <-> debug.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'l'}})
	if len(fc.setLogLevelCalls) != 2 || fc.setLogLevelCalls[0] != "debug" || fc.setLogLevelCalls[1] != "info" {
		t.Fatalf("SetLogLevel calls = %v, want [debug info]", fc.setLogLevelCalls)
	}
}

func TestTUIModelPreflightExportAndPrivacy(t *testing.T) {
	t.Parallel()

	const pinHex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	fc := newFakeClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.55:3389",
		SOCKSAddr:  "127.0.0.1:1080",
		CertPins:   []string{"sha256:" + pinHex},
		Streams: []client.StreamSnapshot{
			{ID: 1, Target: "secret-target.corp:443"},
		},
		RecentStreams: []client.RecentStreamSnapshot{
			{ID: 9, Target: "recent-secret.corp:8443", Duration: 120 * time.Millisecond, BytesTX: 512, BytesRX: 1024, Outcome: "closed", ClosedAt: time.Now()},
		},
	})
	fc.LogStore().Logger("client").Info("connected to peer",
		"server", "203.0.113.55:3389",
		"cert_pin", "sha256:"+pinHex,
		"target", "secret-log.internal:8443",
	)
	fc.preflightReport = client.PreflightReport{
		ServerAddr:    "203.0.113.55:3389",
		PresentedPin:  "sha256:" + pinHex,
		TotalDuration: 15 * time.Millisecond,
		Stages: []client.PreflightStage{
			{Number: 1, Name: "TCP Dial", Status: client.PreflightPass, Duration: 3 * time.Millisecond, Detail: "connected to 203.0.113.55:3389"},
			{Number: 2, Name: "X.224 CR/CC", Status: client.PreflightPass, Duration: 4 * time.Millisecond, Detail: "selectedProtocol=0x2"},
			{Number: 3, Name: "uTLS + Cert Pin", Status: client.PreflightFail, Duration: 5 * time.Millisecond, Detail: "pin mismatch presented=sha256:" + pinHex, Remediation: "update -pin"},
			{Number: 4, Name: "Knock + Session Grant", Status: client.PreflightSkip, Detail: "skipped"},
			{Number: 5, Name: "SOCKS5 Target Dial", Status: client.PreflightSkip, Detail: "skipped"},
		},
	}

	m := NewModel(fc, Options{Version: "v5-test"})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 42})
	m = next.(Model)

	// 'd' opens drawer immediately in running state, then shows stages when cmd completes.
	next, dCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = next.(Model)
	if !strings.Contains(m.View(), "Running 5-stage preflight check") {
		t.Fatalf("expected running preflight indicator:\n%s", m.View())
	}
	next, _ = m.Update(dCmd())
	m = next.(Model)
	if fc.preflightCalls != 1 {
		t.Fatalf("RunPreflight calls = %d, want 1", fc.preflightCalls)
	}
	pfView := m.View()
	for _, want := range []string{"Preflight Check Drawer", "[PASS] 1. TCP Dial", "[FAIL] 3. uTLS + Cert Pin", "update -pin"} {
		if !strings.Contains(pfView, want) {
			t.Fatalf("preflight view missing %q:\n%s", want, pfView)
		}
	}

	// 'e' exports diagnostic bundle with Privacy=false and displays toast path.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	if len(fc.exportCalls) != 1 || fc.exportCalls[0].Privacy {
		t.Fatalf("unexpected exportCalls after first 'e': %+v", fc.exportCalls)
	}
	if !strings.Contains(m.View(), fc.exportPath) {
		t.Fatalf("expected toast with export path %q:\n%s", fc.exportPath, m.View())
	}

	// 'x' enables privacy redaction across banner, header, streams, logs, preflight drawer, and subsequent 'e'.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	privView := m.View()
	if !strings.Contains(privView, "PRIVACY ON") {
		t.Fatalf("expected PRIVACY ON badge:\n%s", privView)
	}
	for _, sensitive := range []string{"203.0.113.55", pinHex, "secret-target.corp", "recent-secret.corp", "secret-log.internal"} {
		if strings.Contains(privView, sensitive) {
			t.Fatalf("privacy view leaked %q:\n%s", sensitive, privView)
		}
	}

	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	if len(fc.exportCalls) != 2 || !fc.exportCalls[1].Privacy {
		t.Fatalf("expected second 'e' export to set Privacy=true: %+v", fc.exportCalls)
	}

	// Esc closes preflight drawer.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if strings.Contains(m.View(), "Preflight Check Drawer") {
		t.Fatalf("expected Esc to close preflight drawer:\n%s", m.View())
	}
}

func TestTUIModelSpeedTestOverlayProgressResultAndCancel(t *testing.T) {
	t.Parallel()

	fc := newFakeClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.55:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})
	fc.speedTestReport = client.SpeedTestReport{
		ServerAddr:    "203.0.113.55:3389",
		TotalDuration: 1500 * time.Millisecond,
		MultiStreams:  4,
		Latency: client.LatencyResult{
			ColdTTFB:   180 * time.Millisecond,
			WarmMin:    60 * time.Millisecond,
			WarmMedian: 70 * time.Millisecond,
			WarmMax:    80 * time.Millisecond,
			Samples:    []time.Duration{60 * time.Millisecond, 70 * time.Millisecond, 80 * time.Millisecond},
		},
		SingleDownload: client.ThroughputResult{Bytes: 10_000_000, Duration: 2 * time.Second, MBps: 5.0, Mbps: 40.0},
		MultiDownload:  client.ThroughputResult{Bytes: 20_000_000, Duration: 2 * time.Second, MBps: 10.0, Mbps: 80.0},
		SingleUpload:   client.ThroughputResult{Bytes: 5_000_000, Duration: time.Second, MBps: 5.0, Mbps: 40.0},
	}

	m := NewModel(fc, Options{})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 42})
	m = next.(Model)

	// 's' opens speed test drawer immediately, pumps progress then final result.
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = next.(Model)
	if !strings.Contains(m.View(), "Speed & Latency Test") {
		t.Fatalf("expected Speed & Latency Test drawer:\n%s", m.View())
	}
	for cmd != nil {
		msg := cmd()
		if msg == nil {
			break
		}
		next, cmd = m.Update(msg)
		m = next.(Model)
	}
	if fc.speedTestCalls != 1 {
		t.Fatalf("RunSpeedTest calls = %d, want 1", fc.speedTestCalls)
	}
	view := m.View()
	for _, want := range []string{"1. Latency", "5.00 MB/s (40.00 Mbps)", "10.00 MB/s (80.00 Mbps)"} {
		if !strings.Contains(view, want) {
			t.Fatalf("speedtest drawer missing %q:\n%s", want, view)
		}
	}

	// Privacy mode hides server IP in speedtest drawer too.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	if strings.Contains(m.View(), "203.0.113.55") {
		t.Fatalf("privacy view leaked server IP in speedtest drawer:\n%s", m.View())
	}

	// Esc closes idle drawer.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if strings.Contains(m.View(), "Speed & Latency Test") {
		t.Fatalf("expected Esc to close speedtest drawer:\n%s", m.View())
	}

	// Esc while running cancels in-flight speed test.
	fc.speedTestBlock = make(chan struct{})
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = next.(Model)
	msg := cmd() // progress msg
	next, cmd = m.Update(msg)
	m = next.(Model)
	next, cancelCmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)
	if cancelCmd != nil {
		next, _ = m.Update(cancelCmd())
		m = next.(Model)
	}
	for cmd != nil {
		m2 := cmd()
		if m2 == nil {
			break
		}
		next, cmd = m.Update(m2)
		m = next.(Model)
	}
	if !strings.Contains(m.View(), "Cancelled before completion") {
		t.Fatalf("expected cancelled state after Esc during running test:\n%s", m.View())
	}
}

func TestTUIModelLogsFilterPauseHelpResizeAndQuit(t *testing.T) {
	t.Parallel()

	fc := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected})
	fc.LogStore().Logger("client").Info("alpha tcp event")
	fc.LogStore().Logger("client").Info("beta event")

	m := NewModel(fc, Options{})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m = next.(Model)

	// '/' enters filter mode; typing 'q' adds to filter instead of quitting.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	_, qWhileFilter := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if qWhileFilter != nil {
		t.Fatalf("typing 'q' during filter mode returned non-nil cmd")
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyBackspace})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'t'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	filteredView := m.View()
	if !strings.Contains(filteredView, "beta event") || strings.Contains(filteredView, "alpha tcp event") {
		t.Fatalf("log filter failed:\n%s", filteredView)
	}

	// Esc clears active filter.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if !strings.Contains(m.View(), "alpha tcp event") {
		t.Fatalf("Esc did not clear log filter:\n%s", m.View())
	}

	// 'p' pauses log scrolling; new logs do not appear until resumed.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	fc.LogStore().Logger("client").Info("gamma while paused")
	next, _ = m.Update(logEventMsg{})
	m = next.(Model)
	pausedView := m.View()
	if !strings.Contains(pausedView, "[PAUSED]") || strings.Contains(pausedView, "gamma while paused") {
		t.Fatalf("paused log view unexpected:\n%s", pausedView)
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	if !strings.Contains(m.View(), "gamma while paused") {
		t.Fatalf("resumed log view missing new log:\n%s", m.View())
	}

	// '?' toggles help overlay.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if !strings.Contains(m.View(), "Keybindings") {
		t.Fatalf("expected Keybindings help overlay:\n%s", m.View())
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	if strings.Contains(m.View(), "Keybindings") {
		t.Fatalf("expected second '?' to close help overlay:\n%s", m.View())
	}

	// Narrow & wide terminal resize handling without panic.
	for _, sz := range []tea.WindowSizeMsg{{Width: 50, Height: 16}, {Width: 160, Height: 48}} {
		next, _ = m.Update(sz)
		m = next.(Model)
		if out := m.View(); out == "" {
			t.Fatalf("empty View() after resize %+v", sz)
		}
	}

	// 'q' and Ctrl+C return tea.Quit.
	_, qCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if qCmd == nil {
		t.Fatal("expected tea.Quit cmd on 'q'")
	}
	if _, ok := qCmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg on 'q'")
	}

	_, cCmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cCmd == nil {
		t.Fatal("expected tea.Quit cmd on Ctrl+C")
	}
	if _, ok := cCmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg on Ctrl+C")
	}
}

func TestTUIRunProgramHeadlessLoop(t *testing.T) {
	t.Parallel()

	var plain bytes.Buffer
	store := obs.NewLogStore(obs.LogStoreOptions{
		Level:       slog.LevelInfo,
		PlainWriter: &plain,
	})
	fc := &fakeClient{
		snap:     client.ClientStatusSnapshot{State: client.StateConnected},
		logStore: store,
	}

	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	store.Logger("client").Info("before tui")
	err := Run(ctx, fc, Options{
		NoAltScreen:  true,
		Input:        strings.NewReader("q"),
		Output:       &out,
		TickInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	store.Logger("client").Info("after tui")
	if strings.Contains(plain.String(), "after tui") {
		t.Fatalf("expected PlainWriter to remain suppressed by Run, got:\n%s", plain.String())
	}
	if !strings.Contains(out.String(), "rdp-broker-client") {
		t.Fatalf("expected TUI output to contain dashboard header, got:\n%s", out.String())
	}
}

func TestTUIViewRendersRecentStreamsWithoutActiveStreams(t *testing.T) {
	t.Parallel()

	fc := newFakeClient(client.ClientStatusSnapshot{
		State: client.StateConnected,
		RecentStreams: []client.RecentStreamSnapshot{
			{
				ID:       4,
				Target:   "completed.example.org:443",
				Duration: 250 * time.Millisecond,
				BytesTX:  2048,
				BytesRX:  4096,
				Outcome:  "closed",
				ClosedAt: time.Now(),
			},
		},
	})
	m := NewModel(fc, Options{})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = next.(Model)

	m = applyKey(t, m, setupKey("i"))
	view := m.View()
	for _, want := range []string{"Recent Streams (1)", "completed.example.org:443", "closed"} {
		if !strings.Contains(view, want) {
			t.Fatalf("TUI view missing recent stream info %q:\n%s", want, view)
		}
	}

	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	privView := m.View()
	if strings.Contains(privView, "completed.example.org") {
		t.Fatalf("privacy view leaked recent stream target:\n%s", privView)
	}
	if !strings.Contains(privView, "<redacted-host>:443") {
		t.Fatalf("privacy view missing redacted recent stream target:\n%s", privView)
	}
}

func TestTUIModelHeaderDisplaysVersion(t *testing.T) {
	fc := newFakeClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})

	t.Run("defaults_to_version_package_dev", func(t *testing.T) {
		m := NewModel(fc, Options{})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
		m = next.(Model)
		view := m.View()
		if !strings.Contains(view, "rdp-broker-client (dev)") {
			t.Fatalf("header missing default version:\n%s", view)
		}
	})

	t.Run("explicit_options_version", func(t *testing.T) {
		m := NewModel(fc, Options{Version: "v1.5.0"})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
		m = next.(Model)
		view := m.View()
		if !strings.Contains(view, "rdp-broker-client (v1.5.0)") {
			t.Fatalf("header missing explicit version:\n%s", view)
		}
	})

	t.Run("injected_package_version", func(t *testing.T) {
		origVersion := version.Version
		t.Cleanup(func() { version.Version = origVersion })
		version.Version = "v2.3.4"

		m := NewModel(fc, Options{})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
		m = next.(Model)
		view := m.View()
		if !strings.Contains(view, "rdp-broker-client (v2.3.4)") {
			t.Fatalf("header missing injected version:\n%s", view)
		}
	})
}

type fakeAttachClient struct {
	*fakeClient
	syncErr          error
	disconnected     bool
	syncCalls        int
	canRestart       *bool
	shutdownCalls    int
	shutdownRestarts []bool
	shutdownErr      error
}

func newFakeAttachClient(snap client.ClientStatusSnapshot) *fakeAttachClient {
	return &fakeAttachClient{fakeClient: newFakeClient(snap)}
}

func (f *fakeAttachClient) AttachMode() bool { return true }

func (f *fakeAttachClient) CanRestartDaemon() bool {
	if f.canRestart != nil {
		return *f.canRestart
	}
	return true
}

func (f *fakeAttachClient) Sync(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncCalls++
	if f.syncErr != nil {
		f.disconnected = true
		return f.syncErr
	}
	f.disconnected = false
	return nil
}

func (f *fakeAttachClient) Disconnected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.disconnected
}

func (f *fakeAttachClient) Shutdown(_ context.Context, restart bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.shutdownCalls++
	f.shutdownRestarts = append(f.shutdownRestarts, restart)
	return f.shutdownErr
}

func applyAttachTick(t *testing.T, m Model) Model {
	t.Helper()
	next, cmd := m.Update(tickMsg(time.Now()))
	model := next.(Model)
	if cmd == nil {
		return model
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, subCmd := range batch {
			if subCmd == nil {
				continue
			}
			subMsg := subCmd()
			if _, isSync := subMsg.(remoteSyncMsg); isSync {
				next2, _ := model.Update(subMsg)
				model = next2.(Model)
			}
		}
	} else if _, isSync := msg.(remoteSyncMsg); isSync {
		next2, _ := model.Update(msg)
		model = next2.(Model)
	}
	return model
}

func TestTUIModelAttachModeDetachAndConfirmedStop(t *testing.T) {
	t.Parallel()

	fc := newFakeAttachClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})

	// Foreground mode remains unchanged.
	fg := NewModel(newFakeClient(fc.Snapshot()), Options{})
	next, _ := fg.Update(tea.WindowSizeMsg{Width: 140, Height: 34})
	fg = next.(Model)
	fgView := fg.View()
	if !strings.Contains(fgView, "[q] quit") || strings.Contains(fgView, "[q] detach") {
		t.Fatalf("foreground footer unexpected:\n%s", fgView)
	}
	fg = applyKey(t, fg, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'Q'}})
	if strings.Contains(fg.View(), "Stop background daemon?") {
		t.Fatalf("foreground mode should ignore Shift+Q")
	}

	// Attach mode footer shows [q] detach and [Q] stop daemon.
	m := NewModel(fc, Options{})
	next, _ = m.Update(tea.WindowSizeMsg{Width: 140, Height: 34})
	m = next.(Model)
	view := m.View()
	if !strings.Contains(view, "[q] detach") || !strings.Contains(view, "[Q] stop daemon") || strings.Contains(view, "[q] quit") {
		t.Fatalf("attach footer unexpected:\n%s", view)
	}

	// 'q' and Ctrl+C detach cleanly without shutting down the daemon.
	_, qCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if qCmd == nil {
		t.Fatal("expected tea.Quit on 'q'")
	}
	if _, ok := qCmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg on 'q'")
	}
	_, cCmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cCmd == nil {
		t.Fatal("expected tea.Quit on Ctrl+C")
	}
	if _, ok := cCmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg on Ctrl+C")
	}
	if fc.shutdownCalls != 0 {
		t.Fatalf("detach must not call Shutdown, got %d", fc.shutdownCalls)
	}

	// Shift+Q opens y/N confirmation; 'n' and 'Esc' cancel.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'Q'}})
	if !strings.Contains(m.View(), "Stop background daemon? [y/N]") {
		t.Fatalf("expected y/N prompt after Shift+Q:\n%s", m.View())
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if strings.Contains(m.View(), "Stop background daemon? [y/N]") || fc.shutdownCalls != 0 {
		t.Fatalf("expected 'n' to cancel stop confirmation:\n%s", m.View())
	}

	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'Q'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if strings.Contains(m.View(), "Stop background daemon? [y/N]") || fc.shutdownCalls != 0 {
		t.Fatalf("expected Esc to cancel stop confirmation:\n%s", m.View())
	}

	// Shift+Q followed by 'y' calls Shutdown and returns tea.Quit.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'Q'}})
	next, yCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = next.(Model)
	if yCmd == nil {
		t.Fatal("expected shutdown cmd on 'y'")
	}
	resMsg := yCmd()
	next, quitCmd := m.Update(resMsg)
	m = next.(Model)
	if fc.shutdownCalls != 1 {
		t.Fatalf("Shutdown calls = %d, want 1", fc.shutdownCalls)
	}
	if quitCmd == nil {
		t.Fatal("expected tea.Quit cmd after confirmed Shutdown")
	}
	if _, ok := quitCmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg after confirmed Shutdown")
	}
}

func TestTUIModelAttachModeDisconnectBannerReattachAndConflict(t *testing.T) {
	t.Parallel()

	fc := newFakeAttachClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "198.51.100.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})
	m := NewModel(fc, Options{TickInterval: 10 * time.Millisecond})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 140, Height: 34})
	m = next.(Model)

	// Daemon drops -> tick sets DAEMON DISCONNECTED (retrying...) banner.
	fc.mu.Lock()
	fc.syncErr = errors.New("connection refused")
	fc.mu.Unlock()
	m = applyAttachTick(t, m)
	discView := m.View()
	if !strings.Contains(discView, "DAEMON DISCONNECTED (retrying...)") {
		t.Fatalf("expected DAEMON DISCONNECTED banner:\n%s", discView)
	}

	// Daemon recovers with updated snapshot -> banner clears.
	fc.mu.Lock()
	fc.syncErr = nil
	fc.snap.ServerAddr = "198.51.100.20:3389"
	fc.mu.Unlock()
	m = applyAttachTick(t, m)
	reconnView := m.View()
	if strings.Contains(reconnView, "DAEMON DISCONNECTED") {
		t.Fatalf("expected DAEMON DISCONNECTED banner to clear after reattach:\n%s", reconnView)
	}
	if !strings.Contains(reconnView, "198.51.100.20:3389") {
		t.Fatalf("expected updated ServerAddr after reattach:\n%s", reconnView)
	}

	// 409 Conflict surfaced clearly on preflight and speedtest via Conflict field.
	fc.preflightReport = client.PreflightReport{
		Conflict: true,
		Stages: []client.PreflightStage{
			{Number: 1, Name: "Admin API", Status: client.PreflightFail, Detail: "preflight or speedtest already in progress"},
		},
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	if !strings.Contains(m.View(), "Preflight check conflict") {
		t.Fatalf("expected Preflight check conflict feedback for preflight:\n%s", m.View())
	}
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})

	fc.speedTestReport = client.SpeedTestReport{
		Conflict: true,
		Latency:  client.LatencyResult{Error: "preflight or speedtest already in progress"},
	}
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
	if !strings.Contains(m.View(), "Speed test conflict") {
		t.Fatalf("expected Speed test conflict feedback for speedtest:\n%s", m.View())
	}
}

func TestClientAndServerTUISanitizeControlSequencesInLogsAndStatus(t *testing.T) {
	t.Parallel()

	fc := newFakeClient(client.ClientStatusSnapshot{
		ServerAddr:  "203.0.113.10:3389",
		SOCKSAddr:   "127.0.0.1:1080",
		State:       client.StateError,
		StateReason: "dial failed: \x1b]52;c;cHdu\x07 and \x1b[2Jclear",
	})
	fc.LogStore().Logger("client").Warn("bad target \x1b]0;pwned\x07", "target", "bad\x1b[31m.test:443\r\n")

	m := NewModel(fc, Options{NoUpdateCheck: true})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 32})
	m = next.(Model)
	next, _ = m.Update(shutdownResultMsg{err: errors.New("toast \x1b]52;c;evil\x07")})
	m = next.(Model)
	view := m.View()

	for _, rawSeq := range []string{"\x1b]52", "\x1b]0", "\x1b[2J", "\x1b[31m", "\x07"} {
		if strings.Contains(view, rawSeq) {
			t.Fatalf("client TUI View() contained raw escape sequence %q:\n%s", rawSeq, view)
		}
	}
	if !strings.Contains(view, `\x1b`) {
		t.Fatalf("expected escaped \\x1b sequence in client TUI View():\n%s", view)
	}
}

func TestClientTUIDrawersSanitizeControlSequences(t *testing.T) {
	t.Parallel()

	rawBadSeqs := []string{"\x1b]52", "\x1b[2J", "\x1b[31;99m", "\x07"}

	t.Run("preflight_drawer", func(t *testing.T) {
		fc := newFakeClient(client.ClientStatusSnapshot{
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
			State:      client.StateConnected,
		})
		fc.preflightReport = client.PreflightReport{
			ServerAddr:   "203.0.113.10:3389\x1b[2J",
			PresentedPin: "sha256:bad\x1b[31;99mpin",
			Stages: []client.PreflightStage{
				{
					Number:      1,
					Name:        "Stage\x1b[31;99mOne",
					Status:      client.PreflightFail,
					Detail:      "err \x1b]52;c;evil\x07 detail",
					Remediation: "fix \x1b[2J now",
				},
			},
		}
		m := NewModel(fc, Options{NoUpdateCheck: true})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
		m = next.(Model)
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
		view := m.View()
		for _, seq := range rawBadSeqs {
			if strings.Contains(view, seq) {
				t.Fatalf("preflight drawer View() contained raw escape %q:\n%s", seq, view)
			}
		}
		if !strings.Contains(view, `\x1b`) {
			t.Fatalf("expected escaped \\x1b in preflight drawer View():\n%s", view)
		}
	})

	t.Run("speedtest_drawer", func(t *testing.T) {
		block := make(chan struct{})
		fc := newFakeClient(client.ClientStatusSnapshot{
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
			State:      client.StateConnected,
		})
		fc.speedTestBlock = block
		fc.speedTestProgressMsg = "prog \x1b]52;c;evil\x07 msg"
		fc.speedTestReport = client.SpeedTestReport{
			ServerAddr: "203.0.113.10:3389\x1b[2J",
			Latency:    client.LatencyResult{Error: "lat \x1b]52;c;evil\x07 fail"},
			SingleDownload: client.ThroughputResult{
				Error: "dl \x1b[31;99m err",
			},
		}
		m := NewModel(fc, Options{NoUpdateCheck: true})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
		m = next.(Model)
		next, waitCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
		m = next.(Model)
		for waitCmd != nil {
			ev := waitCmd()
			if ev == nil {
				break
			}
			if _, isProg := ev.(speedTestProgressMsg); isProg {
				next, waitCmd = m.Update(ev)
				m = next.(Model)
				break
			}
			next, waitCmd = m.Update(ev)
			m = next.(Model)
		}
		progView := m.View()
		for _, seq := range rawBadSeqs {
			if strings.Contains(progView, seq) {
				t.Fatalf("speedtest progress View() contained raw escape %q:\n%s", seq, progView)
			}
		}

		close(block)
		for waitCmd != nil {
			ev := waitCmd()
			if ev == nil {
				break
			}
			next, waitCmd = m.Update(ev)
			m = next.(Model)
		}
		repView := m.View()
		for _, seq := range rawBadSeqs {
			if strings.Contains(repView, seq) {
				t.Fatalf("speedtest report View() contained raw escape %q:\n%s", seq, repView)
			}
		}
		if !strings.Contains(repView, `\x1b`) {
			t.Fatalf("expected escaped \\x1b in speedtest drawer View():\n%s", repView)
		}
	})
}

func TestClientTUIDaemonSyncErrRedactedInPrivacyMode(t *testing.T) {
	t.Parallel()

	const secretTok = "daemon-secret-bearer-token-99"
	fc := newFakeAttachClient(client.ClientStatusSnapshot{
		ServerAddr: "203.0.113.55:3389",
		SOCKSAddr:  "127.0.0.1:1080",
		State:      client.StateConnected,
	})
	fc.LogStore().Redactor().RegisterSecretString(secretTok)

	m := NewModel(fc, Options{NoUpdateCheck: true, TickInterval: 10 * time.Millisecond})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(Model)

	fc.mu.Lock()
	fc.syncErr = errors.New("dial tcp 203.0.113.55:9090 secret.corp:443 bearer=" + secretTok + ": connection refused")
	fc.mu.Unlock()
	m = applyAttachTick(t, m)

	nonPrivacy := m.View()
	if strings.Contains(nonPrivacy, secretTok) {
		t.Fatalf("non-privacy view leaked registered secret token:\n%s", nonPrivacy)
	}
	if !strings.Contains(nonPrivacy, "203.0.113.55") {
		t.Fatalf("expected non-privacy view to show dial address:\n%s", nonPrivacy)
	}

	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	privacyView := m.View()
	for _, sensitive := range []string{"203.0.113.55", "secret.corp", secretTok} {
		if strings.Contains(privacyView, sensitive) {
			t.Fatalf("privacy view leaked %q in daemonSyncErr banner:\n%s", sensitive, privacyView)
		}
	}
}

func TestClientFilterEditingPrecedesPendingConfirmPrompts(t *testing.T) {
	t.Parallel()

	t.Run("update_prompt_while_filtering_proxy_then_enter_and_confirm", func(t *testing.T) {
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
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		fc.LogStore().Logger("client").Info("proxy tunnel ready")
		fc.LogStore().Logger("client").Info("dns lookup ok")

		m := NewModel(fc, Options{
			Version:       "v1.0.0",
			NoUpdateCheck: true,
			Updater:       fu,
		})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
		m = next.(Model)

		// Press 'u' to start manual update check, then '/' to enter filter editing before check answers.
		next, checkCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
		m = next.(Model)
		if checkCmd == nil {
			t.Fatal("expected manual update check cmd on 'u'")
		}
		next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
		m = next.(Model)
		if cmd != nil {
			t.Fatalf("expected nil cmd entering filter editing, got %v", cmd)
		}

		// Deliver update-available result while filter editing is active.
		next, _ = m.Update(checkCmd())
		m = next.(Model)
		if !strings.Contains(footerToastLine(m.View()), "Update to v1.6.0? [y/N]") {
			t.Fatalf("expected update confirm prompt in footer:\n%s", m.View())
		}

		// Typing "proxy" (including 'y') must update the filter, NOT trigger update install.
		for _, r := range "proxy" {
			next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
			m = next.(Model)
			if cmd != nil {
				t.Fatalf("typing %q during filter editing returned unexpected cmd", r)
			}
		}
		if fu.updateCount() != 0 {
			t.Fatalf("typing 'proxy' into filter triggered Update (%d calls)", fu.updateCount())
		}
		view := m.View()
		if !strings.Contains(view, "filter: /proxy_") {
			t.Fatalf("expected active filter query 'proxy' in view:\n%s", view)
		}
		if !strings.Contains(view, "proxy tunnel ready") || strings.Contains(view, "dns lookup ok") {
			t.Fatalf("expected log list filtered to 'proxy':\n%s", view)
		}
		if !strings.Contains(footerToastLine(view), "Update to v1.6.0? [y/N]") {
			t.Fatalf("expected update prompt to remain pending in footer:\n%s", view)
		}

		// Enter leaves filter editing with filter applied while keeping prompt pending.
		next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		m = next.(Model)
		if cmd != nil {
			t.Fatal("expected nil cmd pressing Enter in filter editing")
		}
		afterEnter := m.View()
		if !strings.Contains(afterEnter, `filter="proxy"`) || strings.Contains(afterEnter, "filter: /proxy_") {
			t.Fatalf("expected Enter to apply filter and leave edit mode:\n%s", afterEnter)
		}
		if !strings.Contains(footerToastLine(afterEnter), "Update to v1.6.0? [y/N]") {
			t.Fatalf("expected update prompt to stay pending after Enter:\n%s", afterEnter)
		}

		// After leaving filter editing, 'y' answers the pending prompt.
		next, updCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		m = next.(Model)
		if updCmd == nil {
			t.Fatal("expected update install cmd when pressing 'y' after leaving filter editing")
		}
		next, _ = m.Update(updCmd())
		m = next.(Model)
		if fu.updateCount() != 1 {
			t.Fatalf("expected Update count 1 after confirming, got %d", fu.updateCount())
		}
	})

	t.Run("autostart_save_link_prompt_while_filtering_y_then_esc_leaves_filter_prompt_pending", func(t *testing.T) {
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
		fc := newFakeClient(client.ClientStatusSnapshot{
			State:      client.StateConnected,
			ServerAddr: "203.0.113.10:3389",
			SOCKSAddr:  "127.0.0.1:1080",
		})
		fc.LogStore().Logger("client").Info("y-matched event")
		fc.LogStore().Logger("client").Info("other event")

		const wantPrompt = "Save link (0600) to /home/alice/.config/rdp-broker/client.link & enable start on boot? [y/N]"
		openSavePromptWhileFiltering := func() Model {
			t.Helper()
			model := NewModel(fc, Options{
				NoUpdateCheck: true,
				Autostart:     AutostartOptions{Manager: svc},
			})
			next, _ := model.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
			model = next.(Model)

			// Do NOT preload autostart status; press 'b' then '/' before Status check returns.
			next, bootCmd := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
			model = next.(Model)
			if bootCmd == nil {
				t.Fatal("expected async autostart status cmd on 'b'")
			}
			next, cmd := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
			model = next.(Model)
			if cmd != nil {
				t.Fatalf("expected nil cmd entering filter editing, got %v", cmd)
			}

			// Deliver promptSave result while filter editing is active.
			next, _ = model.Update(bootCmd())
			model = next.(Model)
			if !strings.Contains(footerToastLine(model.View()), wantPrompt) {
				t.Fatalf("expected save-link confirm prompt in footer:\n%s", model.View())
			}

			// Typing 'y' must go into the filter and NOT call Enable.
			next, cmd = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
			model = next.(Model)
			if cmd != nil {
				t.Fatalf("typing 'y' during filter editing returned unexpected cmd")
			}
			if len(svc.enableCalls) != 0 {
				t.Fatalf("typing 'y' into filter must not call Enable, got %v", svc.enableCalls)
			}
			return model
		}

		m := openSavePromptWhileFiltering()
		view := m.View()
		if !strings.Contains(view, "filter: /y_") {
			t.Fatalf("expected active filter '/y_' in view:\n%s", view)
		}
		if !strings.Contains(view, "y-matched event") || strings.Contains(view, "other event") {
			t.Fatalf("expected log list filtered to 'y':\n%s", view)
		}
		if !strings.Contains(footerToastLine(view), wantPrompt) {
			t.Fatalf("expected save-link prompt to stay pending in footer:\n%s", view)
		}

		// Esc leaves filter editing and clears filter while keeping save-link prompt pending.
		next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
		m = next.(Model)
		if cmd != nil {
			t.Fatal("expected nil cmd pressing Esc in filter editing")
		}
		afterEsc := m.View()
		if strings.Contains(afterEsc, "filter: /") || strings.Contains(afterEsc, "filter=") {
			t.Fatalf("expected Esc to leave filter editing and clear filter:\n%s", afterEsc)
		}
		if !strings.Contains(afterEsc, "other event") {
			t.Fatalf("expected cleared filter to show all logs:\n%s", afterEsc)
		}
		if !strings.Contains(footerToastLine(afterEsc), wantPrompt) {
			t.Fatalf("expected save-link prompt to remain pending after Esc:\n%s", afterEsc)
		}
		if len(svc.enableCalls) != 0 {
			t.Fatalf("Enable must not be called on Esc, got %v", svc.enableCalls)
		}

		// After leaving filter editing, 'n' cancels the pending prompt.
		next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
		m = next.(Model)
		if cmd != nil || len(svc.enableCalls) != 0 {
			t.Fatalf("expected 'n' to cancel without Enable, got cmd=%v enableCalls=%v", cmd, svc.enableCalls)
		}
		if !strings.Contains(footerToastLine(m.View()), "✓ Start on boot cancelled") {
			t.Fatalf("expected cancel toast after 'n':\n%s", m.View())
		}

		// Re-open save-link prompt while filtering, Esc to leave filter editing, then second Esc cancels prompt.
		m2 := openSavePromptWhileFiltering()
		// First Esc: leaves filter editing & clears filter; prompt remains pending.
		next, _ = m2.Update(tea.KeyMsg{Type: tea.KeyEsc})
		m2 = next.(Model)
		if !strings.Contains(footerToastLine(m2.View()), wantPrompt) {
			t.Fatalf("expected prompt pending after first Esc:\n%s", m2.View())
		}
		// Second Esc: cancels pending prompt.
		next, _ = m2.Update(tea.KeyMsg{Type: tea.KeyEsc})
		m2 = next.(Model)
		if !strings.Contains(footerToastLine(m2.View()), "✓ Start on boot cancelled") {
			t.Fatalf("expected second Esc to cancel pending prompt:\n%s", m2.View())
		}

		// After leaving filter editing via Esc, 'y' confirms and calls Enable(true).
		m3 := openSavePromptWhileFiltering()
		next, _ = m3.Update(tea.KeyMsg{Type: tea.KeyEsc})
		m3 = next.(Model)
		next, enableCmd := m3.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		m3 = next.(Model)
		if enableCmd == nil {
			t.Fatal("expected Enable cmd when pressing 'y' after leaving filter editing")
		}
		next, _ = m3.Update(enableCmd())
		m3 = next.(Model)
		if len(svc.enableCalls) != 1 || !svc.enableCalls[0] {
			t.Fatalf("expected Enable(true) after confirming, got %v", svc.enableCalls)
		}
	})
}

func TestClientTUISpeedTestDispatchedInCmdNotUpdate(t *testing.T) {
	t.Parallel()

	fc := newFakeClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.55:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})
	fc.speedTestReport = client.SpeedTestReport{
		ServerAddr:     "203.0.113.55:3389",
		SingleDownload: client.ThroughputResult{Bytes: 5 * 1024 * 1024, Duration: time.Second, MBps: 5.0, Mbps: 40.0},
	}
	m := NewModel(fc, Options{NoUpdateCheck: true})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 42})
	m = next.(Model)

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = next.(Model)
	if fc.speedTestCalls != 0 {
		t.Fatalf("RunSpeedTest ran inside Update() before returned tea.Cmd executed (calls=%d)", fc.speedTestCalls)
	}
	if cmd == nil {
		t.Fatal("expected non-nil tea.Cmd on 's'")
	}
	for cmd != nil {
		msg := cmd()
		if msg == nil {
			break
		}
		next, cmd = m.Update(msg)
		m = next.(Model)
	}
	if fc.speedTestCalls != 1 {
		t.Fatalf("RunSpeedTest calls = %d, want 1", fc.speedTestCalls)
	}
	if !strings.Contains(m.View(), "5.00 MB/s") {
		t.Fatalf("expected speedtest result in view:\n%s", m.View())
	}
}

func TestTruncateANSIInvalidUTF8AndEscapes(t *testing.T) {
	t.Parallel()

	// Invalid 1-byte UTF-8 sequence between valid ASCII/multibyte runes must step by 1 byte, not 3.
	raw := "\x1b[31ma\xffébc\x1b[0m"
	if got := visibleRuneLen(raw); got != 5 {
		t.Fatalf("visibleRuneLen(%q) = %d, want 5", raw, got)
	}
	trunc := truncateANSI(raw, 4)
	want := "\x1b[31ma\ufffdé…\x1b[0m"
	if trunc != want {
		t.Fatalf("truncateANSI(%q, 4) = %q, want %q", raw, trunc, want)
	}
	if got := truncateANSI("\x1b[32mhi\x1b[0m", 5); got != "\x1b[32mhi\x1b[0m" {
		t.Fatalf("truncateANSI short string = %q", got)
	}
}

func TestClientTUISanitizesSpeedTestHeaderAndConfirmPrompt(t *testing.T) {
	t.Parallel()

	const secret = "tui-secret-tok"
	fc := newFakeClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "203.0.113.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})
	fc.LogStore().Redactor().RegisterSecretString(secret)

	m := NewModel(fc, Options{
		Version:       "v1.0.0+" + secret + "\x1b[31m",
		NoUpdateCheck: true,
		Autostart: AutostartOptions{
			Manager: &fakeAutostartManager{
				status: autostart.Status{
					Supported:     true,
					NeedsSaveLink: true,
					SaveLinkPath:  "/tmp/" + secret + "\x1b]52;c;evil\x07/client.link",
				},
			},
		},
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = next.(Model)

	m.showSpeedTest = true
	m.speedRunning = true
	m.speedProgress = client.SpeedTestProgress{Phase: 1, Total: 4, Message: "download+" + secret + "\x1b[2J"}
	next, cmdB := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	m = next.(Model)
	if cmdB != nil {
		next, _ = m.Update(cmdB())
		m = next.(Model)
	}

	view := m.View()
	if strings.Contains(view, secret) {
		t.Fatalf("client TUI View() leaked secret:\n%s", view)
	}
	for _, esc := range []string{"\x1b[31m", "\x1b[2J", "\x1b]52", "\x07"} {
		if strings.Contains(view, esc) {
			t.Fatalf("client TUI View() contained unescaped control sequence %q:\n%s", esc, view)
		}
	}
}

func TestSetupTraceInDashboard(t *testing.T) {
	f := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected,
		Streams:       []client.StreamSnapshot{{ID: 1, Setup: transport.StreamSetup{Attempts: 2, SessionID: 0x10203040, Stage: "ready", Retry: "queue", Open: 2 * time.Second}}},
		RecentStreams: []client.RecentStreamSnapshot{{ID: 2, Setup: transport.StreamSetup{Stage: "status", Attempts: 1, SessionID: 0xff, Status: 15 * time.Second}}, {ID: 3, Setup: transport.StreamSetup{Stage: "private-field", Retry: "private-field"}}},
	})
	m := NewModel(f, Options{})
	m = applyKey(t, m, setupKey("i"))
	for _, s := range []string{"s=10203040 ready 2s ×2/queue", "s=000000ff status 15s"} {
		if !strings.Contains(m.View(), s) {
			t.Fatalf("missing %q", s)
		}
	}
	if strings.Contains(m.View(), "private-field") {
		t.Fatal("unvalidated remote timing data")
	}
}

func TestNarrowClientViewShowsFailureBeforeDestination(t *testing.T) {
	fc := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnected, RecentStreams: []client.RecentStreamSnapshot{{ID: 41, Target: strings.Repeat("a", 120), Outcome: "error", Error: "deadline exceeded", Setup: transport.StreamSetup{SessionID: 23, Attempts: 1, Stage: "status", Status: 15 * time.Second}}}})
	m := NewModel(fc, Options{})
	small, _ := m.Update(tea.WindowSizeMsg{Width: 64, Height: 24})
	if !strings.Contains(small.View(), "s=00000017 status 15s  error") {
		t.Fatal("failure not visible at narrow width")
	}
}

func TestDashboardShowsCurrentApplicationProtocols(t *testing.T) {
	for _, tc := range []struct {
		state client.ConnectionState
		udp   client.DatagramStatus
		want  string
	}{
		{client.StateConnected, client.DatagramSupported, "apps=TCP + UDP"},
		{client.StateConnected, client.DatagramUnsupported, "TCP only, upgrade server for UDP"},
		{client.StateConnected, client.DatagramLocalOnly, "UDP requires loopback"},
		{client.StateConnected, "", "CONNECTED (TCP)"},
		{client.StateDisconnected, client.DatagramSupported, "DISCONNECTED"},
	} {
		m := NewModel(newFakeClient(client.ClientStatusSnapshot{State: tc.state, Datagrams: tc.udp}), Options{})
		next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 29})
		view := next.(Model).View()
		if !strings.Contains(view, tc.want) || (tc.state != client.StateConnected && strings.Contains(view, "TCP + UDP")) {
			t.Fatalf("wanted %q for %v: %s", tc.want, tc.state, view)
		}
		if tc.state == client.StateConnected && !strings.Contains(view, "CONNECTED (TCP)") {
			t.Fatalf("lost the transport when showing application protocol support:\n%s", view)
		}
	}
}

func TestModelInitAttachModeHydratesLogsWithoutOverlappingTick(t *testing.T) {
	t.Parallel()

	fc := newFakeAttachClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "198.51.100.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})
	m := NewModel(fc, Options{NoUpdateCheck: true})

	initCmd := m.Init()
	if initCmd == nil {
		t.Fatal("expected Init() command in attach mode")
	}

	next, tickCmd := m.Update(tickMsg(time.Now()))
	m = next.(Model)
	if tickCmd != nil {
		msg := tickCmd()
		if batch, ok := msg.(tea.BatchMsg); ok {
			for _, sub := range batch {
				if sub == nil {
					continue
				}
				if _, isSync := sub().(remoteSyncMsg); isSync {
					t.Fatal("tick started an overlapping remoteSyncMsg while Init() sync was in flight")
				}
			}
		} else if _, isSync := msg.(remoteSyncMsg); isSync {
			t.Fatal("tick started an overlapping remoteSyncMsg while Init() sync was in flight")
		}
	}

	fc.LogStore().Logger("client").Info("hydrated-from-init-sync")
	var gotSyncMsg *remoteSyncMsg
	var collect func(tea.Cmd)
	collect = func(c tea.Cmd) {
		if c == nil {
			return
		}
		switch msg := c().(type) {
		case tea.BatchMsg:
			for _, sub := range msg {
				collect(sub)
			}
		case remoteSyncMsg:
			cp := msg
			gotSyncMsg = &cp
		}
	}
	collect(initCmd)
	if gotSyncMsg == nil {
		t.Fatal("Init() in attach mode did not schedule remoteSyncMsg")
	}
	if fc.syncCalls != 1 {
		t.Fatalf("syncCalls = %d, want 1", fc.syncCalls)
	}

	next, _ = m.Update(*gotSyncMsg)
	m = next.(Model)
	if len(m.logs) == 0 || !strings.Contains(m.logs[len(m.logs)-1].Message, "hydrated-from-init-sync") {
		t.Fatalf("logs did not hydrate after Init() remoteSyncMsg: %+v", m.logs)
	}

	m = applyAttachTick(t, m)
	if fc.syncCalls != 2 {
		t.Fatalf("syncCalls after follow-up tick = %d, want 2", fc.syncCalls)
	}
}

func TestModelZeroValueInitAndCopiedSyncGuard(t *testing.T) {
	t.Parallel()

	var zero Model
	if cmd := zero.Init(); cmd == nil {
		t.Fatal("expected zero-value Model.Init() to return tick command without panicking")
	}
	nextZero, _ := zero.Update(tickMsg(time.Now()))
	if _, ok := nextZero.(Model); !ok {
		t.Fatalf("unexpected model type %T", nextZero)
	}

	fc := newFakeAttachClient(client.ClientStatusSnapshot{
		State:      client.StateConnected,
		ServerAddr: "198.51.100.10:3389",
		SOCKSAddr:  "127.0.0.1:1080",
	})
	m1 := NewModel(fc, Options{NoUpdateCheck: true})
	m2 := m1

	initCmd := m1.Init()
	if initCmd == nil {
		t.Fatal("expected Init() command on attach model")
	}
	if syncCmd := m2.startRemoteSyncCmd(); syncCmd != nil {
		t.Fatal("copied model started overlapping sync while original Init() sync was in flight")
	}

	var gotSyncMsg *remoteSyncMsg
	var collect func(tea.Cmd)
	collect = func(c tea.Cmd) {
		if c == nil {
			return
		}
		switch msg := c().(type) {
		case tea.BatchMsg:
			for _, sub := range msg {
				collect(sub)
			}
		case remoteSyncMsg:
			cp := msg
			gotSyncMsg = &cp
		}
	}
	collect(initCmd)
	if gotSyncMsg == nil {
		t.Fatal("expected remoteSyncMsg from Init()")
	}
	next, _ := m2.Update(*gotSyncMsg)
	m2 = next.(Model)
	if syncCmd := m1.startRemoteSyncCmd(); syncCmd == nil {
		t.Fatal("expected original model to allow sync after copied model cleared syncInFlight")
	}
}
