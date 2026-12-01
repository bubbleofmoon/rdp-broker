package tui

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

type fakeClient struct {
	mu       sync.Mutex
	snap     client.ClientStatusSnapshot
	logStore *obs.LogStore

	reconnectCalls   int
	setLogLevelCalls []string
	preflightCalls   int
	speedTestCalls   int
	exportCalls      []client.DiagnosticBundleOptions

	reconnectErr    error
	setLogLevelErr  error
	exportErr       error
	exportPath      string
	preflightReport client.PreflightReport
	speedTestReport client.SpeedTestReport
	speedTestBlock  chan struct{}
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

func (f *fakeClient) RunSpeedTest(ctx context.Context, _ client.SpeedTestOptions, onProgress func(client.SpeedTestProgress)) client.SpeedTestReport {
	f.mu.Lock()
	f.speedTestCalls++
	block := f.speedTestBlock
	rep := f.speedTestReport
	f.mu.Unlock()

	if onProgress != nil {
		onProgress(client.SpeedTestProgress{Phase: 1, Total: 4, Message: "Latency probe..."})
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

	viewTCP := m.View()
	for _, want := range []string{
		"CONNECTED (TCP)",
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
