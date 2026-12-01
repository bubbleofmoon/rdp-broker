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
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

type fakeClient struct {
	mu       sync.Mutex
	snap     client.ClientStatusSnapshot
	logStore *obs.LogStore

	setTransportCalls []transport.TransportMode
	setMaxMbpsCalls   []int
	reconnectCalls    int
	setLogLevelCalls  []string
	preflightCalls    int
	exportCalls       []client.DiagnosticBundleOptions

	setTransportErr error
	setMaxMbpsErr   error
	reconnectErr    error
	setLogLevelErr  error
	exportErr       error
	exportPath      string
	preflightReport client.PreflightReport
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

func (f *fakeClient) SetTransportMode(mode transport.TransportMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setTransportCalls = append(f.setTransportCalls, mode)
	if f.setTransportErr != nil {
		return f.setTransportErr
	}
	f.snap.ConfiguredTransport = mode
	return nil
}

func (f *fakeClient) SetMaxMbps(mbps int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setMaxMbpsCalls = append(f.setMaxMbpsCalls, mbps)
	if f.setMaxMbpsErr != nil {
		return f.setMaxMbpsErr
	}
	f.snap.MaxMbps = mbps
	if mbps == 0 {
		f.snap.RateCeilingBps = 0
	} else {
		f.snap.RateCeilingBps = uint32(mbps * 125_000)
	}
	return nil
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
		Timestamp:           time.Now(),
		State:               client.StateConnectedUDP,
		StateReason:         "UDP data plane healthy",
		ServerAddr:          "203.0.113.10:3389",
		SOCKSAddr:           "127.0.0.1:1080",
		CertPins:            []string{"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		ConfiguredTransport: transport.TransportAuto,
		ActiveTransport:     "UDP",
		SessionIDHex:        "deadbeef",
		ConnectedAt:         time.Now().Add(-30 * time.Second),
		TCPRTT:              22 * time.Millisecond,
		UDPCoverRTT:         18 * time.Millisecond,
		LatestUDPRTT:        20 * time.Millisecond,
		MinRTT:              16 * time.Millisecond,
		FailoverThreshold:   180 * time.Millisecond,
		AutoSlowThreshold:   150 * time.Millisecond,
		MaxMbps:             50,
		RateCeilingBps:      50 * 125_000,
		ActiveRateBps:       38 * 125_000,
		ActiveRateMbps:      38.0,
		FECData:             10,
		FECParity:           3,
		FEC:                 "10:3",
		Hop: client.HopStatusSnapshot{
			Status:      "active",
			Enabled:     true,
			PortMin:     42000,
			PortMax:     42099,
			HopSeconds:  10,
			Bucket:      42,
			CurrentPort: 42017,
		},
		ActiveStreams: 1,
		TotalStreams:  5,
		Streams: []client.StreamSnapshot{
			{
				ID:       1,
				Target:   "example.org:443",
				Plane:    "UDP",
				Duration: 4 * time.Second,
				BytesTX:  2048,
				BytesRX:  8192,
			},
		},
		UDPBytesTX: 2048,
		UDPBytesRX: 8192,
	}

	fc := newFakeClient(baseSnap)
	m := NewModel(fc, Options{})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 38})
	m = next.(Model)

	// Feed a second tick with increased bytes so sparklines record samples.
	snap2 := baseSnap
	snap2.Timestamp = baseSnap.Timestamp.Add(500 * time.Millisecond)
	snap2.UDPBytesTX = 102048
	snap2.UDPBytesRX = 208192
	snap2.LatestUDPRTT = 24 * time.Millisecond
	fc.setSnapshot(snap2)
	next, _ = m.Update(tickMsg(snap2.Timestamp))
	m = next.(Model)

	viewUDP := m.View()
	for _, want := range []string{
		"CONNECTED",
		"UDP",
		"UDP data plane healthy",
		"203.0.113.10:3389",
		"deadbeef",
		"22ms",
		"24ms",
		"16ms",
		"180ms",
		"38.0",
		"50 Mbps",
		"10:3",
		"42000-42099",
		"42017",
		"example.org:443",
	} {
		if !strings.Contains(viewUDP, want) {
			t.Fatalf("UDP view missing %q:\n%s", want, viewUDP)
		}
	}

	// State 2a: Auto slow-UDP -> TCP.
	snapAutoTCP := baseSnap
	snapAutoTCP.State = client.StateConnectedTCPAuto
	snapAutoTCP.ActiveTransport = "TCP"
	snapAutoTCP.StateReason = "UDP cover RTT 210ms > auto threshold 150ms"
	fc.setSnapshot(snapAutoTCP)
	next, _ = m.Update(tickMsg(time.Now()))
	m = next.(Model)
	viewAutoTCP := m.View()
	if !strings.Contains(viewAutoTCP, "TCP") || !strings.Contains(viewAutoTCP, "210ms > auto threshold 150ms") {
		t.Fatalf("Auto TCP view missing expected status/reason:\n%s", viewAutoTCP)
	}

	// State 2b: TCP failover.
	snapFailover := baseSnap
	snapFailover.State = client.StateConnectedTCPFailover
	snapFailover.ActiveTransport = "TCP"
	snapFailover.FailoverCount = 2
	snapFailover.StateReason = "3 consecutive probe timeouts"
	fc.setSnapshot(snapFailover)
	next, _ = m.Update(tickMsg(time.Now()))
	m = next.(Model)
	viewFailover := m.View()
	if !strings.Contains(viewFailover, "FAILOVER") || !strings.Contains(viewFailover, "3 consecutive probe timeouts") {
		t.Fatalf("Failover view missing expected status/reason:\n%s", viewFailover)
	}

	// State 3: Connecting.
	snapConn := baseSnap
	snapConn.State = client.StateConnecting
	snapConn.ActiveTransport = ""
	snapConn.StateReason = "connecting to 203.0.113.10:3389"
	fc.setSnapshot(snapConn)
	next, _ = m.Update(tickMsg(time.Now()))
	m = next.(Model)
	viewConn := m.View()
	if !strings.Contains(viewConn, "CONNECTING") {
		t.Fatalf("Connecting view missing CONNECTING:\n%s", viewConn)
	}

	// State 4: Error / blocked with remediation guidance.
	snapErr := baseSnap
	snapErr.State = client.StateError
	snapErr.ActiveTransport = ""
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
}

func TestTUIModelHotkeysControls(t *testing.T) {
	t.Parallel()

	fc := newFakeClient(client.ClientStatusSnapshot{
		State:               client.StateConnectedUDP,
		ConfiguredTransport: transport.TransportAuto,
		MaxMbps:             10,
	})
	m := NewModel(fc, Options{})

	// 'm' cycles auto -> udp -> tcp -> auto.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'m'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'m'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'m'}})
	if len(fc.setTransportCalls) != 3 ||
		fc.setTransportCalls[0] != transport.TransportUDP ||
		fc.setTransportCalls[1] != transport.TransportTCP ||
		fc.setTransportCalls[2] != transport.TransportAuto {
		t.Fatalf("SetTransportMode calls = %v, want [udp tcp auto]", fc.setTransportCalls)
	}

	// '+' / '-' adjust MaxMbps in ±5 steps and clamp at 0.
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'+'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'-'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'-'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'-'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'-'}})
	if len(fc.setMaxMbpsCalls) != 5 ||
		fc.setMaxMbpsCalls[0] != 15 ||
		fc.setMaxMbpsCalls[1] != 10 ||
		fc.setMaxMbpsCalls[2] != 5 ||
		fc.setMaxMbpsCalls[3] != 0 ||
		fc.setMaxMbpsCalls[4] != 0 {
		t.Fatalf("SetMaxMbps calls = %v, want [15 10 5 0 0]", fc.setMaxMbpsCalls)
	}
	if !strings.Contains(m.View(), "unlimited") {
		t.Fatalf("expected unlimited ceiling in view after clamping to 0:\n%s", m.View())
	}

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
		State:      client.StateConnectedUDP,
		ServerAddr: "203.0.113.55:3389",
		UDPAddr:    "203.0.113.56:4433",
		SOCKSAddr:  "127.0.0.1:1080",
		CertPins:   []string{"sha256:" + pinHex},
		Streams: []client.StreamSnapshot{
			{ID: 1, Target: "secret-target.corp:443", Plane: "UDP"},
		},
		RecentStreams: []client.RecentStreamSnapshot{
			{ID: 9, Target: "recent-secret.corp:8443", Plane: "TCP", Duration: 120 * time.Millisecond, BytesTX: 512, BytesRX: 1024, Outcome: "closed", ClosedAt: time.Now()},
		},
	})
	fc.LogStore().Logger("client").Info("connected to peer",
		"server", "203.0.113.55:3389",
		"cert_pin", "sha256:"+pinHex,
		"target", "secret-log.internal:8443",
	)
	fc.preflightReport = client.PreflightReport{
		ServerAddr:    "203.0.113.55:3389",
		Transport:     "auto",
		PresentedPin:  "sha256:" + pinHex,
		TotalDuration: 15 * time.Millisecond,
		Stages: []client.PreflightStage{
			{Number: 1, Name: "TCP Dial", Status: client.PreflightPass, Duration: 3 * time.Millisecond, Detail: "connected to 203.0.113.55:3389"},
			{Number: 2, Name: "X.224 CR/CC", Status: client.PreflightPass, Duration: 4 * time.Millisecond, Detail: "selectedProtocol=0x2"},
			{Number: 3, Name: "uTLS + Cert Pin", Status: client.PreflightFail, Duration: 5 * time.Millisecond, Detail: "pin mismatch presented=sha256:" + pinHex, Remediation: "update -pin"},
			{Number: 4, Name: "Knock + Session Grant", Status: client.PreflightSkip, Detail: "skipped"},
			{Number: 5, Name: "UDP Cover Handshake", Status: client.PreflightSkip, Detail: "skipped"},
			{Number: 6, Name: "SOCKS5 Target Dial", Status: client.PreflightSkip, Detail: "skipped"},
		},
	}

	m := NewModel(fc, Options{Version: "v5-test"})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 42})
	m = next.(Model)

	// 'd' opens drawer immediately in running state, then shows stages when cmd completes.
	next, dCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = next.(Model)
	if !strings.Contains(m.View(), "Running 6-stage preflight check") {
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

func TestTUIModelLogsFilterPauseHelpResizeAndQuit(t *testing.T) {
	t.Parallel()

	fc := newFakeClient(client.ClientStatusSnapshot{State: client.StateConnectedUDP})
	fc.LogStore().Logger("client").Info("alpha tcp event")
	fc.LogStore().Logger("client").Info("beta udp event")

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
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	filteredView := m.View()
	if !strings.Contains(filteredView, "beta udp event") || strings.Contains(filteredView, "alpha tcp event") {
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
		snap:     client.ClientStatusSnapshot{State: client.StateConnectedUDP},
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
		State: client.StateConnectedUDP,
		RecentStreams: []client.RecentStreamSnapshot{
			{
				ID:       4,
				Target:   "completed.example.org:443",
				Plane:    "UDP",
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
	for _, want := range []string{"Recent Streams (1)", "completed.example.org:443", "UDP", "closed"} {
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
