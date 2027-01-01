package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

func TestDashboardDetailsNavigation(t *testing.T) {
	server := trafficFixture(2)
	server.snap.Traffic.StorageError = true
	pin := server.snap.CertPin
	snap := client.ClientStatusSnapshot{
		State: client.StateConnected, ServerAddr: "edge.example:3389", SOCKSAddr: "127.0.0.1:1080",
		ConnectedAt: time.Now().Add(-time.Minute), CertPins: []string{pin}, SessionIDHex: "001234ab",
		TCPRTT: 27 * time.Millisecond, ActiveStreams: 1, BytesTX: 1024, BytesRX: 2048,
		SOCKS5Errors: client.SOCKS5ErrorCounters{Handshake: 3},
		Streams:      []client.StreamSnapshot{{ID: 7, Target: "test.example:443", Setup: transport.StreamSetup{SessionID: 0x10203040, Attempts: 1, Stage: "ready"}}},
	}
	opts := Options{NoUpdateCheck: true, Version: strings.Repeat("界", 80)}
	for _, tc := range []struct {
		model                                tea.Model
		status, warning, diagnostic, address string
	}{
		{NewModel(newFakeClient(snap), opts), "CONNECTED", "SOCKS5 errors 3", "handshake=3", "edge.example"},
		{NewServerModel(server, opts), "LISTENING", "NOT SAVED", "expires=2027-06-15", server.snap.PublicHost},
	} {
		for _, width := range []int{60, 80} {
			m := navigateUI(t, tc.model, tea.WindowSizeMsg{Width: width, Height: 16})
			check := func(parts ...string) {
				t.Helper()
				view := m.View()
				if lipgloss.Width(view) > width || lipgloss.Height(view) > 16 {
					t.Fatalf("overflow at %dx16:\n%s", width, view)
				}
				for _, part := range parts {
					if !strings.Contains(view, part) {
						t.Fatalf("missing %q:\n%s", part, view)
					}
				}
			}
			check(tc.status, tc.warning, "FOREGROUND", "uptime=", "1.00 KiB", "2.00 KiB", "Logs", "[i] details")
			for _, hidden := range []string{tc.diagnostic, "pin=", "Knocks:", "Decoy splices:", "TCP handshake", "Active Streams"} {
				if strings.Contains(m.View(), hidden) {
					t.Fatalf("unexpected %q on dashboard:\n%s", hidden, m.View())
				}
			}
			m = navigateUI(t, m, "/", "needle", tea.KeyEnter, "p")
			m = navigateUI(t, m, pointAt(t, m, "[i] details", tea.MouseButtonLeft))
			check("Details", tc.diagnostic, tc.address, "[Esc] back")
			if !strings.Contains(strings.Join(strings.Fields(m.View()), ""), pin) {
				t.Fatalf("incomplete pin:\n%s", m.View())
			}
			m = navigateUI(t, m, pointAt(t, m, "[Esc] back", tea.MouseButtonLeft))
			check("[PAUSED]", `filter="needle"`)
			m = navigateUI(t, m, tea.KeyRight, "details", tea.KeyEnter)
			check(tc.diagnostic)
			m = navigateUI(t, m, "x")
			check("PRIVACY ON", tc.diagnostic)
			for _, secret := range []string{tc.address, "test.example", pin[7:21], snap.SessionIDHex, "#7", "10203040", "127.0.0.1"} {
				if strings.Contains(m.View(), secret) {
					t.Fatalf("privacy exposed %q:\n%s", secret, m.View())
				}
			}
			m = navigateUI(t, m, tea.KeyEsc)
			check(tc.status, "[PAUSED]", `filter="needle"`)
			m = navigateUI(t, m, "i")
			check("Details", tc.diagnostic)
			m = navigateUI(t, m, "i")
			check(tc.status, "Logs")
		}
	}
}

func TestClientDetailsPaging(t *testing.T) {
	snap := client.ClientStatusSnapshot{State: client.StateConnected, TCPRTT: 21 * time.Millisecond, CertPins: []string{testServerSnapshot().CertPin}}
	for id := uint64(1); id <= 4; id++ {
		snap.Streams = append(snap.Streams, client.StreamSnapshot{ID: id, Target: "active.example:443"})
		snap.RecentStreams = append(snap.RecentStreams, client.RecentStreamSnapshot{ID: id + 4, Outcome: "closed", Target: "recent.example:443"})
	}
	m := navigateUI(t, NewModel(newFakeClient(snap), Options{NoUpdateCheck: true}), tea.WindowSizeMsg{Width: 60, Height: 16}, "i")
	if !strings.Contains(m.View(), "TCP handshake estimate   21ms") || strings.Contains(m.View(), "RTT") || strings.Contains(m.View(), "█") {
		t.Fatalf("misleading TCP estimate:\n%s", m.View())
	}
	m = navigateUI(t, m, pointAt(t, m, "[Tab] next page", tea.MouseButtonLeft))
	if !strings.Contains(m.View(), "recent.example:443") || lipgloss.Height(m.View()) > 16 {
		t.Fatalf("missing streams on next page:\n%s", m.View())
	}
	m = navigateUI(t, m, tea.KeyTab)
	if !strings.Contains(m.View(), "TCP handshake estimate") {
		t.Fatalf("paging did not wrap:\n%s", m.View())
	}
}

func TestDetailsKeyHonorsEditingAndConfirmation(t *testing.T) {
	opts := Options{NoUpdateCheck: true}
	c := newFakeAttachClient(client.ClientStatusSnapshot{})
	m := navigateUI(t, NewModel(c, opts), "/", "i")
	if !strings.Contains(m.View(), "filter: /i_") {
		t.Fatalf("filter lost i:\n%s", m.View())
	}
	m = navigateUI(t, m, tea.KeyEsc, "i", "Q", "i")
	if !strings.Contains(m.View(), "Stop background daemon? [y/N]") {
		t.Fatalf("shortcut interrupted confirmation:\n%s", m.View())
	}
	m = navigateUI(t, m, tea.KeyEnter)
	if c.shutdownCalls != 0 || !strings.Contains(m.View(), "Logs") {
		t.Fatal("confirmation did not default to cancel")
	}
	server := testServerSnapshot()
	server.PublicHost, server.LinkAvailable = "", false
	sm := applyServerKey(t, NewServerModel(newFakeServerBackend(server, "secret"), opts), setupKey("v"))
	m = navigateUI(t, sm, "i")
	if !strings.Contains(m.View(), "Public host[:port]: i_") {
		t.Fatalf("host editor lost i:\n%s", m.View())
	}
}

func TestShortDashboardPreservesErrors(t *testing.T) {
	errText := strings.Repeat("超时", 120) + " server error tail"
	opts := Options{NoUpdateCheck: true}
	size := tea.WindowSizeMsg{Width: 60, Height: 16}
	m := navigateUI(t, NewModel(newFakeClient(client.ClientStatusSnapshot{
		State: client.StateError, LastErrorCategory: "cert_pin", StateReason: errText,
		ServerAddr: strings.Repeat("host", 60), SOCKSAddr: "127.0.0.1:1080",
	}), opts), size)
	sm := navigateUI(t, NewServerModel(trafficFixture(2), opts), size, serverPollMsg{disconnected: true, errMsg: errText})
	for _, tc := range []struct {
		model           tea.Model
		status, warning string
	}{
		{m, "ERROR / BLOCKED", "Verify -pin"},
		{sm, "SERVER DISCONNECTED", "Last error"},
	} {
		view := tc.model.View()
		if lipgloss.Height(view) > size.Height || lipgloss.Width(view) > size.Width || !strings.Contains(view, tc.status) || !strings.Contains(view, tc.warning) || !strings.Contains(view, "[i] details") {
			t.Fatalf("long error hid the status or instructions:\n%s", view)
		}
		result := navigateUI(t, tc.model, "i")
		if !strings.Contains(result.View(), "server error tail") {
			result = navigateUI(t, result, tea.KeyTab)
			if !strings.Contains(result.View(), "server error tail") {
				t.Fatalf("full error unavailable in Details:\n%s", result.View())
			}
		}
	}
}

func TestShortHelpAndSummaryStayInView(t *testing.T) {
	opts := Options{NoUpdateCheck: true, Settings: &SetupSession{}, Unified: true}
	c := newFakeAttachClient(client.ClientStatusSnapshot{Version: "v0.7.5", State: client.StateConnected,
		ServerAddr: "edge.example:3389", SOCKSAddr: "127.0.0.1:1080", BytesRX: 2048, BytesTX: 1024,
		TCPRTT: 123 * time.Millisecond, PoolActive: 3, PoolSize: 8, ActiveStreams: 6,
	})
	s := trafficFixture(2)
	s.snap.SessionLimit = 8
	for _, tc := range []struct {
		m                       tea.Model
		status, notice, binding string
	}{
		{NewModel(c, opts), "CONNECTED", "Pool 3/8", "Stop background"},
		{NewServerModel(s, opts), "LISTENING", "Session limit", "Copy connection"},
	} {
		for _, size := range []tea.WindowSizeMsg{{Width: 48, Height: 13}, {Width: 60, Height: 16}, {Width: 80, Height: 24}} {
			m := navigateUI(t, tc.m, size)
			check := func(parts ...string) {
				t.Helper()
				v := m.View()
				if lipgloss.Width(v) > size.Width || lipgloss.Height(v) > size.Height {
					t.Fatalf("%T exceeds %dx%d\n%s", m, size.Width, size.Height, v)
				}
				for _, part := range parts {
					if !strings.Contains(v, part) {
						t.Fatalf("%T missing %q\n%s", m, part, v)
					}
				}
			}
			check(tc.status, tc.notice, "1.00 KiB", "2.00 KiB", "[i] details", "Actions")
			m = navigateUI(t, m, "?")
			var seen string
			for range 8 {
				check("Keybindings", "Logs", "[Esc] back")
				seen += m.View()
				if !strings.Contains(m.View(), "[Tab]") {
					break
				}
				m = navigateUI(t, m, pointAt(t, m, "[Tab]", tea.MouseButtonLeft))
			}
			if !strings.Contains(seen, tc.binding) {
				t.Fatalf("missing %q in paged help", tc.binding)
			}
			m = navigateUI(t, m, tea.KeyEsc)
			check(tc.status, "[i] details")
		}
	}
}

func TestFilterFollowsPrivacy(t *testing.T) {
	f := newFakeClient(client.ClientStatusSnapshot{})
	f.LogStore().Redactor().RegisterSecretString("fixture-secret")
	m := navigateUI(t, NewModel(f, Options{NoUpdateCheck: true}), "/", "fixture-secret")
	if strings.Contains(m.View(), "fixture-secret") {
		t.Fatal("filter editor exposed a secret")
	}
	m = navigateUI(t, m, tea.KeyEsc, "/", "edge.example:3389", tea.KeyEnter, "x")
	if strings.Contains(m.View(), "edge.example") {
		t.Fatal("privacy exposed the filter text")
	}
}

func TestPanelBodyAcceptsWheelWithoutClickingThrough(t *testing.T) {
	opts := Options{NoUpdateCheck: true}
	for _, origin := range []tea.Model{
		NewModel(newFakeClient(client.ClientStatusSnapshot{ServerAddr: "edge.example:3389", SOCKSAddr: "127.0.0.1:1080", CertPins: []string{testServerSnapshot().CertPin}}), opts),
		NewServerModel(trafficFixture(2), opts),
	} {
		m := navigateUI(t, origin, tea.WindowSizeMsg{Width: 48, Height: 13}, "i")
		m = navigateUI(t, m, pointAt(t, m, "pin=", tea.MouseButtonLeft))
		if !strings.Contains(m.View(), "Details   1/") {
			t.Fatalf("clicking the panel body navigated away:\n%s", m.View())
		}
		m = navigateUI(t, m, pointAt(t, m, "pin=", tea.MouseButtonWheelDown))
		if !strings.Contains(m.View(), "Details   2/") {
			t.Fatalf("wheel did not advance the page:\n%s", m.View())
		}
		m = navigateUI(t, m, tea.KeyShiftTab)
		if !strings.Contains(m.View(), "pin=") {
			t.Fatal("reverse paging lost the first page")
		}
		m = navigateUI(t, m, tea.KeyPgDown, tea.WindowSizeMsg{Width: 100, Height: 32})
		if !strings.Contains(m.View(), "pin=") || strings.Contains(m.View(), "[Tab]") {
			t.Fatalf("resized panel kept invalid pagination:\n%s", m.View())
		}
	}
}

func TestServerLimitsTakePriorityAndKeepFallbackReason(t *testing.T) {
	f := trafficFixture(2)
	f.snap.SessionLimit = 8
	f.snap.PendingConns.InUse = f.snap.PendingConns.Capacity
	f.snap.FallbackConns.InUse = f.snap.FallbackConns.Capacity
	f.snap.Knocks.PersistError = 12
	f.snap.BBRRequested, f.snap.BBRUnavailable, f.snap.BBRActive, f.snap.BBRReason = true, true, 2, server.BBRDenied
	m := navigateUI(t, NewServerModel(f, Options{NoUpdateCheck: true}), tea.WindowSizeMsg{Width: 48, Height: 13})
	if v := m.View(); !strings.Contains(v, "Session limit reached") || !strings.Contains(v, "+4") || lipgloss.Height(v) > 13 {
		t.Fatalf("lost the active limit or number of additional alerts:\n%s", v)
	}
	m = navigateUI(t, m, "i")
	var all string
	for range 5 {
		all += m.View()
		m = navigateUI(t, m, tea.KeyTab)
	}
	for _, alert := range []string{"Pending limit", "Fallback limit", "Knock storage errors 12", "Blocked outbound 6", "permissions"} {
		if !strings.Contains(all, alert) {
			t.Errorf("missing %q in details", alert)
		}
	}
}

func TestActionSearchRespectsTerminalWidthAndPrivacy(t *testing.T) {
	f := newFakeClient(client.ClientStatusSnapshot{})
	f.LogStore().Redactor().RegisterSecretString("fixture-secret")
	m := navigateUI(t, NewModel(f, Options{}), tea.WindowSizeMsg{Width: 48, Height: 13}, "x", "i", tea.KeyRight, "fixture-secret")
	if strings.Contains(m.View(), "fixture-secret") {
		t.Fatal("action search displayed registered secret")
	}
	m = navigateUI(t, m, tea.KeyCtrlU, strings.Repeat("界", 40))
	if lipgloss.Width(m.View()) > 48 {
		t.Fatal("wide action query broke the panel layout")
	}
}

func TestDashboardKeepsStatusWithConcurrentAlerts(t *testing.T) {
	snap := client.ClientStatusSnapshot{
		State: client.StateError, LastErrorCategory: "cert_pin", StateReason: "Certificate mismatch",
		HistoryError: true, ServerAddr: "edge.example:3389", SOCKSAddr: "127.0.0.1:1080",
		PoolSize: 8, BytesTX: 256 << 30, BytesRX: 1023 << 30, ReconnectCount: 5,
		SOCKS5Errors:  client.SOCKS5ErrorCounters{Transport: 6},
		RecentStreams: []client.RecentStreamSnapshot{{ID: 41, Outcome: "error", Error: "deadline exceeded"}},
	}
	m := navigateUI(t, NewModel(newFakeAttachClient(snap), Options{Unified: true, ServiceUpdate: true, NoUpdateCheck: true}),
		tea.WindowSizeMsg{Width: 48, Height: 13}, "x")
	v := m.View()
	if lipgloss.Width(v) > 48 || lipgloss.Height(v) > 13 {
		t.Errorf("concurrent notices displaced connection status:\n%s", v)
	}
	for _, want := range []string{"ERROR / BLOCKED", "HISTORY ERROR", "PRIVACY ON", "256.00 GiB", "1023.00 GiB", "Verify -pin", "[i] details"} {
		if !strings.Contains(v, want) {
			t.Errorf("missing %q:\n%s", want, v)
		}
	}
}

func TestLeavingPanelsDoesNotRevealLinkAgain(t *testing.T) {
	const secret = "test-link-drawer-secret"
	s := NewServerModel(newFakeServerBackend(testServerSnapshot(), secret), Options{NoUpdateCheck: true})
	s = navigateUI(t, s, tea.WindowSizeMsg{Width: 160, Height: 38}).(ServerModel)
	s = applyServerKey(t, s, setupKey("v"))
	s = applyServerKey(t, s, setupKey("m"))
	if !strings.Contains(s.View(), secret) {
		t.Fatal("link did not open")
	}
	for _, key := range []string{"?", "i"} {
		m := navigateUI(t, s, key, tea.KeyEsc)
		if v := m.View(); !strings.Contains(v, "Connection Link") || strings.Contains(v, secret) || !strings.Contains(v, "MASKED") {
			t.Errorf("%q restored an unmasked link", key)
		}
	}
}

func TestCompactDashboardPrioritizesTheSelectedServer(t *testing.T) {
	const address = "edge.example:3389"
	const name = "办公室"
	const local = "127.0.0.1:1080"
	session := &SetupSession{Options: SetupOptions{Servers: &profile.Store{}, CurrentServer: profile.SavedServer{Name: name, Address: address}}}
	f := newFakeAttachClient(client.ClientStatusSnapshot{ServerAddr: address, SOCKSAddr: local, State: client.StateConnected})
	m := navigateUI(t, NewModel(f, Options{Unified: true, Settings: session, NoUpdateCheck: true}), tea.WindowSizeMsg{Width: 48, Height: 13})
	for _, want := range []string{address, name, "[i] details", "[c] servers", "[q] detach"} {
		if !strings.Contains(m.View(), want) {
			t.Fatalf("missing %q in a short window:\n%s", want, m.View())
		}
	}
	m = navigateUI(t, m, "i")
	if !strings.Contains(m.View(), local) {
		t.Fatal("local listener missing from details")
	}
}

func TestServerHonorsSessionPrivacyFromFirstFrame(t *testing.T) {
	backend := trafficFixture(1)
	session := &SetupSession{Options: SetupOptions{Privacy: true}}
	s := NewServerModel(backend, Options{Settings: session, NoUpdateCheck: true})
	for _, m := range []tea.Model{s, navigateUI(t, s, "i"), navigateUI(t, s, "t")} {
		v := m.View()
		if !strings.Contains(v, "PRIVACY ON") {
			t.Errorf("privacy was not enabled when restoring the dashboard")
		}
		for _, hidden := range []string{backend.snap.PublicHost, backend.snap.ListenAddr, backend.snap.CertPin, "Windows 11"} {
			if strings.Contains(v, hidden) {
				t.Error("a private field was visible before any input")
			}
		}
	}
	next, cmd := s.Update(keyFor("c"))
	if cmd != nil || !strings.Contains(next.View(), "before copying link") {
		t.Fatal("copy must be blocked until privacy is explicitly disabled")
	}
	if !strings.Contains(navigateUI(t, s, "x", "i").View(), backend.snap.PublicHost) {
		t.Fatal("the user could not disable privacy")
	}
}
