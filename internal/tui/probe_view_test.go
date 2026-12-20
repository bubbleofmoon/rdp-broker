package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

func TestDashboardGroupsOnlyRepeatedInputWarnings(t *testing.T) {
	b := newFakeServerBackend(testServerSnapshot(), "fixture-secret")
	log := b.LogStore()
	const message = "[probe] unauthenticated/replayed connection -> fallback"
	write := func(remote, reason string, minute int64) {
		log.IngestRemote(obs.LogEntry{Time: time.Unix(minute*60, 0), Component: "server", Level: "WARN", Message: message, Attrs: []obs.LogAttr{{Key: "remote", Value: remote}, {Key: "reason", Value: reason}}})
	}
	write("192.0.2.1:10", "invalid_client_hello", 1)
	write("192.0.2.2:11", "invalid_client_hello", 1)
	write("192.0.2.1:12", "invalid_client_hello", 1)
	write("192.0.2.1:13", "invalid_client_hello", 2)
	write("192.0.2.1:14", "invalid_hmac", 2)
	write("192.0.2.1:15", "invalid_hmac", 2)
	log.Logger("server").Warn("TLS handshake failed")
	m := NewServerModel(b, Options{NoUpdateCheck: true})
	first, _ := m.Update(tea.WindowSizeMsg{Width: 145, Height: 42})
	view := first.View()
	if !strings.Contains(view, "×2 invalid_client_hello") || strings.Count(view, "invalid_client_hello") != 3 || strings.Count(view, "invalid_hmac") != 2 || !strings.Contains(view, "TLS handshake failed") {
		t.Fatalf("misleading groups: %s", view)
	}
	private, _ := first.Update(setupKey("x"))
	if strings.Contains(private.View(), "192.0.2.") || !strings.Contains(private.View(), "×2 invalid_client_hello") {
		t.Fatal("privacy or grouping failed")
	}
	raw, _ := first.Update(setupKey("g"))
	if strings.Count(raw.View(), "invalid_client_hello") != 4 || strings.Contains(raw.View(), "×2 ") {
		t.Fatal("individual events unavailable")
	}
	paused, _ := first.Update(setupKey("p"))
	if strings.Count(paused.View(), "invalid_client_hello") != 4 {
		t.Fatal("pause must show all entries")
	}
	query, _ := first.Update(setupKey("/"))
	query, _ = query.Update(setupKey("192.0.2.1:10"))
	if !strings.Contains(query.View(), message) {
		t.Fatal("filter must search individual events")
	}
	if len(log.Entries()) != 7 || log.Entries()[2].Message != message {
		t.Fatal("grouping changed raw events")
	}
}
