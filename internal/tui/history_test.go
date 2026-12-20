package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	tea "github.com/charmbracelet/bubbletea"
)

func TestHistoryViaForegroundAndAttachedClient(t *testing.T) {
	root := testutil.ExecutableDir(t)
	path := filepath.Join(root, history.FileName)
	const secret = "never-persist-this-fixture"
	for _, remote := range []bool{false, true} {
		mode := history.Foreground
		if remote {
			mode = history.Daemon
		}
		cfg := client.Config{SOCKSAddr: "127.0.0.1:0", ServerAddr: "127.0.0.1:1", Insecure: true, PSK: []byte(secret), History: history.New(history.File(path), mode)}
		if remote {
			cfg.StateFile = filepath.Join(root, "state.json")
			cfg.AdminAddr = "127.0.0.1:0"
		}
		c := client.New(cfg)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var backend Client = NewLocalClient(c)
		if remote {
			rc, err := NewRemoteClient(adminapi.ClientConfig{StateFile: cfg.StateFile, AllowStateReload: true, RequireHTTPS: true})
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			if err := rc.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			backend = rc
		}
		m := NewModel(backend, Options{Unified: true, NoUpdateCheck: true})
		m = applyKey(t, m, setupKey("h"))
		if !strings.Contains(m.View(), "Diagnostic history") || !strings.Contains(m.View(), history.FileName) {
			t.Fatal("missing history panel")
		}
		if !remote {
			if !strings.Contains(m.View(), "OFF") {
				t.Fatal("new history unexpectedly enabled")
			}
			m = applyKey(t, m, setupKey("t"))
			m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y"), Paste: true})
			m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("default/paste saved history")
			}
			next, cmd := m.Update(pointAt(t, m, "[t] Enable", tea.MouseButtonLeft))
			if cmd != nil {
				t.Fatal("clicking enable should first require confirmation")
			}
			next, cmd = next.Update(pointAt(t, next, "[y] Confirm", tea.MouseButtonLeft))
			if cmd == nil {
				t.Fatal("missing history command")
			}
			next, _ = next.Update(cmd())
			m = next.(Model)
			c.LogStore().Logger("client").Warn("sensitive.example detail", "key", secret)
			if err := c.Reconnect(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(m.View(), "history   ON") {
				t.Fatal("enable not reflected")
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			data, err := securefile.ReadOwnerOnlyFile(path, history.MaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			for _, unwanted := range []string{"127.0.0.1", secret, "sensitive.example", "server_addr", "socks_addr", "cert_pin"} {
				if strings.Contains(string(data), unwanted) {
					t.Fatal("client data persisted")
				}
			}
			continue
		}
		if !strings.Contains(m.View(), "stopped") || !strings.Contains(m.View(), "foreground") {
			t.Fatal("attached client did not see previous history")
		}
		export := filepath.Join(root, "diagnostics.json")
		if _, err := backend.ExportDiagnosticBundle(export, client.DiagnosticBundleOptions{Privacy: true}); err != nil {
			t.Fatal(err)
		}
		data, err := securefile.ReadOwnerOnlyFile(export, 4<<20)
		if err != nil {
			t.Fatal(err)
		}
		var bundle client.DiagnosticBundle
		if json.Unmarshal(data, &bundle) != nil || !bundle.History.Enabled || len(bundle.History.Events) < 2 || strings.Contains(string(data), secret) {
			t.Fatal("missing or unsafe exported history")
		}
		m = applyKey(t, m, setupKey("D"))
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
		if !strings.Contains(m.View(), "stopped") {
			t.Fatal("default answer cleared history")
		}
		m = applyKey(t, m, setupKey("D"))
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyRight})
		m = applyKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
		if strings.Contains(m.View(), "stopped") {
			t.Fatal("clear failed")
		}
		m = applyKey(t, m, setupKey("t"))
		m = applyKey(t, m, setupKey("y"))
		if !strings.Contains(m.View(), "history   OFF") {
			t.Fatal("disable failed")
		}
		if c.Snapshot().HistoryEnabled {
			t.Fatal("remote action did not reach the daemon")
		}
	}
}
