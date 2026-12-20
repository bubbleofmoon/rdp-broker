package tui

import (
	"fmt"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/history"
)

type historyController interface {
	ManageHistory(action history.Action) (history.Report, error)
}

type historyPanel struct {
	open, busy, failed bool
	pending            history.Action
	confirm            confirmation
	report             history.Report
	back               int
	request            uint64
}

type historyResult struct {
	request uint64
	report  history.Report
	err     error
}

func (m *Model) requestHistory(action history.Action) tea.Cmd {
	ctrl, ok := m.client.(historyController)
	if !ok || !m.snap.SupportsHistory {
		m.setToast(toastError, "Update the client to use diagnostic history.")
		return nil
	}
	panel := &m.history
	panel.request++
	panel.open, panel.busy = true, true
	panel.pending = ""
	n := panel.request
	return func() tea.Msg {
		report, err := ctrl.ManageHistory(action)
		return historyResult{n, report.Validated(), err}
	}
}

func (m Model) historyKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	if k.Paste {
		return m, nil
	}
	h := &m.history
	if h.pending != "" {
		answer, ok := h.confirm.answer(k)
		if !ok {
			return m, nil
		}
		action := h.pending
		h.pending = ""
		h.confirm = confirmation{}
		if answer.String() == "y" || answer.String() == "Y" {
			cmd := m.requestHistory(action)
			return m, cmd
		}
		return m, nil
	}
	if k.Type == tea.KeyEsc || k.String() == "h" || k.String() == "q" {
		h.open = false
		h.report = history.Report{}
		h.back = 0
		return m, nil
	}
	if h.busy {
		return m, nil
	}
	switch k.String() {
	case "r":
		cmd := m.requestHistory(history.Show)
		return m, cmd
	case "up", "pgup":
		h.back = min(max(0, len(h.report.Events)-1), h.back+1)
	case "down", "pgdown":
		h.back = max(0, h.back-1)
	case "t":
		if !h.failed {
			h.pending = history.Enable
			if h.report.Enabled {
				h.pending = history.Disable
			}
		}
	case "D":
		if !h.failed && len(h.report.Events) > 0 {
			h.pending = history.Clear
		}
	}
	return m, nil
}

func (h historyPanel) layout(width, height int) screen {
	var l screen
	width = max(20, width-2)
	line := func(s string) { l.add(truncateRunes(s, width)) }
	label := "OFF"
	if h.report.Enabled {
		label = "ON"
	}
	if h.busy {
		label = "Working…"
	} else if h.failed {
		label = "Unavailable"
	}
	l.add(titleStyle.Render("Diagnostic history   " + label))
	if h.failed {
		line("Check private storage permissions or reopen the client.")
	} else if !h.busy {
		where := "User settings / " + history.FileName
		if h.report.Service {
			where = "Protected Windows service storage"
		}
		line(where)
		line(fmt.Sprintf("Up to %d events · %d KiB · 7 days · newest first", history.Limit, history.MaxBytes/1024))
		line("No addresses, destinations, raw logs or credentials.")
		l.add("")
		n := len(h.report.Events)
		if n == 0 {
			line("No saved events.")
		}
		if n > 0 {
			line("UTC             Mode             Event / setup")
			end := max(0, n-h.back)
			for i := end - 1; i >= max(0, end-max(1, height-11)); i-- {
				e := h.report.Events[i]
				info := string(e.Kind)
				if e.Setup.Stage != "" {
					info += fmt.Sprintf(" · %s %s", e.Setup.Stage, e.Setup.Elapsed().Round(time.Millisecond))
					if e.Setup.Attempts > 0 {
						info += fmt.Sprintf(" s=%08x ×%d", e.Setup.SessionID, e.Setup.Attempts)
					}
				}
				line(fmt.Sprintf("%s  %-15s  %s", e.When.UTC().Format("01-02 15:04:05"), e.Mode, info))
			}
		}
	}
	l.add("")
	if h.pending != "" {
		switch h.pending {
		case history.Enable:
			line("Save private diagnostic history on this device? [y/N]")
		case history.Disable:
			line("Turn off recording and delete saved history? [y/N]")
		case history.Clear:
			line("Delete all saved events and keep this setting? [y/N]")
		}
		l.buttons(width, true, h.confirm.controls("Cancel", "Confirm")...)
	} else {
		var buttons []control
		if !h.busy {
			if !h.failed {
				toggle := "Enable"
				if h.report.Enabled {
					toggle = "Disable"
				}
				buttons = append(buttons, control{"t", "[t] " + toggle})
				if len(h.report.Events) > 0 {
					buttons = append(buttons, control{"D", "[D] Clear"}, control{"up", "[↑] Older"}, control{"down", "[↓] Newer"})
				}
			}
			buttons = append(buttons, control{"r", "[r] Refresh"})
		}
		l.buttons(width, true, append(buttons, control{"esc", "[Esc] Back"})...)
	}
	l.fit(height)
	return l
}
