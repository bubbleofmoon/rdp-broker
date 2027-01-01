package tui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/usage"
)

type trafficEditor interface {
	SetTrafficResetDay(context.Context, int) error
}

func (b *localServerBackend) SetTrafficResetDay(ctx context.Context, day int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.srv.SetTrafficResetDay(day)
}

func (b *RemoteServerBackend) SetTrafficResetDay(ctx context.Context, day int) error {
	var result struct {
		Day *int `json:"reset_day"`
	}
	if err := b.api.DoJSON(ctx, http.MethodPost, "/api/v1/traffic", map[string]int{"reset_day": day}, &result); err != nil {
		return mapRemoteServerError(err)
	}
	if result.Day == nil || *result.Day != day {
		return errors.New("unexpected reset day response")
	}
	return b.Sync(ctx)
}

type trafficSavedMsg struct{ err error }

type trafficPanel struct {
	open, editing, review, busy bool
	offset, day                 int
	digits, notice              string
	confirm                     confirmation
}

func sessionSummary(s server.ServerStatusSnapshot) string {
	if s.Traffic == nil {
		return fmt.Sprintf("active_sessions=%d   Clients unavailable", s.ActiveSessions)
	}
	clientCount := fmt.Sprintf("Clients %d", len(s.Traffic.Clients))
	extra := ""
	if s.Traffic.Unclassified > 0 {
		clientCount = "Known " + strings.ToLower(clientCount)
		extra = fmt.Sprintf("   %d unclassified", s.Traffic.Unclassified)
	}
	sessions := fmt.Sprintf("Sessions %d", s.ActiveSessions)
	if s.SessionLimit > 0 {
		sessions += fmt.Sprintf("/%d", s.SessionLimit)
	}
	return clientCount + "   " + sessions + extra
}

// A constant series rendered against its own maximum produces a solid
// rectangle. Show the observed range instead, in actual sessions.
func (m ServerModel) sessionTrend() string {
	v := m.sessionHist.values
	if len(v) < 2 {
		return ""
	}
	lo, hi := v[0], v[0]
	for _, n := range v[1:] {
		lo = min(lo, n)
		hi = max(hi, n)
	}
	if lo == hi {
		return "Steady"
	}
	return fmt.Sprintf("Recent %.0f–%.0f", lo, hi)
}

func trafficSize(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	scale := uint64(1024)
	for _, unit := range []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		if n/scale < 1024 {
			return fmt.Sprintf("%.2f %s", float64(n)/float64(scale), unit)
		}
		scale *= 1024
	}
	return "—"
}

func trafficSummary(t *usage.Snapshot, width int) string {
	prefix := ""
	if t.StorageError {
		prefix = "NOT SAVED  "
	}
	up, down, total := trafficSize(t.Period.Upload), trafficSize(t.Period.Download), trafficSize(t.Period.Total())
	full := fmt.Sprintf("%s↑ Upload %s   ↓ Download %s   Total %s", prefix, up, down, total)
	if visibleRuneLen(full) <= width {
		return full
	}
	short := fmt.Sprintf("%s↑ %s  ↓ %s", prefix, up, down)
	if both := short + "  Total " + total; visibleRuneLen(both) <= width {
		return both
	}
	return short
}

func dayLabel(day int) string {
	if day == 0 {
		return "Off"
	}
	return fmt.Sprintf("Day %d", day)
}

func (m ServerModel) trafficLayout() screen {
	var l screen
	w := max(14, min(m.width, 128))
	line := func(s string) { l.add(truncateANSI(s, w)) }
	p := m.traffic
	snap := m.snap.Redacted(m.redactor(), m.privacy)
	title := "Clients & traffic"
	if m.privacy {
		title += "  ·  PRIVACY ON"
	}
	line(titleStyle.Render(title))
	if m.disconnected {
		line(toastErrStyle.Render("Disconnected · showing the last snapshot"))
	}
	line(sessionSummary(snap))
	t := snap.Traffic
	back := control{"esc", "[Esc] back"}
	if t == nil {
		line("Update the server to see clients and usage.")
		l.buttons(w, true, back)
		return l
	}
	line(trafficSummary(t, w))
	line(mutedStyle.Render("Since " + t.Since.Format("2006-01-02 15:04 -07:00") + " · client perspective"))
	next := "Monthly reset off"
	if t.ResetDay != 0 {
		next = fmt.Sprintf("Day %d · next %s", t.ResetDay, t.NextReset.Format("2006-01-02 15:04 -07:00"))
	}
	line(next)
	if t.StorageError {
		line(toastErrStyle.Render("Storage error · totals may be incomplete"))
	} else if !t.Persistent {
		line(mutedStyle.Render("Memory only · resets on server restart"))
	}
	if p.notice != "" {
		line(p.notice)
	}
	l.add("")
	if p.busy {
		line("Saving schedule…")
	} else if p.review {
		line(titleStyle.Render("Monthly reset · " + dayLabel(t.ResetDay) + " → " + dayLabel(p.day)))
		line("Keep current usage and apply this schedule?")
		l.buttons(w, true, p.confirm.controls("Cancel", "Apply")...)
	} else if p.editing {
		line(titleStyle.Render("Monthly reset · " + dayLabel(p.day)))
		line("Enter 1–31, or 0 to turn off. Server local time.")
		line("Shorter months use their last day at midnight.")
		line("Changing the day keeps existing usage.")
		l.add("")
		l.buttons(w, true, control{"-", "[←] earlier"}, control{"+", "[→] later"}, control{"0", "[0] off"}, control{"enter", "[Enter] review"}, back)
	} else {
		rows := t.Clients
		perPage := m.clientPageSize()
		start := min(p.offset, max(0, len(rows)-perPage))
		end := min(len(rows), start+perPage)
		title := "This server process · since connected"
		if m.disconnected {
			title = "Last known clients · disconnected"
		}
		if len(rows) > 0 {
			title += fmt.Sprintf("   %d–%d/%d", start+1, end, len(rows))
		}
		line(titleStyle.Render(title))
		if len(rows) == 0 {
			if t.Unclassified > 0 {
				line("No client reports yet. Check both versions.")
			} else {
				line("No clients online.")
			}
		} else {
			table := m.clientTable()
			if table {
				line(mutedStyle.Render(fmt.Sprintf("%-6s %-12s %-25s %6s %12s %12s", "Row", "App", "System", "Sess", "↑ Upload", "↓ Download")))
			}
			for _, row := range rows[start:end] {
				app, system := emptyDash(row.App), emptyDash(row.System)
				if m.privacy {
					app, system = "hidden", "hidden"
				}
				id := fmt.Sprintf("#%d", row.Number)
				if table {
					line(fmt.Sprintf("%-6s %-12s %-25s %6d %12s %12s", id, app, system, row.Sessions, trafficSize(row.Upload), trafficSize(row.Download)))
				} else {
					line(fmt.Sprintf("%s  %s  %s", id, app, system))
					line(fmt.Sprintf("  %d sess   ↑ %s   ↓ %s", row.Sessions, trafficSize(row.Upload), trafficSize(row.Download)))
				}
			}
		}
		l.add("")
		buttons := []control{back, {"x", "[x] privacy"}}
		if !m.disconnected {
			buttons = append([]control{{"r", "[r] monthly reset"}}, buttons...)
		}
		if len(rows) > perPage {
			buttons = append(buttons, control{"up", "[↑] up"}, control{"down", "[↓] down"})
		}
		l.buttons(w, true, buttons...)
	}
	l.fit(m.height)
	return l
}

// A long release label must still be readable. Keep one layout across
// pages so scrolling never skips a row when the label width changes.
func (m ServerModel) clientTable() bool {
	if m.width < 79 {
		return false
	}
	for _, row := range m.snap.Traffic.Clients {
		if row.Number > 99999 || len(row.App) > 12 || len(row.System) > 25 {
			return false
		}
	}
	return true
}

func (m ServerModel) clientPageSize() int {
	n := max(1, m.height-14)
	if !m.clientTable() {
		n = max(1, n/2)
	}
	return n
}

func (m ServerModel) trafficMouse(msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	if !m.traffic.review && !m.traffic.editing {
		switch msg.Button {
		case tea.MouseButtonWheelUp:
			return m.trafficKey(keyFor("up"))
		case tea.MouseButtonWheelDown:
			return m.trafficKey(keyFor("down"))
		}
	}
	if msg.Button == tea.MouseButtonLeft {
		if key := m.trafficLayout().at(msg); key != "" {
			return m.trafficKey(keyFor(key))
		}
	}
	return m, nil
}

func (m ServerModel) trafficKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	p := &m.traffic
	if k.Paste {
		return m, nil
	}
	if k.Type == tea.KeyCtrlC {
		return m, tea.Quit
	}
	if p.busy {
		return m, nil
	}
	stats := m.snap.Traffic
	if stats == nil {
		switch k.String() {
		case "esc", "t", "q":
			m.traffic = trafficPanel{}
		}
		return m, nil
	}
	if p.review {
		answer, done := p.confirm.answer(k)
		if !done {
			return m, nil
		}
		p.review = false
		if !strings.EqualFold(answer.String(), "y") {
			p.editing = false
			p.notice = "Change cancelled."
			return m, nil
		}
		editor, ok := m.backend.(trafficEditor)
		if !ok {
			p.editing = false
			p.notice = "Update the server to change the schedule."
			return m, nil
		}
		p.busy = true
		day, ctx := p.day, m.ctx
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return trafficSavedMsg{err: editor.SetTrafficResetDay(ctx, day)}
		}
	}
	if p.editing {
		p.notice = ""
		switch k.String() {
		case "esc", "q":
			p.editing = false
		case "left", "down", "-":
			p.day = (p.day + 31) % 32
			p.digits = ""
		case "right", "up", "+":
			p.day = (p.day + 1) % 32
			p.digits = ""
		case "backspace", "ctrl+u":
			p.digits = ""
			p.day = stats.ResetDay
		case "enter":
			if p.day < 0 || p.day > 31 {
				p.notice = "Choose a day between 0 and 31."
				break
			}
			if p.day == stats.ResetDay {
				p.editing = false
				p.notice = "No change."
				break
			}
			p.review = true
			p.confirm = confirmation{}
		default:
			text := k.String()
			if len(text) > 0 && len(text) <= 2 && strings.Trim(text, "0123456789") == "" {
				if len(p.digits)+len(text) > 2 {
					p.digits = ""
				}
				p.digits += text
				p.day, _ = strconv.Atoi(p.digits)
				if p.day > 31 {
					p.notice = "Choose a day between 0 and 31."
				}
			}
		}
		return m, nil
	}
	size := m.clientPageSize()
	end := max(0, len(stats.Clients)-size)
	p.offset = min(p.offset, end)
	switch k.String() {
	case "r":
		if m.disconnected {
			return m, nil
		}
		p.editing = true
		p.day = stats.ResetDay
		p.digits = ""
		p.notice = ""
	case "esc", "left", "q", "t":
		m.traffic = trafficPanel{}
	case "home":
		p.offset = 0
	case "end":
		p.offset = end
	case "up", "k":
		p.offset = max(0, p.offset-1)
	case "down", "j":
		p.offset = min(end, p.offset+1)
	case "pgup":
		p.offset = max(0, p.offset-size)
	case "pgdown":
		p.offset = min(end, p.offset+size)
	case "x":
		m.togglePrivacy("Privacy ON", "Privacy OFF")
		m.linkCopySeq++
		m.syncCopyGuard()
	}
	return m, nil
}
