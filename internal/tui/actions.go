package tui

import (
	"fmt"
	"runtime"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

type actionMenu struct {
	open  bool
	query string
	index int
}

func (s dashboardShell) actions(attach bool, specific ...control) []control {
	var list []control
	if s.settings != nil && s.update.phase != updateInstalling {
		list = append(list, control{",", "Settings"})
	}
	details := "Show details"
	if s.panel == detailsPanel {
		details = "Close details"
	}
	pause, quit := "Pause logs", "Quit"
	if s.logsPaused {
		pause = "Resume logs"
	}
	if attach {
		quit = "Detach"
	}
	list = append(list, control{"i", details}, control{"x", "Toggle privacy"}, control{"/", "Filter logs"})
	list = append(list, specific...)
	return append(list, control{"u", "Check for updates"}, control{"p", pause}, control{"l", "Toggle log level"}, control{"?", "Keyboard shortcuts"}, control{"q", quit})
}

func (m Model) commands() []control {
	attached := m.client.AttachMode()
	var actions []control
	if m.settings != nil && m.settings.Options.Servers != nil && m.update.phase != updateInstalling {
		actions = append(actions, control{"c", "Saved servers · switch or manage"})
	}
	actions = append(actions, control{"d", "Run preflight checks"}, control{"s", "Run speed test"},
		control{"S", "Compare uploads (+5 MB)"},
		control{"r", "Reconnect"}, control{"e", "Export diagnostics"}, control{"h", "Diagnostic history"}, control{"b", "Start on boot"})
	items := m.actions(attached, actions...)
	if attached {
		if m.update.phase == updateSucceeded && !m.update.managedRestart() && m.client.CanRestartDaemon() {
			items = append(items, control{"R", "Restart updated daemon"})
		}
		items = append(items, control{"Q", "Stop background daemon"})
	}
	return items
}

func (m ServerModel) commands() []control {
	items := []control{{"c", "Copy connection link"}, {"v", "View connection link"}}
	if m.showLinkDrawer {
		items[1].label = "Close connection link"
		items = append(items, control{"h", "Edit public host"})
		if m.generatedLink != "" {
			items = append(items, control{"m", "Reveal or mask link"})
		}
	}
	label := "Group repeated input warnings"
	if m.groupProbes {
		label = "Expand individual log entries"
	}
	items = append(items, control{"g", label}, control{"t", "Clients & traffic · monthly reset"})
	commands := m.actions(m.backend.AttachMode(), items...)
	if runtime.GOOS == "linux" && len(commands) > 0 && commands[0].key == "," {
		commands[0].label = "Settings · BBR, host and port"
	}
	return commands
}

func (a actionMenu) matches(list []control) []control {
	query := strings.ToLower(strings.TrimSpace(a.query))
	if query == "" {
		return list
	}
	var out []control
	for _, item := range list {
		if strings.Contains(strings.ToLower(item.label), query) {
			out = append(out, item)
		}
	}
	return out
}

func (a *actionMenu) move(by, count int) {
	if count > 0 {
		a.index = (a.index + by + count) % count
	}
}

func (a *actionMenu) handle(k tea.KeyMsg, list []control) (tea.KeyMsg, bool) {
	choices := a.matches(list)
	switch k.Type {
	case tea.KeyUp, tea.KeyShiftTab:
		a.move(-1, len(choices))
	case tea.KeyDown, tea.KeyTab:
		a.move(1, len(choices))
	case tea.KeyRight, tea.KeyEnter:
		if a.index < len(choices) {
			action := choices[a.index].key
			*a = actionMenu{}
			return keyFor(action), true
		}
	case tea.KeyLeft, tea.KeyEsc:
		*a = actionMenu{}
	case tea.KeyBackspace, tea.KeyCtrlU, tea.KeyRunes, tea.KeySpace:
		var end caret
		end.edit(&a.query, k)
		a.query = truncateRunes(obs.SanitizeTerminal(a.query), 64)
		a.index = 0
	}
	return k, false
}

func (s *dashboardShell) navigate(k tea.KeyMsg, commands []control, editing, confirming bool) (tea.KeyMsg, bool) {
	if s.menu != nil || k.Type == tea.KeyCtrlC || editing || s.filterEditing {
		return k, true
	}
	if k.Paste {
		return k, false
	}
	if s.palette.open {
		var selected bool
		k, selected = s.palette.handle(k, commands)
		if !selected {
			return k, false
		}
	} else if confirming {
		return s.confirm.answer(k)
	}
	switch k.Type {
	case tea.KeyUp, tea.KeyDown:
		if s.logsPaused && s.panel != detailsPanel {
			return k, true
		}
	case tea.KeyLeft, tea.KeyRight:
	case tea.KeyRunes:
		key := k.String()
		if s.panel != overview && slices.ContainsFunc(commands, func(c control) bool { return c.key == key }) {
			s.panelPage = 0
			if key != "i" && key != "?" && key != "x" {
				s.panel = overview
			}
		}
		return k, true
	default:
		return k, true
	}
	s.palette = actionMenu{open: true}
	return k, false
}

func (s dashboardShell) actionScreen(commands []control, sections []string, redactor *obs.Redactor) screen {
	var l screen
	width := max(12, min(68, s.width-2))
	choices := s.palette.matches(commands)
	count := len(choices)
	selected := min(s.palette.index, max(0, count-1))
	visible := min(count, max(1, min(10, s.height-5)))
	first := min(max(0, selected-visible+1), count-visible)
	height := max(1, visible) + 4
	// Leave the top of the dashboard visible. Keep the palette anchored
	// to the bottom so changes in telemetry never move a button.
	top := max(0, s.height-height)
	background := strings.Split(strings.Join(sections, "\n"), "\n")
	l.rows = append(l.rows, background[:min(top, len(background))]...)
	for len(l.rows) < top {
		l.add("")
	}
	pos := 0
	if count > 0 {
		pos = selected + 1
	}
	title := fmt.Sprintf("Actions   %d/%d", pos, count)
	l.add(titleStyle.Render(title) + mutedStyle.Render(strings.Repeat(" ─", max(0, (width-len(title))/2))))
	query := obs.SanitizeTerminal(redactor.RedactText(s.palette.query, s.privacy)) + "▏"
	if s.palette.query == "" {
		query = "▏ Type to filter"
	}
	l.add("  " + fitText(query, width-2))
	for i := first; i < first+visible; i++ {
		item := choices[i]
		key := "[" + item.key + "]"
		label := truncateRunes(item.label, width-len(key)-4)
		row := label + strings.Repeat(" ", max(1, width-2-lipgloss.Width(label+key))) + key
		l.hit(0, len(l.rows), width, 1, fmt.Sprintf("pick%d", i))
		if i == selected {
			l.add(lipgloss.NewStyle().Foreground(colorBrand).Bold(true).Render("› " + row))
		} else {
			l.add("  " + row)
		}
	}
	if count == 0 {
		l.add(mutedStyle.Render("  No matching actions"))
	}
	l.add(mutedStyle.Render(strings.Repeat("─", width)))
	l.buttons(width, false, control{"esc", "[← Esc] Back"}, control{"enter", "[→ Enter] Open"}, control{"up", "[↑] Up"}, control{"down", "[↓] Down"})
	l.fit(s.height)
	return l
}

func (s *dashboardShell) mouse(ev tea.MouseMsg, l screen, commands []control) (tea.KeyMsg, bool) {
	if s.menu != nil {
		menu := *s.menu
		s.menu = &menu
		return menu.mouse(ev, l)
	}
	id := l.at(ev)
	switch ev.Button {
	case tea.MouseButtonWheelUp, tea.MouseButtonWheelDown:
		delta := 1
		if ev.Button == tea.MouseButtonWheelDown {
			delta = -1
		}
		if s.palette.open {
			s.palette.move(-delta, len(s.palette.matches(commands)))
		} else if id == "pages" {
			if delta > 0 {
				return tea.KeyMsg{Type: tea.KeyPgUp}, true
			}
			return tea.KeyMsg{Type: tea.KeyPgDown}, true
		} else if id == "logs" {
			s.scrollLogs(delta*3, true)
		}
		return tea.KeyMsg{}, false
	case tea.MouseButtonLeft:
		if id == "" || id == "logs" || id == "pages" {
			return tea.KeyMsg{}, false
		}
		if s.palette.open && strings.HasPrefix(id, "pick") {
			if _, err := fmt.Sscanf(id, "pick%d", &s.palette.index); err != nil {
				return tea.KeyMsg{}, false
			}
			id = "enter"
		}
		return keyFor(id), true
	}
	return tea.KeyMsg{}, false
}
