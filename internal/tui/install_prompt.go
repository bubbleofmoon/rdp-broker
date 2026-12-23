package tui

import (
	"context"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type InstallChoice int

const (
	CancelInstall InstallChoice = iota
	InstallAndOpen
	RunOnce
)

// AskWindowsInstall is only used for interactive launches of a downloaded
// release. No installer starts until the operator selects an action.
func AskWindowsInstall(ctx context.Context, upgrade bool) (InstallChoice, error) {
	m := installPrompt{upgrade: upgrade, width: 80, height: 24}
	result, err := tea.NewProgram(m, tea.WithContext(ctx), tea.WithAltScreen(), tea.WithMouseCellMotion()).Run()
	if err != nil {
		return CancelInstall, err
	}
	return result.(installPrompt).choice, nil
}

type installPrompt struct {
	upgrade       bool
	width, height int
	index         int
	choice        InstallChoice
}

func (installPrompt) Init() tea.Cmd { return nil }

func (m installPrompt) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch k := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = k.Width, k.Height
	case tea.MouseMsg:
		if k.Button == tea.MouseButtonLeft {
			if action := m.layout().at(k); action != "" {
				return m.Update(keyFor(action))
			}
		}
	case tea.KeyMsg:
		if k.Paste {
			return m, nil
		}
		switch k.String() {
		case "up", "left", "shift+tab":
			m.index = (m.index + 2) % 3
		case "down", "right", "tab":
			m.index = (m.index + 1) % 3
		case "enter":
			m.choice = [...]InstallChoice{InstallAndOpen, RunOnce, CancelInstall}[m.index]
			return m, tea.Quit
		case "i":
			m.choice = InstallAndOpen
			return m, tea.Quit
		case "o":
			m.choice = RunOnce
			return m, tea.Quit
		case "esc", "q", "ctrl+c":
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m installPrompt) View() string { return m.layout().text() }

func (m installPrompt) layout() screen {
	var l screen
	w := max(12, min(72, m.width-2))
	body := lipgloss.NewStyle().Width(w)
	l.add(titleStyle.Render("rdp-broker · Windows"))
	l.add("")
	install := "[i] Install and open"
	if m.upgrade {
		install = "[i] Update and open"
		l.add(body.Render("Keep saved connections. Updating the Windows service may ask for approval and briefly disconnect."))
	} else {
		l.add(body.Render("Install for your account and add rdp-broker to PATH. Open a new terminal to use the command."))
		l.add(body.Render("An existing service may briefly reconnect. Saving a connection can enable startup."))
	}
	l.add("")
	for i, action := range []control{{"i", install}, {"o", "[o] Run once"}, {"esc", "[Esc] Cancel"}} {
		start := len(l.rows)
		row := "  " + action.label
		if m.index == i {
			row = titleStyle.Render("› " + action.label)
		}
		l.add(body.Render(row))
		l.hit(0, start, w, len(l.rows)-start, action.key)
	}
	l.add("")
	l.add(mutedStyle.Render("↑↓ select   Enter confirm"))
	l.fit(m.height)
	return l
}
