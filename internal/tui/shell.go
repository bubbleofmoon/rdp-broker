package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

var (
	colorGreen  = lipgloss.Color("42")
	colorYellow = lipgloss.Color("214")
	colorCyan   = lipgloss.Color("45")
	colorRed    = lipgloss.Color("196")
	colorMuted  = lipgloss.Color("244")
	colorText   = lipgloss.Color("252")
	colorBorder = lipgloss.Color("239")

	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(colorCyan)
	mutedStyle = lipgloss.NewStyle().Foreground(colorMuted)
	boxStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorBorder).Padding(0, 1)

	badgePrivacyStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(colorYellow).Padding(0, 1)
	toastOKStyle      = lipgloss.NewStyle().Foreground(colorGreen)
	toastErrStyle     = lipgloss.NewStyle().Foreground(colorRed).Bold(true)
)

// dashboardShell encapsulates the shared terminal layout, log filtering/scrolling,
// privacy toggle, help overlay toggle, and footer/toast rendering used by both
// the client and server Bubble Tea models.
type dashboardShell struct {
	width  int
	height int

	logs          []obs.LogEntry
	pausedLogs    []obs.LogEntry
	logsPaused    bool
	logScrollBack int
	filterEditing bool
	filterQuery   string

	privacy    bool
	showHelp   bool
	toast      string
	toastIsErr bool
	quitting   bool
}

func newDashboardShell() dashboardShell {
	return dashboardShell{
		width:  100,
		height: 32,
	}
}

func (s dashboardShell) effectiveWidth() int {
	if s.width < 60 {
		return 60
	}
	return s.width
}

func (s dashboardShell) effectiveHeight() int {
	if s.height < 20 {
		return 20
	}
	return s.height
}

func (s dashboardShell) innerWidth() int {
	return max(40, s.effectiveWidth()-4)
}

func (s *dashboardShell) handleWindowSize(msg tea.WindowSizeMsg) {
	s.width = msg.Width
	s.height = msg.Height
}

func (s *dashboardShell) refreshLogs(store *obs.LogStore) {
	if store == nil {
		return
	}
	s.logs = store.Entries()
}

func (s *dashboardShell) setToast(msg string, isErr bool) {
	s.toast = obs.SanitizeTerminal(msg)
	s.toastIsErr = isErr
}

func (s *dashboardShell) clearFilter() {
	s.filterQuery = ""
	s.logScrollBack = 0
	s.setToast("Log filter cleared", false)
}

func (s *dashboardShell) handleFilterEditKey(msg tea.KeyMsg) {
	switch msg.Type {
	case tea.KeyEsc:
		s.filterEditing = false
		s.clearFilter()
	case tea.KeyEnter:
		s.filterEditing = false
		s.logScrollBack = 0
		if s.filterQuery == "" {
			s.setToast("Log filter cleared", false)
		} else {
			s.setToast(fmt.Sprintf("Log filter: %q", s.filterQuery), false)
		}
	case tea.KeyBackspace, tea.KeyDelete:
		r := []rune(s.filterQuery)
		if len(r) > 0 {
			s.filterQuery = string(r[:len(r)-1])
			s.logScrollBack = 0
		}
	case tea.KeySpace:
		s.filterQuery += " "
		s.logScrollBack = 0
	case tea.KeyRunes:
		s.filterQuery += string(msg.Runes)
		s.logScrollBack = 0
	}
}

func (s *dashboardShell) handleLogScrollKey(msg tea.KeyMsg) bool {
	switch msg.Type {
	case tea.KeyUp:
		if s.logsPaused {
			s.logScrollBack++
		}
		return true
	case tea.KeyDown:
		if s.logsPaused && s.logScrollBack > 0 {
			s.logScrollBack--
		}
		return true
	case tea.KeyPgUp:
		if s.logsPaused {
			s.logScrollBack += 5
		}
		return true
	case tea.KeyPgDown:
		if s.logsPaused {
			s.logScrollBack = max(0, s.logScrollBack-5)
		}
		return true
	}
	return false
}

func (s *dashboardShell) togglePause() {
	s.logsPaused = !s.logsPaused
	s.logScrollBack = 0
	if s.logsPaused {
		s.pausedLogs = make([]obs.LogEntry, len(s.logs))
		copy(s.pausedLogs, s.logs)
		s.setToast("Log scroll paused", false)
		return
	}
	s.pausedLogs = nil
	s.setToast("Log scroll resumed", false)
}

func (s *dashboardShell) togglePrivacy(onToast, offToast string) bool {
	s.privacy = !s.privacy
	if s.privacy {
		s.setToast(onToast, false)
	} else {
		s.setToast(offToast, false)
	}
	return s.privacy
}

func (s dashboardShell) renderLogPanel(redactor *obs.Redactor, innerW, boxLines int) string {
	src := s.logs
	if s.logsPaused {
		src = s.pausedLogs
	}
	filtered := make([]obs.LogEntry, 0, len(src))
	needle := strings.ToLower(strings.TrimSpace(s.filterQuery))
	for _, entry := range src {
		red := redactor.RedactEntry(entry, s.privacy)
		if needle != "" && !matchesLogFilter(red, needle) {
			continue
		}
		filtered = append(filtered, red)
	}

	header := titleStyle.Render("Logs")
	if s.logsPaused {
		header += " " + lipgloss.NewStyle().Bold(true).Foreground(colorYellow).Render("[PAUSED]")
	}
	if s.filterEditing {
		header += fmt.Sprintf("  filter: /%s_", obs.SanitizeTerminal(s.filterQuery))
	} else if s.filterQuery != "" {
		header += fmt.Sprintf("  filter=%q (%d/%d)", obs.SanitizeTerminal(s.filterQuery), len(filtered), len(src))
	} else {
		header += mutedStyle.Render(fmt.Sprintf("  (%d entries)", len(filtered)))
	}

	visibleRows := max(2, boxLines-3)
	end := len(filtered)
	if s.logsPaused && s.logScrollBack > 0 {
		end = max(0, end-s.logScrollBack)
	}
	start := max(0, end-visibleRows)

	var lines []string
	lines = append(lines, header)
	if len(filtered) == 0 {
		lines = append(lines, mutedStyle.Render("  (no matching log entries)"))
	} else {
		for _, e := range filtered[start:end] {
			lines = append(lines, formatLogLine(e, innerW))
		}
	}
	return boxStyle.Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func matchesLogFilter(e obs.LogEntry, needle string) bool {
	if strings.Contains(strings.ToLower(e.Level), needle) ||
		strings.Contains(strings.ToLower(e.Component), needle) ||
		strings.Contains(strings.ToLower(e.Message), needle) {
		return true
	}
	for _, a := range e.Attrs {
		if strings.Contains(strings.ToLower(a.Key), needle) ||
			strings.Contains(strings.ToLower(a.Value), needle) {
			return true
		}
	}
	return false
}

func formatLogLine(e obs.LogEntry, innerW int) string {
	ts := e.Time.UTC().Format("15:04:05")
	lvl := fmt.Sprintf("%-5s", obs.SanitizeTerminal(e.Level))
	var lvlRendered string
	switch e.Level {
	case "ERROR":
		lvlRendered = lipgloss.NewStyle().Foreground(colorRed).Bold(true).Render(lvl)
	case "WARN":
		lvlRendered = lipgloss.NewStyle().Foreground(colorYellow).Render(lvl)
	case "DEBUG":
		lvlRendered = mutedStyle.Render(lvl)
	default:
		lvlRendered = lipgloss.NewStyle().Foreground(colorText).Render(lvl)
	}
	body := truncateRunes(obs.SanitizeTerminal(e.FormatBody()), max(16, innerW-16))
	return fmt.Sprintf("%s %s %s", mutedStyle.Render(ts), lvlRendered, body)
}

func (s dashboardShell) renderHelpBox(innerW int, lines []string) string {
	for i := range lines {
		lines[i] = truncateRunes(lines[i], innerW)
	}
	return boxStyle.BorderForeground(colorCyan).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func (s dashboardShell) renderFooterBar(keys, confirmPrompt string, redactor *obs.Redactor, innerW int) string {
	footer := mutedStyle.Render(truncateRunes(obs.SanitizeTerminal(keys), innerW+2))
	if confirmPrompt != "" {
		prompt := lipgloss.NewStyle().Bold(true).Foreground(colorYellow).Render(obs.SanitizeTerminal(confirmPrompt))
		return footer + "\n" + prompt
	}
	if s.toast == "" {
		return footer
	}
	toast := s.toast
	if redactor != nil {
		toast = redactor.StripSecrets(toast)
		if s.privacy {
			toast = redactor.PrivacyText(toast)
		}
	}
	toast = obs.SanitizeTerminal(toast)
	style := toastOKStyle
	if s.toastIsErr {
		style = toastErrStyle
	}
	return footer + "\n" + style.Render(truncateRunes(toast, innerW+2))
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
