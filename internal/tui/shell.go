package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

const (
	defaultTickInterval = 500 * time.Millisecond
	toastAutoDismissTTL = 6 * time.Second
	minLogBoxLines      = 4
	footerReserveLines  = 2
)

type tickMsg time.Time

type toastKind int

const (
	toastNone toastKind = iota
	toastInfo
	toastProgress
	toastError
)

type toastAction int

const (
	toastNoop toastAction = iota
	toastSet
	toastClear
)

type toastUpdate struct {
	action toastAction
	kind   toastKind
	msg    string
}

// dashboardShell encapsulates the shared terminal layout, log filtering/scrolling,
// privacy toggle, help overlay toggle, and footer/toast rendering used by both
// the client and server Bubble Tea models.
type dashboardShell struct {
	width  int
	height int

	tickInterval time.Duration
	update       updateState
	settings     *SetupSession
	menu         *setupModel

	logs          []obs.LogEntry
	pausedLogs    []obs.LogEntry
	logsPaused    bool
	logScrollBack int
	filterEditing bool
	filterQuery   string

	privacy    bool
	showHelp   bool
	toast      string
	toastKind  toastKind
	toastSetAt time.Time
	lastTick   time.Time
	spinFrame  int
	quitting   bool
}

func newDashboardShell(tickInterval time.Duration, upd updateState) dashboardShell {
	if tickInterval <= 0 {
		tickInterval = defaultTickInterval
	}
	return dashboardShell{
		width:        100,
		height:       32,
		tickInterval: tickInterval,
		update:       upd,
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
	if s.menu != nil {
		s.menu.width, s.menu.height = msg.Width, msg.Height
	}
}

func (s *dashboardShell) refreshLogs(store *obs.LogStore) {
	if store == nil {
		return
	}
	s.logs = store.Entries()
}

func (s dashboardShell) clockNow() time.Time {
	if !s.lastTick.IsZero() {
		return s.lastTick
	}
	return time.Now()
}

func (s *dashboardShell) onTick(now time.Time) {
	if now.IsZero() {
		now = s.clockNow()
	}
	s.lastTick = now
	s.spinFrame++
	if s.toast != "" && s.toastKind == toastInfo && !s.toastSetAt.IsZero() && now.Sub(s.toastSetAt) >= toastAutoDismissTTL {
		s.clearToast()
	}
}

func (s *dashboardShell) clearToast() {
	s.toast = ""
	s.toastKind = toastNone
	s.toastSetAt = time.Time{}
}

func (s *dashboardShell) clearNonErrorToast() {
	if s.toastKind != toastError {
		s.clearToast()
	}
}

func (s *dashboardShell) setToast(kind toastKind, msg string) {
	if kind == toastNone || strings.TrimSpace(msg) == "" {
		s.clearToast()
		return
	}
	if kind != toastProgress && kind != toastError {
		kind = toastInfo
	}
	s.toast = obs.SanitizeTerminal(msg)
	s.toastKind = kind
	s.toastSetAt = s.clockNow()
}

func (s *dashboardShell) dismissErrorToast() bool {
	if s.toast == "" || s.toastKind != toastError {
		return false
	}
	s.clearToast()
	return true
}

func (s *dashboardShell) applyToast(u toastUpdate) {
	switch u.action {
	case toastClear:
		s.clearToast()
	case toastSet:
		s.setToast(u.kind, u.msg)
	}
}

func tickCmdWithInterval(interval time.Duration) tea.Cmd {
	if interval <= 0 {
		interval = defaultTickInterval
	}
	return tea.Tick(interval, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (s dashboardShell) tickCmd() tea.Cmd {
	return tickCmdWithInterval(s.tickInterval)
}

func (s *dashboardShell) handleTick(msg tickMsg, work func(now time.Time) tea.Cmd) tea.Cmd {
	if s.quitting {
		return nil
	}
	s.onTick(time.Time(msg))
	nextTick := s.tickCmd()
	if work == nil {
		return nextTick
	}
	if extra := work(s.clockNow()); extra != nil {
		return tea.Batch(nextTick, extra)
	}
	return nextTick
}

func (s *dashboardShell) triggerWithToast(fn func() (toastUpdate, tea.Cmd)) tea.Cmd {
	s.showHelp = false
	upd, cmd := fn()
	s.applyToast(upd)
	return cmd
}

func (s *dashboardShell) triggerUpdate(ctx context.Context, socksAddr string) tea.Cmd {
	return s.triggerWithToast(func() (toastUpdate, tea.Cmd) {
		return s.update.trigger(ctx, socksAddr)
	})
}

func (s *dashboardShell) handleUpdateConfirmKey(msg tea.KeyMsg, ctx context.Context, socksAddr string) (bool, tea.Cmd) {
	handled, upd, cmd := s.update.handleConfirmKey(msg, ctx, socksAddr, s.clockNow())
	if handled {
		s.applyToast(upd)
	}
	return handled, cmd
}

func (s *dashboardShell) handleUpdateMsg(msg tea.Msg) bool {
	handled, upd := s.update.handleMsg(msg)
	if handled {
		s.applyToast(upd)
	}
	return handled
}

func (s dashboardShell) renderUpdateBanner(innerW int) string {
	return s.update.renderBanner(innerW, s.spinFrame, s.clockNow())
}

func (s *dashboardShell) handleEsc(closeOverlay func() bool) {
	if s.showHelp {
		s.showHelp = false
		return
	}
	if closeOverlay != nil && closeOverlay() {
		return
	}
	if s.filterQuery != "" {
		s.clearFilter()
		return
	}
	s.dismissErrorToast()
}

type shellKeyHooks struct {
	ctx               context.Context
	updateSOCKSAddr   string
	onQuit            func()
	handleTextEdit    func(tea.KeyMsg) (bool, tea.Cmd)
	handlePreConfirm  func(tea.KeyMsg) (bool, tea.Cmd)
	handlePostConfirm func(tea.KeyMsg) (bool, tea.Cmd)
	closeOverlay      func() bool
}

// handleShellKey enforces the shared client/server key-precedence pipeline:
// Ctrl+C -> text editing -> confirm prompts -> log scroll -> Esc -> shared single-key actions.
func (s *dashboardShell) handleShellKey(msg tea.KeyMsg, h shellKeyHooks) (bool, tea.Cmd) {
	if s.menu != nil {
		if s.menu.page == chooseMode && msg.String() == "u" && !msg.Paste {
			s.menu = nil
			return true, s.triggerUpdate(h.ctx, h.updateSOCKSAddr)
		}
		next, cmd := s.menu.Update(msg)
		menu := next.(setupModel)
		s.menu = &menu
		if cmd == nil {
			return true, nil
		}
		s.menu = nil
		if menu.result.Action == OpenProfile && menu.result.Settings.Mode == "" {
			return true, nil
		}
		s.settings.Result = menu.result
		s.quitting = true
		if h.onQuit != nil {
			h.onQuit()
		}
		return true, tea.Quit
	}
	if msg.Type == tea.KeyCtrlC {
		if h.onQuit != nil {
			h.onQuit()
		}
		s.quitting = true
		return true, tea.Quit
	}

	if h.handleTextEdit != nil {
		if handled, cmd := h.handleTextEdit(msg); handled {
			return true, cmd
		}
	}
	if s.filterEditing {
		s.handleFilterEditKey(msg)
		return true, nil
	}

	if h.handlePreConfirm != nil {
		if handled, cmd := h.handlePreConfirm(msg); handled {
			return true, cmd
		}
	}
	if handled, cmd := s.handleUpdateConfirmKey(msg, h.ctx, h.updateSOCKSAddr); handled {
		return true, cmd
	}
	if h.handlePostConfirm != nil {
		if handled, cmd := h.handlePostConfirm(msg); handled {
			return true, cmd
		}
	}

	if s.handleLogScrollKey(msg) {
		return true, nil
	}

	if msg.Type == tea.KeyEsc {
		s.handleEsc(h.closeOverlay)
		return true, nil
	}

	switch msg.String() {
	case ",":
		if s.settings == nil || msg.Paste || s.update.phase == updateInstalling {
			return true, nil
		}
		if s.settings.External {
			s.settings.Result.Action = OpenSettings
			s.quitting = true
			return true, tea.Quit
		}
		options := s.settings.Options
		options.Editing = true
		menu := newSetup(options)
		menu.width, menu.height = s.width, s.height
		s.menu = &menu
		return true, nil
	case "q":
		if h.onQuit != nil {
			h.onQuit()
		}
		s.quitting = true
		return true, tea.Quit
	case "?":
		s.showHelp = !s.showHelp
		return true, nil
	case "/":
		s.filterEditing = true
		s.showHelp = false
		return true, nil
	case "p":
		s.togglePause()
		return true, nil
	case "u":
		return true, s.triggerUpdate(h.ctx, h.updateSOCKSAddr)
	}

	return false, nil
}

func (s dashboardShell) logBoxLines(sections []string) int {
	usedLines := 0
	for _, sec := range sections {
		usedLines += strings.Count(sec, "\n") + 1
	}
	return max(minLogBoxLines, s.effectiveHeight()-usedLines-footerReserveLines)
}

func (s *dashboardShell) clearFilter() {
	s.filterQuery = ""
	s.logScrollBack = 0
	s.setToast(toastInfo, "Log filter cleared")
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
			s.setToast(toastInfo, "Log filter cleared")
		} else {
			s.setToast(toastInfo, fmt.Sprintf("Log filter: %q", s.filterQuery))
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
		s.setToast(toastInfo, "Log scroll paused")
		return
	}
	s.pausedLogs = nil
	s.setToast(toastInfo, "Log scroll resumed")
}

func (s *dashboardShell) togglePrivacy(onToast, offToast string) bool {
	s.privacy = !s.privacy
	if s.privacy {
		s.setToast(toastInfo, onToast)
	} else {
		s.setToast(toastInfo, offToast)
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
		header += " " + lipgloss.NewStyle().Bold(true).Foreground(colorWarning).Render("[PAUSED]")
	}
	if s.filterEditing {
		header += fmt.Sprintf("  filter: /%s_", obs.SanitizeTerminal(s.filterQuery))
	} else if s.filterQuery != "" {
		header += fmt.Sprintf("  filter=%q (%d/%d)", obs.SanitizeTerminal(s.filterQuery), len(filtered), len(src))
	} else {
		header += mutedStyle.Render(fmt.Sprintf("  (%d entries)", len(filtered)))
	}

	visibleRows := max(1, boxLines-3)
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
		lvlRendered = lipgloss.NewStyle().Foreground(colorDanger).Bold(true).Render(lvl)
	case "WARN":
		lvlRendered = lipgloss.NewStyle().Foreground(colorWarning).Render(lvl)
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
		lines[i] = truncateANSI(lines[i], innerW)
	}
	return boxStyle.BorderForeground(colorBrand).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func (s dashboardShell) renderFooterBar(keys, confirmPrompt string, redactor *obs.Redactor, innerW int) string {
	if s.settings != nil {
		keys = "[,] settings " + keys
	}
	footer := mutedStyle.Render(truncateRunes(obs.SanitizeTerminal(keys), innerW+2))
	if confirmPrompt != "" {
		safeConfirm := confirmPrompt
		if redactor != nil {
			safeConfirm = redactor.StripSecrets(safeConfirm)
		}
		prompt := lipgloss.NewStyle().Bold(true).Foreground(colorWarning).Render(obs.SanitizeTerminal(safeConfirm))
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
	var prefix, suffix string
	var style lipgloss.Style
	switch s.toastKind {
	case toastError:
		prefix = "✖ "
		style = toastErrStyle
	case toastProgress:
		prefix = spinnerGlyph(s.spinFrame) + " "
		suffix = formatWaitElapsed(s.toastSetAt, s.clockNow())
		style = toastProgressStyle
	default:
		prefix = "✓ "
		style = toastOKStyle
	}
	return footer + "\n" + style.Render(truncateRunes(prefix+toast+suffix, innerW+2))
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
