package tui

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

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
	palette      actionMenu
	confirm      confirmation
	wheelPaused  bool
	filterCaret  caret
	panel        dashboardPanel
	panelPage    int

	logs          []obs.LogEntry
	logRevision   obs.LogRevision
	groupedLogs   []obs.LogEntry
	pausedLogs    []obs.LogEntry
	logsPaused    bool
	logScrollBack int
	groupProbes   bool
	filterEditing bool
	filterQuery   string

	privacy    bool
	toast      string
	toastKind  toastKind
	toastSetAt time.Time
	lastTick   time.Time
	spinFrame  int
	quitting   bool
}

func newDashboardShell(opts Options, upd updateState) dashboardShell {
	if opts.TickInterval <= 0 {
		opts.TickInterval = defaultTickInterval
	}
	return dashboardShell{
		width:        100,
		height:       32,
		tickInterval: opts.TickInterval,
		settings:     opts.Settings,
		privacy:      opts.Settings != nil && opts.Settings.Options.Privacy,
		update:       upd,
	}
}

func (s dashboardShell) innerWidth() int {
	return max(24, s.width-4)
}

func (s *dashboardShell) handleWindowSize(msg tea.WindowSizeMsg) {
	s.panelPage = 0
	s.width = msg.Width
	s.height = msg.Height
	if s.menu != nil {
		s.menu.width, s.menu.height = msg.Width, msg.Height
	}
}

func (s *dashboardShell) refreshLogs(store *obs.LogStore) {
	if store == nil {
		s.logRevision, s.logs, s.groupedLogs = obs.LogRevision{}, nil, nil
		return
	}
	rows, revision := store.EntriesIfChanged(s.logRevision)
	if revision == s.logRevision {
		return
	}
	s.logs, s.logRevision = rows, revision
	s.refreshLogGroups()
}

func (s *dashboardShell) refreshLogGroups() {
	s.groupedLogs = nil
	if s.groupProbes {
		if rows := groupProbeWarnings(s.logs); len(rows) != len(s.logs) {
			s.groupedLogs = rows
		}
	}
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
	s.panel = overview
	upd, cmd := fn()
	s.applyToast(upd)
	return cmd
}

func (s *dashboardShell) triggerUpdate(ctx context.Context, socksAddr string) tea.Cmd {
	s.confirm = confirmation{}
	return s.triggerWithToast(func() (toastUpdate, tea.Cmd) {
		return s.update.trigger(ctx, socksAddr)
	})
}

func (s *dashboardShell) handleUpdateConfirmKey(msg tea.KeyMsg, ctx context.Context, socksAddr string) (bool, tea.Cmd) {
	handled, upd, cmd := s.update.handleConfirmKey(msg, ctx, socksAddr, s.clockNow())
	if handled {
		if s.update.phase == updateInstalling {
			s.panel, s.panelPage = overview, 0
		}
		s.applyToast(upd)
	}
	return handled, cmd
}

func (s *dashboardShell) handleUpdateMsg(msg tea.Msg) bool {
	previous := s.update.phase
	handled, upd := s.update.handleMsg(msg)
	if previous != updateConfirming && s.update.phase == updateConfirming {
		s.confirm = confirmation{}
	}
	if handled {
		s.applyToast(upd)
	}
	return handled
}

func (s dashboardShell) renderUpdateBanner(innerW int) string {
	return s.update.renderBanner(innerW, s.spinFrame, s.clockNow())
}

func (s *dashboardShell) handleEsc(closeOverlay func() bool) {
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
	redactor          *obs.Redactor
	panelLayout       func() panelLayout
	prepareSettings   func(*SetupOptions)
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
	if msg.Type == tea.KeyCtrlC {
		if h.onQuit != nil {
			h.onQuit()
		}
		s.quitting = true
		return true, tea.Quit
	}
	if s.menu != nil {
		if s.menu.page == chooseMode && s.menu.selectedAction(msg).String() == "u" && !msg.Paste {
			s.menu = nil
			return true, s.triggerUpdate(h.ctx, h.updateSOCKSAddr)
		}
		next, cmd := s.menu.Update(msg)
		menu := next.(setupModel)
		s.menu = &menu
		if cmd == nil || menu.servers.pending != nil {
			return true, cmd
		}
		s.menu = nil
		if menu.result.Action == OpenProfile && menu.result.Settings.Mode == "" {
			return true, nil
		}
		s.settings.Result = menu.result
		s.settings.Options.Privacy = s.privacy
		s.quitting = true
		if h.onQuit != nil {
			h.onQuit()
		}
		return true, tea.Quit
	}

	if h.handleTextEdit != nil {
		if handled, cmd := h.handleTextEdit(msg); handled {
			return true, cmd
		}
	}
	if s.filterEditing {
		s.handleFilterEditKey(msg, h.redactor)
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

	if s.panel != overview {
		switch msg.Type {
		case tea.KeyTab, tea.KeyPgDown, tea.KeyShiftTab, tea.KeyPgUp:
			p := h.panelLayout()
			step := 1
			if msg.Type == tea.KeyShiftTab || msg.Type == tea.KeyPgUp {
				step = -1
			}
			s.panelPage = (p.page + step + p.pages) % p.pages
			return true, nil
		case tea.KeyEsc:
			s.panel, s.panelPage = overview, 0
			return true, nil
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
	case ",", "c":
		if msg.String() == "c" && (h.prepareSettings == nil || s.settings == nil || s.settings.Options.Servers == nil) {
			return false, nil
		}
		if s.settings == nil || msg.Paste || s.update.phase == updateInstalling {
			return true, nil
		}
		if s.settings.External {
			s.settings.Result.Action = OpenSettings
			s.quitting = true
			return true, tea.Quit
		}
		options := s.settings.Options
		options.Privacy = s.privacy
		if h.prepareSettings != nil {
			h.prepareSettings(&options)
		}
		options.Editing = true
		menu := newSetup(options)
		menu.width, menu.height = s.width, s.height
		s.menu = &menu
		if msg.String() == "c" {
			return true, menu.openServers(true)
		}
		return true, nil
	case "q":
		if h.onQuit != nil {
			h.onQuit()
		}
		s.quitting = true
		return true, tea.Quit
	case "?", "i":
		next := detailsPanel
		if msg.String() == "?" {
			next = helpPanel
		}
		if s.panel == next {
			next = overview
		}
		s.panel, s.panelPage = next, 0
		return true, nil
	case "/":
		s.filterEditing = true
		s.filterCaret = 0
		s.panel = overview
		return true, nil
	case "p":
		s.togglePause()
		return true, nil
	case "u":
		return true, s.triggerUpdate(h.ctx, h.updateSOCKSAddr)
	}

	return false, nil
}

func (s dashboardShell) summaryHeight(header, update string) int {
	height := s.height - lipgloss.Height(header) - minLogBoxLines - footerReserveLines
	if update != "" {
		height -= lipgloss.Height(update)
	}
	return height
}

func (s *dashboardShell) clearFilter() {
	s.filterQuery = ""
	s.filterCaret = 0
	s.logScrollBack = 0
	s.setToast(toastInfo, "Log filter cleared")
}

func cutsSecretSpan(redactor *obs.Redactor, s string, idx int) bool {
	if idx <= 0 || idx >= len(s) {
		return false
	}
	return strings.Count(redactor.StripSecrets(s[:idx]+"\x00"+s[idx:]), obs.RedactedPlaceholder) <
		strings.Count(redactor.StripSecrets(s), obs.RedactedPlaceholder)
}

func redactionSpanBroken(redactor *obs.Redactor, prev string, prevCaret caret, next string, key tea.KeyMsg) bool {
	if redactor == nil || prev == next {
		return false
	}
	prevRed := redactor.StripSecrets(prev)
	if prevRed == prev {
		return false
	}
	nextRed := redactor.StripSecrets(next)
	if strings.Count(nextRed, obs.RedactedPlaceholder) < strings.Count(prevRed, obs.RedactedPlaceholder) {
		return true
	}
	before, _ := prevCaret.split(prev)
	pos := len(before)
	if cutsSecretSpan(redactor, prev, pos) {
		return true
	}
	if key.Type == tea.KeyBackspace && before != "" {
		_, sz := utf8.DecodeLastRuneInString(before)
		if cutsSecretSpan(redactor, prev, pos-sz) {
			return true
		}
	}
	return len(nextRed)-len(prevRed) != len(next)-len(prev)
}

func (s *dashboardShell) handleFilterEditKey(msg tea.KeyMsg, redactor *obs.Redactor) {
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
	case tea.KeyUp, tea.KeyDown, tea.KeyPgUp, tea.KeyPgDown:
		return
	default:
		if msg.Type == tea.KeyRunes {
			msg.Runes = []rune(obs.SanitizeTerminal(string(msg.Runes)))
			if len(s.filterQuery)+len(string(msg.Runes)) > 1024 {
				return
			}
		}
		prev := s.filterQuery
		prevCaret := s.filterCaret
		s.filterCaret.edit(&s.filterQuery, msg)
		if redactionSpanBroken(redactor, prev, prevCaret, s.filterQuery, msg) {
			s.clearFilter()
			return
		}
		s.logScrollBack = 0
	}
}

func (s *dashboardShell) handleLogScrollKey(msg tea.KeyMsg) bool {
	if !s.logsPaused {
		return false
	}
	var by int
	switch msg.Type {
	case tea.KeyUp:
		by = 1
	case tea.KeyDown:
		by = -1
	case tea.KeyPgUp:
		by = 5
	case tea.KeyPgDown:
		by = -5
	default:
		return false
	}
	s.scrollLogs(by, false)
	return true
}

func (s *dashboardShell) scrollLogs(by int, wheel bool) {
	if !s.logsPaused {
		if !wheel || by <= 0 || len(s.logs) < 2 {
			return
		}
		s.togglePause()
		s.wheelPaused = true
	}
	s.logScrollBack = max(0, min(len(s.pausedLogs)-1, s.logScrollBack+by))
	if s.wheelPaused && s.logScrollBack == 0 {
		s.togglePause()
	}
}

func (s *dashboardShell) togglePause() {
	s.wheelPaused = false
	s.logsPaused = !s.logsPaused
	s.logScrollBack = 0
	if s.logsPaused {
		// Each refresh replaces the detached snapshot, never mutating it.
		s.pausedLogs = s.logs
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
	needle := strings.ToLower(strings.TrimSpace(s.filterQuery))
	total := len(src)
	if s.groupedLogs != nil && !s.logsPaused && needle == "" && !s.filterEditing {
		src = s.groupedLogs
	}
	// An unfiltered view only needs the visible window. Search still
	// evaluates every entry after applying the current privacy settings.
	filtered := src
	if needle != "" {
		filtered = nil
		for _, entry := range src {
			red := redactor.RedactEntry(entry, s.privacy)
			if matchesLogFilter(red, needle) {
				filtered = append(filtered, red)
			}
		}
	}

	header := titleStyle.Render("Logs")
	if s.logsPaused {
		header += " " + lipgloss.NewStyle().Bold(true).Foreground(colorWarning).Render("[PAUSED]")
	}
	query := obs.SanitizeTerminal(redactor.RedactText(s.filterQuery, s.privacy))
	if s.filterEditing {
		header += "  filter: /"
		header += s.filterCaret.filterWindow(s.filterQuery, query, innerW-lipgloss.Width(header))
	} else if s.filterQuery != "" {
		header += fmt.Sprintf("  filter=%q (%d/%d)", query, len(filtered), len(src))
	} else if total != len(src) {
		header += mutedStyle.Render(fmt.Sprintf("  (%d events, %d rows) [g] expand", total, len(src)))
	} else if total == 1 {
		header += mutedStyle.Render("  (1 entry)")
	} else if total != 0 {
		header += mutedStyle.Render(fmt.Sprintf("  (%d entries)", len(filtered)))
	}

	visibleRows := boxLines - 3
	if boxLines < minLogBoxLines {
		visibleRows = max(0, boxLines-1)
	}
	end := len(filtered)
	if s.logsPaused && s.logScrollBack > 0 && end > 0 {
		end = max(1, end-s.logScrollBack)
	}
	start := max(0, end-visibleRows)

	var lines []string
	lines = append(lines, fitText(header, innerW))
	if len(filtered) == 0 && needle == "" {
		lines = append(lines, mutedStyle.Render("  No log entries yet"))
	} else if len(filtered) == 0 {
		lines = append(lines, mutedStyle.Render("  (no matching log entries)"))
	} else {
		for _, e := range filtered[start:end] {
			if needle == "" {
				e = redactor.RedactEntry(e, s.privacy)
			}
			lines = append(lines, fitText(formatLogLine(e, innerW), innerW))
		}
	}
	if boxLines < minLogBoxLines {
		return strings.Join(lines[:min(len(lines), boxLines)], "\n")
	}
	return boxStyle.Width(innerW + 2).Height(boxLines - 2).Render(strings.Join(lines, "\n"))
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

type dashboardControls struct {
	actions                                    []control
	prompt                                     string
	attached, client, editing, drawer, overlay bool
}

func (s dashboardShell) dashboard(sections []string, redactor *obs.Redactor, controls dashboardControls) screen {
	if s.palette.open {
		return s.actionScreen(controls.actions, sections, redactor)
	}
	var l screen
	for _, sec := range sections {
		l.add(sec)
	}
	innerW := s.innerWidth()
	message := s.footerMessage(controls.prompt, redactor, innerW)
	reserved := max(footerReserveLines, 1+lipgloss.Height(message))
	log := s.renderLogPanel(redactor, innerW, max(1, s.height-len(l.rows)-reserved))
	if controls.prompt == "" && !controls.editing && !s.filterEditing {
		l.hit(0, len(l.rows), s.width, lipgloss.Height(log), "logs")
	}
	l.add(log)
	var buttons []control
	switch {
	case controls.editing || s.filterEditing:
		buttons = []control{{"enter", "[Enter] apply"}, {"esc", "[Esc] cancel"}}
	case controls.prompt != "":
		buttons = s.confirm.controls("Cancel", "Confirm")
	default:
		arrows := "↑↓"
		if s.logsPaused {
			arrows = "←→"
		}
		if s.width >= 50 {
			arrows = "[" + arrows + "]"
		}
		buttons = []control{{"actions", titleStyle.Render(arrows + " Actions")}}
		add := func(key, label string) {
			buttons = append(buttons, control{key, mutedStyle.Render("[" + key + "] " + label)})
		}
		settings := s.settings != nil && s.update.phase != updateInstalling
		if controls.overlay || controls.drawer {
			buttons = append(buttons, control{"esc", "[Esc] back"})
			if controls.drawer {
				add("m", "mask/reveal")
				add("h", "host")
				add("c", "copy link")
			}
		} else {
			add("i", "details")
			if !controls.client {
				add("t", "clients")
			} else if settings && s.settings.Options.Servers != nil {
				add("c", "servers")
			}
		}
		if controls.attached {
			add("q", "detach")
		} else {
			add("q", "quit")
		}
		if s.logsPaused {
			add("p", "resume")
		}
		if !controls.drawer && !controls.overlay {
			if settings {
				add(",", "settings")
			}
			if controls.client {
				add("r", "reconnect")
			} else {
				add("c", "copy link")
			}
		}
		add("x", "privacy")
		add("?", "help")
		if controls.client && controls.attached {
			add("Q", "stop daemon")
		}
	}
	l.buttons(max(12, s.width), controls.prompt != "", buttons...)
	if message != "" {
		l.add(message)
	}
	// Keep the full text for non-interactive renderers. Bubble Tea shows only
	// the last terminal-height lines, so mouse coordinates start there.
	if s.height > 0 && len(l.rows) > s.height {
		l.place(0, s.height-len(l.rows))
	}
	return l
}

func (s dashboardShell) footerMessage(confirmPrompt string, redactor *obs.Redactor, innerW int) string {
	if confirmPrompt != "" {
		safeConfirm := confirmPrompt
		if redactor != nil {
			safeConfirm = redactor.RedactText(safeConfirm, s.privacy)
		}
		prompt := lipgloss.NewStyle().Bold(true).Foreground(colorWarning).Width(innerW + 2).Render(obs.SanitizeTerminal(safeConfirm))
		return prompt
	}
	if s.toast == "" {
		return ""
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
	return style.Render(fitText(prefix+toast+suffix, innerW+2))
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
