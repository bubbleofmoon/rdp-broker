package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aymanbagabas/go-osc52/v2"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/updateapi"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// ServerBackend defines the server backend surface consumed by the interactive server TUI.
type ServerBackend interface {
	Snapshot() server.ServerStatusSnapshot
	LogStore() *obs.LogStore
	SetLogLevel(level string) error
	BuildConnectionLink(hostOverride string) (string, error)
	AttachMode() bool
	Sync(ctx context.Context) error
	Disconnected() (bool, string)
}

type localServerBackend struct {
	srv *server.Server
}

// NewLocalServerBackend adapts an in-process *server.Server to the unified
// tui.ServerBackend interface for foreground dashboard mode.
func NewLocalServerBackend(srv *server.Server) ServerBackend {
	return &localServerBackend{srv: srv}
}

func (b *localServerBackend) Snapshot() server.ServerStatusSnapshot { return b.srv.Status() }
func (b *localServerBackend) LogStore() *obs.LogStore               { return b.srv.LogStore() }
func (b *localServerBackend) SetLogLevel(level string) error        { return b.srv.SetLogLevel(level) }
func (b *localServerBackend) BuildConnectionLink(hostOverride string) (string, error) {
	return b.srv.BuildConnectionLink(hostOverride)
}
func (*localServerBackend) AttachMode() bool             { return false }
func (*localServerBackend) Sync(context.Context) error   { return nil }
func (*localServerBackend) Disconnected() (bool, string) { return false, "" }

type serverPollMsg struct {
	snap         server.ServerStatusSnapshot
	disconnected bool
	errMsg       string
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// Bubble Tea checks for a terminal file on its output to obtain the window
// size and enable Windows terminal processing. Preserve that interface while
// serializing clipboard writes with the dashboard renderer.
type terminalHandle interface {
	io.ReadCloser
	Fd() uintptr
}

type syncedTerminal struct {
	terminalHandle
	*syncWriter
}

func synchronizedOutput(out io.Writer) io.Writer {
	sw := &syncWriter{w: out}
	if file, ok := out.(terminalHandle); ok {
		return syncedTerminal{file, sw}
	}
	return sw
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

type linkDrawerMsg struct {
	seq           uint64
	submittedHost string
	link          string
	err           error
	needsHost     bool
}

type linkCopyMsg struct {
	seq       uint64
	link      string
	err       error
	needsHost bool
}

type linkCopyWrittenMsg struct {
	seq     uint64
	err     error
	skipped bool
}

type oscCopyGuard struct {
	mu      sync.Mutex
	privacy bool
	seq     uint64
}

// ServerModel is the Bubble Tea state machine for the rdp-broker-server dashboard.
type ServerModel struct {
	dashboardShell

	backend ServerBackend
	opts    Options
	oscOut  io.Writer
	ctx     context.Context

	snap        server.ServerStatusSnapshot
	sessionHist sparkHistory
	traffic     trafficPanel

	showLinkDrawer bool
	linkRevealed   bool
	hostEditing    bool
	hostCaret      caret
	hostInput      string
	hostOverride   string
	generatedLink  string
	linkError      string
	linkSeq        uint64
	linkCopySeq    uint64
	copyGuard      *oscCopyGuard

	disconnected  bool
	disconnectErr string
	pollInFlight  *atomic.Bool
}

// NewServerModel constructs an initialized server TUI state machine bound to backend.
func NewServerModel(backend ServerBackend, opts Options) ServerModel {
	if strings.TrimSpace(opts.Version) == "" {
		opts.Version = version.Version
	}
	snap := backend.Snapshot()
	upd := newUpdateState(updateapi.RoleServer, backend.AttachMode(), nil, opts)
	shell := newDashboardShell(opts, upd)
	shell.groupProbes = true
	shell.refreshLogs(backend.LogStore())
	disconnected, disconnectErr := backend.Disconnected()
	m := ServerModel{
		dashboardShell: shell,
		backend:        backend,
		opts:           opts,
		oscOut:         opts.Output,
		ctx:            context.Background(),
		snap:           snap,
		sessionHist:    newSparkHistory(32),
		disconnected:   disconnected,
		disconnectErr:  disconnectErr,
		pollInFlight:   new(atomic.Bool),
		copyGuard:      &oscCopyGuard{privacy: shell.privacy},
	}
	m.sessionHist.push(float64(snap.ActiveSessions))
	return m
}

// RunServer launches the interactive Bubble Tea server dashboard and blocks
// until the user quits or ctx is cancelled.
func RunServer(ctx context.Context, backend ServerBackend, opts Options) error {
	out := opts.Output
	if out == nil {
		out = os.Stdout
	}
	sw := synchronizedOutput(out)
	m := NewServerModel(backend, opts)
	if ctx != nil {
		m.ctx = ctx
	}
	m.oscOut = sw
	return runProgram(ctx, m, backend.LogStore(), opts, sw)
}

func (m ServerModel) Init() tea.Cmd {
	cmds := []tea.Cmd{m.tickCmd()}
	if m.backend.AttachMode() {
		if m.pollInFlight != nil {
			m.pollInFlight.Store(true)
		}
		cmds = append(cmds, pollServerCmd(m.ctx, m.backend))
	}
	if startup := m.update.startupCheckCmd(m.ctx, ""); startup != nil {
		cmds = append(cmds, startup)
	}
	if len(cmds) == 1 {
		return cmds[0]
	}
	return tea.Batch(cmds...)
}

func pollServerCmd(ctx context.Context, b ServerBackend) tea.Cmd {
	return func() tea.Msg {
		if ctx == nil {
			ctx = context.Background()
		}
		err := b.Sync(ctx)
		disc, errMsg := b.Disconnected()
		if err != nil && !disc {
			disc = true
			errMsg = err.Error()
		}
		return serverPollMsg{
			snap:         b.Snapshot(),
			disconnected: disc,
			errMsg:       errMsg,
		}
	}
}

func (m *ServerModel) redactor() *obs.Redactor {
	if store := m.backend.LogStore(); store != nil {
		return store.Redactor()
	}
	return &obs.Redactor{}
}

func (m *ServerModel) refreshAll() {
	snap := m.backend.Snapshot()
	m.snap = snap
	m.sessionHist.push(float64(snap.ActiveSessions))
	m.refreshLogs(m.backend.LogStore())
	m.clampPanelPage(m.panelLayout)
}

func (m ServerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.handleWindowSize(msg)
		return m, nil

	case tickMsg:
		return m, m.handleTick(msg, func(time.Time) tea.Cmd {
			if m.backend.AttachMode() {
				if m.pollInFlight != nil && !m.pollInFlight.CompareAndSwap(false, true) {
					return nil
				}
				return pollServerCmd(m.ctx, m.backend)
			}
			m.refreshAll()
			return nil
		})

	case serverPollMsg:
		if m.pollInFlight != nil {
			m.pollInFlight.Store(false)
		}
		m.disconnected = msg.disconnected
		m.disconnectErr = msg.errMsg
		if msg.disconnected && m.traffic.open && !m.traffic.busy {
			m.traffic = trafficPanel{open: true, offset: m.traffic.offset}
		}
		if !msg.disconnected {
			if !m.snap.StartedAt.Equal(msg.snap.StartedAt) {
				m.sessionHist = newSparkHistory(32)
				if m.traffic.open && !m.traffic.busy {
					m.traffic = trafficPanel{open: true, notice: "Server restarted. Review the current settings."}
				}
			}
			m.snap = msg.snap
			m.sessionHist.push(float64(msg.snap.ActiveSessions))
		}
		m.refreshLogs(m.backend.LogStore())
		m.clampPanelPage(m.panelLayout)
		return m, nil

	case logEventMsg:
		m.refreshLogs(m.backend.LogStore())
		return m, nil

	case actionResultMsg:
		m.setToast(msg.kind, msg.toast)
		if msg.refresh {
			m.refreshAll()
		}
		return m, nil

	case trafficSavedMsg:
		m.traffic.busy = false
		m.traffic.editing, m.traffic.review = false, false
		if msg.err != nil {
			m.traffic.notice = "Could not confirm the change. Check storage and the connection."
		} else {
			m.traffic.notice = "Schedule saved. Current traffic kept."
		}
		m.refreshAll()
		return m, nil
	case updateCheckResultMsg, updateInstallResultMsg:
		otherConfirm := m.hostEditing || m.traffic.open
		prevPhase := m.update.phase
		m.handleUpdateMsg(msg)
		if otherConfirm && prevPhase == updateChecking && m.update.phase == updateConfirming {
			m.update.phase = updateIdle
		}
		m.clampPanelPage(m.panelLayout)
		return m, nil

	case linkDrawerMsg:
		if msg.seq != m.linkSeq || !m.showLinkDrawer {
			return m, nil
		}
		if msg.submittedHost != "" {
			if msg.err != nil {
				m.linkError = obs.SanitizeTerminal(msg.err.Error())
				m.setToast(toastError, msg.err.Error())
				return m, nil
			}
			m.hostOverride = msg.submittedHost
			m.hostEditing = false
			m.generatedLink = msg.link
			m.linkRevealed = false
			m.linkError = ""
			m.setToast(toastInfo, "Connection link ready (masked; press m to reveal, c to copy)")
			return m, nil
		}
		if msg.needsHost {
			m.generatedLink = ""
			if m.privacy {
				m.hostEditing = false
				m.linkError = "Privacy redaction is ON — press x to reveal/edit public host"
				return m, nil
			}
			if m.filterEditing || m.update.phase == updateConfirming {
				m.hostEditing = false
				m.linkError = "Public host unresolved — close prompt, then press h to enter host"
				return m, nil
			}
			m.linkError = ""
			m.hostCaret = 0
			m.hostEditing = true
			m.hostInput = m.hostOverride
			return m, nil
		}
		if msg.err != nil {
			m.linkError = obs.SanitizeTerminal(msg.err.Error())
			m.setToast(toastError, msg.err.Error())
			return m, nil
		}
		m.generatedLink = msg.link
		m.linkError = ""
		m.hostEditing = false
		return m, nil

	case linkCopyMsg:
		if msg.seq != m.linkCopySeq || m.privacy {
			return m, nil
		}
		if msg.needsHost {
			if m.hostEditing || m.filterEditing || m.update.phase == updateConfirming {
				if !m.hostEditing {
					m.setToast(toastError, "Public host unresolved — close prompt, then press c or v -> h")
				}
				return m, nil
			}
			m.linkSeq++
			m.showLinkDrawer = true
			m.linkRevealed = false
			m.hostCaret = 0
			m.hostEditing = true
			m.hostInput = m.hostOverride
			m.linkError = ""
			m.setToast(toastError, "Public host unresolved — enter host[:port] and press Enter")
			return m, nil
		}
		if msg.err != nil {
			m.setToast(toastError, fmt.Sprintf("Connection link failed: %v", msg.err))
			return m, nil
		}
		m.generatedLink = msg.link
		m.linkError = ""
		if m.oscOut == nil {
			m.setToast(toastInfo, "Copied connection link to clipboard (OSC 52)")
			return m, nil
		}
		seq := msg.seq
		parsedLink, perr := proto.ParseConnectionLink(msg.link)
		if perr != nil {
			m.setToast(toastError, "Refused to copy invalid connection link")
			return m, nil
		}
		link, ferr := proto.FormatConnectionLink(parsedLink)
		if ferr != nil {
			m.setToast(toastError, "Refused to copy unformattable connection link")
			return m, nil
		}
		oscOut := m.oscOut
		guard := m.copyGuard
		return m, func() tea.Msg {
			if guard != nil {
				guard.mu.Lock()
				blocked := guard.privacy || guard.seq != seq
				if blocked {
					guard.mu.Unlock()
					return linkCopyWrittenMsg{seq: seq, skipped: true}
				}
				_, err := osc52.New(link).WriteTo(oscOut)
				guard.mu.Unlock()
				return linkCopyWrittenMsg{seq: seq, err: err}
			}
			_, err := osc52.New(link).WriteTo(oscOut)
			return linkCopyWrittenMsg{seq: seq, err: err}
		}

	case linkCopyWrittenMsg:
		if msg.seq != m.linkCopySeq || msg.skipped || m.privacy {
			return m, nil
		}
		if msg.err != nil {
			var redactor *obs.Redactor
			if m.backend != nil {
				if store := m.backend.LogStore(); store != nil {
					redactor = store.Redactor()
				}
			}
			errText := redactor.SanitizeError(msg.err)
			m.setToast(toastError, fmt.Sprintf("Copy connection link failed: %s", errText))
			return m, nil
		}
		m.setToast(toastInfo, "Copied connection link to clipboard (OSC 52)")
		return m, nil

	case tea.MouseMsg:
		if m.traffic.open {
			return m.trafficMouse(msg)
		}
		if key, ok := m.mouse(msg, m.layout(), m.commands()); ok {
			return m.handleKey(key)
		}
		return m, nil
	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *ServerModel) handleHostEditIfActive(msg tea.KeyMsg) (bool, tea.Cmd) {
	if !m.hostEditing {
		return false, nil
	}
	return true, m.handleHostEditKey(msg)
}

func (m *ServerModel) closeOverlayOnEsc() bool {
	if m.showLinkDrawer {
		m.linkSeq++
		m.showLinkDrawer = false
		m.linkRevealed = false
		m.hostEditing = false
		return true
	}
	return false
}

func (m *ServerModel) syncCopyGuard() {
	if m.copyGuard == nil {
		return
	}
	m.copyGuard.mu.Lock()
	m.copyGuard.privacy = m.privacy
	m.copyGuard.seq = m.linkCopySeq
	m.copyGuard.mu.Unlock()
}

func (m ServerModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.traffic.open {
		return m.trafficKey(msg)
	}
	var dispatch bool
	msg, dispatch = m.navigate(msg, m.commands(), m.hostEditing, m.update.phase == updateConfirming)
	if !dispatch {
		return m, nil
	}
	if handled, cmd := m.handleShellKey(msg, shellKeyHooks{
		redactor:       m.redactor(),
		panelLayout:    m.panelLayout,
		ctx:            m.ctx,
		handleTextEdit: m.handleHostEditIfActive,
		closeOverlay:   m.closeOverlayOnEsc,
	}); handled {
		if m.panel != overview || m.menu != nil {
			m.linkRevealed = false
		}
		return m, cmd
	}

	switch msg.String() {
	case "t":
		if m.update.phase == updateInstalling || m.update.phase == updateChecking {
			return m, nil
		}
		m.showLinkDrawer, m.linkRevealed = false, false
		m.linkSeq++
		m.linkCopySeq++
		m.syncCopyGuard()
		m.traffic = trafficPanel{open: true}
		return m, nil
	case "g":
		m.groupProbes = !m.groupProbes
		m.refreshLogGroups()
		if m.groupProbes {
			m.setToast(toastInfo, "Repeated input grouped in live logs")
		} else {
			m.setToast(toastInfo, "Showing individual log entries")
		}
		return m, nil
	case "x":
		if m.togglePrivacy("Privacy redaction ON (hosts, cert pin masked)", "Privacy redaction OFF") {
			m.linkRevealed = false
			m.hostEditing = false
			m.hostInput = ""
		}
		m.linkCopySeq++
		m.syncCopyGuard()
		return m, nil

	case "l":
		nextLevel := "debug"
		if store := m.backend.LogStore(); store != nil {
			if store.Level() <= slog.LevelDebug {
				nextLevel = "info"
			}
		} else if strings.EqualFold(m.snap.LogLevel, "debug") {
			nextLevel = "info"
		}
		b := m.backend
		return m, func() tea.Msg {
			if err := b.SetLogLevel(nextLevel); err != nil {
				return actionResultMsg{kind: toastError, toast: fmt.Sprintf("SetLogLevel failed: %v", err)}
			}
			return actionResultMsg{
				kind:    toastInfo,
				toast:   fmt.Sprintf("Log level -> %s", nextLevel),
				refresh: true,
			}
		}

	case "c":
		if m.privacy {
			m.setToast(toastError, "Privacy mode ON — press x before copying link")
			return m, nil
		}
		b := m.backend
		override := m.hostOverride
		m.linkCopySeq++
		seq := m.linkCopySeq
		m.syncCopyGuard()
		return m, func() tea.Msg {
			link, err := b.BuildConnectionLink(override)
			if err != nil {
				return linkCopyMsg{
					seq:       seq,
					err:       err,
					needsHost: errors.Is(err, server.ErrPublicHostUnresolved),
				}
			}
			return linkCopyMsg{seq: seq, link: link}
		}

	case "v":
		if m.showLinkDrawer {
			m.linkSeq++
			m.showLinkDrawer = false
			m.linkRevealed = false
			m.hostEditing = false
			return m, nil
		}
		m.linkSeq++
		m.linkCopySeq++
		m.syncCopyGuard()
		seq := m.linkSeq
		m.showLinkDrawer = true
		m.linkRevealed = false
		b := m.backend
		override := m.hostOverride
		return m, func() tea.Msg {
			link, err := b.BuildConnectionLink(override)
			return linkDrawerMsg{
				seq:       seq,
				link:      link,
				err:       err,
				needsHost: errors.Is(err, server.ErrPublicHostUnresolved),
			}
		}

	case "m":
		if m.showLinkDrawer && m.generatedLink != "" {
			if m.privacy {
				m.linkRevealed = false
				m.setToast(toastError, "Privacy mode ON — press x before revealing link")
				return m, nil
			}
			m.linkRevealed = !m.linkRevealed
			return m, nil
		}
		return m, nil

	case "h":
		if m.showLinkDrawer {
			if m.privacy {
				m.setToast(toastInfo, "Privacy redaction is ON — press x to reveal/edit public host")
				return m, nil
			}
			m.linkSeq++
			m.hostCaret = 0
			m.hostEditing = true
			m.hostInput = m.hostOverride
			m.linkError = ""
			return m, nil
		}
		return m, nil
	}

	return m, nil
}

func (m *ServerModel) handleHostEditKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		m.linkSeq++
		m.hostEditing = false
		m.linkError = ""
		if m.generatedLink == "" {
			m.showLinkDrawer = false
			m.linkRevealed = false
		}
		return nil
	case tea.KeyEnter:
		candidate := strings.TrimSpace(m.hostInput)
		if candidate == "" {
			m.linkError = "enter a non-empty host or host:port"
			m.setToast(toastError, "Public host cannot be empty")
			return nil
		}
		m.linkSeq++
		m.linkCopySeq++
		m.syncCopyGuard()
		seq := m.linkSeq
		b := m.backend
		return func() tea.Msg {
			link, err := b.BuildConnectionLink(candidate)
			return linkDrawerMsg{
				seq:           seq,
				submittedHost: candidate,
				link:          link,
				err:           err,
				needsHost:     errors.Is(err, server.ErrPublicHostUnresolved),
			}
		}
	case tea.KeySpace:
		return nil
	default:
		if msg.Type == tea.KeyRunes {
			if len(m.hostInput)+len(string(msg.Runes)) > 512 || strings.ContainsAny(string(msg.Runes), "/@") {
				return nil
			}
			msg.Runes = []rune(obs.SanitizeTerminal(string(msg.Runes)))
		}
		prev := m.hostInput
		prevCaret := m.hostCaret
		m.hostCaret.edit(&m.hostInput, msg)
		if redactionSpanBroken(m.redactor(), prev, prevCaret, m.hostInput, msg) {
			m.hostInput = ""
			m.hostCaret = 0
		}
	}
	return nil
}
