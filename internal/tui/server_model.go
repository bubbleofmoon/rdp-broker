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

	"github.com/aymanbagabas/go-osc52/v2"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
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

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

type linkDrawerMsg struct {
	submittedHost string
	link          string
	err           error
	needsHost     bool
}

type linkCopyMsg struct {
	link      string
	err       error
	needsHost bool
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

	showLinkDrawer bool
	linkRevealed   bool
	hostEditing    bool
	hostInput      string
	hostOverride   string
	generatedLink  string
	linkError      string

	disconnected  bool
	disconnectErr string
	pollInFlight  bool

	update updateState
}

// NewServerModel constructs an initialized server TUI state machine bound to backend.
func NewServerModel(backend ServerBackend, opts Options) ServerModel {
	if opts.TickInterval <= 0 {
		opts.TickInterval = defaultTickInterval
	}
	if strings.TrimSpace(opts.Version) == "" {
		opts.Version = version.Version
	}
	snap := backend.Snapshot()
	shell := newDashboardShell()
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
		update:         newUpdateState(updater.RoleServer, backend.AttachMode(), false, opts),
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
	sw := &syncWriter{w: out}
	m := NewServerModel(backend, opts)
	if ctx != nil {
		m.ctx = ctx
	}
	m.oscOut = sw
	return runProgram(ctx, m, backend.LogStore(), opts, sw)
}

func (m ServerModel) Init() tea.Cmd {
	cmds := []tea.Cmd{tickCmdWithInterval(m.opts.TickInterval)}
	if m.backend.AttachMode() {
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
}

func (m ServerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.handleWindowSize(msg)
		return m, nil

	case tickMsg:
		if m.quitting {
			return m, nil
		}
		if m.backend.AttachMode() {
			if m.pollInFlight {
				return m, tickCmdWithInterval(m.opts.TickInterval)
			}
			m.pollInFlight = true
			return m, tea.Batch(tickCmdWithInterval(m.opts.TickInterval), pollServerCmd(m.ctx, m.backend))
		}
		m.refreshAll()
		return m, tickCmdWithInterval(m.opts.TickInterval)

	case serverPollMsg:
		m.pollInFlight = false
		m.disconnected = msg.disconnected
		m.disconnectErr = msg.errMsg
		if !msg.disconnected {
			m.snap = msg.snap
			m.sessionHist.push(float64(msg.snap.ActiveSessions))
		}
		m.refreshLogs(m.backend.LogStore())
		return m, nil

	case logEventMsg:
		m.refreshLogs(m.backend.LogStore())
		return m, nil

	case actionResultMsg:
		m.setToast(msg.toast, msg.isErr)
		if msg.refresh {
			m.refreshAll()
		}
		return m, nil

	case updateCheckResultMsg, updateInstallResultMsg:
		if _, setToast, toast, isErr := m.update.handleMsg(msg); setToast {
			m.setToast(toast, isErr)
		}
		return m, nil

	case linkDrawerMsg:
		if msg.submittedHost != "" {
			if msg.err != nil {
				m.linkError = obs.SanitizeTerminal(msg.err.Error())
				m.setToast(msg.err.Error(), true)
				return m, nil
			}
			m.hostOverride = msg.submittedHost
			m.hostEditing = false
			m.generatedLink = msg.link
			m.linkRevealed = false
			m.linkError = ""
			m.setToast("Connection link ready (masked; press m to reveal, c to copy)", false)
			return m, nil
		}
		if msg.needsHost {
			m.generatedLink = ""
			m.linkError = ""
			m.hostEditing = true
			m.hostInput = m.hostOverride
			return m, nil
		}
		if msg.err != nil {
			m.linkError = obs.SanitizeTerminal(msg.err.Error())
			m.setToast(msg.err.Error(), true)
			return m, nil
		}
		m.generatedLink = msg.link
		m.linkError = ""
		m.hostEditing = false
		return m, nil

	case linkCopyMsg:
		if msg.needsHost {
			m.showLinkDrawer = true
			m.linkRevealed = false
			m.hostEditing = true
			m.hostInput = m.hostOverride
			m.linkError = ""
			m.setToast("Public host unresolved — enter host[:port] and press Enter", true)
			return m, nil
		}
		if msg.err != nil {
			m.setToast(fmt.Sprintf("Connection link failed: %v", msg.err), true)
			return m, nil
		}
		m.generatedLink = msg.link
		m.linkError = ""
		m.setToast("Copied connection link to clipboard (OSC 52)", false)
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m ServerModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.Type == tea.KeyCtrlC {
		m.quitting = true
		return m, tea.Quit
	}

	if m.hostEditing {
		return m.handleHostEditKey(msg)
	}
	if m.filterEditing {
		m.handleFilterEditKey(msg)
		return m, nil
	}
	if handled, toast, isErr, cmd := m.update.handleConfirmKey(msg, m.ctx, ""); handled {
		if toast != "" || isErr {
			m.setToast(toast, isErr)
		}
		return m, cmd
	}
	if m.handleLogScrollKey(msg) {
		return m, nil
	}

	switch msg.Type {
	case tea.KeyEsc:
		if m.showHelp {
			m.showHelp = false
			return m, nil
		}
		if m.showLinkDrawer {
			m.showLinkDrawer = false
			m.linkRevealed = false
			return m, nil
		}
		if m.filterQuery != "" {
			m.clearFilter()
		}
		return m, nil
	}

	switch msg.String() {
	case "q":
		m.quitting = true
		return m, tea.Quit

	case "?":
		m.showHelp = !m.showHelp
		return m, nil

	case "/":
		m.filterEditing = true
		m.showHelp = false
		return m, nil

	case "p":
		m.togglePause()
		return m, nil

	case "x":
		if m.togglePrivacy("Privacy redaction ON (hosts, cert pin masked)", "Privacy redaction OFF") {
			m.linkRevealed = false
		}
		return m, nil

	case "l":
		nextLevel := "debug"
		if strings.EqualFold(m.snap.LogLevel, "debug") {
			nextLevel = "info"
		} else if store := m.backend.LogStore(); store != nil && store.Level() <= slog.LevelDebug {
			nextLevel = "info"
		}
		b := m.backend
		return m, func() tea.Msg {
			if err := b.SetLogLevel(nextLevel); err != nil {
				return actionResultMsg{toast: fmt.Sprintf("SetLogLevel failed: %v", err), isErr: true}
			}
			return actionResultMsg{
				toast:   fmt.Sprintf("Log level -> %s", nextLevel),
				refresh: true,
			}
		}

	case "c":
		b := m.backend
		override := m.hostOverride
		oscOut := m.oscOut
		return m, func() tea.Msg {
			link, err := b.BuildConnectionLink(override)
			if err != nil {
				return linkCopyMsg{
					err:       err,
					needsHost: errors.Is(err, server.ErrPublicHostUnresolved),
				}
			}
			if oscOut != nil {
				_, _ = osc52.New(link).WriteTo(oscOut)
			}
			return linkCopyMsg{link: link}
		}

	case "v":
		if m.showLinkDrawer {
			m.showLinkDrawer = false
			m.linkRevealed = false
			m.hostEditing = false
			return m, nil
		}
		m.showLinkDrawer = true
		m.linkRevealed = false
		m.showHelp = false
		b := m.backend
		override := m.hostOverride
		return m, func() tea.Msg {
			link, err := b.BuildConnectionLink(override)
			return linkDrawerMsg{
				link:      link,
				err:       err,
				needsHost: errors.Is(err, server.ErrPublicHostUnresolved),
			}
		}

	case "m":
		if m.showLinkDrawer && m.generatedLink != "" {
			if m.privacy {
				m.linkRevealed = false
				m.toast = "Privacy mode ON — press x before revealing link"
				m.toastIsErr = true
				return m, nil
			}
			m.linkRevealed = !m.linkRevealed
			return m, nil
		}
		return m, nil

	case "h":
		if m.showLinkDrawer {
			m.hostEditing = true
			m.hostInput = m.hostOverride
			m.linkError = ""
			return m, nil
		}
		return m, nil

	case "u":
		toast, isErr, cmd := m.update.trigger(m.ctx, "")
		m.showHelp = false
		if toast != "" || isErr {
			m.setToast(toast, isErr)
		}
		return m, cmd
	}

	return m, nil
}

func (m ServerModel) handleHostEditKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.hostEditing = false
		if m.generatedLink == "" {
			m.showLinkDrawer = false
			m.linkRevealed = false
		}
		return m, nil
	case tea.KeyEnter:
		candidate := strings.TrimSpace(m.hostInput)
		if candidate == "" {
			m.linkError = "enter a non-empty host or host:port"
			m.setToast("Public host cannot be empty", true)
			return m, nil
		}
		b := m.backend
		return m, func() tea.Msg {
			link, err := b.BuildConnectionLink(candidate)
			return linkDrawerMsg{
				submittedHost: candidate,
				link:          link,
				err:           err,
				needsHost:     errors.Is(err, server.ErrPublicHostUnresolved),
			}
		}
	case tea.KeyBackspace, tea.KeyDelete:
		r := []rune(m.hostInput)
		if len(r) > 0 {
			m.hostInput = string(r[:len(r)-1])
		}
		return m, nil
	case tea.KeySpace:
		return m, nil
	case tea.KeyRunes:
		m.hostInput += string(msg.Runes)
		return m, nil
	}
	return m, nil
}
