package tui

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const defaultTickInterval = 500 * time.Millisecond

// Client defines the client backend surface consumed by the interactive TUI.
type Client interface {
	Snapshot() client.ClientStatusSnapshot
	LogStore() *obs.LogStore
	SetTransportMode(mode transport.TransportMode) error
	SetMaxMbps(mbps int) error
	Reconnect() error
	SetLogLevel(level string) error
	RunPreflight(ctx context.Context, opts client.PreflightOptions) client.PreflightReport
	ExportDiagnosticBundle(path string, opts client.DiagnosticBundleOptions) (string, error)
}

// Options configures TUI initialization and runtime program execution.
type Options struct {
	TickInterval time.Duration
	Version      string
	Input        io.Reader
	Output       io.Writer
	NoAltScreen  bool
}

type tickMsg time.Time

type logEventMsg struct{}

type actionResultMsg struct {
	toast   string
	isErr   bool
	refresh bool
}

type preflightResultMsg struct {
	report client.PreflightReport
}

// Model is the Bubble Tea state machine for the rdp-broker-client dashboard.
type Model struct {
	client Client
	opts   Options
	ctx    context.Context

	width  int
	height int

	snap             client.ClientStatusSnapshot
	desiredTransport transport.TransportMode
	desiredMbps      int

	prevSampleAt   time.Time
	prevTotalBytes uint64
	tputHist       sparkHistory
	rttHist        sparkHistory

	logs          []obs.LogEntry
	pausedLogs    []obs.LogEntry
	logsPaused    bool
	logScrollBack int
	filterEditing bool
	filterQuery   string

	privacy       bool
	showHelp      bool
	showPreflight bool

	preflightRunning bool
	preflightReport  *client.PreflightReport

	toast      string
	toastIsErr bool
	quitting   bool
}

// NewModel constructs an initialized TUI state machine bound to c.
func NewModel(c Client, opts Options) Model {
	if opts.TickInterval <= 0 {
		opts.TickInterval = defaultTickInterval
	}
	snap := c.Snapshot()
	tMode := snap.ConfiguredTransport
	if tMode == "" {
		tMode = transport.TransportAuto
	}
	var entries []obs.LogEntry
	if store := c.LogStore(); store != nil {
		entries = store.Entries()
	}
	m := Model{
		client:           c,
		opts:             opts,
		ctx:              context.Background(),
		width:            100,
		height:           32,
		snap:             snap,
		desiredTransport: tMode,
		desiredMbps:      snap.MaxMbps,
		tputHist:         newSparkHistory(32),
		rttHist:          newSparkHistory(32),
		logs:             entries,
	}
	m.recordSample(snap)
	return m
}

// Run launches the interactive Bubble Tea program on the terminal and blocks
// until the user quits or ctx is cancelled.
func Run(ctx context.Context, c Client, opts Options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	store := c.LogStore()
	if store != nil {
		// Prevent plain stderr lines from corrupting the alternate screen.
		store.SetPlainWriter(nil)
	}

	m := NewModel(c, opts)
	m.ctx = ctx

	var progOpts []tea.ProgramOption
	if !opts.NoAltScreen {
		progOpts = append(progOpts, tea.WithAltScreen())
	}
	if opts.Input != nil {
		progOpts = append(progOpts, tea.WithInput(opts.Input))
	}
	if opts.Output != nil {
		progOpts = append(progOpts, tea.WithOutput(opts.Output))
	}
	progOpts = append(progOpts, tea.WithContext(ctx))

	p := tea.NewProgram(m, progOpts...)

	var cancelSub func()
	subDone := make(chan struct{})
	if store != nil {
		subCh, cancel := store.Subscribe(128)
		cancelSub = cancel
		go func() {
			defer close(subDone)
			for {
				select {
				case _, ok := <-subCh:
					if !ok {
						return
					}
					p.Send(logEventMsg{})
				case <-ctx.Done():
					return
				}
			}
		}()
	} else {
		close(subDone)
	}

	_, err := p.Run()
	if cancelSub != nil {
		cancelSub()
	}
	<-subDone
	return err
}

func (m Model) Init() tea.Cmd {
	return m.tickCmd()
}

func (m Model) tickCmd() tea.Cmd {
	interval := m.opts.TickInterval
	if interval <= 0 {
		interval = defaultTickInterval
	}
	return tea.Tick(interval, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m *Model) redactor() *obs.Redactor {
	if store := m.client.LogStore(); store != nil {
		return store.Redactor()
	}
	return &obs.Redactor{}
}

func (m *Model) refreshAll() {
	snap := m.client.Snapshot()
	m.snap = snap
	if snap.ConfiguredTransport != "" {
		m.desiredTransport = snap.ConfiguredTransport
	}
	m.desiredMbps = snap.MaxMbps
	m.recordSample(snap)
	m.refreshLogs()
}

func (m *Model) refreshLogs() {
	store := m.client.LogStore()
	if store == nil {
		return
	}
	m.logs = store.Entries()
}

func (m *Model) recordSample(snap client.ClientStatusSnapshot) {
	now := snap.Timestamp
	if now.IsZero() {
		now = time.Now()
	}
	totalBytes := snap.UDPBytesTX + snap.UDPBytesRX + snap.TCPBytesTX + snap.TCPBytesRX
	if !m.prevSampleAt.IsZero() && now.After(m.prevSampleAt) && totalBytes >= m.prevTotalBytes {
		dt := now.Sub(m.prevSampleAt).Seconds()
		if dt > 0 {
			mbps := float64(totalBytes-m.prevTotalBytes) * 8 / dt / 1_000_000
			m.tputHist.push(mbps)
		}
	}
	m.prevSampleAt = now
	m.prevTotalBytes = totalBytes

	rtt := snap.LatestUDPRTT
	if rtt <= 0 {
		rtt = snap.UDPCoverRTT
	}
	if rtt <= 0 {
		rtt = snap.TCPRTT
	}
	if rtt > 0 {
		m.rttHist.push(float64(rtt) / float64(time.Millisecond))
	}
}

func nextTransportMode(cur transport.TransportMode) transport.TransportMode {
	switch cur {
	case transport.TransportAuto:
		return transport.TransportUDP
	case transport.TransportUDP:
		return transport.TransportTCP
	default:
		return transport.TransportAuto
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tickMsg:
		if m.quitting {
			return m, nil
		}
		m.refreshAll()
		return m, m.tickCmd()

	case logEventMsg:
		m.refreshLogs()
		return m, nil

	case actionResultMsg:
		m.toast = msg.toast
		m.toastIsErr = msg.isErr
		if msg.refresh {
			m.refreshAll()
		}
		return m, nil

	case preflightResultMsg:
		m.preflightRunning = false
		rep := msg.report
		m.preflightReport = &rep
		if rep.Passed() {
			m.toast = "Preflight check passed"
			m.toastIsErr = false
		} else {
			m.toast = "Preflight check detected failure"
			m.toastIsErr = true
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.Type == tea.KeyCtrlC {
		m.quitting = true
		return m, tea.Quit
	}

	if m.filterEditing {
		switch msg.Type {
		case tea.KeyEsc:
			m.filterEditing = false
			m.filterQuery = ""
			m.logScrollBack = 0
			m.toast = "Log filter cleared"
			m.toastIsErr = false
			return m, nil
		case tea.KeyEnter:
			m.filterEditing = false
			m.logScrollBack = 0
			if m.filterQuery == "" {
				m.toast = "Log filter cleared"
			} else {
				m.toast = fmt.Sprintf("Log filter: %q", m.filterQuery)
			}
			m.toastIsErr = false
			return m, nil
		case tea.KeyBackspace, tea.KeyDelete:
			r := []rune(m.filterQuery)
			if len(r) > 0 {
				m.filterQuery = string(r[:len(r)-1])
				m.logScrollBack = 0
			}
			return m, nil
		case tea.KeySpace:
			m.filterQuery += " "
			m.logScrollBack = 0
			return m, nil
		case tea.KeyRunes:
			m.filterQuery += string(msg.Runes)
			m.logScrollBack = 0
			return m, nil
		}
		return m, nil
	}

	switch msg.Type {
	case tea.KeyEsc:
		if m.showHelp {
			m.showHelp = false
			return m, nil
		}
		if m.showPreflight {
			m.showPreflight = false
			return m, nil
		}
		if m.filterQuery != "" {
			m.filterQuery = ""
			m.logScrollBack = 0
			m.toast = "Log filter cleared"
			m.toastIsErr = false
		}
		return m, nil
	case tea.KeyUp:
		if m.logsPaused {
			m.logScrollBack++
		}
		return m, nil
	case tea.KeyDown:
		if m.logsPaused && m.logScrollBack > 0 {
			m.logScrollBack--
		}
		return m, nil
	case tea.KeyPgUp:
		if m.logsPaused {
			m.logScrollBack += 5
		}
		return m, nil
	case tea.KeyPgDown:
		if m.logsPaused {
			m.logScrollBack = max(0, m.logScrollBack-5)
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
		m.logsPaused = !m.logsPaused
		m.logScrollBack = 0
		if m.logsPaused {
			m.pausedLogs = make([]obs.LogEntry, len(m.logs))
			copy(m.pausedLogs, m.logs)
			m.toast = "Log scroll paused"
		} else {
			m.pausedLogs = nil
			m.toast = "Log scroll resumed"
		}
		m.toastIsErr = false
		return m, nil

	case "x":
		m.privacy = !m.privacy
		if m.privacy {
			m.toast = "Privacy redaction ON (host, cert pin, targets masked)"
		} else {
			m.toast = "Privacy redaction OFF"
		}
		m.toastIsErr = false
		return m, nil

	case "m":
		nextMode := nextTransportMode(m.desiredTransport)
		m.desiredTransport = nextMode
		c := m.client
		return m, func() tea.Msg {
			if err := c.SetTransportMode(nextMode); err != nil {
				return actionResultMsg{toast: fmt.Sprintf("Transport switch failed: %v", err), isErr: true}
			}
			return actionResultMsg{
				toast:   fmt.Sprintf("Transport mode -> %s (reconnecting)", nextMode),
				refresh: true,
			}
		}

	case "+", "=":
		nextMbps := m.desiredMbps + 5
		m.desiredMbps = nextMbps
		c := m.client
		return m, func() tea.Msg {
			if err := c.SetMaxMbps(nextMbps); err != nil {
				return actionResultMsg{toast: fmt.Sprintf("SetMaxMbps failed: %v", err), isErr: true}
			}
			return actionResultMsg{
				toast:   fmt.Sprintf("Rate ceiling -> %d Mbps", nextMbps),
				refresh: true,
			}
		}

	case "-", "_":
		nextMbps := max(0, m.desiredMbps-5)
		m.desiredMbps = nextMbps
		c := m.client
		return m, func() tea.Msg {
			if err := c.SetMaxMbps(nextMbps); err != nil {
				return actionResultMsg{toast: fmt.Sprintf("SetMaxMbps failed: %v", err), isErr: true}
			}
			label := fmt.Sprintf("%d Mbps", nextMbps)
			if nextMbps == 0 {
				label = "unlimited (0)"
			}
			return actionResultMsg{
				toast:   fmt.Sprintf("Rate ceiling -> %s", label),
				refresh: true,
			}
		}

	case "r":
		c := m.client
		return m, func() tea.Msg {
			if err := c.Reconnect(); err != nil {
				return actionResultMsg{toast: fmt.Sprintf("Reconnect failed: %v", err), isErr: true}
			}
			return actionResultMsg{
				toast:   "Reconnecting tunnel session...",
				refresh: true,
			}
		}

	case "l":
		nextLevel := "debug"
		if store := m.client.LogStore(); store != nil && store.Level() <= slog.LevelDebug {
			nextLevel = "info"
		}
		c := m.client
		return m, func() tea.Msg {
			if err := c.SetLogLevel(nextLevel); err != nil {
				return actionResultMsg{toast: fmt.Sprintf("SetLogLevel failed: %v", err), isErr: true}
			}
			return actionResultMsg{
				toast:   fmt.Sprintf("Log level -> %s", nextLevel),
				refresh: true,
			}
		}

	case "d":
		m.showPreflight = true
		m.showHelp = false
		if m.preflightRunning {
			return m, nil
		}
		m.preflightRunning = true
		m.toast = "Running 6-stage preflight check..."
		m.toastIsErr = false
		c := m.client
		ctx := m.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		return m, func() tea.Msg {
			rep := c.RunPreflight(ctx, client.PreflightOptions{})
			return preflightResultMsg{report: rep}
		}

	case "e":
		c := m.client
		privacy := m.privacy
		version := m.opts.Version
		return m, func() tea.Msg {
			written, err := c.ExportDiagnosticBundle("", client.DiagnosticBundleOptions{
				Privacy: privacy,
				Version: version,
			})
			if err != nil {
				return actionResultMsg{toast: fmt.Sprintf("Diagnostic export failed: %v", err), isErr: true}
			}
			return actionResultMsg{
				toast: fmt.Sprintf("Exported diagnostic bundle: %s", written),
			}
		}
	}

	return m, nil
}
