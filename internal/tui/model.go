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
)

const defaultTickInterval = 500 * time.Millisecond

// Client defines the client backend surface consumed by the interactive TUI.
type Client interface {
	Snapshot() client.ClientStatusSnapshot
	LogStore() *obs.LogStore
	Reconnect() error
	SetLogLevel(level string) error
	RunPreflight(ctx context.Context, opts client.PreflightOptions) client.PreflightReport
	RunSpeedTest(ctx context.Context, opts client.SpeedTestOptions, onProgress func(client.SpeedTestProgress)) client.SpeedTestReport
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

type speedTestProgressMsg struct {
	runID    uint64
	progress client.SpeedTestProgress
}

type speedTestResultMsg struct {
	runID  uint64
	report client.SpeedTestReport
}

// Model is the Bubble Tea state machine for the rdp-broker-client dashboard.
type Model struct {
	client Client
	opts   Options
	ctx    context.Context

	width  int
	height int

	snap client.ClientStatusSnapshot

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
	showSpeedTest bool

	preflightRunning bool
	preflightReport  *client.PreflightReport

	speedRunning  bool
	speedRunID    uint64
	speedCancel   context.CancelFunc
	speedEventCh  chan tea.Msg
	speedProgress client.SpeedTestProgress
	speedReport   *client.SpeedTestReport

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
	var entries []obs.LogEntry
	if store := c.LogStore(); store != nil {
		entries = store.Entries()
	}
	m := Model{
		client:   c,
		opts:     opts,
		ctx:      context.Background(),
		width:    100,
		height:   32,
		snap:     snap,
		tputHist: newSparkHistory(32),
		rttHist:  newSparkHistory(32),
		logs:     entries,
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
	totalBytes := snap.BytesTX + snap.BytesRX
	if !m.prevSampleAt.IsZero() && now.After(m.prevSampleAt) && totalBytes >= m.prevTotalBytes {
		dt := now.Sub(m.prevSampleAt).Seconds()
		if dt > 0 {
			mbps := float64(totalBytes-m.prevTotalBytes) * 8 / dt / 1_000_000
			m.tputHist.push(mbps)
		}
	}
	m.prevSampleAt = now
	m.prevTotalBytes = totalBytes

	if snap.TCPRTT > 0 {
		m.rttHist.push(float64(snap.TCPRTT) / float64(time.Millisecond))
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

	case speedTestProgressMsg:
		if msg.runID == m.speedRunID && m.speedRunning {
			m.speedProgress = msg.progress
			m.toast = fmt.Sprintf("Speed test [%d/%d]: %s", msg.progress.Phase, msg.progress.Total, msg.progress.Message)
			m.toastIsErr = false
			if m.speedEventCh != nil {
				return m, waitSpeedEventCmd(m.speedEventCh)
			}
		}
		return m, nil

	case speedTestResultMsg:
		if msg.runID == m.speedRunID {
			m.speedRunning = false
			m.speedCancel = nil
			m.speedEventCh = nil
			rep := msg.report
			m.speedReport = &rep
			switch {
			case rep.Cancelled:
				m.toast = "Speed test cancelled"
				m.toastIsErr = false
			case rep.Passed():
				ulText := fmt.Sprintf("UL %.2f MB/s", rep.SingleUpload.MBps)
				if rep.SingleUpload.Skipped {
					ulText = "UL skipped"
				}
				m.toast = fmt.Sprintf("Speed test PASS: DL %.2f MB/s (%dx %.2f MB/s), %s",
					rep.SingleDownload.MBps, max(1, rep.MultiStreams), rep.MultiDownload.MBps, ulText)
				m.toastIsErr = false
			default:
				m.toast = "Speed test detected failure"
				m.toastIsErr = true
			}
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func waitSpeedEventCmd(ch <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return msg
	}
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.Type == tea.KeyCtrlC {
		if m.speedCancel != nil {
			m.speedCancel()
		}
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
		if m.showSpeedTest {
			if m.speedRunning && m.speedCancel != nil {
				m.speedCancel()
				m.toast = "Cancelling speed test..."
				m.toastIsErr = false
				return m, nil
			}
			m.showSpeedTest = false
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
		if m.speedCancel != nil {
			m.speedCancel()
		}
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
		m.showSpeedTest = false
		m.showHelp = false
		if m.preflightRunning {
			return m, nil
		}
		m.preflightRunning = true
		m.toast = "Running 5-stage preflight check..."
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

	case "s":
		m.showSpeedTest = true
		m.showPreflight = false
		m.showHelp = false
		if m.speedRunning {
			return m, nil
		}
		baseCtx := m.ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		runCtx, cancel := context.WithCancel(baseCtx)
		eventCh := make(chan tea.Msg, 32)
		m.speedRunID++
		runID := m.speedRunID
		m.speedRunning = true
		m.speedCancel = cancel
		m.speedEventCh = eventCh
		m.speedProgress = client.SpeedTestProgress{Phase: 0, Total: 4, Message: "Starting tunnel speed test..."}
		m.toast = "Running built-in speed & latency test..."
		m.toastIsErr = false
		c := m.client
		go func() {
			defer close(eventCh)
			rep := c.RunSpeedTest(runCtx, client.SpeedTestOptions{}, func(p client.SpeedTestProgress) {
				select {
				case eventCh <- speedTestProgressMsg{runID: runID, progress: p}:
				default:
				}
			})
			eventCh <- speedTestResultMsg{runID: runID, report: rep}
		}()
		return m, waitSpeedEventCmd(eventCh)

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
