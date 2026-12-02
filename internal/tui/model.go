package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

const (
	defaultTickInterval       = 500 * time.Millisecond
	startupUpdateConnectGrace = 5 * time.Second
)

// Client defines the client backend surface consumed by the interactive TUI.
type Client interface {
	Snapshot() client.ClientStatusSnapshot
	LogStore() *obs.LogStore
	Reconnect() error
	SetLogLevel(level string) error
	RunPreflight(ctx context.Context, opts client.PreflightOptions) client.PreflightReport
	RunSpeedTest(ctx context.Context, opts client.SpeedTestOptions, onProgress func(client.SpeedTestProgress)) client.SpeedTestReport
	ExportDiagnosticBundle(path string, opts client.DiagnosticBundleOptions) (string, error)
	AttachMode() bool
	CanRestartDaemon() bool
	Sync(ctx context.Context) error
	Disconnected() bool
	Shutdown(ctx context.Context, restart bool) error
}

type localClient struct {
	*client.Client
}

// NewLocalClient adapts an in-process *client.Client to the unified tui.Client
// interface for foreground dashboard mode.
func NewLocalClient(c *client.Client) Client {
	return &localClient{Client: c}
}

func (*localClient) AttachMode() bool           { return false }
func (*localClient) CanRestartDaemon() bool     { return false }
func (*localClient) Sync(context.Context) error { return nil }
func (*localClient) Disconnected() bool         { return false }
func (*localClient) Shutdown(context.Context, bool) error {
	return errors.New("daemon shutdown unsupported")
}

// Options configures TUI initialization and runtime program execution.
type Options struct {
	TickInterval  time.Duration
	Version       string
	Input         io.Reader
	Output        io.Writer
	NoAltScreen   bool
	NoUpdateCheck bool
	Updater       UpdateService
}

type tickMsg time.Time

type logEventMsg struct{}

type remoteSyncMsg struct {
	disconnected bool
	err          error
}

type shutdownResultMsg struct {
	err error
}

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
	dashboardShell

	client Client
	opts   Options
	ctx    context.Context

	snap client.ClientStatusSnapshot

	prevSampleAt   time.Time
	prevTotalBytes uint64
	tputHist       sparkHistory
	rttHist        sparkHistory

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

	confirmStopDaemon  bool
	daemonDisconnected bool
	daemonSyncErr      string
	syncInFlight       bool

	startedAt time.Time
	update    updateState
}

// NewModel constructs an initialized TUI state machine bound to c.
func NewModel(c Client, opts Options) Model {
	if opts.TickInterval <= 0 {
		opts.TickInterval = defaultTickInterval
	}
	if strings.TrimSpace(opts.Version) == "" {
		opts.Version = version.Version
	}
	snap := c.Snapshot()
	shell := newDashboardShell()
	shell.refreshLogs(c.LogStore())
	m := Model{
		dashboardShell:     shell,
		client:             c,
		opts:               opts,
		ctx:                context.Background(),
		snap:               snap,
		tputHist:           newSparkHistory(32),
		rttHist:            newSparkHistory(32),
		daemonDisconnected: c.Disconnected(),
		startedAt:          time.Now(),
		update:             newUpdateState(updater.RoleClient, c.AttachMode(), c.CanRestartDaemon(), opts),
	}
	m.recordSample(snap)
	return m
}

// Run launches the interactive Bubble Tea program on the terminal and blocks
// until the user quits or ctx is cancelled.
func Run(ctx context.Context, c Client, opts Options) error {
	m := NewModel(c, opts)
	if ctx != nil {
		m.ctx = ctx
	}
	return runProgram(ctx, m, c.LogStore(), opts, opts.Output)
}

func runProgram(ctx context.Context, model tea.Model, store *obs.LogStore, opts Options, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if store != nil {
		// Prevent plain stderr lines from corrupting the alternate screen.
		store.SetPlainWriter(nil)
	}

	var progOpts []tea.ProgramOption
	if !opts.NoAltScreen {
		progOpts = append(progOpts, tea.WithAltScreen())
	}
	if opts.Input != nil {
		progOpts = append(progOpts, tea.WithInput(opts.Input))
	}
	if out != nil {
		progOpts = append(progOpts, tea.WithOutput(out))
	}
	progOpts = append(progOpts, tea.WithContext(ctx))

	p := tea.NewProgram(model, progOpts...)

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

func tickCmdWithInterval(interval time.Duration) tea.Cmd {
	if interval <= 0 {
		interval = defaultTickInterval
	}
	return tea.Tick(interval, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m Model) updateSOCKSAddr() string {
	if m.daemonDisconnected || m.snap.State != client.StateConnected {
		return ""
	}
	return strings.TrimSpace(m.snap.SOCKSAddr)
}

func (m Model) shouldDeferStartupUpdateCheck(now time.Time) bool {
	if m.daemonDisconnected || m.snap.State != client.StateConnecting || strings.TrimSpace(m.snap.SOCKSAddr) == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if m.startedAt.IsZero() {
		return false
	}
	return now.Sub(m.startedAt) < startupUpdateConnectGrace
}

func (m Model) maybeStartupUpdateCmd(now time.Time) tea.Cmd {
	if m.shouldDeferStartupUpdateCheck(now) {
		return nil
	}
	return m.update.startupCheckCmd(m.ctx, m.updateSOCKSAddr())
}

func (m Model) Init() tea.Cmd {
	tick := m.tickCmd()
	if startup := m.maybeStartupUpdateCmd(m.startedAt); startup != nil {
		return tea.Batch(tick, startup)
	}
	return tick
}

func (m Model) tickCmd() tea.Cmd {
	return tickCmdWithInterval(m.opts.TickInterval)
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
	m.refreshLogs(m.client.LogStore())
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
		m.handleWindowSize(msg)
		return m, nil

	case tickMsg:
		if m.quitting {
			return m, nil
		}
		tickNow := time.Time(msg)
		if tickNow.IsZero() {
			tickNow = time.Now()
		}
		if m.client.AttachMode() {
			if m.syncInFlight {
				return m, m.tickCmd()
			}
			m.syncInFlight = true
			return m, tea.Batch(m.tickCmd(), syncRemoteCmd(m.ctx, m.client))
		}
		m.refreshAll()
		if startup := m.maybeStartupUpdateCmd(tickNow); startup != nil {
			return m, tea.Batch(m.tickCmd(), startup)
		}
		return m, m.tickCmd()

	case remoteSyncMsg:
		m.syncInFlight = false
		m.daemonDisconnected = msg.disconnected
		if msg.err != nil {
			m.daemonSyncErr = msg.err.Error()
		} else {
			m.daemonSyncErr = ""
			m.refreshAll()
		}
		if startup := m.maybeStartupUpdateCmd(time.Now()); startup != nil {
			return m, startup
		}
		return m, nil

	case logEventMsg:
		m.refreshLogs(m.client.LogStore())
		return m, nil

	case actionResultMsg:
		m.setToast(msg.toast, msg.isErr)
		if msg.refresh {
			if m.client.AttachMode() {
				if !m.syncInFlight {
					m.syncInFlight = true
					return m, syncRemoteCmd(m.ctx, m.client)
				}
			} else {
				m.refreshAll()
			}
		}
		return m, nil

	case shutdownResultMsg:
		if msg.err != nil {
			m.toast = fmt.Sprintf("Daemon stop failed: %v", msg.err)
			m.toastIsErr = true
			return m, nil
		}
		m.toast = "Stopping client daemon..."
		m.toastIsErr = false
		m.quitting = true
		return m, tea.Quit

	case updateCheckResultMsg, updateInstallResultMsg:
		if _, setToast, toast, isErr := m.update.handleMsg(msg); setToast {
			m.setToast(toast, isErr)
		}
		return m, nil

	case preflightResultMsg:
		m.preflightRunning = false
		rep := msg.report
		m.preflightReport = &rep
		if rep.Passed() {
			m.setToast("Preflight check passed", false)
		} else {
			if rep.Conflict {
				detail := "preflight or speedtest already in progress"
				for _, st := range rep.Stages {
					if st.Status == client.PreflightFail && st.Detail != "" {
						detail = st.Detail
						break
					}
				}
				m.setToast("Preflight check conflict: "+detail, true)
			} else {
				m.setToast("Preflight check detected failure", true)
			}
		}
		return m, nil

	case speedTestProgressMsg:
		if msg.runID == m.speedRunID && m.speedRunning {
			m.speedProgress = msg.progress
			m.setToast(fmt.Sprintf("Speed test [%d/%d]: %s", msg.progress.Phase, msg.progress.Total, msg.progress.Message), false)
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
				m.setToast("Speed test cancelled", false)
			case rep.Passed():
				ulText := fmt.Sprintf("UL %.2f MB/s", rep.SingleUpload.MBps)
				if rep.SingleUpload.Skipped {
					ulText = "UL skipped"
				}
				m.setToast(fmt.Sprintf("Speed test PASS: DL %.2f MB/s (%dx %.2f MB/s), %s",
					rep.SingleDownload.MBps, max(1, rep.MultiStreams), rep.MultiDownload.MBps, ulText), false)
			case rep.Conflict:
				msg := rep.Latency.Error
				if msg == "" {
					msg = "preflight or speedtest already in progress"
				}
				m.setToast("Speed test conflict: "+msg, true)
			default:
				m.setToast("Speed test detected failure", true)
			}
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func syncRemoteCmd(ctx context.Context, c Client) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	return func() tea.Msg {
		err := c.Sync(ctx)
		return remoteSyncMsg{
			disconnected: c.Disconnected(),
			err:          err,
		}
	}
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

	if m.confirmStopDaemon {
		switch {
		case msg.Type == tea.KeyEsc || strings.EqualFold(msg.String(), "n"):
			m.confirmStopDaemon = false
			m.toast = "Daemon stop cancelled"
			m.toastIsErr = false
			return m, nil
		case strings.EqualFold(msg.String(), "y"):
			m.confirmStopDaemon = false
			if m.client.AttachMode() {
				ctx := m.ctx
				if ctx == nil {
					ctx = context.Background()
				}
				c := m.client
				return m, func() tea.Msg {
					return shutdownResultMsg{err: c.Shutdown(ctx, false)}
				}
			}
			return m, func() tea.Msg {
				return shutdownResultMsg{err: errors.New("daemon shutdown unsupported")}
			}
		default:
			return m, nil
		}
	}

	if handled, toast, isErr, cmd := m.update.handleConfirmKey(msg, m.ctx, m.updateSOCKSAddr()); handled {
		if toast != "" || isErr {
			m.setToast(toast, isErr)
		}
		return m, cmd
	}

	if m.filterEditing {
		m.handleFilterEditKey(msg)
		return m, nil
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
		if m.showSpeedTest {
			if m.speedRunning && m.speedCancel != nil {
				m.speedCancel()
				m.setToast("Cancelling speed test...", false)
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
			m.clearFilter()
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

	case "Q":
		if m.client.AttachMode() {
			m.confirmStopDaemon = true
			m.showHelp = false
			return m, nil
		}
		return m, nil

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
		m.togglePrivacy("Privacy redaction ON (host, cert pin, targets masked)", "Privacy redaction OFF")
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

	case "u":
		toast, isErr, cmd := m.update.trigger(m.ctx, m.updateSOCKSAddr())
		m.showHelp = false
		if toast != "" || isErr {
			m.toast = toast
			m.toastIsErr = isErr
		}
		return m, cmd

	case "R":
		if m.client.AttachMode() && m.client.CanRestartDaemon() && m.update.phase == updateSucceeded {
			ctx := m.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			c := m.client
			return m, func() tea.Msg {
				return shutdownResultMsg{err: c.Shutdown(ctx, true)}
			}
		}
		return m, nil
	}

	return m, nil
}
