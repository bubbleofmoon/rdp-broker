package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/updateapi"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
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
	TickInterval    time.Duration
	Version         string
	Input           io.Reader
	Output          io.Writer
	NoAltScreen     bool
	NoUpdateCheck   bool
	Updater         UpdateService
	Unified         bool
	Settings        *SetupSession
	LoginTaskUpdate bool // A matching existing login task will reconnect after confirmation.
	ServiceUpdate   bool // The installed launcher also activates confirmed server updates.
	Autostart       AutostartOptions
}

type logEventMsg struct{}

type remoteSyncMsg struct {
	disconnected bool
	err          error
}

type shutdownResultMsg struct {
	err error
}

type actionResultMsg struct {
	kind    toastKind
	toast   string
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

	showPreflight bool
	showSpeedTest bool

	preflightRunning   bool
	preflightStartedAt time.Time
	preflightReport    *client.PreflightReport

	speedRunning   bool
	speedStartedAt time.Time
	speedRunID     uint64
	speedCancel    context.CancelFunc
	speedEventCh   chan tea.Msg
	speedProgress  client.SpeedTestProgress
	speedReport    *client.SpeedTestReport

	confirmStopDaemon  bool
	daemonDisconnected bool
	daemonSyncErr      string
	syncInFlight       *atomic.Bool

	autostart autostartState
	history   historyPanel
}

// NewModel constructs an initialized TUI state machine bound to c.
func NewModel(c Client, opts Options) Model {
	if strings.TrimSpace(opts.Version) == "" {
		opts.Version = version.Version
	}
	snap := c.Snapshot()
	upd := newUpdateState(updateapi.RoleClient, c.AttachMode(), c.CanRestartDaemon, opts)
	upd.observeService(snap.Version)
	shell := newDashboardShell(opts, upd)
	shell.refreshLogs(c.LogStore())
	m := Model{
		dashboardShell:     shell,
		client:             c,
		opts:               opts,
		ctx:                context.Background(),
		snap:               snap,
		tputHist:           newSparkHistory(32),
		daemonDisconnected: c.Disconnected(),
		syncInFlight:       new(atomic.Bool),
		autostart:          newAutostartState(opts.Autostart, c.AttachMode(), snap),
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
		progOpts = append(progOpts, tea.WithAltScreen(), tea.WithMouseCellMotion())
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

func (m Model) updateSOCKSAddr() string {
	if m.daemonDisconnected || m.snap.State != client.StateConnected {
		return ""
	}
	addr, err := updateapi.LocalProxyAddr(m.snap.SOCKSAddr)
	if err != nil {
		return ""
	}
	return addr
}

func (m Model) maybeStartupUpdateCmd() tea.Cmd {
	if m.update.phase != updateIdle {
		return nil
	}
	addr := m.updateSOCKSAddr()
	if addr == "" {
		return nil
	}
	return m.update.startupCheckCmd(m.ctx, addr)
}

func (m Model) startRemoteSyncCmd() tea.Cmd {
	if m.client == nil || m.syncInFlight == nil || !m.client.AttachMode() {
		return nil
	}
	if !m.syncInFlight.CompareAndSwap(false, true) {
		return nil
	}
	return syncRemoteCmd(m.ctx, m.client)
}

func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{m.tickCmd()}
	if syncCmd := m.startRemoteSyncCmd(); syncCmd != nil {
		cmds = append(cmds, syncCmd)
	}
	if startup := m.maybeStartupUpdateCmd(); startup != nil {
		cmds = append(cmds, startup)
	}
	if bootCmd := m.autostart.initStatusCmd(m.ctx); bootCmd != nil {
		cmds = append(cmds, bootCmd)
	}
	if len(cmds) == 1 {
		return cmds[0]
	}
	return tea.Batch(cmds...)
}

func (m *Model) redactor() *obs.Redactor {
	if store := m.client.LogStore(); store != nil {
		return store.Redactor()
	}
	return &obs.Redactor{}
}

func (m *Model) refreshAll() {
	if m.client == nil {
		return
	}
	snap := m.client.Snapshot()
	m.snap = snap
	m.update.observeService(snap.Version)
	m.autostart.syncLiveSnapshot(snap)
	m.recordSample(snap)
	m.refreshLogs(m.client.LogStore())
	m.clampPanelPage(m.panelLayout)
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
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case serverListMsg:
		if m.menu != nil && m.menu.servers.pending != nil && m.menu.servers.pending == msg.request {
			menu := *m.menu
			menu.finishServers(msg)
			m.menu = &menu
			// A failed read says nothing about the running connection.
			if msg.items != nil {
				m.settings.Options.CurrentServer = profile.CurrentServer(msg.items)
			}
		}
		return m, nil
	case historyResult:
		if msg.request != m.history.request {
			return m, nil
		}
		m.history.busy = false
		m.history.failed = msg.err != nil
		if m.history.open {
			m.history.report = msg.report
			m.history.back = 0
		}
		if msg.err == nil {
			m.snap.HistoryEnabled = msg.report.Enabled
			m.clampPanelPage(m.panelLayout)
		}
		return m, nil
	case tea.WindowSizeMsg:
		m.handleWindowSize(msg)
		return m, nil

	case tickMsg:
		return m, m.handleTick(msg, func(time.Time) tea.Cmd {
			if m.client != nil && m.client.AttachMode() {
				return m.startRemoteSyncCmd()
			}
			m.refreshAll()
			return m.maybeStartupUpdateCmd()
		})

	case remoteSyncMsg:
		if m.syncInFlight != nil {
			m.syncInFlight.Store(false)
		}
		m.daemonDisconnected = msg.disconnected
		if msg.err != nil {
			m.daemonSyncErr = msg.err.Error()
			m.clampPanelPage(m.panelLayout)
		} else {
			m.daemonSyncErr = ""
			m.refreshAll()
		}
		if startup := m.maybeStartupUpdateCmd(); startup != nil {
			return m, startup
		}
		return m, nil

	case logEventMsg:
		m.refreshLogs(m.client.LogStore())
		return m, nil

	case actionResultMsg:
		m.setToast(msg.kind, msg.toast)
		if msg.refresh {
			if m.client != nil && m.client.AttachMode() {
				if syncCmd := m.startRemoteSyncCmd(); syncCmd != nil {
					return m, syncCmd
				}
			} else {
				m.refreshAll()
			}
		}
		return m, nil

	case shutdownResultMsg:
		if msg.err != nil {
			m.setToast(toastError, fmt.Sprintf("Daemon stop failed: %v", msg.err))
			return m, nil
		}
		m.setToast(toastInfo, "Stopping client daemon...")
		m.quitting = true
		return m, tea.Quit

	case updateCheckResultMsg, updateInstallResultMsg:
		otherConfirm := m.history.open || m.confirmStopDaemon || m.autostart.isConfirming()
		prevPhase := m.update.phase
		m.handleUpdateMsg(msg)
		if otherConfirm && prevPhase == updateChecking && m.update.phase == updateConfirming {
			m.update.phase = updateIdle
		}
		m.clampPanelPage(m.panelLayout)
		return m, nil

	case autostartStatusMsg, autostartActionMsg:
		allowConfirm := !m.history.open && !m.confirmStopDaemon && m.update.phase != updateConfirming
		wasConfirming := m.autostart.isConfirming()
		_, upd, cmd := m.autostart.handleMsg(m.ctx, msg, allowConfirm)
		if !wasConfirming && m.autostart.isConfirming() {
			m.confirm = confirmation{}
		}
		m.applyToast(upd)
		m.clampPanelPage(m.panelLayout)
		return m, cmd

	case preflightResultMsg:
		m.preflightRunning = false
		rep := msg.report
		m.preflightReport = &rep
		if rep.Passed() {
			m.setToast(toastInfo, "Preflight check passed")
		} else {
			if rep.Conflict {
				detail := "preflight or speedtest already in progress"
				for _, st := range rep.Stages {
					if st.Status == client.PreflightFail && st.Detail != "" {
						detail = st.Detail
						break
					}
				}
				m.setToast(toastError, "Preflight check conflict: "+detail)
			} else {
				m.setToast(toastError, "Preflight check detected failure")
			}
		}
		return m, nil

	case speedTestProgressMsg:
		if msg.runID == m.speedRunID && m.speedRunning {
			m.speedProgress = msg.progress
			if !m.showSpeedTest {
				m.setToast(toastProgress, fmt.Sprintf("Speed test [%d/%d]: %s", msg.progress.Phase, msg.progress.Total, msg.progress.Message))
			}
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
				m.setToast(toastInfo, "Speed test cancelled")
			case rep.Passed():
				ulText := fmt.Sprintf("UL %.2f MB/s", rep.SingleUpload.MBps)
				if rep.SingleUpload.Skipped {
					ulText = "UL skipped"
				}
				if rep.MultiUpload != nil {
					m.setToast(toastInfo, fmt.Sprintf("Upload PASS: 1x %.2f Mbps · 4x %.2f Mbps", rep.SingleUpload.Mbps, rep.MultiUpload.Mbps))
					break
				}
				m.setToast(toastInfo, fmt.Sprintf("Speed test PASS: DL %.2f MB/s (%dx %.2f MB/s), %s",
					rep.SingleDownload.MBps, max(1, rep.MultiStreams), rep.MultiDownload.MBps, ulText))
			case rep.Conflict:
				msg := rep.Latency.Error
				if msg == "" {
					msg = "preflight or speedtest already in progress"
				}
				m.setToast(toastError, "Speed test conflict: "+msg)
			default:
				m.setToast(toastError, "Speed test detected failure")
			}
		}
		return m, nil

	case tea.MouseMsg:
		if m.history.open {
			if msg.Button == tea.MouseButtonWheelUp {
				return m.historyKey(keyFor("up"))
			}
			if msg.Button == tea.MouseButtonWheelDown {
				return m.historyKey(keyFor("down"))
			}
			if key := m.layout().at(msg); key != "" && msg.Button == tea.MouseButtonLeft {
				return m.historyKey(keyFor(key))
			}
			return m, nil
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

func (m *Model) handleStopDaemonConfirmKey(msg tea.KeyMsg) (bool, tea.Cmd) {
	if !m.confirmStopDaemon {
		return false, nil
	}
	switch {
	case msg.Type == tea.KeyEsc || strings.EqualFold(msg.String(), "n"):
		m.confirmStopDaemon = false
		m.setToast(toastInfo, "Daemon stop cancelled")
		return true, nil
	case strings.EqualFold(msg.String(), "y"):
		m.confirmStopDaemon = false
		if m.client.AttachMode() {
			ctx := m.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			c := m.client
			return true, func() tea.Msg {
				return shutdownResultMsg{err: c.Shutdown(ctx, false)}
			}
		}
		return true, func() tea.Msg {
			return shutdownResultMsg{err: errors.New("daemon shutdown unsupported")}
		}
	default:
		return true, nil
	}
}

func (m *Model) closeOverlayOnEsc() bool {
	if m.showSpeedTest {
		if m.speedRunning && m.speedCancel != nil {
			m.speedCancel()
			m.setToast(toastInfo, "Cancelling speed test...")
			return true
		}
		m.showSpeedTest = false
		return true
	}
	if m.showPreflight {
		m.showPreflight = false
		return true
	}
	return false
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.history.open && msg.Type != tea.KeyCtrlC {
		return m.historyKey(msg)
	}
	var dispatch bool
	msg, dispatch = m.navigate(msg, m.commands(), false, m.confirmStopDaemon || m.autostart.isConfirming() || m.update.phase == updateConfirming)
	if !dispatch {
		return m, nil
	}
	if handled, cmd := m.handleShellKey(msg, shellKeyHooks{
		redactor:        m.redactor(),
		panelLayout:     m.panelLayout,
		ctx:             m.ctx,
		updateSOCKSAddr: m.updateSOCKSAddr(),
		prepareSettings: func(o *SetupOptions) {
			o.liveAddress = m.snap.ServerAddr
			o.livePins = append([]string(nil), m.snap.CertPins...)
			// An attached daemon may have been started with command-line
			// overrides. Keep them when the user edits an unrelated field.
			if o.Current.Mode == profile.Client && m.snap.PoolSize > 0 {
				o.Current.AdoptClientAddress(m.snap.SOCKSAddr)
				o.Current.PoolSize = m.snap.PoolSize
				o.Current.StreamIdle = m.snap.StreamIdle
			}
		},
		onQuit: func() {
			if m.speedCancel != nil {
				m.speedCancel()
			}
		},
		handlePreConfirm: m.handleStopDaemonConfirmKey,
		handlePostConfirm: func(k tea.KeyMsg) (bool, tea.Cmd) {
			handled, upd, cmd := m.autostart.handleConfirmKey(m.ctx, k)
			if handled {
				m.applyToast(upd)
			}
			return handled, cmd
		},
		closeOverlay: m.closeOverlayOnEsc,
	}); handled {
		return m, cmd
	}

	switch msg.String() {
	case "Q":
		if m.client.AttachMode() {
			m.confirm = confirmation{}
			m.confirmStopDaemon = true
			return m, nil
		}
		return m, nil

	case "x":
		m.togglePrivacy("Privacy redaction ON (host, cert pin, targets masked)", "Privacy redaction OFF")
		return m, nil

	case "r":
		c := m.client
		return m, func() tea.Msg {
			if err := c.Reconnect(); err != nil {
				return actionResultMsg{kind: toastError, toast: fmt.Sprintf("Reconnect failed: %v", err)}
			}
			return actionResultMsg{
				kind:    toastInfo,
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
				return actionResultMsg{kind: toastError, toast: fmt.Sprintf("SetLogLevel failed: %v", err)}
			}
			return actionResultMsg{
				kind:    toastInfo,
				toast:   fmt.Sprintf("Log level -> %s", nextLevel),
				refresh: true,
			}
		}

	case "d":
		m.showPreflight = true
		m.showSpeedTest = false
		if m.preflightRunning {
			return m, nil
		}
		m.preflightRunning = true
		m.preflightStartedAt = m.clockNow()
		m.clearNonErrorToast()
		c := m.client
		ctx := m.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		return m, func() tea.Msg {
			rep := c.RunPreflight(ctx, client.PreflightOptions{})
			return preflightResultMsg{report: rep}
		}

	case "s", "S":
		options := client.SpeedTestOptions{CompareUploads: msg.String() == "S"}
		if options.CompareUploads && m.client.AttachMode() && !m.snap.SupportsUploadComparison {
			m.setToast(toastError, unsupportedUploadComparison)
			return m, nil
		}
		m.showSpeedTest = true
		m.showPreflight = false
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
		m.speedStartedAt = m.clockNow()
		m.speedCancel = cancel
		m.speedEventCh = eventCh
		m.speedProgress = client.SpeedTestProgress{Phase: 0, Total: options.PhaseCount(), Message: "Starting tunnel speed test..."}
		m.clearNonErrorToast()
		c := m.client
		var startOnce sync.Once
		return m, func() tea.Msg {
			startOnce.Do(func() {
				go func() {
					defer close(eventCh)
					rep := c.RunSpeedTest(runCtx, options, func(p client.SpeedTestProgress) {
						select {
						case eventCh <- speedTestProgressMsg{runID: runID, progress: p}:
						default:
						}
					})
					resMsg := speedTestResultMsg{runID: runID, report: rep}
					select {
					case eventCh <- resMsg:
					default:
						select {
						case <-eventCh:
						default:
						}
						select {
						case eventCh <- resMsg:
						case <-baseCtx.Done():
						}
					}
				}()
			})
			return waitSpeedEventCmd(eventCh)()
		}

	case "h":
		cmd := m.requestHistory(history.Show)
		return m, cmd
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
				return actionResultMsg{kind: toastError, toast: fmt.Sprintf("Diagnostic export failed: %v", err)}
			}
			return actionResultMsg{
				kind:  toastInfo,
				toast: fmt.Sprintf("Exported diagnostic bundle: %s", written),
			}
		}

	case "b":
		if m.opts.ServiceUpdate {
			m.setToast(toastInfo, "The Windows service starts at boot. Open settings [,] to change the connection or uninstall.")
			return m, nil
		}
		return m, m.triggerWithToast(func() (toastUpdate, tea.Cmd) {
			return m.autostart.trigger(m.ctx)
		})

	case "R":
		if m.update.phase == updateSucceeded && m.client.AttachMode() && !m.update.managedRestart() && m.client.CanRestartDaemon() {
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
