package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

// AutostartManager manages OS start-on-boot registration for the client TUI.
type AutostartManager interface {
	Apply(ctx context.Context, cfg autostart.Config) (autostart.Status, error)
}

// AutostartOptions configures OS start-on-boot integration in the client TUI.
type AutostartOptions struct {
	Manager               AutostartManager
	LinkFilePath          string
	CanonicalLink         string
	SOCKSAddr             string
	AllowNonLoopbackSOCKS bool
	Insecure              bool
}

type autostartPhase int

const (
	autostartIdle autostartPhase = iota
	autostartBusy
	autostartConfirmSave
	autostartConfirmNonLoopback
	autostartConfirmSaveAndNonLoopback
)

func (a autostartState) isConfirming() bool {
	return a.phase == autostartConfirmSave ||
		a.phase == autostartConfirmNonLoopback ||
		a.phase == autostartConfirmSaveAndNonLoopback
}

type autostartStatusMsg struct {
	status      autostart.Status
	err         error
	toggleAfter bool
	seq         uint64
}

type autostartActionMsg struct {
	status autostart.Status
	toast  string
	err    error
	seq    uint64
}

type autostartState struct {
	poolSize             int
	streamIdle           transport.StreamIdle
	opts                 AutostartOptions
	attachMode           bool
	liveSOCKS            string
	liveInsecure         bool
	liveAllowNonLoopback bool
	loaded               bool
	statusSeq            uint64
	phase                autostartPhase
	status               autostart.Status
}

func resolveLiveAutostartParams(opts AutostartOptions, attachMode bool, snap client.ClientStatusSnapshot) (socksAddr string, insecure, allowNonLoopback bool) {
	socksAddr = strings.TrimSpace(snap.SOCKSAddr)
	if socksAddr == "" {
		socksAddr = strings.TrimSpace(opts.SOCKSAddr)
	}
	if socksAddr == "" {
		socksAddr = autostart.DefaultSOCKSAddr
	}
	insecure = snap.Insecure
	if !attachMode && opts.Insecure {
		insecure = true
	}
	allowNonLoopback = snap.AllowNonLoopbackSOCKS
	if !attachMode && opts.AllowNonLoopbackSOCKS {
		allowNonLoopback = true
	}
	return socksAddr, insecure, allowNonLoopback
}

func newAutostartState(opts AutostartOptions, attachMode bool, snap client.ClientStatusSnapshot) autostartState {
	socksAddr, insecure, allowNonLoopback := resolveLiveAutostartParams(opts, attachMode, snap)
	return autostartState{
		opts:                 opts,
		poolSize:             snap.PoolSize,
		streamIdle:           snap.StreamIdle,
		attachMode:           attachMode,
		liveSOCKS:            socksAddr,
		liveInsecure:         insecure,
		liveAllowNonLoopback: allowNonLoopback,
	}
}

func (a *autostartState) syncLiveSnapshot(snap client.ClientStatusSnapshot) {
	socksAddr, insecure, allowNonLoopback := resolveLiveAutostartParams(a.opts, a.attachMode, snap)
	if socksAddr == a.liveSOCKS && snap.PoolSize == a.poolSize && snap.StreamIdle == a.streamIdle &&
		insecure == a.liveInsecure && allowNonLoopback == a.liveAllowNonLoopback {
		return
	}
	a.poolSize, a.streamIdle = snap.PoolSize, snap.StreamIdle
	a.liveSOCKS = socksAddr
	a.liveInsecure = insecure
	a.liveAllowNonLoopback = allowNonLoopback
	a.loaded = false
	a.statusSeq++
	if a.isConfirming() {
		a.phase = autostartIdle
	}
}

func (a autostartState) config(mode autostart.Mode, allowSave bool) autostart.Config {
	return autostart.Config{
		Mode:                  mode,
		PoolSize:              a.poolSize,
		StreamIdle:            a.streamIdle,
		SOCKSAddr:             a.liveSOCKS,
		AllowNonLoopbackSOCKS: a.liveAllowNonLoopback,
		Insecure:              a.liveInsecure,
		CanonicalLink:         strings.TrimSpace(a.opts.CanonicalLink),
		LinkFilePath:          strings.TrimSpace(a.opts.LinkFilePath),
		AllowSave:             allowSave,
	}
}

func withAutostartTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, timeout)
}

func (a autostartState) fetchStatusCmd(ctx context.Context, timeout time.Duration, toggleAfter bool, seq uint64) tea.Cmd {
	mgr := a.opts.Manager
	if mgr == nil {
		return nil
	}
	cfg := a.config(autostart.ModeStatus, false)
	return func() tea.Msg {
		qCtx, cancel := withAutostartTimeout(ctx, timeout)
		defer cancel()
		st, err := mgr.Apply(qCtx, cfg)
		return autostartStatusMsg{
			status:      st,
			err:         err,
			toggleAfter: toggleAfter,
			seq:         seq,
		}
	}
}

func (a autostartState) initStatusCmd(ctx context.Context) tea.Cmd {
	return a.fetchStatusCmd(ctx, 5*time.Second, false, a.statusSeq)
}

func (a autostartState) headerBadge() string {
	if !a.loaded || !a.status.Supported || !a.status.Enabled {
		return ""
	}
	return badgeBootStyle.Render("BOOT ON")
}

func (a autostartState) confirmPrompt() string {
	target := strings.TrimSpace(a.status.SaveLinkPath)
	if target == "" {
		target = "client.link"
	}
	socksAddr := obs.SanitizeTerminal(a.liveSOCKS)
	switch a.phase {
	case autostartConfirmSave:
		return fmt.Sprintf("Save link (0600) to %s & enable start on boot? [y/N]", obs.SanitizeTerminal(target))
	case autostartConfirmNonLoopback:
		return fmt.Sprintf("Daemon exposes SOCKS on %s (-socks-allow-non-loopback); persist in start on boot? [y/N]", socksAddr)
	case autostartConfirmSaveAndNonLoopback:
		return fmt.Sprintf("Save link (0600) to %s & persist non-loopback SOCKS (%s) on boot? [y/N]", obs.SanitizeTerminal(target), socksAddr)
	default:
		return ""
	}
}

func formatEnabledToast(st autostart.Status) string {
	if st.Backend != "" && st.ConfigPath != "" {
		return fmt.Sprintf("Start on boot ON (%s: %s)", st.Backend, st.ConfigPath)
	}
	if st.Backend != "" {
		return fmt.Sprintf("Start on boot ON (%s)", st.Backend)
	}
	return "Start on boot ON"
}

func formatDisabledToast(st autostart.Status) string {
	if st.Backend != "" {
		return fmt.Sprintf("Start on boot OFF (%s)", st.Backend)
	}
	return "Start on boot OFF"
}

// applyCascade runs the single Supported -> Enabled -> BlockedReason -> NeedsSaveLink
// gating sequence for both preloaded 'b' presses and post-status-refresh completions.
func (a *autostartState) applyCascade(ctx context.Context, allowConfirm bool) (toastUpdate, tea.Cmd) {
	if !a.status.Supported {
		return toastUpdate{action: toastSet, kind: toastError, msg: "Start on boot unsupported on this platform"}, nil
	}
	if a.status.Enabled {
		a.statusSeq++
		a.phase = autostartBusy
		return toastUpdate{action: toastSet, kind: toastProgress, msg: "Disabling start on boot..."},
			a.runApplyCmd(ctx, autostart.ModeOff, false, formatDisabledToast, a.statusSeq)
	}
	if reason := strings.TrimSpace(a.status.BlockedReason); reason != "" {
		return toastUpdate{action: toastSet, kind: toastError, msg: fmt.Sprintf("Start on boot failed: %s", reason)}, nil
	}
	needSave := a.status.NeedsSaveLink
	needNonLoopbackConfirm := a.attachMode && a.liveAllowNonLoopback
	if needSave || needNonLoopbackConfirm {
		if !allowConfirm {
			return toastUpdate{action: toastSet, kind: toastInfo, msg: "Start on boot deferred while another confirmation prompt is active"}, nil
		}
		switch {
		case needSave && needNonLoopbackConfirm:
			a.phase = autostartConfirmSaveAndNonLoopback
		case needSave:
			a.phase = autostartConfirmSave
		default:
			a.phase = autostartConfirmNonLoopback
		}
		return toastUpdate{action: toastClear}, nil
	}
	a.statusSeq++
	a.phase = autostartBusy
	return toastUpdate{action: toastSet, kind: toastProgress, msg: "Enabling start on boot..."},
		a.runApplyCmd(ctx, autostart.ModeOn, false, formatEnabledToast, a.statusSeq)
}

func (a *autostartState) trigger(ctx context.Context) (toastUpdate, tea.Cmd) {
	if a.opts.Manager == nil {
		return toastUpdate{action: toastSet, kind: toastError, msg: "Start on boot unavailable"}, nil
	}
	if a.phase == autostartBusy || a.isConfirming() {
		return toastUpdate{}, nil
	}
	if a.loaded {
		return a.applyCascade(ctx, true)
	}

	a.statusSeq++
	a.phase = autostartBusy
	return toastUpdate{action: toastSet, kind: toastProgress, msg: "Checking start on boot..."},
		a.fetchStatusCmd(ctx, 10*time.Second, true, a.statusSeq)
}

func (a *autostartState) handleConfirmKey(ctx context.Context, msg tea.KeyMsg) (bool, toastUpdate, tea.Cmd) {
	if !a.isConfirming() {
		return false, toastUpdate{}, nil
	}
	allowSave := a.phase == autostartConfirmSave || a.phase == autostartConfirmSaveAndNonLoopback
	switch {
	case msg.Type == tea.KeyEsc || strings.EqualFold(msg.String(), "n"):
		a.phase = autostartIdle
		return true, toastUpdate{action: toastSet, kind: toastInfo, msg: "Start on boot cancelled"}, nil
	case strings.EqualFold(msg.String(), "y"):
		if a.opts.Manager == nil {
			a.phase = autostartIdle
			return true, toastUpdate{action: toastSet, kind: toastError, msg: "Start on boot unavailable"}, nil
		}
		a.statusSeq++
		a.phase = autostartBusy
		progressMsg := "Enabling start on boot..."
		if allowSave {
			progressMsg = "Saving link & enabling start on boot..."
		}
		return true, toastUpdate{action: toastSet, kind: toastProgress, msg: progressMsg},
			a.runApplyCmd(ctx, autostart.ModeOn, allowSave, formatEnabledToast, a.statusSeq)
	default:
		return true, toastUpdate{}, nil
	}
}

func hasAutostartStatus(st autostart.Status) bool {
	return st.Supported || st.Backend != "" || st.ConfigPath != "" || st.BlockedReason != "" || st.NeedsSaveLink
}

func (a *autostartState) handleMsg(ctx context.Context, msg tea.Msg, allowConfirm bool) (bool, toastUpdate, tea.Cmd) {
	switch m := msg.(type) {
	case autostartStatusMsg:
		if m.seq < a.statusSeq {
			if m.toggleAfter && a.phase == autostartBusy {
				// Snapshot parameters changed while a toggle-after status check was in flight;
				// re-dispatch with the current live configuration instead of wedging busy.
				return true, toastUpdate{}, a.fetchStatusCmd(ctx, 10*time.Second, true, a.statusSeq)
			}
			return true, toastUpdate{}, nil
		}
		if m.err != nil {
			if m.toggleAfter {
				a.phase = autostartIdle
				return true, toastUpdate{action: toastSet, kind: toastError, msg: fmt.Sprintf("Start on boot failed: %v", m.err)}, nil
			}
			return true, toastUpdate{}, nil
		}
		a.loaded = true
		a.status = m.status
		if m.toggleAfter {
			a.phase = autostartIdle
			upd, cmd := a.applyCascade(ctx, allowConfirm)
			return true, upd, cmd
		}
		return true, toastUpdate{}, nil

	case autostartActionMsg:
		if m.seq < a.statusSeq {
			a.loaded = false
		} else if m.err == nil || hasAutostartStatus(m.status) {
			a.status = m.status
			// Manager disable does not compute NeedsSaveLink/SaveLinkPath; force a
			// fresh status check on the next 'b' press once disabled.
			a.loaded = m.status.Enabled
		}
		a.phase = autostartIdle
		if m.err != nil {
			return true, toastUpdate{action: toastSet, kind: toastError, msg: fmt.Sprintf("Start on boot failed: %v", m.err)}, nil
		}
		return true, toastUpdate{action: toastSet, kind: toastInfo, msg: m.toast}, nil
	}
	return false, toastUpdate{}, nil
}

func (a autostartState) runApplyCmd(
	ctx context.Context,
	mode autostart.Mode,
	allowSave bool,
	formatToast func(autostart.Status) string,
	seq uint64,
) tea.Cmd {
	mgr := a.opts.Manager
	cfg := a.config(mode, allowSave)
	return func() tea.Msg {
		actCtx, cancel := withAutostartTimeout(ctx, 10*time.Second)
		defer cancel()
		st, err := mgr.Apply(actCtx, cfg)
		if err != nil {
			return autostartActionMsg{status: st, err: err, seq: seq}
		}
		return autostartActionMsg{
			status: st,
			toast:  formatToast(st),
			seq:    seq,
		}
	}
}
