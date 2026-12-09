package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

// AutostartInfo describes the client's OS start-on-boot state and whether a
// connection link file needs to be saved before enabling.
type AutostartInfo struct {
	Enabled       bool
	Supported     bool
	Backend       string
	ConfigPath    string
	NeedsSaveLink bool
	SaveLinkPath  string
	BlockedReason string
}

// AutostartService manages OS start-on-boot registration for the client TUI.
type AutostartService interface {
	Status(ctx context.Context) (AutostartInfo, error)
	Enable(ctx context.Context, saveLink bool) (AutostartInfo, error)
	Disable(ctx context.Context) (AutostartInfo, error)
}

type autostartPhase int

const (
	autostartIdle autostartPhase = iota
	autostartBusy
	autostartConfirmSave
)

type autostartStatusMsg struct {
	info        AutostartInfo
	err         error
	toggleAfter bool
	seq         uint64
}

type autostartActionMsg struct {
	info  AutostartInfo
	toast string
	err   error
}

type autostartState struct {
	service   AutostartService
	loaded    bool
	statusSeq uint64
	phase     autostartPhase
	info      AutostartInfo
}

func newAutostartState(svc AutostartService) autostartState {
	return autostartState{service: svc}
}

func withAutostartTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, timeout)
}

func fetchAutostartStatusCmd(ctx context.Context, svc AutostartService, timeout time.Duration, toggleAfter bool, seq uint64) tea.Cmd {
	if svc == nil {
		return nil
	}
	return func() tea.Msg {
		qCtx, cancel := withAutostartTimeout(ctx, timeout)
		defer cancel()
		info, err := svc.Status(qCtx)
		return autostartStatusMsg{
			info:        info,
			err:         err,
			toggleAfter: toggleAfter,
			seq:         seq,
		}
	}
}

func (a autostartState) initStatusCmd(ctx context.Context) tea.Cmd {
	return fetchAutostartStatusCmd(ctx, a.service, 5*time.Second, false, a.statusSeq)
}

func (a autostartState) headerBadge() string {
	if !a.loaded || !a.info.Supported || !a.info.Enabled {
		return ""
	}
	return badgeBootStyle.Render("BOOT ON")
}

func (a autostartState) confirmPrompt() string {
	if a.phase != autostartConfirmSave {
		return ""
	}
	target := strings.TrimSpace(a.info.SaveLinkPath)
	if target == "" {
		target = "client.link"
	}
	return fmt.Sprintf("Save link (0600) to %s & enable start on boot? [y/N]", obs.SanitizeTerminal(target))
}

func formatEnabledToast(info AutostartInfo) string {
	if info.Backend != "" && info.ConfigPath != "" {
		return fmt.Sprintf("Start on boot ON (%s: %s)", info.Backend, info.ConfigPath)
	}
	if info.Backend != "" {
		return fmt.Sprintf("Start on boot ON (%s)", info.Backend)
	}
	return "Start on boot ON"
}

func formatDisabledToast(info AutostartInfo) string {
	if info.Backend != "" {
		return fmt.Sprintf("Start on boot OFF (%s)", info.Backend)
	}
	return "Start on boot OFF"
}

// applyCascade runs the single Supported -> Enabled -> BlockedReason -> NeedsSaveLink
// gating sequence for both preloaded 'b' presses and post-status-refresh completions.
func (a *autostartState) applyCascade(ctx context.Context, allowConfirm bool) (toastUpdate, tea.Cmd) {
	if !a.info.Supported {
		return toastUpdate{action: toastSet, kind: toastError, msg: "Start on boot unsupported on this platform"}, nil
	}
	if a.info.Enabled {
		a.statusSeq++
		a.phase = autostartBusy
		return toastUpdate{action: toastSet, kind: toastProgress, msg: "Disabling start on boot..."},
			runAutostartActionCmd(ctx, a.service, (AutostartService).Disable, formatDisabledToast)
	}
	if reason := strings.TrimSpace(a.info.BlockedReason); reason != "" {
		return toastUpdate{action: toastSet, kind: toastError, msg: fmt.Sprintf("Start on boot failed: %s", reason)}, nil
	}
	if a.info.NeedsSaveLink {
		if !allowConfirm {
			return toastUpdate{action: toastSet, kind: toastInfo, msg: "Start on boot deferred while another confirmation prompt is active"}, nil
		}
		a.phase = autostartConfirmSave
		return toastUpdate{action: toastClear}, nil
	}
	a.statusSeq++
	a.phase = autostartBusy
	return toastUpdate{action: toastSet, kind: toastProgress, msg: "Enabling start on boot..."},
		runAutostartActionCmd(ctx, a.service, func(svc AutostartService, actCtx context.Context) (AutostartInfo, error) {
			return svc.Enable(actCtx, false)
		}, formatEnabledToast)
}

func (a *autostartState) trigger(ctx context.Context) (toastUpdate, tea.Cmd) {
	if a.service == nil {
		return toastUpdate{action: toastSet, kind: toastError, msg: "Start on boot unavailable"}, nil
	}
	if a.phase == autostartBusy || a.phase == autostartConfirmSave {
		return toastUpdate{}, nil
	}
	if a.loaded {
		return a.applyCascade(ctx, true)
	}

	a.statusSeq++
	a.phase = autostartBusy
	return toastUpdate{action: toastSet, kind: toastProgress, msg: "Checking start on boot..."},
		fetchAutostartStatusCmd(ctx, a.service, 10*time.Second, true, a.statusSeq)
}

func (a *autostartState) handleConfirmKey(ctx context.Context, msg tea.KeyMsg) (bool, toastUpdate, tea.Cmd) {
	if a.phase != autostartConfirmSave {
		return false, toastUpdate{}, nil
	}
	switch {
	case msg.Type == tea.KeyEsc || strings.EqualFold(msg.String(), "n"):
		a.phase = autostartIdle
		return true, toastUpdate{action: toastSet, kind: toastInfo, msg: "Start on boot cancelled"}, nil
	case strings.EqualFold(msg.String(), "y"):
		if a.service == nil {
			a.phase = autostartIdle
			return true, toastUpdate{action: toastSet, kind: toastError, msg: "Start on boot unavailable"}, nil
		}
		a.statusSeq++
		a.phase = autostartBusy
		return true, toastUpdate{action: toastSet, kind: toastProgress, msg: "Saving link & enabling start on boot..."},
			runAutostartActionCmd(ctx, a.service, func(svc AutostartService, actCtx context.Context) (AutostartInfo, error) {
				return svc.Enable(actCtx, true)
			}, formatEnabledToast)
	default:
		return true, toastUpdate{}, nil
	}
}

func hasAutostartInfo(info AutostartInfo) bool {
	return info.Supported || info.Backend != "" || info.ConfigPath != "" || info.BlockedReason != "" || info.NeedsSaveLink
}

func (a *autostartState) handleMsg(ctx context.Context, msg tea.Msg, allowConfirm bool) (bool, toastUpdate, tea.Cmd) {
	switch m := msg.(type) {
	case autostartStatusMsg:
		if m.seq < a.statusSeq {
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
		a.info = m.info
		if m.toggleAfter {
			a.phase = autostartIdle
			upd, cmd := a.applyCascade(ctx, allowConfirm)
			return true, upd, cmd
		}
		return true, toastUpdate{}, nil

	case autostartActionMsg:
		if m.err == nil || hasAutostartInfo(m.info) {
			a.info = m.info
			// Manager.Disable does not compute NeedsSaveLink/SaveLinkPath; force a
			// fresh Status() check on the next 'b' press once disabled.
			a.loaded = m.info.Enabled
		}
		a.phase = autostartIdle
		if m.err != nil {
			return true, toastUpdate{action: toastSet, kind: toastError, msg: fmt.Sprintf("Start on boot failed: %v", m.err)}, nil
		}
		return true, toastUpdate{action: toastSet, kind: toastInfo, msg: m.toast}, nil
	}
	return false, toastUpdate{}, nil
}

func runAutostartActionCmd(
	ctx context.Context,
	svc AutostartService,
	action func(AutostartService, context.Context) (AutostartInfo, error),
	formatToast func(AutostartInfo) string,
) tea.Cmd {
	return func() tea.Msg {
		actCtx, cancel := withAutostartTimeout(ctx, 10*time.Second)
		defer cancel()
		info, err := action(svc, actCtx)
		if err != nil {
			return autostartActionMsg{info: info, err: err}
		}
		return autostartActionMsg{
			info:  info,
			toast: formatToast(info),
		}
	}
}
