package tui

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// UpdateService checks for GitHub Releases and performs verified self-updates.
type UpdateService interface {
	Check(ctx context.Context, socksAddr string, force bool) (updater.CheckResult, error)
	Update(ctx context.Context, socksAddr, expectedVersion string) (updater.UpdateResult, error)
}

type updatePhase int

const (
	updateIdle updatePhase = iota
	updateChecking
	updateConfirming
	updateInstalling
	updateSucceeded
)

type updateCheckResultMsg struct {
	manual bool
	res    updater.CheckResult
	err    error
}

type updateInstallResultMsg struct {
	res updater.UpdateResult
	err error
}

var badgeUpdateStyle = lipgloss.NewStyle().Foreground(colorYellow)

type updateState struct {
	role             updater.BinaryRole
	currentVersion   string
	attachMode       bool
	canRestartDaemon bool
	noUpdateCheck    bool
	service          UpdateService
	startupOnce      *sync.Once

	phase         updatePhase
	latestVersion string
}

func newUpdateState(role updater.BinaryRole, attachMode, canRestartDaemon bool, opts Options) updateState {
	curVer := strings.TrimSpace(opts.Version)
	if curVer == "" {
		curVer = version.Version
	}
	svc := opts.Updater
	if svc == nil {
		svc = updater.New(updater.Options{
			Role:           role,
			CurrentVersion: curVer,
		})
	}
	return updateState{
		role:             role,
		currentVersion:   curVer,
		attachMode:       attachMode,
		canRestartDaemon: canRestartDaemon,
		noUpdateCheck:    opts.NoUpdateCheck,
		service:          svc,
		startupOnce:      new(sync.Once),
	}
}

func normalizeVersionTag(raw string) string {
	s := strings.TrimSpace(raw)
	for strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return "v" + s
}

func (u updateState) displayVersion() string {
	if norm := normalizeVersionTag(u.currentVersion); norm != "" && !version.IsDev(u.currentVersion) {
		return norm
	}
	if strings.TrimSpace(u.currentVersion) == "" {
		return "dev"
	}
	return strings.TrimSpace(u.currentVersion)
}

func (u updateState) shouldAutoCheck() bool {
	if u.noUpdateCheck || version.IsDev(u.currentVersion) {
		return false
	}
	return true
}

func (u updateState) startupCheckCmd(ctx context.Context, socksAddr string) tea.Cmd {
	if !u.shouldAutoCheck() || u.service == nil {
		return nil
	}
	svc := u.service
	once := u.startupOnce
	return func() tea.Msg {
		if once != nil {
			ran := false
			once.Do(func() { ran = true })
			if !ran {
				return nil
			}
		}
		if ctx == nil {
			ctx = context.Background()
		}
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		res, err := svc.Check(checkCtx, socksAddr, false)
		return updateCheckResultMsg{
			manual: false,
			res:    res,
			err:    err,
		}
	}
}

func (u updateState) headerBadge() string {
	if u.latestVersion == "" || u.phase == updateSucceeded {
		return ""
	}
	return badgeUpdateStyle.Render(fmt.Sprintf("update %s [u]", obs.SanitizeTerminal(u.latestVersion)))
}

func (u updateState) confirmPrompt() string {
	if u.phase != updateConfirming || u.latestVersion == "" {
		return ""
	}
	return fmt.Sprintf("Update to %s? [y/N]", u.latestVersion)
}

func (u updateState) postUpdateMessage() string {
	if u.phase != updateSucceeded || u.latestVersion == "" {
		return ""
	}
	if u.role == updater.RoleServer {
		return fmt.Sprintf("Updated to %s — restart service: sudo systemctl restart rdp-broker-server", u.latestVersion)
	}
	if u.attachMode {
		if u.canRestartDaemon {
			return fmt.Sprintf("Updated to %s — press [R] to stop daemon for supervisor restart", u.latestVersion)
		}
		return fmt.Sprintf("Updated to %s — daemon binary differs from attach client; restart the daemon binary directly", u.latestVersion)
	}
	return fmt.Sprintf("Updated to %s — quit & restart rdp-broker-client to run new version", u.latestVersion)
}

func (u updateState) renderBanner(innerW int) string {
	if u.phase != updateSucceeded {
		return ""
	}
	msg := obs.SanitizeTerminal(u.postUpdateMessage())
	if msg == "" {
		return ""
	}
	badge := lipgloss.NewStyle().Bold(true).Foreground(colorGreen).Render("✓ UPDATE COMPLETE")
	if len([]rune("✓ UPDATE COMPLETE"))+2+len([]rune(msg)) <= innerW {
		return boxStyle.BorderForeground(colorGreen).Width(innerW + 2).Render(badge + "  " + msg)
	}
	content := badge + "\n" + truncateRunes(msg, innerW)
	return boxStyle.BorderForeground(colorGreen).Width(innerW + 2).Render(content)
}

func (u *updateState) trigger(ctx context.Context, socksAddr string) (toast string, toastIsErr bool, cmd tea.Cmd) {
	switch u.phase {
	case updateChecking, updateInstalling:
		return "", false, nil
	case updateSucceeded:
		return u.postUpdateMessage(), false, nil
	case updateConfirming:
		return "", false, nil
	}

	if u.latestVersion != "" {
		u.phase = updateConfirming
		return "", false, nil
	}

	if u.service == nil {
		return "Updater unavailable", true, nil
	}
	u.phase = updateChecking
	svc := u.service
	return "Checking for updates...", false, func() tea.Msg {
		if ctx == nil {
			ctx = context.Background()
		}
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		res, err := svc.Check(checkCtx, socksAddr, true)
		return updateCheckResultMsg{
			manual: true,
			res:    res,
			err:    err,
		}
	}
}

func (u *updateState) handleConfirmKey(msg tea.KeyMsg, ctx context.Context, socksAddr string) (handled bool, toast string, toastIsErr bool, cmd tea.Cmd) {
	if u.phase != updateConfirming {
		return false, "", false, nil
	}
	switch {
	case msg.Type == tea.KeyEsc || strings.EqualFold(msg.String(), "n"):
		u.phase = updateIdle
		return true, "Update cancelled", false, nil
	case strings.EqualFold(msg.String(), "y"):
		if u.service == nil {
			u.phase = updateIdle
			return true, "Updater unavailable", true, nil
		}
		u.phase = updateInstalling
		targetVer := u.latestVersion
		svc := u.service
		statusMsg := "Updating (downloading & verifying)..."
		if targetVer != "" {
			statusMsg = fmt.Sprintf("Updating to %s (downloading & verifying)...", targetVer)
		}
		return true, statusMsg, false, func() tea.Msg {
			if ctx == nil {
				ctx = context.Background()
			}
			updCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			res, err := svc.Update(updCtx, socksAddr, targetVer)
			return updateInstallResultMsg{res: res, err: err}
		}
	default:
		return true, "", false, nil
	}
}

func (u *updateState) handleMsg(msg tea.Msg) (handled bool, setToast bool, toast string, toastIsErr bool) {
	switch m := msg.(type) {
	case updateCheckResultMsg:
		if m.manual {
			if u.phase == updateChecking {
				u.phase = updateIdle
			}
			if m.err != nil {
				return true, true, fmt.Sprintf("Update check failed: %v", m.err), true
			}
			norm := normalizeVersionTag(m.res.LatestVersion)
			if !m.res.UpdateAvailable || norm == "" {
				u.latestVersion = ""
				return true, true, fmt.Sprintf("Already up to date (%s)", u.displayVersion()), false
			}
			u.latestVersion = norm
			u.phase = updateConfirming
			return true, true, "", false
		}
		// Background startup check: silent on error, subtle header badge on newer release.
		if m.err == nil && m.res.UpdateAvailable {
			if norm := normalizeVersionTag(m.res.LatestVersion); norm != "" && u.phase != updateSucceeded {
				u.latestVersion = norm
			}
		}
		return true, false, "", false

	case updateInstallResultMsg:
		if u.phase != updateInstalling {
			return true, false, "", false
		}
		if m.err != nil {
			u.phase = updateIdle
			return true, true, fmt.Sprintf("Update failed: %v", m.err), true
		}
		if !m.res.Updated {
			u.phase = updateIdle
			u.latestVersion = ""
			return true, true, fmt.Sprintf("Already up to date (%s)", u.displayVersion()), false
		}
		if norm := normalizeVersionTag(m.res.LatestVersion); norm != "" {
			u.latestVersion = norm
		}
		u.phase = updateSucceeded
		return true, true, u.postUpdateMessage(), false
	}
	return false, false, "", false
}
