package tui

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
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

// Only the owner of an installed Windows service can apply a local
// version change. This operation does not contact a release server.
type serviceSynchronizer interface {
	SyncService(ctx context.Context, running, installed string) error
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
	route  string
	res    updater.CheckResult
	err    error
}

type updateInstallResultMsg struct {
	res updater.UpdateResult
	err error
}

type updateState struct {
	role             updater.BinaryRole
	currentVersion   string
	attachMode       bool
	canRestartFn     func() bool
	noUpdateCheck    bool
	loginTaskUpdate  bool
	serviceUpdate    bool
	serviceVersion   string
	syncFrom         string
	unified          bool
	service          UpdateService
	startupAttempted *atomic.Bool

	phase          updatePhase
	phaseStartedAt time.Time
	latestVersion  string
	checkedRoute   string
	retryCheck     bool
	launcherRepair bool
}

func newUpdateState(role updater.BinaryRole, attachMode bool, canRestartFn func() bool, opts Options) updateState {
	curVer := strings.TrimSpace(opts.Version)
	if curVer == "" {
		curVer = version.Version
	}
	svc := opts.Updater
	if svc == nil {
		binary := role
		if opts.Unified {
			binary = updater.RoleBroker
		}
		svc = updater.New(updater.Options{
			Role:           binary,
			CurrentVersion: curVer,
		})
	}
	return updateState{
		role:             role,
		currentVersion:   curVer,
		attachMode:       attachMode,
		canRestartFn:     canRestartFn,
		noUpdateCheck:    opts.NoUpdateCheck,
		loginTaskUpdate:  opts.LoginTaskUpdate && attachMode && opts.Updater != nil,
		serviceUpdate:    opts.ServiceUpdate && attachMode && opts.Updater != nil,
		unified:          opts.Unified,
		service:          svc,
		startupAttempted: new(atomic.Bool),
	}
}

func (u updateState) canRestartDaemon() bool {
	return u.canRestartFn != nil && u.canRestartFn()
}

func (u *updateState) observeService(v string) {
	if u.serviceUpdate && u.role == updater.RoleClient {
		u.serviceVersion = strings.TrimSpace(v)
	}
}

func (u updateState) needsServiceSync() bool {
	return updater.StableUpgrade(u.serviceVersion, u.currentVersion)
}

func (u updateState) currentToast() toastUpdate {
	if u.serviceVersion != "" && normalizeVersionTag(u.serviceVersion) != normalizeVersionTag(u.currentVersion) {
		return toastUpdate{action: toastSet, kind: toastError, msg: "App and service versions differ. Reopen the installed app."}
	}
	return toastUpdate{action: toastSet, kind: toastInfo, msg: fmt.Sprintf("Already up to date (%s)", u.displayVersion())}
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
	if u.noUpdateCheck || version.IsDev(u.currentVersion) || u.needsServiceSync() {
		return false
	}
	return true
}

func (u updateState) startupCheckCmd(ctx context.Context, socksAddr string) tea.Cmd {
	if !u.shouldAutoCheck() || u.service == nil {
		return nil
	}
	if u.startupAttempted != nil && !u.startupAttempted.CompareAndSwap(false, true) {
		return nil
	}
	svc := u.service
	return func() tea.Msg {
		if ctx == nil {
			ctx = context.Background()
		}
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		res, err := svc.Check(checkCtx, socksAddr, false)
		return updateCheckResultMsg{
			manual: false,
			route:  socksAddr,
			res:    res,
			err:    err,
		}
	}
}

func (u updateState) headerBadge() string {
	if u.needsServiceSync() && u.phase != updateSucceeded {
		return badgeUpdateStyle.Render("app " + u.displayVersion() + " · sync service [u]")
	}
	if updater.StableUpgrade(u.currentVersion, u.serviceVersion) && u.phase != updateSucceeded {
		return badgeUpdateStyle.Render("app " + u.displayVersion() + " · check app [u]")
	}
	if u.retryCheck && u.phase == updateIdle {
		return badgeUpdateStyle.Render("retry update [u]")
	}
	if u.latestVersion == "" || u.phase == updateSucceeded {
		return ""
	}
	if u.launcherRepair {
		return badgeUpdateStyle.Render("repair launcher [u]")
	}
	return badgeUpdateStyle.Render(fmt.Sprintf("update %s [u]", obs.SanitizeTerminal(u.latestVersion)))
}

func (u updateState) managedRestart() bool { return u.serviceUpdate || u.loginTaskUpdate }

func (u updateState) confirmPrompt() string {
	if u.phase != updateConfirming {
		return ""
	}
	if u.syncFrom != "" {
		return fmt.Sprintf("Sync service %s to local %s and check the launcher? Brief reconnect. [y/N]", u.syncFrom, u.displayVersion())
	}
	if u.latestVersion == "" {
		return ""
	}
	if u.launcherRepair {
		return fmt.Sprintf("Repair Windows launcher for %s? [y/N]", u.latestVersion)
	}
	if u.loginTaskUpdate {
		return fmt.Sprintf("Install %s with its launcher and restart your login task? Brief reconnect. [y/N]", u.latestVersion)
	}
	if u.serviceUpdate {
		if u.role == updater.RoleClient {
			return fmt.Sprintf("Update app, launcher and Windows service to %s? Brief reconnect. [y/N]", u.latestVersion)
		}
		return fmt.Sprintf("Hot-update the running service to %s? [y/N]", u.latestVersion)
	}
	return fmt.Sprintf("Update to %s? [y/N]", u.latestVersion)
}

func (u updateState) postUpdateMessage() string {
	if u.phase != updateSucceeded || u.latestVersion == "" {
		return ""
	}
	if u.role == updater.RoleServer {
		if u.serviceUpdate {
			return fmt.Sprintf("Service running %s. Existing sessions can finish on the previous version.", u.latestVersion)
		}
		if u.unified {
			return fmt.Sprintf("Updated to %s. Reopen rdp-broker to run the new version.", u.latestVersion)
		}
		return fmt.Sprintf("Updated to %s — restart service: sudo systemctl restart rdp-broker-server", u.latestVersion)
	}
	if u.attachMode {
		if u.loginTaskUpdate {
			return fmt.Sprintf("Login task updated to %s. Reconnecting…", u.latestVersion)
		}
		if u.serviceUpdate {
			return fmt.Sprintf("Windows service updated to %s. Reconnecting…", u.latestVersion)
		}
		if u.canRestartDaemon() {
			return fmt.Sprintf("Updated to %s — press [R] to stop daemon for supervisor restart", u.latestVersion)
		}
		return fmt.Sprintf("Updated to %s — daemon binary differs from attach client; restart the daemon binary directly", u.latestVersion)
	}
	if u.unified {
		return fmt.Sprintf("Updated to %s. Reopen rdp-broker to run the new version.", u.latestVersion)
	}
	return fmt.Sprintf("Updated to %s — quit & restart rdp-broker-client to run new version", u.latestVersion)
}

func renderStatusBanner(badgeText, body string, color lipgloss.TerminalColor, innerW int) string {
	badge := lipgloss.NewStyle().Bold(true).Foreground(color).Render(badgeText)
	if len([]rune(badgeText))+2+len([]rune(body)) <= innerW {
		return boxStyle.BorderForeground(color).Width(innerW + 2).Render(badge + "  " + body)
	}
	lines := append([]string{badge}, wrapLines("", body, innerW, maxWrapLines)...)
	return boxStyle.BorderForeground(color).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func (u updateState) renderBanner(innerW, spinFrame int, now time.Time) string {
	switch u.phase {
	case updateInstalling:
		badgeText := spinnerGlyph(spinFrame) + " UPDATING"
		elapsed := formatWaitElapsed(u.phaseStartedAt, now)
		if u.syncFrom != "" {
			return renderStatusBanner(badgeText, "Syncing Windows service. Check for administrator approval."+elapsed, colorBrand, innerW)
		}
		if u.launcherRepair {
			return renderStatusBanner(badgeText, "Verifying and repairing the Windows launcher..."+elapsed, colorBrand, innerW)
		}
		body := fmt.Sprintf("Updating (downloading & verifying)...%s", elapsed)
		if u.latestVersion != "" {
			body = fmt.Sprintf("Updating to %s (downloading & verifying)...%s", obs.SanitizeTerminal(u.latestVersion), elapsed)
		}
		return renderStatusBanner(badgeText, body, colorBrand, innerW)

	case updateSucceeded:
		msg := obs.SanitizeTerminal(u.postUpdateMessage())
		if msg == "" {
			return ""
		}
		return renderStatusBanner("✓ UPDATE COMPLETE", msg, colorSuccess, innerW)

	default:
		return ""
	}
}

func (u *updateState) trigger(ctx context.Context, socksAddr string) (toastUpdate, tea.Cmd) {
	switch u.phase {
	case updateChecking, updateInstalling:
		return toastUpdate{}, nil
	case updateSucceeded:
		return toastUpdate{action: toastSet, kind: toastInfo, msg: u.postUpdateMessage()}, nil
	case updateConfirming:
		return toastUpdate{}, nil
	}

	if u.needsServiceSync() {
		if _, ok := u.service.(serviceSynchronizer); !ok {
			return toastUpdate{action: toastSet, kind: toastError, msg: "Windows service is older. Rerun the installed app's installer."}, nil
		}
		u.syncFrom = u.serviceVersion
		u.phase = updateConfirming
		return toastUpdate{action: toastClear}, nil
	}
	if u.role == updater.RoleClient && socksAddr == "" {
		return unavailableUpdateRoute(), nil
	}
	if u.checkedRoute != "" && u.checkedRoute != socksAddr {
		u.latestVersion = ""
		u.checkedRoute = ""
		u.launcherRepair = false
	}
	if u.latestVersion != "" {
		u.phase = updateConfirming
		return toastUpdate{}, nil
	}

	if u.service == nil {
		return toastUpdate{action: toastSet, kind: toastError, msg: "Updater unavailable"}, nil
	}
	u.retryCheck = false
	u.phase = updateChecking
	if u.startupAttempted != nil {
		u.startupAttempted.Store(true)
	}
	svc := u.service
	return toastUpdate{action: toastSet, kind: toastProgress, msg: "Checking for updates..."}, func() tea.Msg {
		if ctx == nil {
			ctx = context.Background()
		}
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		res, err := svc.Check(checkCtx, socksAddr, true)
		return updateCheckResultMsg{
			manual: true,
			route:  socksAddr,
			res:    res,
			err:    err,
		}
	}
}

func unavailableUpdateRoute() toastUpdate {
	return toastUpdate{action: toastSet, kind: toastError, msg: "Reconnect the local client and press u to retry."}
}

func (u *updateState) handleConfirmKey(msg tea.KeyMsg, ctx context.Context, socksAddr string, now time.Time) (bool, toastUpdate, tea.Cmd) {
	if u.phase != updateConfirming {
		return false, toastUpdate{}, nil
	}
	switch {
	case msg.Type == tea.KeyEsc || strings.EqualFold(msg.String(), "n"):
		u.phase = updateIdle
		u.syncFrom = ""
		return true, toastUpdate{action: toastSet, kind: toastInfo, msg: "Update cancelled"}, nil
	case strings.EqualFold(msg.String(), "y"):
		if u.syncFrom != "" {
			svc, ok := u.service.(serviceSynchronizer)
			if !ok || u.syncFrom != u.serviceVersion || !u.needsServiceSync() {
				u.phase, u.syncFrom = updateIdle, ""
				return true, toastUpdate{action: toastSet, kind: toastError, msg: "Service version changed. Check again."}, nil
			}
			u.phase, u.phaseStartedAt = updateInstalling, now
			from, to := u.syncFrom, u.currentVersion
			return true, toastUpdate{action: toastClear}, func() tea.Msg {
				return updateInstallResultMsg{err: svc.SyncService(ctx, from, to)}
			}
		}
		if u.role == updater.RoleClient && (socksAddr == "" || u.checkedRoute != "" && socksAddr != u.checkedRoute) {
			u.phase = updateIdle
			u.latestVersion = ""
			u.checkedRoute = ""
			return true, unavailableUpdateRoute(), nil
		}
		if u.service == nil {
			u.phase = updateIdle
			return true, toastUpdate{action: toastSet, kind: toastError, msg: "Updater unavailable"}, nil
		}
		u.phase = updateInstalling
		u.phaseStartedAt = now
		targetVer := u.latestVersion
		svc := u.service
		return true, toastUpdate{action: toastClear}, func() tea.Msg {
			if ctx == nil {
				ctx = context.Background()
			}
			updCtx, cancel := context.WithTimeout(ctx, 6*time.Minute)
			defer cancel()
			res, err := svc.Update(updCtx, socksAddr, targetVer)
			return updateInstallResultMsg{res: res, err: err}
		}
	default:
		return true, toastUpdate{}, nil
	}
}

func (u *updateState) handleMsg(msg tea.Msg) (bool, toastUpdate) {
	switch m := msg.(type) {
	case updateCheckResultMsg:
		if m.manual {
			if u.phase == updateChecking {
				u.phase = updateIdle
			}
			u.launcherRepair = false
			if m.err != nil {
				u.retryCheck = u.role == updater.RoleClient
				return true, toastUpdate{action: toastSet, kind: toastError, msg: fmt.Sprintf("Update check failed: %v (u to retry)", m.err)}
			}
			norm := normalizeVersionTag(m.res.LatestVersion)
			if !m.res.UpdateAvailable || norm == "" {
				u.latestVersion = ""
				return true, u.currentToast()
			}
			u.latestVersion = norm
			u.launcherRepair = m.res.LauncherRepair
			u.checkedRoute = m.route
			u.phase = updateConfirming
			return true, toastUpdate{action: toastClear}
		}
		// A failed background check offers a manual retry without a modal.
		if u.phase == updateIdle && u.latestVersion == "" && u.role == updater.RoleClient {
			u.retryCheck = m.err != nil
		}
		if m.err == nil && m.res.UpdateAvailable {
			if norm := normalizeVersionTag(m.res.LatestVersion); norm != "" && u.phase == updateIdle {
				u.latestVersion = norm
				u.launcherRepair = m.res.LauncherRepair
				u.checkedRoute = m.route
			}
		}
		return true, toastUpdate{}

	case updateInstallResultMsg:
		if u.phase != updateInstalling {
			return true, toastUpdate{}
		}
		u.launcherRepair = false
		if u.syncFrom != "" {
			u.phase, u.syncFrom, u.latestVersion = updateIdle, "", ""
			if m.err != nil {
				return true, toastUpdate{action: toastSet, kind: toastError, msg: fmt.Sprintf("Service sync failed: %v (u to retry)", m.err)}
			}
			return true, toastUpdate{action: toastSet, kind: toastInfo, msg: "Windows service verified. Reattaching…"}
		}
		if m.err != nil {
			u.phase = updateIdle
			u.latestVersion = ""
			return true, toastUpdate{action: toastSet, kind: toastError, msg: fmt.Sprintf("Update failed: %v (u to retry)", m.err)}
		}
		if !m.res.Updated {
			u.phase = updateIdle
			u.latestVersion = ""
			return true, u.currentToast()
		}
		if m.res.LauncherOnly {
			u.phase, u.latestVersion, u.checkedRoute = updateIdle, "", ""
			return true, toastUpdate{action: toastSet, kind: toastInfo, msg: "Windows launcher repaired. Existing connections kept."}
		}
		if norm := normalizeVersionTag(m.res.LatestVersion); norm != "" {
			u.latestVersion = norm
		}
		u.phase = updateSucceeded
		return true, toastUpdate{action: toastClear}
	}
	return false, toastUpdate{}
}
