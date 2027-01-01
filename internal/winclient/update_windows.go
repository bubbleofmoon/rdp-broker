package winclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	"github.com/bubbleofmoon/rdp-broker/internal/winservice"
)

// TaskUpdater is selected only for an active login task. It uses the
// installed updater's normal route, signature verification and update lock.
type TaskUpdater struct {
	*updater.Updater
	running *RunningTask
}

func ActiveUpdater(ctx context.Context) (*TaskUpdater, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	running, err := Running(ctx, autostart.New(autostart.Options{}))
	if running == nil || err != nil {
		return nil, err
	}
	return &TaskUpdater{updater.New(updater.Options{Role: updater.RoleBroker, CurrentVersion: version.Version}), running}, nil
}

func (u *TaskUpdater) needsRestart(ctx context.Context, expected string) (bool, error) {
	running, err := backgroundVersion(ctx, u.running.state)
	if err != nil {
		return false, err
	}
	if running != "" && running == expected {
		return false, nil
	}
	if running != "" && (version.IsDev(running) || updater.StableUpgrade(running, expected)) {
		return true, nil
	}
	return false, errors.New("login task version changed, reopen the installed app")
}

// Reopening the updated app after a failed restart can leave the old
// task running. Offer an explicit reconnect even if both files match.
func (u *TaskUpdater) Check(ctx context.Context, socks string, force bool) (updater.CheckResult, error) {
	check, err := u.Updater.Check(ctx, socks, force)
	if err != nil || !force || check.CurrentVersion != check.LatestVersion {
		return check, err
	}
	restart, err := u.needsRestart(ctx, check.LatestVersion)
	if err != nil || !restart {
		return check, err
	}
	check.UpdateAvailable, check.LauncherRepair = true, false
	return check, nil
}

func (u *TaskUpdater) Update(ctx context.Context, socks, expected string) (updater.UpdateResult, error) {
	result, err := u.Updater.UpdateWindows(ctx, socks, expected, func(result *updater.UpdateResult) error {
		restart, err := u.needsRestart(ctx, expected)
		if err != nil || !restart {
			return err
		}
		if err := u.running.Restart(); err != nil {
			return fmt.Errorf("app and launcher updated, check the login task before reconnecting: %w", err)
		}
		state, err := live()
		if err != nil || !matches(u.running.task, state) || state.ClientIdentity == u.running.state.ClientIdentity {
			return errors.New("could not verify the replacement login task")
		}
		if got, err := backgroundVersion(ctx, state); err != nil || got != expected {
			return errors.New("the login task did not start the requested version")
		}
		result.Updated, result.LauncherOnly = true, false
		return nil
	})
	if err == nil && result.Updated && !result.LauncherOnly {
		// The previous task can hold its old launcher open until it exits.
		updater.CleanupOldBinary(result.TargetPath)
	}
	return result, err
}

// ServiceState records what the user agreed to update. A zero value
// identifies the installer, which has no earlier dashboard prompt.
type ServiceState struct {
	Version string
	Running bool
}

// InspectService uses authenticated status for a live service and checks
// the installed executable for a stopped one without starting the service.
func InspectService(ctx context.Context) (ServiceState, error) {
	st, err := winservice.LiveState()
	if errors.Is(err, adminapi.ErrNoRuntimeState) {
		path, err := winservice.InstalledImage()
		if err != nil {
			return ServiceState{}, err
		}
		v, err := updater.New(updater.Options{TargetPath: path, Role: updater.RoleBroker}).InstalledVersion(ctx)
		return ServiceState{Version: v}, err
	}
	if err != nil {
		return ServiceState{}, err
	}
	v, err := backgroundVersion(ctx, st)
	if err == nil && v == "" {
		return ServiceState{}, errors.New("the Windows service did not report its version")
	}
	return ServiceState{Version: v, Running: true}, err
}

// RefreshService leaves a stopped service stopped. A local repair passes
// the version the operator reviewed. Recheck it before requesting approval.
func RefreshService(ctx context.Context, from ServiceState, target string) error {
	installedVer := func(ctx context.Context) (string, error) {
		path, err := winservice.InstalledImage()
		if err != nil {
			return "", err
		}
		return updater.New(updater.Options{TargetPath: path, Role: updater.RoleBroker}).InstalledVersion(ctx)
	}
	if err := refreshService(ctx, from, target, winservice.LiveState, installedVer, winservice.Request); err != nil {
		return err
	}
	// A stopped service has no live status. Verify the fixed copy on disk
	// as well, without treating a successful elevation as proof of a swap.
	path, err := winservice.InstalledImage()
	if err != nil {
		return err
	}
	return updater.New(updater.Options{TargetPath: path, Role: updater.RoleBroker}).CheckInstalledVersion(ctx, target)
}

func refreshService(
	ctx context.Context,
	from ServiceState,
	target string,
	live func() (adminapi.RuntimeState, error),
	installedVersion func(context.Context) (string, error),
	request func(string) error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	before, err := live()
	wasRunning := err == nil
	if err != nil && !errors.Is(err, adminapi.ErrNoRuntimeState) {
		return err
	}
	if target == "" || from.Version != "" && (wasRunning != from.Running || !updater.StableUpgrade(from.Version, target)) {
		return errors.New("the Windows service changed, check its version again")
	}
	if wasRunning {
		running, err := backgroundVersion(ctx, before)
		if err != nil {
			return err
		}
		if updater.StableUpgrade(target, running) {
			return errors.New("the running Windows service is newer, reopen the latest app")
		}
		if version.IsDev(target) && !version.IsDev(running) {
			return errors.New("refusing to replace a stable Windows service with a development build")
		}
		if running == "" || from.Version != "" && running != from.Version {
			return errors.New("the Windows service version changed, check again")
		}
	} else {
		installed, err := installedVersion(ctx)
		if err != nil {
			return err
		}
		if installed == "" || from.Version != "" && installed != from.Version {
			return errors.New("the Windows service version changed, check again")
		}
		if updater.StableUpgrade(target, installed) {
			return errors.New("the stopped Windows service is newer, reopen the latest app")
		}
		if version.IsDev(target) && !version.IsDev(installed) {
			return errors.New("refusing to replace a stable Windows service with a development build")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !wasRunning {
		// Preserve this restriction across the UAC prompt. The elevated
		// process must never stop a service started while waiting.
		return request(winservice.UpdateStopped)
	}
	if err := request("update"); err != nil {
		return err
	}
	current, err := live()
	if err != nil {
		return err
	}
	if current.ClientIdentity == "" || current.ClientIdentity == before.ClientIdentity {
		return errors.New("the previous Windows service is still running")
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	got, err := backgroundVersion(check, current)
	if err != nil {
		return err
	}
	if got == "" || got != target {
		return errors.New("the Windows service did not start the requested version")
	}
	return nil
}
