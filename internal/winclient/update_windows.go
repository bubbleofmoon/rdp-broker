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

func (u *TaskUpdater) Update(ctx context.Context, socks, expected string) (updater.UpdateResult, error) {
	result, err := u.Updater.Update(ctx, socks, expected)
	if err != nil || !result.Updated {
		return result, err
	}
	if err := u.running.Restart(); err != nil {
		return result, fmt.Errorf("app updated, check the login task before reconnecting: %w", err)
	}
	return result, nil
}

// RunningServiceVersion reads the authenticated service status. Querying
// the version must not start a service the operator stopped.
func RunningServiceVersion(ctx context.Context) (string, error) {
	st, err := winservice.LiveState()
	if errors.Is(err, adminapi.ErrNoRuntimeState) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	v, err := backgroundVersion(ctx, st)
	if err == nil && v == "" {
		return "", errors.New("the Windows service did not report its version")
	}
	return v, err
}

// RefreshService leaves a stopped service stopped. A local repair passes
// the version the operator reviewed. Recheck it before requesting approval.
func RefreshService(ctx context.Context, from, target string) error {
	return refreshService(ctx, from, target, winservice.LiveState, winservice.Request)
}

func refreshService(ctx context.Context, from, target string, live func() (adminapi.RuntimeState, error), request func(string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	before, err := live()
	wasRunning := err == nil
	if err != nil && !errors.Is(err, adminapi.ErrNoRuntimeState) {
		return err
	}
	if target == "" || from != "" && (!wasRunning || !updater.StableUpgrade(from, target)) {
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
		if running == "" || from != "" && running != from {
			return errors.New("the Windows service version changed, check again")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := request("update"); err != nil {
		return err
	}
	if !wasRunning {
		return nil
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
