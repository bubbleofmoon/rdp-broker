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

// RefreshService leaves a stopped service stopped. A running service
// must publish a fresh protected endpoint after administrator approval.
func RefreshService() error {
	before, err := winservice.LiveState()
	wasRunning := err == nil
	if err != nil && !errors.Is(err, adminapi.ErrNoRuntimeState) {
		return err
	}
	if err := winservice.Request("update"); err != nil {
		return err
	}
	if !wasRunning {
		return nil
	}
	current, err := winservice.LiveState()
	if err != nil {
		return err
	}
	if current.ClientIdentity == before.ClientIdentity {
		return errors.New("the previous Windows service is still running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return ready(ctx, current)
}
