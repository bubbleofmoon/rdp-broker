package winclient

import (
	"context"
	"fmt"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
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
