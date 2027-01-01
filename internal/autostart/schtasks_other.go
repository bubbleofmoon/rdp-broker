//go:build !windows

package autostart

import (
	"context"
	"errors"
)

func (b *schtasksBackend) queryTaskXMLPlatform(_ context.Context) (exists bool, enabled bool, xmlText string, err error) {
	return false, false, "", errors.New("Windows Task Scheduler COM query unavailable")
}
