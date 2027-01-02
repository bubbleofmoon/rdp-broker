//go:build !windows

package autostart

import (
	"context"
	"os"
)

type unsupportedTaskScheduler struct{}

func newUnsupportedTaskScheduler() taskScheduler {
	return unsupportedTaskScheduler{}
}

func (unsupportedTaskScheduler) QueryXML(context.Context, string) (string, bool, error) {
	return "", false, errSchedulerUnavailable
}

func (unsupportedTaskScheduler) QueryState(context.Context, string) (taskStatus, error) {
	return "", errSchedulerUnavailable
}

func (unsupportedTaskScheduler) RunChecked(context.Context, string, string) error {
	return errSchedulerUnavailable
}

func (unsupportedTaskScheduler) DeleteChecked(context.Context, string, string) error {
	return errSchedulerUnavailable
}

func (unsupportedTaskScheduler) Run(context.Context, string) error {
	return errSchedulerUnavailable
}

func (unsupportedTaskScheduler) CreateXML(_ context.Context, _, xmlPath string) error {
	if xmlPath != "" {
		_ = os.Remove(xmlPath)
	}
	return errSchedulerUnavailable
}
