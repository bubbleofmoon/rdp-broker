//go:build !windows

package autostart

import "context"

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

func (unsupportedTaskScheduler) CreateXML(context.Context, string, string) error {
	return errSchedulerUnavailable
}
