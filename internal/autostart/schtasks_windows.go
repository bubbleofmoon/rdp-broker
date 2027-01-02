//go:build windows

package autostart

func newPlatformTaskScheduler(runner CommandRunner) taskScheduler {
	return newCOMTaskScheduler(runner)
}
