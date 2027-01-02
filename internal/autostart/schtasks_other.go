//go:build !windows

package autostart

func newPlatformTaskScheduler(_ CommandRunner) taskScheduler {
	return newUnsupportedTaskScheduler()
}
