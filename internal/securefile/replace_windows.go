//go:build windows

package securefile

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

// replaceFileRetryDelays backs off transient Windows MoveFileEx failures
// (155 ms total across 5 retries) before failing closed.
var replaceFileRetryDelays = []time.Duration{
	5 * time.Millisecond,
	10 * time.Millisecond,
	20 * time.Millisecond,
	40 * time.Millisecond,
	80 * time.Millisecond,
}

func replaceFileDurable(tmpPath, dstPath string) error {
	return replaceFileDurableWithMove(tmpPath, dstPath, moveFileWriteThrough, time.Sleep)
}

func replaceFileDurableWithMove(
	tmpPath, dstPath string,
	moveFn func(from, to string) error,
	sleepFn func(time.Duration),
) error {
	for attempt := 0; ; attempt++ {
		err := moveFn(tmpPath, dstPath)
		if err == nil || attempt >= len(replaceFileRetryDelays) {
			return err
		}
		// Windows Defender, search indexers, and delete-pending handles on newly
		// written temp files can look like ERROR_ACCESS_DENIED or
		// ERROR_SHARING_VIOLATION briefly. Retrying adds ~155 ms before genuine
		// DACL denials fail closed with the underlying error.
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return err
		}
		sleepFn(replaceFileRetryDelays[attempt])
	}
}

func moveFileWriteThrough(tmpPath, dstPath string) error {
	fromLong, err := ToWinLongPath(tmpPath)
	if err != nil {
		return err
	}
	toLong, err := ToWinLongPath(dstPath)
	if err != nil {
		return err
	}
	fromPtr, err := windows.UTF16PtrFromString(fromLong)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(toLong)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func syncDir(string) error {
	return nil
}

func rawParentDir(p string) string {
	dir, _ := splitRawWinDirBase(p)
	return dir
}
