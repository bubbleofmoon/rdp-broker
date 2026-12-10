package securefile

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// ErrLockContention is returned by AcquireFileLock when another process or
// open handle already holds the exclusive OS file lock.
var ErrLockContention = errors.New("file lock already held")

// FileLock represents an active exclusive non-blocking OS file lock.
type FileLock struct {
	mu       sync.Mutex
	lockPath string
	file     *os.File
	released bool
}

// AcquireFileLock opens lockPath (creating it with 0600 permissions if needed)
// and acquires an exclusive non-blocking OS file lock. It fails fast with
// ErrLockContention when another handle holds the lock.
func AcquireFileLock(lockPath string) (*FileLock, error) {
	cleanPath := strings.TrimSpace(lockPath)
	if cleanPath == "" {
		return nil, errors.New("empty lock file path")
	}

	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		f, err := openLockFile(cleanPath)
		if err != nil {
			if isLockOpenContention(err) {
				if attempt+1 < maxAttempts {
					time.Sleep(time.Millisecond)
					continue
				}
				return nil, ErrLockContention
			}
			if isTransientDeletePending(err) && attempt+1 < maxAttempts {
				time.Sleep(time.Millisecond)
				continue
			}
			return nil, fmt.Errorf("open lock file %q: %w", cleanPath, err)
		}
		if err := tryLockFile(f); err != nil {
			_ = f.Close()
			if isLockContention(err) {
				return nil, ErrLockContention
			}
			return nil, fmt.Errorf("lock file %q: %w", cleanPath, err)
		}
		if verifyLockFileIdentity(f, cleanPath) {
			return &FileLock{
				lockPath: f.Name(),
				file:     f,
			}, nil
		}
		_ = unlockFile(f)
		_ = f.Close()
	}
	return nil, fmt.Errorf("failed to acquire stable lock on %q", cleanPath)
}

const defaultLockRetryInterval = 10 * time.Millisecond

// AcquireFileLockWait polls AcquireFileLock until it succeeds, fails with a
// non-contention error, or timeout elapses while contended. When non-nil,
// preAttempt runs before each attempt and aborts waiting if it returns an error.
func AcquireFileLockWait(lockPath string, timeout, retryInterval time.Duration, preAttempt func() error) (*FileLock, error) {
	if retryInterval <= 0 {
		retryInterval = defaultLockRetryInterval
	}
	deadline := time.Now().Add(timeout)
	for {
		if preAttempt != nil {
			if err := preAttempt(); err != nil {
				return nil, err
			}
		}
		lock, err := AcquireFileLock(lockPath)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, ErrLockContention) || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(retryInterval)
	}
}

// Release unlocks, closes, and removes the lock file. Release is safe on a nil
// receiver and idempotent.
func (l *FileLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true

	var firstErr error
	if deleteLockBeforeUnlock && l.lockPath != "" {
		if err := os.Remove(l.lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			firstErr = err
		}
	}
	if l.file != nil {
		if err := unlockFile(l.file); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := l.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		l.file = nil
	}
	if !deleteLockBeforeUnlock && l.lockPath != "" {
		if err := os.Remove(l.lockPath); err != nil && !errors.Is(err, os.ErrNotExist) && !isLockFileInUseOnRemove(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
