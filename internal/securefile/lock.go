package securefile

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// ErrLockContention is returned when a conflicting OS file lock is held.
var ErrLockContention = errors.New("file lock already held")

// FileLock represents an active OS file lock.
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
	return acquireFileLock(lockPath, false)
}

// AcquireSharedFileLock acquires a non-blocking shared lock on an existing
// regular lock file. Releasing this lock leaves the lock file in place.
func AcquireSharedFileLock(lockPath string) (*FileLock, error) {
	return acquireFileLock(lockPath, true)
}

func acquireFileLock(lockPath string, shared bool) (*FileLock, error) {
	cleanPath := strings.TrimSpace(lockPath)
	if cleanPath == "" {
		return nil, errors.New("empty lock file path")
	}

	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		f, err := openLockFile(cleanPath, shared)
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
		if err := tryLockFile(f, shared); err != nil {
			_ = f.Close()
			if isLockContention(err) {
				return nil, ErrLockContention
			}
			return nil, fmt.Errorf("lock file %q: %w", cleanPath, err)
		}
		if verifyLockFileIdentity(f, cleanPath) {
			lock := &FileLock{file: f}
			if !shared {
				lock.lockPath = f.Name()
			}
			return lock, nil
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

// SameTarget reports whether the open held lock descriptor refers to the same
// filesystem object as targetPath (checked without following a symlink at targetPath).
func (l *FileLock) SameTarget(targetPath string) (bool, error) {
	if l == nil || l.file == nil {
		return false, nil
	}
	lockInfo, err := l.file.Stat()
	if err != nil {
		return false, err
	}
	targetInfo, targetExists, err := StatRegularFileNoFollow(targetPath)
	if err != nil {
		if errors.Is(err, ErrSymlink) {
			return false, nil
		}
		return false, err
	}
	if !targetExists {
		return false, nil
	}
	return os.SameFile(lockInfo, targetInfo), nil
}

// Release unlocks, closes, and removes the lock file. Release is safe on a nil
// receiver and idempotent.
func (l *FileLock) Release() error {
	return l.release(true)
}

// ReleaseWithoutRemove unlocks and closes the lock file without deleting its
// pathname, preventing cleanup from unlinking an aliased or pre-existing target.
func (l *FileLock) ReleaseWithoutRemove() error {
	return l.release(false)
}

func (l *FileLock) release(removePath bool) error {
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
	if removePath && deleteLockBeforeUnlock && l.lockPath != "" {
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
	if removePath && !deleteLockBeforeUnlock && l.lockPath != "" {
		if err := os.Remove(l.lockPath); err != nil && !errors.Is(err, os.ErrNotExist) && !isLockFileInUseOnRemove(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
