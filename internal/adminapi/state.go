package adminapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	// ClientStateFile is the default filename for the client daemon runtime state file.
	ClientStateFile = "client-daemon.json"
	// ServerStateFile is the default filename for the server runtime state file.
	ServerStateFile = "server-daemon.json"

	maxRuntimeStateBytes = 64 << 10
)

var (
	// ErrAlreadyRunning is returned by AcquireRuntimeState when another live
	// process already holds the OS-backed runtime state lock.
	ErrAlreadyRunning = errors.New("runtime state file already owned by a running process")
	// ErrNoRuntimeState is returned by LookupLiveRuntimeState when no runtime
	// state file exists at the requested path.
	ErrNoRuntimeState = errors.New("no running daemon (runtime state file not found)")
	// ErrStaleRuntimeState is returned by LookupLiveRuntimeState when a
	// runtime state file had no live lock owner and was removed under lock.
	ErrStaleRuntimeState = errors.New("no running daemon / removed stale runtime state file")
)

// RuntimeState stores zero-secret discovery metadata for a running Admin API
// daemon or server so -attach can connect without flags. It never stores PSK
// or connection links.
type RuntimeState struct {
	PID         int       `json:"pid"`
	AdminAddr   string    `json:"admin_addr"`
	AdminScheme string    `json:"admin_scheme,omitempty"`
	CertPin     string    `json:"cert_pin,omitempty"`
	Token       string    `json:"token"`
	SOCKSAddr   string    `json:"socks_addr,omitempty"`
	ExecID      string    `json:"exec_id,omitempty"`
	StartedAt   time.Time `json:"started_at"`
}

// CurrentExecID returns a non-secret SHA-256 digest of the current process's
// resolved executable path, or "" if it cannot be resolved.
func CurrentExecID() string {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	clean := filepath.Clean(exe)
	if runtime.GOOS == "windows" {
		clean = strings.ToLower(clean)
	}
	sum := sha256.Sum256([]byte(clean))
	return hex.EncodeToString(sum[:])
}

// StateLease represents an active OS-backed exclusive lock on `<path>.lock`
// coupled with the published RuntimeState file at `path`.
type StateLease struct {
	mu       sync.Mutex
	path     string
	lock     *securefile.FileLock
	released bool
}

// DefaultStatePath returns os.UserConfigDir()/rdp-broker/<filename>.
func DefaultStatePath(filename string) (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "rdp-broker", filename), nil
}

// LookupLiveRuntimeState reports who owns the runtime state file at path right
// now, deciding liveness solely by whether the OS file lock (<path>.lock) is held.
// If the state file is missing, it returns ErrNoRuntimeState without touching
// <path>.lock (and also returns ErrNoRuntimeState if the file disappears during
// concurrent AcquireRuntimeState/Release). If a live owner holds the lock, it
// returns the live RuntimeState. If no owner holds the lock, it removes the
// stale, empty, or corrupt state file under the lock, leaves no stray .lock
// file, and returns ErrStaleRuntimeState.
func LookupLiveRuntimeState(path string) (RuntimeState, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return RuntimeState{}, ErrNoRuntimeState
	}
	cleanPath := filepath.Clean(trimmed)
	linfo, err := os.Lstat(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RuntimeState{}, ErrNoRuntimeState
		}
		return RuntimeState{}, err
	}
	if linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return RuntimeState{}, fmt.Errorf("refuse runtime state symlink %q: %w", cleanPath, securefile.ErrSymlink)
	}
	lock, err := securefile.AcquireFileLock(cleanPath + ".lock")
	if err != nil {
		if errors.Is(err, securefile.ErrLockContention) {
			st, rerr := ReadRuntimeState(cleanPath)
			if rerr != nil {
				if errors.Is(rerr, os.ErrNotExist) {
					return RuntimeState{}, ErrNoRuntimeState
				}
				return RuntimeState{}, rerr
			}
			return st, nil
		}
		return RuntimeState{}, err
	}
	defer func() { _ = lock.Release() }()
	linfo, err = os.Lstat(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RuntimeState{}, ErrNoRuntimeState
		}
		return RuntimeState{}, err
	}
	if linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return RuntimeState{}, fmt.Errorf("refuse runtime state symlink %q: %w", cleanPath, securefile.ErrSymlink)
	}
	if err := os.Remove(cleanPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RuntimeState{}, ErrNoRuntimeState
		}
		return RuntimeState{}, err
	}
	return RuntimeState{}, ErrStaleRuntimeState
}

// ReadRuntimeState reads and validates a RuntimeState JSON file at path using
// bounded no-follow owner-only verification.
func ReadRuntimeState(path string) (RuntimeState, error) {
	data, err := securefile.ReadOwnerOnlyFile(path, maxRuntimeStateBytes)
	if err != nil {
		return RuntimeState{}, err
	}
	var st RuntimeState
	if err := json.Unmarshal(data, &st); err != nil {
		return RuntimeState{}, fmt.Errorf("parse runtime state %q: %w", path, err)
	}
	if st.PID <= 0 || strings.TrimSpace(st.AdminAddr) == "" {
		return RuntimeState{}, fmt.Errorf("invalid runtime state %q", path)
	}
	return st, nil
}

// AcquireRuntimeState acquires an exclusive non-blocking OS file lock on
// `<path>.lock`, ensures owner-only directory/file permissions (and protected
// owner-only DACL on Windows), and atomically publishes state as JSON to path.
// It fails fast with ErrAlreadyRunning if another process holds the lock.
func AcquireRuntimeState(path string, state RuntimeState) (*StateLease, error) {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return nil, errors.New("empty runtime state path")
	}
	if strings.TrimSpace(state.AdminAddr) == "" {
		return nil, errors.New("empty runtime state admin_addr")
	}
	if state.PID <= 0 {
		state.PID = os.Getpid()
	}
	if state.StartedAt.IsZero() {
		state.StartedAt = time.Now().UTC()
	}

	resolvedPath, err := securefile.EnsurePrivateDirForFile(rawPath)
	if err != nil {
		return nil, err
	}

	lockPath := resolvedPath + ".lock"
	fileLock, err := securefile.AcquireFileLock(lockPath)
	if err != nil {
		if errors.Is(err, securefile.ErrLockContention) {
			if existing, rerr := ReadRuntimeState(resolvedPath); rerr == nil && existing.PID > 0 {
				return nil, fmt.Errorf("%w (pid=%d, admin_addr=%s)", ErrAlreadyRunning, existing.PID, existing.AdminAddr)
			}
			return nil, ErrAlreadyRunning
		}
		return nil, err
	}

	lease := &StateLease{
		path: resolvedPath,
		lock: fileLock,
	}
	if err := securefile.EnsureOwnerOnlyFile(lockPath); err != nil {
		_ = fileLock.Release()
		return nil, fmt.Errorf("restrict runtime lock file %q: %w", lockPath, err)
	}
	if err := writeRuntimeStateAtomically(resolvedPath, state); err != nil {
		_ = fileLock.Release()
		return nil, err
	}
	return lease, nil
}

func writeRuntimeStateAtomically(cleanPath string, state RuntimeState) error {
	payload, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal runtime state: %w", err)
	}
	payload = append(payload, '\n')
	if err := securefile.WriteOwnerOnlyFile(cleanPath, payload); err != nil {
		return fmt.Errorf("write runtime state file: %w", err)
	}
	return nil
}

// Release removes the published runtime state file, releases the OS file lock,
// and removes `<path>.lock` (tolerating ErrNotExist). Release is safe to call
// on a nil StateLease and is idempotent.
func (l *StateLease) Release() error {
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
	if l.path != "" {
		if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			firstErr = err
		}
	}
	if err := l.lock.Release(); err != nil && firstErr == nil {
		firstErr = err
	}
	l.lock = nil
	return firstErr
}
