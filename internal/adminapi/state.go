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
)

const (
	// ClientStateFile is the default filename for the client daemon runtime state file.
	ClientStateFile = "client-daemon.json"
	// ServerStateFile is the default filename for the server runtime state file.
	ServerStateFile = "server-daemon.json"
)

// ErrAlreadyRunning is returned by AcquireRuntimeState when another live
// process already holds the OS-backed runtime state lock.
var ErrAlreadyRunning = errors.New("runtime state file already owned by a running process")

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
	lock     *FileLock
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

// IsProcessAlive reports whether pid refers to a currently live OS process.
func IsProcessAlive(pid int) bool {
	return isProcessAlive(pid)
}

// ReadRuntimeState reads and validates a RuntimeState JSON file at path.
func ReadRuntimeState(path string) (RuntimeState, error) {
	data, err := os.ReadFile(path)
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

	rawDir, base, err := splitRawStatePath(rawPath)
	if err != nil {
		return nil, err
	}
	resolvedDir, err := ensureStateDir(rawDir)
	if err != nil {
		return nil, err
	}
	resolvedPath := filepath.Join(resolvedDir, base)

	lockPath := resolvedPath + ".lock"
	fileLock, err := AcquireFileLock(lockPath)
	if err != nil {
		if errors.Is(err, ErrLockContention) {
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
	if err := restrictOwnerOnlyFile(lockPath); err != nil {
		_ = fileLock.Release()
		return nil, fmt.Errorf("restrict runtime lock file %q: %w", lockPath, err)
	}
	if err := writeRuntimeStateAtomically(resolvedDir, resolvedPath, state); err != nil {
		_ = fileLock.Release()
		return nil, err
	}
	return lease, nil
}

func ensureStateDir(dir string) (string, error) {
	return ensureStateDirOS(dir)
}

func writeRuntimeStateAtomically(dir, cleanPath string, state RuntimeState) error {
	payload, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal runtime state: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".rdp-broker-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp runtime state file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp runtime state file: %w", err)
	}
	if err := restrictOwnerOnlyFile(tmpPath); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("restrict temp runtime state file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp runtime state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp runtime state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp runtime state file: %w", err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		return fmt.Errorf("rename runtime state file: %w", err)
	}
	cleanupTmp = false
	if err := restrictOwnerOnlyFile(cleanPath); err != nil {
		return fmt.Errorf("restrict runtime state file %q: %w", cleanPath, err)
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

// RemoveRuntimeState removes a stale state file at path only after acquiring
// `<path>.lock` (returning nil without touching path if a live daemon holds
// the lock) and only if the state file is corrupt or matches pid (and token,
// when non-empty).
func RemoveRuntimeState(path string, pid int, token string) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil
	}
	if _, err := os.Stat(cleanPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	lock, err := AcquireFileLock(cleanPath + ".lock")
	if err != nil {
		if errors.Is(err, ErrLockContention) || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = lock.Release() }()

	cur, err := ReadRuntimeState(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
	} else {
		if cur.PID != pid {
			return nil
		}
		if token != "" && cur.Token != token {
			return nil
		}
	}
	if err := os.Remove(cleanPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
