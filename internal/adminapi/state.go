package adminapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// RuntimeState contains private, per-boot management credentials. It never
// stores the tunnel PSK, connection link or server private key.
type RuntimeState struct {
	PID            int       `json:"pid"`
	AdminAddr      string    `json:"admin_addr"`
	AdminScheme    string    `json:"admin_scheme,omitempty"`
	CertPin        string    `json:"cert_pin,omitempty"`
	ClientIdentity string    `json:"client_identity,omitempty"`
	Token          string    `json:"token"`
	SOCKSAddr      string    `json:"socks_addr,omitempty"`
	ExecID         string    `json:"exec_id,omitempty"`
	StartedAt      time.Time `json:"started_at"`
}

// CurrentExecID returns a non-secret SHA-256 digest of the current process's
// resolved executable path, or "" if it cannot be resolved.
func CurrentExecID() string {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return ""
	}
	return ExecutableID(exe)
}

// ExecutableID is the same path identity used by CurrentExecID, including
// when a verified installer inspects a different installed image.
func ExecutableID(exe string) string {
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

func looksLikeRuntimeStateData(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return true
	}
	if trimmed[0] != '{' {
		return false
	}
	// A torn write can end anywhere. Only count complete top-level keys
	// followed by a colon, so quoted values and nested objects do not count.
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	_, _ = dec.Token() // Opening brace was checked above.
	var pid, token, brokerField bool
	for dec.More() {
		k, err := dec.Token()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return false
		}
		switch k {
		case "admin_addr", "socks_addr", "exec_id", "pid", "token", "admin_scheme", "cert_pin", "client_identity", "started_at":
		default:
			return false
		}
		afterKey := bytes.TrimSpace(trimmed[dec.InputOffset():])
		if len(afterKey) == 0 {
			break
		}
		if afterKey[0] != ':' {
			return false
		}
		switch k {
		case "admin_addr", "socks_addr", "exec_id":
			brokerField = true
		case "pid":
			pid = true
		case "token":
			token = true
		}
		var value json.RawMessage
		err = dec.Decode(&value)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return false
		}
	}
	if json.Valid(trimmed) {
		var st RuntimeState
		if json.Unmarshal(trimmed, &st) != nil || st.PID <= 0 || strings.TrimSpace(st.AdminAddr) == "" {
			return false
		}
		hasToken := strings.TrimSpace(st.Token) != ""
		hasMTLS := strings.EqualFold(strings.TrimSpace(st.AdminScheme), "https") &&
			strings.TrimSpace(st.CertPin) != "" &&
			strings.TrimSpace(st.ClientIdentity) != ""
		return hasToken || hasMTLS
	}
	if end, err := dec.Token(); err == nil && end == json.Delim('}') {
		return false // A complete object followed by unrelated data is not a torn write.
	}
	return brokerField || (pid && token)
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
	_, exists, err := securefile.StatRegularFileNoFollow(cleanPath)
	if err != nil {
		return RuntimeState{}, fmt.Errorf("refuse runtime state %q: %w", cleanPath, err)
	}
	if !exists {
		return RuntimeState{}, ErrNoRuntimeState
	}
	if _, verr := securefile.ValidateExistingSafeDir(securefile.RawParentDir(cleanPath)); verr != nil {
		return RuntimeState{}, fmt.Errorf("refuse runtime state %q in unsafe directory: %w", cleanPath, verr)
	}

	_, lockPreexisted, lockStatErr := securefile.StatRegularFileNoFollow(cleanPath + ".lock")
	if lockStatErr != nil {
		return RuntimeState{}, fmt.Errorf("inspect runtime state lock %q: %w", cleanPath+".lock", lockStatErr)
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
	removeLockOnRelease := true
	defer func() {
		if removeLockOnRelease {
			_ = lock.Release()
		} else {
			_ = lock.ReleaseWithoutRemove()
		}
	}()

	if same, serr := lock.SameTarget(cleanPath); serr != nil {
		removeLockOnRelease = false
		return RuntimeState{}, fmt.Errorf("verify runtime state lock identity %q: %w", cleanPath, serr)
	} else if same {
		removeLockOnRelease = false
		return RuntimeState{}, fmt.Errorf("runtime state %q aliases its lock file", cleanPath)
	}

	raw, rerr := securefile.ReadOwnerOnlyFile(cleanPath, maxRuntimeStateBytes)
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			return RuntimeState{}, ErrNoRuntimeState
		}
		if lockPreexisted {
			removeLockOnRelease = false
		}
		return RuntimeState{}, rerr
	}
	if !looksLikeRuntimeStateData(raw) {
		if lockPreexisted {
			removeLockOnRelease = false
		}
		return RuntimeState{}, fmt.Errorf("refuse removing unheld non-state file %q", cleanPath)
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
	_, lockPreexisted, err := securefile.StatRegularFileNoFollow(lockPath)
	if err != nil {
		return nil, fmt.Errorf("inspect runtime state lock %q: %w", lockPath, err)
	}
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

	published := false
	preserveLock := lockPreexisted
	defer func() {
		if published {
			return
		}
		if preserveLock {
			_ = fileLock.ReleaseWithoutRemove()
		} else {
			_ = fileLock.Release()
		}
	}()
	if same, err := fileLock.SameTarget(resolvedPath); err != nil || same {
		preserveLock = true
		if err != nil {
			return nil, fmt.Errorf("verify runtime state lock identity %q: %w", resolvedPath, err)
		}
		return nil, fmt.Errorf("runtime state %q aliases its lock file", resolvedPath)
	}
	existing, err := securefile.ReadRegularFileNoFollow(resolvedPath, maxRuntimeStateBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil && !looksLikeRuntimeStateData(existing) {
		return nil, fmt.Errorf("refuse overwriting non-state file %q", resolvedPath)
	}
	if err := securefile.EnsureOwnerOnlyFile(lockPath); err != nil {
		return nil, fmt.Errorf("restrict runtime lock file %q: %w", lockPath, err)
	}
	if err := writeRuntimeStateAtomically(resolvedPath, state); err != nil {
		return nil, err
	}
	published = true
	return &StateLease{path: resolvedPath, lock: fileLock}, nil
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
