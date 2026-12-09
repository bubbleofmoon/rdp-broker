// Package securefile owns owner-only file persistence, durable staged-file
// replacement, private directory validation/creation, and exclusive file
// locks across POSIX and NTFS.
package securefile

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
)

var (
	// ErrSymlink is returned when a target path or private directory is a symlink or reparse point.
	ErrSymlink = errors.New("symlink or reparse point rejected")
	// ErrInsecurePermissions is returned when an owner-only file is not owned by
	// the current user or exposes permissions/DACLs beyond the current user.
	ErrInsecurePermissions = errors.New("insecure file ownership or permissions")
	// ErrFileTooLarge is returned when a file exceeds the caller's maximum byte cap.
	ErrFileTooLarge = errors.New("file exceeds maximum allowed size")
)

// EnsurePrivateDir validates that dir and its ancestor chain are safe (free
// of unsafe symlinks/junctions and untrusted write/DACL permissions), creates
// any missing directory components with owner-only permissions, and returns the
// resolved directory path. Safe existing directories are preserved without
// mutating their permissions or DACL.
func EnsurePrivateDir(dir string) (string, error) {
	return ensurePrivateDirOS(dir)
}

// EnsurePrivateDirForFile splits path (preserving raw ".." components before
// resolution), ensures its parent directory is a validated/created private
// directory, and returns the resolved file path.
func EnsurePrivateDirForFile(path string) (string, error) {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return "", errors.New("empty file path")
	}
	rawDir, base, err := splitRawPath(rawPath)
	if err != nil {
		return "", err
	}
	resolvedDir, err := EnsurePrivateDir(rawDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedDir, base), nil
}

// RawParentDir returns the raw parent directory of path without cleaning or
// resolving intermediate symlinks/junctions before "..".
func RawParentDir(path string) string {
	return rawParentDir(path)
}

// EnsureOwnerOnlyFile rejects symlinks/reparse points and non-regular files at
// path and ensures owner-only permissions (0600 on POSIX; protected owner-only
// DACL on Windows).
func EnsureOwnerOnlyFile(path string) error {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return errors.New("empty file path")
	}
	if _, _, err := splitRawPath(rawPath); err != nil {
		return err
	}
	return ensureOwnerOnlyFileOS(rawPath)
}

// OpenOwnerOnlyAppendFile rejects symlinks/reparse points, opens path for
// append (creating it if missing with 0600), and ensures owner-only file
// protection (0600 on POSIX; protected owner-only DACL on Windows).
func OpenOwnerOnlyAppendFile(path string) (*os.File, error) {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return nil, errors.New("empty file path")
	}
	if _, _, err := splitRawPath(rawPath); err != nil {
		return nil, err
	}
	return openOwnerOnlyAppendFileOS(rawPath)
}

// ReplaceFileDurable atomically and durably replaces dstPath with staged file
// tmpPath (os.Rename + parent-dir fsync on POSIX; MoveFileEx with write-through
// and bounded retry on transient access-denied/sharing-violation on Windows).
func ReplaceFileDurable(tmpPath, dstPath string) error {
	return replaceFileDurable(tmpPath, dstPath)
}

// SyncDir flushes directory metadata updates (such as file renames or removals)
// to disk on POSIX, and is a no-op on Windows.
func SyncDir(dir string) error {
	return syncDir(dir)
}

// StageFile creates a temporary file in dir matching pattern, applies perm
// (calling restrictOwnerOnlyFD before writing bytes when perm&0o077 == 0,
// or os.Chmod(perm) otherwise so public certs preserve inherited Windows ACLs),
// writes data, syncs, and closes the file. Any error removes the temporary file.
func StageFile(dir, pattern string, data []byte, perm os.FileMode) (string, error) {
	return stageFileWithHook(dir, pattern, data, perm, nil)
}

func stageFileWithHook(dir, pattern string, data []byte, perm os.FileMode, beforeWrite func(tmpPath string) error) (string, error) {
	tmp, err := createStageTempFile(dir, pattern, perm)
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if beforeWrite != nil {
		if err := beforeWrite(tmpPath); err != nil {
			return "", err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		return "", fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close temp file: %w", err)
	}
	cleanupTmp = false
	return tmpPath, nil
}

type ownerOnlyWriteOps struct {
	beforeWrite func(tmpPath string) error
	replace     func(tmpPath, dstPath string) error
}

// WriteOwnerOnlyFile atomically and durably writes data to path inside a
// validated private parent directory. On POSIX it applies 0600 before writing
// bytes and fsyncs the parent directory after rename. On Windows it applies a
// protected owner-only DACL before writing bytes and replaces the target with
// write-through and bounded retry. Existing symlinks at the target path are
// rejected.
func WriteOwnerOnlyFile(path string, data []byte) error {
	return writeOwnerOnlyFileWithOps(path, data, ownerOnlyWriteOps{
		replace: ReplaceFileDurable,
	})
}

// WriteOwnerOnlyFileAt atomically and durably writes data to path using
// path's raw parent directory without enforcing private-directory constraints
// on arbitrary operator-chosen parent directories. On POSIX it applies 0600
// before writing bytes and fsyncs the parent directory after rename. On Windows
// it applies a protected owner-only DACL before writing bytes and replaces the
// target with write-through and bounded retry. Existing symlinks at the target
// path are rejected.
func WriteOwnerOnlyFileAt(path string, data []byte) error {
	return writeOwnerOnlyFileAtWithOps(path, data, ownerOnlyWriteOps{
		replace: ReplaceFileDurable,
	})
}

func validateReadArgs(path string, maxBytes int64) (string, error) {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return "", errors.New("empty file path")
	}
	if _, _, err := splitRawPath(rawPath); err != nil {
		return "", err
	}
	if maxBytes <= 0 {
		return "", fmt.Errorf("invalid maxBytes %d: must be positive", maxBytes)
	}
	return rawPath, nil
}

// ReadOwnerOnlyFile reads at most maxBytes from an existing regular file at
// path after rejecting symlinks/reparse points and verifying current-user
// ownership and owner-only permissions (Unix: no group/other bits 0o077;
// Windows: protected owner-only NTFS DACL).
func ReadOwnerOnlyFile(path string, maxBytes int64) ([]byte, error) {
	rawPath, err := validateReadArgs(path, maxBytes)
	if err != nil {
		return nil, err
	}
	return readOwnerOnlyFileOS(rawPath, maxBytes)
}

// ReadRegularFileNoFollow opens an existing regular non-symlink file read-only
// without following symlinks/reparse points and reads at most maxBytes.
func ReadRegularFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	rawPath, err := validateReadArgs(path, maxBytes)
	if err != nil {
		return nil, err
	}
	return readRegularFileNoFollowOS(rawPath, maxBytes)
}

// ReadRegularWritableFileNoFollow opens an existing regular non-symlink file
// for read/write (failing closed on read-only files and symlinks/reparse
// points) without enforcing private-dir or owner-only DACL requirements, and
// reads at most maxBytes.
func ReadRegularWritableFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	rawPath, err := validateReadArgs(path, maxBytes)
	if err != nil {
		return nil, err
	}
	return readRegularWritableFileNoFollowOS(rawPath, maxBytes)
}

// TruncateRegularFileNoFollow opens an existing regular non-symlink file for
// write without following symlinks/reparse points and truncates it to size.
func TruncateRegularFileNoFollow(path string, size int64) error {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return errors.New("empty file path")
	}
	if _, _, err := splitRawPath(rawPath); err != nil {
		return err
	}
	if size < 0 {
		return fmt.Errorf("invalid truncate size %d: must be non-negative", size)
	}
	return truncateRegularFileNoFollowOS(rawPath, size)
}

func readBoundedFile(r io.Reader, path string, maxBytes int64) ([]byte, error) {
	limit := maxBytes + 1
	if maxBytes == math.MaxInt64 {
		limit = math.MaxInt64
	}
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("refuse to read %q: %w (exceeds %d bytes)", path, ErrFileTooLarge, maxBytes)
	}
	return data, nil
}

func writeOwnerOnlyFileWithOps(path string, data []byte, ops ownerOnlyWriteOps) error {
	resolvedPath, err := EnsurePrivateDirForFile(path)
	if err != nil {
		return err
	}
	return writeOwnerOnlyToTarget(filepath.Dir(resolvedPath), resolvedPath, data, ops)
}

func writeOwnerOnlyFileAtWithOps(path string, data []byte, ops ownerOnlyWriteOps) error {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return errors.New("empty file path")
	}
	if _, _, err := splitRawPath(rawPath); err != nil {
		return err
	}
	return writeOwnerOnlyToTarget(rawParentDir(rawPath), rawPath, data, ops)
}

func writeOwnerOnlyToTarget(dir, targetPath string, data []byte, ops ownerOnlyWriteOps) error {
	if err := rejectTargetSymlink(targetPath); err != nil {
		return err
	}

	tmpPath, err := stageFileWithHook(dir, ".rdp-broker-file-*.tmp", data, 0o600, ops.beforeWrite)
	if err != nil {
		return err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	replaceFn := ops.replace
	if replaceFn == nil {
		replaceFn = replaceFileDurable
	}
	if err := replaceFn(tmpPath, targetPath); err != nil {
		return fmt.Errorf("replace %q: %w", targetPath, err)
	}
	cleanupTmp = false
	return nil
}
