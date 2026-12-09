package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// CleanupOldBinary removes any lingering <execPath>.old or <execPath>.*.old
// files left by prior Windows self-updates. When execPath is empty,
// os.Executable() is used.
func CleanupOldBinary(execPath string) {
	if strings.TrimSpace(execPath) == "" {
		exe, err := os.Executable()
		if err != nil || strings.TrimSpace(exe) == "" {
			return
		}
		execPath = exe
	}
	if resolved, err := filepath.EvalSymlinks(execPath); err == nil && strings.TrimSpace(resolved) != "" {
		execPath = resolved
	}
	lock, err := securefile.AcquireFileLock(execPath + ".update.lock")
	if err != nil {
		return
	}
	defer func() { _ = lock.Release() }()
	dir := filepath.Dir(execPath)
	base := filepath.Base(execPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		_ = os.Remove(execPath + ".old")
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if isMatchingBackupName(entry.Name(), base) {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

func isMatchingBackupName(name, base string) bool {
	if runtime.GOOS == "windows" {
		name = strings.ToLower(name)
		base = strings.ToLower(base)
	}
	if name == base+".old" {
		return true
	}
	return strings.HasPrefix(name, base+".") &&
		strings.HasSuffix(name, ".old") &&
		len(name) > len(base)+len(".old")+1
}

func (u *Updater) verifyStagedBinary(ctx context.Context, tmpPath, expectedVersion string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return fmt.Errorf("chmod staged binary: %w", err)
		}
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(checkCtx, tmpPath, "-version")
	out, err := cmd.Output()
	if err != nil {
		var detail string
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			detail = strings.TrimSpace(string(ee.Stderr))
		} else {
			detail = strings.TrimSpace(string(out))
		}
		return fmt.Errorf("%w: %v (%s)", ErrSanityCheckFailed, err, detail)
	}
	wantBin := "rdp-broker-" + string(u.opts.Role)
	return verifyBinaryVersion(string(out), wantBin, expectedVersion)
}

func (u *Updater) probeTargetVersion(ctx context.Context, targetPath string) (string, bool, error) {
	info, err := os.Stat(targetPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("stat installed target %s: %w", targetPath, err)
	}
	if info.IsDir() {
		return "", false, fmt.Errorf("target path %s is a directory", targetPath)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(checkCtx, targetPath, "-version").Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			return "", false, fmt.Errorf("probe installed target %s -version: %w (%s)", targetPath, err, strings.TrimSpace(string(ee.Stderr)))
		}
		return "", false, fmt.Errorf("probe installed target %s -version: %w", targetPath, err)
	}
	wantBin := "rdp-broker-" + string(u.opts.Role)
	verStr, _, _, ok := version.Parse(string(out), wantBin)
	if !ok {
		return "", false, fmt.Errorf("probe installed target %s -version: unexpected output %q", targetPath, strings.TrimSpace(string(out)))
	}
	if version.IsDev(verStr) {
		return verStr, true, nil
	}
	parsed, ok := parseStableSemver(verStr)
	if !ok {
		return "", false, fmt.Errorf("probe installed target %s -version: non-canonical version %q", targetPath, verStr)
	}
	return parsed.canonical(), true, nil
}

func verifyBinaryVersion(output, expectedBinary, expectedVersion string) error {
	ver, _, _, ok := version.Parse(output, expectedBinary)
	if !ok || ver != expectedVersion {
		return fmt.Errorf("%w: unexpected -version output %q (want canonical %s %s (commit ..., built ...))", ErrSanityCheckFailed, strings.TrimSpace(output), expectedBinary, expectedVersion)
	}
	return nil
}

func swapBinary(tmpPath, targetPath string, isWindows bool) (string, error) {
	if isWindows {
		return swapBinaryWithRename(tmpPath, targetPath, true, securefile.ReplaceFileDurable)
	}
	return swapBinaryWithRename(tmpPath, targetPath, false, os.Rename)
}

func swapBinaryWithRename(tmpPath, targetPath string, isWindows bool, renameFn func(oldPath, newPath string) error) (string, error) {
	if !isWindows {
		if err := renameFn(tmpPath, targetPath); err != nil {
			return "", fmt.Errorf("replace %s: %w", targetPath, err)
		}
		if err := securefile.SyncDir(filepath.Dir(targetPath)); err != nil {
			return "", fmt.Errorf("sync target dir %s: %w", filepath.Dir(targetPath), err)
		}
		return "", nil
	}

	oldPath := fmt.Sprintf("%s.%d.old", targetPath, os.Getpid())
	if _, err := os.Lstat(oldPath); err == nil {
		if rerr := os.Remove(oldPath); rerr != nil {
			oldPath = fmt.Sprintf("%s.%d.%d.old", targetPath, os.Getpid(), time.Now().UnixNano())
		}
	}
	hadTarget := false
	if _, err := os.Lstat(targetPath); err == nil {
		hadTarget = true
		if err := renameFn(targetPath, oldPath); err != nil {
			return "", fmt.Errorf("move running binary to %s: %w", oldPath, err)
		}
	}
	if err := renameFn(tmpPath, targetPath); err != nil {
		if hadTarget {
			if restoreErr := renameFn(oldPath, targetPath); restoreErr != nil {
				return "", fmt.Errorf("install staged binary to %s: %w; restore from backup %s ALSO failed: %v (manual recovery required from %s)", targetPath, err, oldPath, restoreErr, oldPath)
			}
			return "", fmt.Errorf("install staged binary to %s: %w (restored previous binary from %s)", targetPath, err, oldPath)
		}
		return "", fmt.Errorf("install staged binary to %s: %w", targetPath, err)
	}
	if hadTarget {
		return oldPath, nil
	}
	return "", nil
}
