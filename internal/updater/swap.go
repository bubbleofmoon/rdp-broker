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

// CleanupOldBinary removes any lingering <execPath>.old or updater-generated
// <execPath>.<digits>[.<digits>].old files left by prior Windows self-updates.
// It is a no-op on non-Windows platforms. When execPath is empty, os.Executable()
// is used.
func CleanupOldBinary(execPath string) {
	cleanupOldBinaryForOS(execPath, runtime.GOOS)
}

func cleanupOldBinaryForOS(execPath, goos string) {
	if goos != "windows" {
		return
	}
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
	dir, err := securefile.ValidateExistingSafeDir(filepath.Dir(execPath))
	if err != nil {
		return
	}
	execPath = filepath.Join(dir, filepath.Base(execPath))
	launcher, err := installedLauncherPath(execPath)
	if err != nil {
		return
	}
	lock, err := acquireUpdateLock(execPath, launcher)
	if err != nil {
		return
	}
	defer func() { _ = lock.Release() }()
	base := filepath.Base(execPath)
	// A running login task may have held its previous launcher open
	// until after the swap. Only clean numbered backups of a present,
	// managed launcher. Keep a possible recovery copy if it is missing.
	cleanLauncher := false
	if launcher != "" {
		_, present, inspectErr := securefile.StatRegularFileNoFollow(launcher)
		cleanLauncher = present && inspectErr == nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if isMatchingBackupNameForOS(entry.Name(), base, goos) ||
			(cleanLauncher && !strings.EqualFold(entry.Name(), backgroundName+".old") && isMatchingBackupNameForOS(entry.Name(), backgroundName, goos)) {
			candidate := filepath.Join(dir, entry.Name())
			if _, exists, rerr := securefile.StatRegularFileNoFollow(candidate); rerr == nil && exists {
				_ = os.Remove(candidate)
			}
		}
	}
}

func isMatchingBackupName(name, base string) bool {
	return isMatchingBackupNameForOS(name, base, runtime.GOOS)
}

func isMatchingBackupNameForOS(name, base, goos string) bool {
	if goos == "windows" {
		name = strings.ToLower(name)
		base = strings.ToLower(base)
	}
	if name == base+".old" {
		return true
	}
	prefix := base + "."
	const suffix = ".old"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) || len(name) <= len(prefix)+len(suffix) {
		return false
	}
	mid := name[len(prefix) : len(name)-len(suffix)]
	if part1, part2, hasDot := strings.Cut(mid, "."); hasDot {
		return isASCIIDigits(part1) && isASCIIDigits(part2)
	}
	return isASCIIDigits(mid)
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func filterNonBrokerEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(strings.ToUpper(kv), "RDP_BROKER_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func (u *Updater) verifyStagedBinary(ctx context.Context, tmpPath, expectedVersion string) error {
	return checkImageVersion(ctx, tmpPath, u.opts.Role.BinaryName(), expectedVersion)
}

func checkImageVersion(ctx context.Context, tmpPath, wantBin, expectedVersion string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(checkCtx, tmpPath, "-version")
	cmd.Env = filterNonBrokerEnv()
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
	return verifyBinaryVersion(string(out), wantBin, expectedVersion)
}

func acquireUpdateLock(targetPath, launcher string) (*securefile.FileLock, error) {
	if launcher != "" {
		if err := validateInstalledTarget(launcher); err != nil {
			return nil, err
		}
	}
	path := targetPath + ".update.lock"
	lock, err := securefile.AcquireFileLock(path)
	if err != nil {
		if errors.Is(err, securefile.ErrLockContention) {
			return nil, fmt.Errorf("%w for %s: %w", ErrUpdateInProgress, targetPath, err)
		}
		if errors.Is(err, os.ErrPermission) {
			dir := filepath.Dir(targetPath)
			return nil, fmt.Errorf("cannot acquire update lock in %s (permission denied; run with write permissions to %s): %w", dir, dir, err)
		}
		return nil, err
	}
	for _, target := range []string{targetPath, launcher} {
		if target == "" {
			continue
		}
		if aliased, err := lock.SameTarget(target); err != nil || aliased {
			_ = lock.ReleaseWithoutRemove()
			if err != nil {
				return nil, fmt.Errorf("verify update lock %q vs target %q: %w", path, target, err)
			}
			return nil, fmt.Errorf("update lock %q aliases target binary %q", path, target)
		}
	}
	if launcher != "" {
		if current, err := installedLauncherPath(targetPath); err != nil || current != launcher {
			_ = lock.Release()
			return nil, errors.New("the Windows installation changed, reopen the installed app")
		}
	}
	return lock, nil
}

// CheckInstalledVersion rechecks the installed app before applying its
// current image to a service. The open dashboard may have been replaced.
func (u *Updater) CheckInstalledVersion(ctx context.Context, expected string) error {
	v, err := u.InstalledVersion(ctx)
	if err != nil || v != expected {
		return errors.New("installed version changed or unavailable, reopen the installed app")
	}
	return nil
}

// InstalledVersion checks the on-disk target without contacting a release
// provider. Callers supply the same trusted target used for updates.
func (u *Updater) InstalledVersion(ctx context.Context) (string, error) {
	path, err := u.resolveTargetPath()
	if err != nil {
		return "", err
	}
	if err := validateInstalledTarget(path); err != nil {
		return "", err
	}
	v, exists, err := u.probeTargetVersion(ctx, path)
	if err != nil || !exists {
		return "", errors.New("cannot identify installed app version")
	}
	return v, nil
}

func (u *Updater) probeTargetVersion(ctx context.Context, targetPath string) (string, bool, error) {
	info, exists, err := securefile.StatRegularFileNoFollow(targetPath)
	if err != nil {
		return "", false, fmt.Errorf("stat installed target %s: %w", targetPath, err)
	}
	if !exists {
		return "", false, nil
	}
	if info.IsDir() {
		return "", false, fmt.Errorf("target path %s is a directory", targetPath)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(checkCtx, targetPath, "-version")
	cmd.Env = filterNonBrokerEnv()
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			return "", false, fmt.Errorf("probe installed target %s -version: %w (%s)", targetPath, err, strings.TrimSpace(string(ee.Stderr)))
		}
		return "", false, fmt.Errorf("probe installed target %s -version: %w", targetPath, err)
	}
	wantBin := u.opts.Role.BinaryName()
	verStr, _, _, ok := version.Parse(string(out), wantBin)
	if !ok {
		return "", false, fmt.Errorf("probe installed target %s -version: unexpected output %q", targetPath, strings.TrimSpace(string(out)))
	}
	if version.IsDev(verStr) {
		return verStr, true, nil
	}
	if _, _, ok := parseComparableSemver(verStr); !ok {
		return "", false, fmt.Errorf("probe installed target %s -version: non-canonical version %q", targetPath, verStr)
	}
	return strings.TrimSpace(verStr), true, nil
}

func verifyBinaryVersion(output, expectedBinary, expectedVersion string) error {
	ver, _, _, ok := version.Parse(output, expectedBinary)
	if !ok || ver != expectedVersion {
		return fmt.Errorf("%w: unexpected -version output %q (want canonical %s %s (commit ..., built ...))", ErrSanityCheckFailed, strings.TrimSpace(output), expectedBinary, expectedVersion)
	}
	return nil
}

// Keep the previous inode reachable without ever removing the executable
// from its installed path. A rejected reload restores it for future starts.
func swapAndActivate(tmpPath, targetPath string, activate func() error) error {
	backup := tmpPath + ".previous"
	if err := os.Link(targetPath, backup); err != nil {
		return fmt.Errorf("save previous server binary: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(backup)
		return fmt.Errorf("install new server binary: %w", err)
	}
	err := securefile.SyncDir(filepath.Dir(targetPath))
	if err == nil {
		err = activate()
	}
	if err != nil {
		if restoreErr := securefile.ReplaceFileDurable(backup, targetPath); restoreErr != nil {
			return fmt.Errorf("activate: %w, restore %s from %s failed: %v", err, targetPath, backup, restoreErr)
		}
		return fmt.Errorf("previous binary restored: %w", err)
	}
	if err := os.Remove(backup); err != nil {
		return fmt.Errorf("service updated, remove backup %s: %w", backup, err)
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
