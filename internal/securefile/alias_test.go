package securefile_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestResolveAliasPathSymlinkAndMissingTail(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	linkDir := filepath.Join(tmp, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks require Developer Mode or SeCreateSymbolicLinkPrivilege on Windows: %v", err)
		}
		t.Fatalf("Symlink: %v", err)
	}

	realTarget := filepath.Join(realDir, "missing-dir", "leaf.pem")
	linkTarget := filepath.Join(linkDir, "missing-dir", "leaf.pem")
	dotdotTarget := filepath.Join(linkDir, "missing-dir", "sub", "..", "leaf.pem")

	canonReal, err := securefile.ResolveAliasPath(realTarget)
	if err != nil {
		t.Fatalf("ResolveAliasPath(real): %v", err)
	}
	canonLink, err := securefile.ResolveAliasPath(linkTarget)
	if err != nil {
		t.Fatalf("ResolveAliasPath(link): %v", err)
	}
	canonDotDot, err := securefile.ResolveAliasPath(dotdotTarget)
	if err != nil {
		t.Fatalf("ResolveAliasPath(dotdot): %v", err)
	}
	if canonReal != canonLink {
		t.Fatalf("alias mismatch: real=%q link=%q", canonReal, canonLink)
	}
	if canonDotDot != canonReal {
		t.Fatalf("dotdot mismatch: real=%q dotdot=%q", canonReal, canonDotDot)
	}
}

func TestResolveAliasPathLoopAndNotDirErrors(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	filePath := filepath.Join(tmp, "regular.txt")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := securefile.ResolveAliasPath(filepath.Join(filePath, "child")); err == nil {
		t.Fatalf("expected error traversing through non-directory file")
	}

	loopA := filepath.Join(tmp, "loopA")
	loopB := filepath.Join(tmp, "loopB")
	if err := os.Symlink(loopB, loopA); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatalf("Symlink(A): %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatalf("Symlink(B): %v", err)
	}
	if _, err := securefile.ResolveAliasPath(filepath.Join(loopA, "leaf")); err == nil || !strings.Contains(err.Error(), "symbolic links") {
		t.Fatalf("expected symlink loop error, got: %v", err)
	}
}

func TestRegularFileExistsNoFollow(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	missing := filepath.Join(tmp, "missing.pem")
	exists, err := securefile.RegularFileExistsNoFollow(missing)
	if err != nil || exists {
		t.Fatalf("missing file: exists=%v err=%v, want false, nil", exists, err)
	}

	reg := filepath.Join(tmp, "regular.pem")
	if err := os.WriteFile(reg, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	exists, err = securefile.RegularFileExistsNoFollow(reg)
	if err != nil || !exists {
		t.Fatalf("regular file: exists=%v err=%v, want true, nil", exists, err)
	}
	info, statExists, err := securefile.StatRegularFileNoFollow(reg)
	if err != nil || !statExists || info == nil || !info.Mode().IsRegular() {
		t.Fatalf("StatRegularFileNoFollow(regular): info=%v exists=%v err=%v", info, statExists, err)
	}

	subDir := filepath.Join(tmp, "dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := securefile.RegularFileExistsNoFollow(subDir); err == nil {
		t.Fatalf("expected error for directory")
	}

	sym := filepath.Join(tmp, "sym.pem")
	if err := os.Symlink(reg, sym); err != nil {
		if runtime.GOOS == "windows" {
			return
		}
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := securefile.RegularFileExistsNoFollow(sym); !errors.Is(err, securefile.ErrSymlink) {
		t.Fatalf("expected ErrSymlink for symlink, got: %v", err)
	}
}

func TestAcquireFileLockWaitContentionAndRelease(t *testing.T) {
	t.Parallel()

	lockPath := filepath.Join(t.TempDir(), "wait.lock")
	held, err := securefile.AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}

	// Timeout expires while lock remains held.
	_, err = securefile.AcquireFileLockWait(lockPath, 40*time.Millisecond, 5*time.Millisecond, nil)
	if !errors.Is(err, securefile.ErrLockContention) {
		_ = held.Release()
		t.Fatalf("expected ErrLockContention on timeout, got: %v", err)
	}

	// Pre-attempt check error aborts before acquiring lock.
	sentinel := errors.New("unsafe lock state")
	_, err = securefile.AcquireFileLockWait(lockPath, 100*time.Millisecond, 5*time.Millisecond, func() error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		_ = held.Release()
		t.Fatalf("expected preAttempt sentinel error, got: %v", err)
	}

	// Succeeds when holder releases before timeout.
	releaseErr := make(chan error, 1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		releaseErr <- held.Release()
	}()

	acquired, err := securefile.AcquireFileLockWait(lockPath, 2*time.Second, 10*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("AcquireFileLockWait after release: %v", err)
	}
	if rerr := <-releaseErr; rerr != nil {
		_ = acquired.Release()
		t.Fatalf("initial lock Release: %v", rerr)
	}
	if err := acquired.Release(); err != nil {
		t.Fatalf("acquired lock Release: %v", err)
	}
}
