//go:build !windows

package securefile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCreateOwnerOnlyTempFileModeAndName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f, err := CreateOwnerOnlyTempFile(dir, "staged-", ".bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if name := filepath.Base(f.Name()); !strings.HasPrefix(name, "staged-") || !strings.HasSuffix(name, ".bin") {
		t.Fatalf("unexpected temp file name %q", name)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("temp file mode = %#o, want 0600", info.Mode().Perm())
	}
}

func allowUnixTestSymlinks(paths ...string) func(string, os.FileInfo) bool {
	allowed := make(map[string]struct{}, len(paths))
	var allowedInfos []os.FileInfo
	for _, p := range paths {
		allowed[filepath.Clean(p)] = struct{}{}
		if info, err := os.Lstat(p); err == nil {
			allowedInfos = append(allowedInfos, info)
		}
	}
	return func(p string, info os.FileInfo) bool {
		if isAllowedOSSystemSymlink(p, info) {
			return true
		}
		if _, ok := allowed[filepath.Clean(p)]; ok {
			return true
		}
		if info != nil {
			for _, ai := range allowedInfos {
				if os.SameFile(ai, info) {
					return true
				}
			}
		}
		return false
	}
}

func TestValidateExistingUnixDirIntermediateSymlinks(t *testing.T) {
	t.Parallel()

	allowSet := allowUnixTestSymlinks

	t.Run("rejects_allowed_symlink_through_unsafe_intermediate_dir", func(t *testing.T) {
		base := t.TempDir()
		unsafeDir := filepath.Join(base, "unsafe-intermediate")
		if err := os.Mkdir(unsafeDir, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unsafeDir, 0o777); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(unsafeDir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o777 {
			t.Skipf("umask/fs prevented 0777 (got %#o)", info.Mode().Perm())
		}
		safeLeaf := filepath.Join(base, "safe-leaf")
		if err := os.Mkdir(safeLeaf, 0o700); err != nil {
			t.Fatal(err)
		}
		hop := filepath.Join(unsafeDir, "hop")
		if err := os.Symlink(safeLeaf, hop); err != nil {
			t.Fatal(err)
		}
		entry := filepath.Join(base, "entry")
		if err := os.Symlink(hop, entry); err != nil {
			t.Fatal(err)
		}

		err = validateExistingUnixDirWithPolicy(entry, false, 0, allowSet(entry))
		if err == nil {
			t.Fatal("expected error for allowed symlink traversing 0777 intermediate directory")
		}
	})

	t.Run("rejects_allowed_symlink_through_unallowed_intermediate_symlink", func(t *testing.T) {
		base := t.TempDir()
		safeInter := filepath.Join(base, "safe-intermediate")
		if err := os.Mkdir(safeInter, 0o755); err != nil {
			t.Fatal(err)
		}
		safeLeaf := filepath.Join(base, "safe-leaf")
		if err := os.Mkdir(safeLeaf, 0o700); err != nil {
			t.Fatal(err)
		}
		hop := filepath.Join(safeInter, "hop")
		if err := os.Symlink(safeLeaf, hop); err != nil {
			t.Fatal(err)
		}
		entry := filepath.Join(base, "entry")
		if err := os.Symlink(hop, entry); err != nil {
			t.Fatal(err)
		}

		err := validateExistingUnixDirWithPolicy(entry, false, 0, allowSet(entry))
		if err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
			t.Fatalf("expected unallowed intermediate symlink error, got %v", err)
		}
	})

	t.Run("allows_relative_target_with_safe_ancestors_and_real_parent", func(t *testing.T) {
		base := t.TempDir()
		deep := filepath.Join(base, "deep")
		realBase := filepath.Join(deep, "real-base")
		realSibling := filepath.Join(deep, "sibling")
		if err := os.MkdirAll(realBase, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(realSibling, 0o700); err != nil {
			t.Fatal(err)
		}
		trapSibling := filepath.Join(base, "sibling")
		if err := os.Mkdir(trapSibling, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(trapSibling, 0o777)

		parentLink := filepath.Join(base, "parent-link")
		if err := os.Symlink(realBase, parentLink); err != nil {
			t.Fatal(err)
		}
		childLink := filepath.Join(parentLink, "child-link")
		if err := os.Symlink("../sibling", childLink); err != nil {
			t.Fatal(err)
		}

		policy := allowSet(parentLink, childLink)
		if err := validateExistingUnixDirWithPolicy(parentLink, false, 0, policy); err != nil {
			t.Fatalf("validate parentLink: %v", err)
		}
		if err := validateExistingUnixDirWithPolicy(childLink, false, 0, policy); err != nil {
			t.Fatalf("validate childLink: %v", err)
		}
	})

	t.Run("rejects_symlink_cycle_depth_limit", func(t *testing.T) {
		base := t.TempDir()
		a := filepath.Join(base, "a")
		b := filepath.Join(base, "b")
		if err := os.Symlink(b, a); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(a, b); err != nil {
			t.Fatal(err)
		}
		err := validateExistingUnixDirWithPolicy(a, false, 0, allowSet(a, b))
		if err == nil || !strings.Contains(err.Error(), "excessive symlink depth") {
			t.Fatalf("expected excessive symlink depth error, got %v", err)
		}
	})
}

func TestEnsureUnixPrivateDirOSOrderTraversal(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	logicalParent := filepath.Join(base, "logical")
	targetParent := filepath.Join(base, "target-parent")
	realTarget := filepath.Join(targetParent, "real")
	if err := os.MkdirAll(logicalParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(realTarget, 0o755); err != nil {
		t.Fatal(err)
	}

	logicalSafeTrap := filepath.Join(logicalParent, "unsafeDir")
	if err := os.Mkdir(logicalSafeTrap, 0o700); err != nil {
		t.Fatal(err)
	}
	logicalUnsafeTrap := filepath.Join(logicalParent, "safeDir")
	if err := os.Mkdir(logicalUnsafeTrap, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(logicalUnsafeTrap, 0o777); err != nil {
		t.Fatal(err)
	}

	targetUnsafeDir := filepath.Join(targetParent, "unsafeDir")
	if err := os.Mkdir(targetUnsafeDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(targetUnsafeDir, 0o777); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(targetUnsafeDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o777 {
		t.Skipf("umask/fs prevented 0777 (got %#o)", info.Mode().Perm())
	}
	targetSafeDir := filepath.Join(targetParent, "safeDir")
	if err := os.Mkdir(targetSafeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	allowedSym := filepath.Join(logicalParent, "allowedSym")
	if err := os.Symlink(realTarget, allowedSym); err != nil {
		t.Fatal(err)
	}
	policy := allowUnixTestSymlinks(allowedSym)

	t.Run("rejects_allowedSym_dotdot_unsafeDir_in_target_parent", func(t *testing.T) {
		rawUnsafe := allowedSym + "/../unsafeDir"
		if err := validateExistingUnixDirWithPolicy(rawUnsafe, true, 0, policy); err == nil {
			t.Fatalf("expected error for %q resolving to 0777 targetParent/unsafeDir", rawUnsafe)
		}
		if _, err := ensureUnixPrivateDirWithPolicy(rawUnsafe+"/child", policy); err == nil {
			t.Fatalf("expected ensureUnixPrivateDirWithPolicy to reject unsafe target parent dir")
		}
		if _, statErr := os.Lstat(filepath.Join(targetUnsafeDir, "child")); !os.IsNotExist(statErr) {
			t.Fatalf("unsafe target parent allowed creating child dir (err=%v)", statErr)
		}
		if _, statErr := os.Lstat(filepath.Join(logicalSafeTrap, "child")); !os.IsNotExist(statErr) {
			t.Fatalf("unexpected child dir created under logical parent (err=%v)", statErr)
		}
	})

	t.Run("allows_allowedSym_dotdot_safeDir_in_target_parent", func(t *testing.T) {
		rawSafe := allowedSym + "/../safeDir"
		if err := validateExistingUnixDirWithPolicy(rawSafe, true, 0, policy); err != nil {
			t.Fatalf("expected %q resolving to 0700 targetParent/safeDir to succeed, got %v", rawSafe, err)
		}
		resolved, err := ensureUnixPrivateDirWithPolicy(rawSafe, policy)
		if err != nil {
			t.Fatalf("ensureUnixPrivateDirWithPolicy(%q): %v", rawSafe, err)
		}
		wantReal, err := filepath.EvalSymlinks(targetSafeDir)
		if err != nil {
			t.Fatal(err)
		}
		if resolved != wantReal {
			t.Fatalf("resolved = %q, want %q", resolved, wantReal)
		}
	})

	t.Run("creates_missing_leaf_under_resolved_target_parent_and_rejects_remaining_dotdot", func(t *testing.T) {
		rawNewLeaf := allowedSym + "/../new-leaf/sub"
		resolved, err := ensureUnixPrivateDirWithPolicy(rawNewLeaf, policy)
		if err != nil {
			t.Fatalf("ensureUnixPrivateDirWithPolicy(%q): %v", rawNewLeaf, err)
		}
		wantReal, err := filepath.EvalSymlinks(filepath.Join(targetParent, "new-leaf", "sub"))
		if err != nil {
			t.Fatal(err)
		}
		if resolved != wantReal {
			t.Fatalf("resolved = %q, want %q", resolved, wantReal)
		}
		if _, err := os.Stat(filepath.Join(targetParent, "new-leaf", "sub")); err != nil {
			t.Fatalf("expected new leaf created under targetParent: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(logicalParent, "new-leaf")); !os.IsNotExist(err) {
			t.Fatalf("new-leaf created under logicalParent instead of targetParent: err=%v", err)
		}

		for _, badSuffix := range []string{"/../missing/../bad", "/../missing/.", "/../missing/.."} {
			if _, err := ensureUnixPrivateDirWithPolicy(allowedSym+badSuffix, policy); err == nil {
				t.Fatalf("expected error for remaining dot/dotdot segment in %q", badSuffix)
			}
		}
		if _, err := os.Lstat(filepath.Join(targetParent, "missing")); !os.IsNotExist(err) {
			t.Fatalf("missing dir should not be created when later suffix component is invalid (err=%v)", err)
		}
	})

	t.Run("splitRawPath_preserves_raw_dotdot_segments", func(t *testing.T) {
		rawDir, base, err := splitRawPath(allowedSym + "/../safeDir/state.json")
		if err != nil {
			t.Fatalf("splitRawPath: %v", err)
		}
		if rawDir != allowedSym+"/../safeDir" || base != "state.json" {
			t.Fatalf("splitRawPath = (%q, %q), want (%q, %q)", rawDir, base, allowedSym+"/../safeDir", "state.json")
		}
	})
}

func TestEnsureUnixPrivateDirRelativeOSOrder(t *testing.T) {
	base := t.TempDir()
	logicalParent := filepath.Join(base, "logical")
	targetParent := filepath.Join(base, "target-parent")
	realTarget := filepath.Join(targetParent, "real")
	if err := os.MkdirAll(logicalParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(realTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	targetUnsafe := filepath.Join(targetParent, "unsafeDir")
	if err := os.Mkdir(targetUnsafe, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(targetUnsafe, 0o777); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(targetUnsafe)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o777 {
		t.Skipf("umask/fs prevented 0777 (got %#o)", info.Mode().Perm())
	}
	if err := os.Mkdir(filepath.Join(logicalParent, "unsafeDir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(targetParent, "safeDir"), 0o700); err != nil {
		t.Fatal(err)
	}
	allowedSym := filepath.Join(logicalParent, "allowedSym")
	if err := os.Symlink(realTarget, allowedSym); err != nil {
		t.Fatal(err)
	}
	policy := allowUnixTestSymlinks(allowedSym)

	t.Chdir(logicalParent)

	if err := validateExistingUnixDirWithPolicy("allowedSym/../unsafeDir", true, 0, policy); err == nil {
		t.Fatal("expected relative allowedSym/../unsafeDir to fail on targetParent/unsafeDir")
	}
	if _, err := ensureUnixPrivateDirWithPolicy("allowedSym/../rel-leaf", policy); err != nil {
		t.Fatalf("ensureUnixPrivateDirWithPolicy(relative): %v", err)
	}
	if _, err := os.Stat(filepath.Join(targetParent, "rel-leaf")); err != nil {
		t.Fatalf("expected rel-leaf under targetParent: %v", err)
	}
}

func TestResolveUnixDirPrefixRejectsNonSearchableTraversal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory search permission checks")
	}
	t.Parallel()

	base := t.TempDir()
	noexec := filepath.Join(base, "noexec")
	safe := filepath.Join(base, "safe")
	if err := os.Mkdir(noexec, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(noexec, 0o700) })
	if err := os.Mkdir(safe, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(noexec, 0o600); err != nil {
		t.Fatal(err)
	}

	rawDotDot := noexec + "/../safe"
	if _, err := EnsurePrivateDir(rawDotDot); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("EnsurePrivateDir(%q) err = %v, want EACCES", rawDotDot, err)
	}
	if _, err := EnsurePrivateDirForFile(rawDotDot + "/state.json"); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("EnsurePrivateDirForFile(%q) err = %v, want EACCES", rawDotDot+"/state.json", err)
	}
	if _, err := EnsurePrivateDir(noexec + "/."); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("EnsurePrivateDir(%q) err = %v, want EACCES", noexec+"/.", err)
	}
	if _, err := EnsurePrivateDir(noexec); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("EnsurePrivateDir(%q) err = %v, want EACCES", noexec, err)
	}
}

type fakeLockFileInfo struct {
	mode os.FileMode
	sys  any
}

func (f fakeLockFileInfo) Name() string       { return "test.lock" }
func (f fakeLockFileInfo) Size() int64        { return 0 }
func (f fakeLockFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeLockFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeLockFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeLockFileInfo) Sys() any           { return f.sys }

func TestValidateUnixDirInfoStickyLeafVsAncestor(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	sticky := filepath.Join(base, "sticky")
	if err := os.Mkdir(sticky, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(sticky)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSticky == 0 || info.Mode().Perm() != 0o777 {
		t.Skipf("umask/fs prevented setting sticky 0777 (got %v)", info.Mode())
	}

	if err := validateUnixDirInfo(sticky, info, false, false); err != nil {
		t.Fatalf("validateUnixDirInfo(sticky, isLeaf=false) = %v, want nil", err)
	}
	if err := validateUnixDirInfo(sticky, info, true, false); err == nil {
		t.Fatal("validateUnixDirInfo(sticky, isLeaf=true) = nil, want error")
	}
	if err := validateUnixDirInfo(sticky, info, true, true); err != nil {
		t.Fatalf("validateUnixDirInfo(sticky, isLeaf=true, allowLeafSticky=true) = %v, want nil", err)
	}

	// EnsurePrivateDirForFile directly inside sticky dir must reject sticky leaf,
	// whereas a nested private subdir under sticky ancestor succeeds.
	if _, err := EnsurePrivateDirForFile(filepath.Join(sticky, "state.json")); err == nil {
		t.Fatal("EnsurePrivateDirForFile directly in sticky dir succeeded, want failure")
	}
	subChild := filepath.Join(sticky, "sub")
	if err := os.Mkdir(subChild, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsurePrivateDir(subChild + "/.."); err == nil {
		t.Fatal("EnsurePrivateDir resolving via .. to sticky dir as leaf succeeded, want failure")
	}
	resolved, err := EnsurePrivateDirForFile(filepath.Join(sticky, "private", "state.json"))
	if err != nil {
		t.Fatalf("EnsurePrivateDirForFile under sticky ancestor: %v", err)
	}
	if filepath.Base(resolved) != "state.json" {
		t.Fatalf("resolved path = %q, want basename state.json", resolved)
	}
}

func TestAcquireFileLockUnixOwnership(t *testing.T) {
	t.Parallel()

	uid := os.Getuid()
	foreignUID := uint32(uid + 1)

	if err := validateLockFileOwner("own.lock", fakeLockFileInfo{
		mode: 0o600,
		sys:  &syscall.Stat_t{Uid: uint32(uid)},
	}, uid); err != nil {
		t.Fatalf("validateLockFileOwner(same uid) = %v, want nil", err)
	}

	if err := validateLockFileOwner("foreign.lock", fakeLockFileInfo{
		mode: 0o600,
		sys:  &syscall.Stat_t{Uid: foreignUID},
	}, uid); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("validateLockFileOwner(foreign uid) = %v, want ErrInsecurePermissions", err)
	}

	if uid != 0 {
		if err := validateLockFileOwner("root.lock", fakeLockFileInfo{
			mode: 0o600,
			sys:  &syscall.Stat_t{Uid: 0},
		}, uid); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("validateLockFileOwner(uid 0 when non-root) = %v, want ErrInsecurePermissions", err)
		}
	}

	if err := validateLockFileOwner("nosys.lock", fakeLockFileInfo{
		mode: 0o600,
		sys:  "unsupported",
	}, uid); err == nil {
		t.Fatal("validateLockFileOwner(unsupported sys) = nil, want error")
	}

	base := t.TempDir()
	target := filepath.Join(base, "real.lock")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(base, "sym.lock")
	if err := os.Symlink(target, sym); err == nil {
		if _, err := AcquireFileLock(sym); !errors.Is(err, ErrSymlink) {
			t.Fatalf("AcquireFileLock(symlink) = %v, want ErrSymlink", err)
		}
	}
	dirLock := filepath.Join(base, "dir.lock")
	if err := os.Mkdir(dirLock, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireFileLock(dirLock); err == nil {
		t.Fatal("AcquireFileLock(directory) succeeded, want error")
	}

	if os.Geteuid() == 0 {
		chownedLock := filepath.Join(base, "foreign-real.lock")
		if err := os.WriteFile(chownedLock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(chownedLock, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if _, err := AcquireFileLock(chownedLock); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("AcquireFileLock(foreign uid file) = %v, want ErrInsecurePermissions", err)
		}
	}

	// Reject permissive preexisting lock files (mode > 0600 or special bits).
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{name: "group_readable_0640", mode: 0o640},
		{name: "world_readable_0644", mode: 0o644},
		{name: "sticky_0600", mode: 0o600 | os.ModeSticky},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(base, tc.name+".lock")
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, tc.mode); err != nil {
				t.Fatal(err)
			}
			if _, err := AcquireFileLock(p); !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("AcquireFileLock(%s) = %v, want ErrInsecurePermissions", tc.name, err)
			}
		})
	}
}

func TestOpenRegularNoFollowRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadRegularFileNoFollow(fifoPath, 1024)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ReadRegularFileNoFollow(fifo) succeeded, want error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadRegularFileNoFollow(fifo) blocked instead of failing fast")
	}
}

func TestCheckPOSIXServerSecretPerm(t *testing.T) {
	t.Parallel()

	// Owner-only (0600) accepted for self.
	if err := checkPOSIXServerSecretPerm("/etc/rdp-broker/psk", 0o600, 1000, 1000, 1000, 1000); err != nil {
		t.Fatalf("self 0600 rejected: %v", err)
	}
	// Self 0640 rejected (not root-owned).
	if err := checkPOSIXServerSecretPerm("/etc/rdp-broker/psk", 0o640, 1000, 1000, 1000, 1000); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("self 0640 error = %v, want ErrInsecurePermissions", err)
	}
	// Root-owned 0640 accepted when GID matches service primary group (egid).
	if err := checkPOSIXServerSecretPerm("/etc/rdp-broker/psk", 0o640, 0, 999, 1000, 999); err != nil {
		t.Fatalf("root 0640 primary group rejected: %v", err)
	}
	// Root-owned 0640 rejected when GID differs from egid.
	if err := checkPOSIXServerSecretPerm("/etc/rdp-broker/psk", 0o640, 0, 999, 1000, 1000); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("root 0640 non-primary-group error = %v, want ErrInsecurePermissions", err)
	}
	// Root-owned 0640 with non-root GID rejected when euid=0, egid=0.
	if err := checkPOSIXServerSecretPerm("/etc/rdp-broker/psk", 0o640, 0, 999, 0, 0); !errors.Is(err, ErrInsecurePermissions) {
		t.Fatalf("root euid=0 with foreign gid 0640 error = %v, want ErrInsecurePermissions", err)
	}
	// Root-owned 0640 with root GID accepted when euid=0, egid=0.
	if err := checkPOSIXServerSecretPerm("/etc/rdp-broker/psk", 0o640, 0, 0, 0, 0); err != nil {
		t.Fatalf("root 0640 root:root rejected: %v", err)
	}
	// Root-owned 0650 (group-exec), 0660 (group-write), 0644 (world-read), or setgid rejected.
	for _, m := range []os.FileMode{0o650, 0o660, 0o644, 0o600 | os.ModeSetgid} {
		if err := checkPOSIXServerSecretPerm("/etc/rdp-broker/psk", m, 0, 999, 1000, 999); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("mode %v error = %v, want ErrInsecurePermissions", m, err)
		}
	}
}
