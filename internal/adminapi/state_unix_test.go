//go:build !windows

package adminapi

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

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
		// Logical parent trap: if relative "../sibling" were resolved against logical parent
		// (base/parent-link) instead of real parent (base/deep/real-base), it would hit this 0777 trap.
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

func TestEnsureUnixStateDirOSOrderTraversal(t *testing.T) {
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

	// Logical parent has safe "unsafeDir" (0700) and unsafe "safeDir" (0777).
	// Symlink target's parent has the opposite: unsafe "unsafeDir" (0777) and safe "safeDir" (0700).
	// Blindly calling filepath.Clean(".../allowedSym/../<dir>") checks the wrong tree!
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
		if _, err := ensureUnixStateDirWithPolicy(rawUnsafe+"/child", policy); err == nil {
			t.Fatalf("expected ensureUnixStateDirWithPolicy to reject unsafe target parent dir")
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
		resolved, err := ensureUnixStateDirWithPolicy(rawSafe, policy)
		if err != nil {
			t.Fatalf("ensureUnixStateDirWithPolicy(%q): %v", rawSafe, err)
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
		resolved, err := ensureUnixStateDirWithPolicy(rawNewLeaf, policy)
		if err != nil {
			t.Fatalf("ensureUnixStateDirWithPolicy(%q): %v", rawNewLeaf, err)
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
			if _, err := ensureUnixStateDirWithPolicy(allowedSym+badSuffix, policy); err == nil {
				t.Fatalf("expected error for remaining dot/dotdot segment in %q", badSuffix)
			}
		}
		if _, err := os.Lstat(filepath.Join(targetParent, "missing")); !os.IsNotExist(err) {
			t.Fatalf("missing dir should not be created when later suffix component is invalid (err=%v)", err)
		}
	})

	t.Run("splitRawStatePath_preserves_raw_dotdot_segments", func(t *testing.T) {
		rawDir, base, err := splitRawStatePath(allowedSym + "/../safeDir/" + ServerStateFile)
		if err != nil {
			t.Fatalf("splitRawStatePath: %v", err)
		}
		if rawDir != allowedSym+"/../safeDir" || base != ServerStateFile {
			t.Fatalf("splitRawStatePath = (%q, %q), want (%q, %q)", rawDir, base, allowedSym+"/../safeDir", ServerStateFile)
		}
	})
}

func TestEnsureUnixStateDirRelativeOSOrder(t *testing.T) {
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
	if _, err := ensureUnixStateDirWithPolicy("allowedSym/../rel-leaf", policy); err != nil {
		t.Fatalf("ensureUnixStateDirWithPolicy(relative): %v", err)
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

	// Concatenate raw segments instead of filepath.Join, which would Clean away "..".
	rawDotDot := noexec + "/../safe"
	if _, _, err := resolveUnixDirPrefixWithPolicy(rawDotDot, "", true, false, 0, isAllowedOSSystemSymlink); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("resolveUnixDirPrefixWithPolicy(%q) err = %v, want EACCES", rawDotDot, err)
	}
	if _, err := AcquireRuntimeState(rawDotDot+"/"+ServerStateFile, RuntimeState{AdminAddr: "127.0.0.1:9090"}); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("AcquireRuntimeState(%q) err = %v, want EACCES", rawDotDot+"/"+ServerStateFile, err)
	}
	if _, statErr := os.Lstat(filepath.Join(safe, ServerStateFile)); !os.IsNotExist(statErr) {
		t.Fatalf("state file created through non-searchable dir: err=%v", statErr)
	}

	rawDot := noexec + "/."
	if _, _, err := resolveUnixDirPrefixWithPolicy(rawDot, "", true, false, 0, isAllowedOSSystemSymlink); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("resolveUnixDirPrefixWithPolicy(%q) err = %v, want EACCES", rawDot, err)
	}
	if _, _, err := resolveUnixDirPrefixWithPolicy(noexec, "", true, false, 0, isAllowedOSSystemSymlink); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("resolveUnixDirPrefixWithPolicy(%q) err = %v, want EACCES", noexec, err)
	}
}
