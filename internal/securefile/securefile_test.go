package securefile_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestAcquireFileLockContentionAndRelease(t *testing.T) {
	t.Parallel()

	lockPath := filepath.Join(t.TempDir(), "target.update.lock")
	lock, err := securefile.AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}

	if _, err := securefile.AcquireFileLock(lockPath); !errors.Is(err, securefile.ErrLockContention) {
		_ = lock.Release()
		t.Fatalf("second AcquireFileLock = %v, want ErrLockContention", err)
	}

	if err := lock.Release(); err != nil {
		t.Fatalf("lock.Release: %v", err)
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file still exists after Release: %v", err)
	}
	// Idempotent Release.
	if err := lock.Release(); err != nil {
		t.Fatalf("idempotent lock.Release: %v", err)
	}

	lock2, err := securefile.AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("re-acquire after Release: %v", err)
	}
	if err := lock2.Release(); err != nil {
		t.Fatalf("lock2.Release: %v", err)
	}
}

func TestEnsurePrivateDirPreservesSafeAndRejectsUnsafe(t *testing.T) {
	t.Parallel()

	t.Run("preserves_safe_existing_dir", func(t *testing.T) {
		safeDir := filepath.Join(t.TempDir(), "rdp-broker")
		if err := os.MkdirAll(safeDir, 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(safeDir, 0o750); err != nil {
				t.Fatalf("Chmod(0750): %v", err)
			}
		}

		resolved, err := securefile.EnsurePrivateDir(safeDir)
		if err != nil {
			t.Fatalf("EnsurePrivateDir(safe existing dir): %v", err)
		}
		if resolved == "" {
			t.Fatal("EnsurePrivateDir returned empty resolved path")
		}

		if runtime.GOOS != "windows" {
			dirInfo, err := os.Stat(safeDir)
			if err != nil {
				t.Fatalf("Stat dir: %v", err)
			}
			if dirInfo.Mode().Perm() != 0o750 {
				t.Fatalf("existing dir perm mutated to %#o, want preserved 0750", dirInfo.Mode().Perm())
			}
		}
	})

	t.Run("rejects_file_and_symlink_parent", func(t *testing.T) {
		base := t.TempDir()
		notADir := filepath.Join(base, "not-a-dir")
		if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := securefile.EnsurePrivateDir(notADir); err == nil {
			t.Fatal("expected EnsurePrivateDir with non-directory to fail")
		}

		realTarget := filepath.Join(base, "real-dir")
		if err := os.MkdirAll(realTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(base, "link-dir")
		if err := os.Symlink(realTarget, linkDir); err == nil {
			if _, err := securefile.EnsurePrivateDir(linkDir); err == nil {
				t.Fatal("expected EnsurePrivateDir with symlink leaf dir to fail")
			}
			// Ancestor symlink (non-leaf) must also be rejected without creating nested subdirs.
			nestedUnderLink := filepath.Join(linkDir, "nested-under-link")
			if _, err := securefile.EnsurePrivateDir(nestedUnderLink); err == nil {
				t.Fatal("expected EnsurePrivateDir with symlink ancestor dir to fail")
			}
			if _, statErr := os.Lstat(nestedUnderLink); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("symlink ancestor allowed creating nested dir %q (err=%v)", nestedUnderLink, statErr)
			}
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("posix_rejects_unsafe_ancestor_dir_without_mutating_or_creating_child", func(t *testing.T) {
			unsafeAncestor := filepath.Join(t.TempDir(), "unsafe-ancestor")
			if err := os.MkdirAll(unsafeAncestor, 0o775); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(unsafeAncestor, 0o775); err != nil {
				t.Fatal(err)
			}
			infoBefore, err := os.Stat(unsafeAncestor)
			if err != nil {
				t.Fatal(err)
			}
			if infoBefore.Mode().Perm() != 0o775 {
				t.Skipf("umask/fs prevented setting 0775 (got %#o)", infoBefore.Mode().Perm())
			}

			childDir := filepath.Join(unsafeAncestor, "child-private-dir")
			if _, err := securefile.EnsurePrivateDir(childDir); err == nil {
				t.Fatal("expected EnsurePrivateDir under unsafe 0775 ancestor to fail")
			}
			if _, statErr := os.Lstat(childDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("unsafe ancestor allowed creating child dir %q (err=%v)", childDir, statErr)
			}
			infoAfter, err := os.Stat(unsafeAncestor)
			if err != nil {
				t.Fatal(err)
			}
			if infoAfter.Mode().Perm() != 0o775 {
				t.Fatalf("unsafe ancestor perm mutated from 0775 to %#o", infoAfter.Mode().Perm())
			}
		})

		t.Run("posix_rejects_unsafe_writable_leaf_dir_and_allows_sticky_ancestor", func(t *testing.T) {
			for _, unsafePerm := range []os.FileMode{0o775, 0o777} {
				unsafeDir := filepath.Join(t.TempDir(), "unsafe-dir")
				if err := os.MkdirAll(unsafeDir, unsafePerm); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(unsafeDir, unsafePerm); err != nil {
					t.Fatal(err)
				}
				infoBefore, err := os.Stat(unsafeDir)
				if err != nil {
					t.Fatal(err)
				}
				if infoBefore.Mode().Perm() != unsafePerm {
					t.Skipf("umask/fs prevented setting %#o (got %#o)", unsafePerm, infoBefore.Mode().Perm())
				}

				if _, err := securefile.EnsurePrivateDir(unsafeDir); err == nil {
					t.Fatalf("expected EnsurePrivateDir on unsafe %#o dir to fail", unsafePerm)
				}
				infoAfter, err := os.Stat(unsafeDir)
				if err != nil {
					t.Fatal(err)
				}
				if infoAfter.Mode().Perm() != unsafePerm {
					t.Fatalf("unsafe dir perm mutated from %#o to %#o", unsafePerm, infoAfter.Mode().Perm())
				}
			}

			for _, stickyPerm := range []os.FileMode{0o775, 0o777} {
				stickyDir := filepath.Join(t.TempDir(), "sticky-dir")
				if err := os.MkdirAll(stickyDir, stickyPerm); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(stickyDir, stickyPerm|os.ModeSticky); err != nil {
					t.Fatal(err)
				}
				infoBefore, err := os.Stat(stickyDir)
				if err != nil {
					t.Fatal(err)
				}
				if infoBefore.Mode()&os.ModeSticky == 0 || infoBefore.Mode().Perm() != stickyPerm {
					t.Skipf("umask/fs prevented setting sticky %#o (got %v)", stickyPerm, infoBefore.Mode())
				}

				// Sticky group/world-writable directories must be rejected as leaf private dirs.
				if _, err := securefile.EnsurePrivateDir(stickyDir); err == nil {
					t.Fatalf("expected EnsurePrivateDir on sticky %#o leaf dir to fail", stickyPerm)
				}
				infoAfterLeaf, err := os.Stat(stickyDir)
				if err != nil {
					t.Fatal(err)
				}
				if infoAfterLeaf.Mode()&os.ModeSticky == 0 || infoAfterLeaf.Mode().Perm() != stickyPerm {
					t.Fatalf("sticky dir mode mutated after leaf rejection: got %v", infoAfterLeaf.Mode())
				}

				// Sticky group/world-writable directories are allowed as ancestor traversal directories.
				childDir := filepath.Join(stickyDir, "child-private-dir")
				resolved, err := securefile.EnsurePrivateDir(childDir)
				if err != nil {
					t.Fatalf("EnsurePrivateDir under sticky %#o ancestor: %v", stickyPerm, err)
				}
				if resolved == "" {
					t.Fatal("EnsurePrivateDir under sticky ancestor returned empty path")
				}
				childInfo, err := os.Stat(childDir)
				if err != nil {
					t.Fatal(err)
				}
				if childInfo.Mode().Perm() != 0o700 {
					t.Fatalf("child private dir perm = %#o, want 0700", childInfo.Mode().Perm())
				}
				infoAfterAncestor, err := os.Stat(stickyDir)
				if err != nil {
					t.Fatal(err)
				}
				if infoAfterAncestor.Mode()&os.ModeSticky == 0 || infoAfterAncestor.Mode().Perm() != stickyPerm {
					t.Fatalf("sticky ancestor dir mode mutated to %v", infoAfterAncestor.Mode())
				}
			}
		})
	}
}

func TestEnsurePrivateDirConcurrentCreationNonMutation(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	sharedDir := filepath.Join(base, "a", "b", "shared-private-dir")

	const workers = 8
	start := make(chan struct{})
	errs := make([]error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = securefile.EnsurePrivateDir(sharedDir)
		}()
	}
	close(start)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d EnsurePrivateDir failed: %v", i, errs[i])
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(sharedDir)
		if err != nil {
			t.Fatalf("Stat(%q): %v", sharedDir, err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("sharedDir perm = %#o, want 0700", info.Mode().Perm())
		}
	}
}

func TestWriteOwnerOnlyFile(t *testing.T) {
	t.Parallel()

	target := filepath.Join(t.TempDir(), "nested", "client.link")
	first := []byte("rdpbroker://psk1@example.com:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
	if err := securefile.WriteOwnerOnlyFile(target, first); err != nil {
		t.Fatalf("WriteOwnerOnlyFile(first): %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile(first): %v", err)
	}
	if string(got) != string(first) {
		t.Fatalf("content = %q, want %q", got, first)
	}
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(filepath.Dir(target))
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("dir perm = %#o, want 0700", dirInfo.Mode().Perm())
		}
		fileInfo, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("file perm = %#o, want 0600", fileInfo.Mode().Perm())
		}
	}

	second := []byte("rdpbroker://psk2@example.com:3389?pin=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n")
	if err := securefile.WriteOwnerOnlyFile(target, second); err != nil {
		t.Fatalf("WriteOwnerOnlyFile(second): %v", err)
	}
	got2, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile(second): %v", err)
	}
	if string(got2) != string(second) {
		t.Fatalf("overwritten content = %q, want %q", got2, second)
	}
	if err := securefile.WriteOwnerOnlyFile("   ", first); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func TestWriteOwnerOnlyFileAt(t *testing.T) {
	t.Run("arbitrary_non_private_parent_atomic_replace_and_permissions", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "operator-out")
		if err := os.MkdirAll(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(parent, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		target := filepath.Join(parent, "diag.json")
		first := []byte("first-payload\n")
		if err := securefile.WriteOwnerOnlyFileAt(target, first); err != nil {
			t.Fatalf("WriteOwnerOnlyFileAt(first): %v", err)
		}
		got, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile(first): %v", err)
		}
		if string(got) != string(first) {
			t.Fatalf("content = %q, want %q", got, first)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("file perm = %#o, want 0600", info.Mode().Perm())
			}
		}

		second := []byte("second-payload\n")
		if err := securefile.WriteOwnerOnlyFileAt(target, second); err != nil {
			t.Fatalf("WriteOwnerOnlyFileAt(second): %v", err)
		}
		got2, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile(second): %v", err)
		}
		if string(got2) != string(second) {
			t.Fatalf("overwritten content = %q, want %q", got2, second)
		}
		entries, err := os.ReadDir(parent)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "diag.json" {
			t.Fatalf("unexpected directory entries after atomic replace: %v", entries)
		}
	})

	t.Run("relative_cwd_filename", func(t *testing.T) {
		cwd := t.TempDir()
		t.Chdir(cwd)
		if err := securefile.WriteOwnerOnlyFileAt("cwd-diag.json", []byte("cwd-ok\n")); err != nil {
			t.Fatalf("WriteOwnerOnlyFileAt(relative): %v", err)
		}
		got, err := os.ReadFile(filepath.Join(cwd, "cwd-diag.json"))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "cwd-ok\n" {
			t.Fatalf("content = %q, want %q", got, "cwd-ok\n")
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(filepath.Join(cwd, "cwd-diag.json"))
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("cwd file perm = %#o, want 0600", info.Mode().Perm())
			}
		}
	})

	t.Run("rejects_invalid_paths_missing_dir_and_symlinks", func(t *testing.T) {
		dir := t.TempDir()
		for _, bad := range []string{"", "   ", dir + string(filepath.Separator), filepath.Join(dir, "."), filepath.Join(dir, "..")} {
			if err := securefile.WriteOwnerOnlyFileAt(bad, []byte("x")); err == nil {
				t.Fatalf("expected error for invalid path %q", bad)
			}
		}
		if err := securefile.WriteOwnerOnlyFileAt(filepath.Join(dir, "missing", "diag.json"), []byte("x")); err == nil {
			t.Fatal("expected error when parent directory does not exist")
		}

		if runtime.GOOS != "windows" {
			unsafeParent := filepath.Join(dir, "group-writable")
			if err := os.Mkdir(unsafeParent, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(unsafeParent, 0o775); err != nil {
				t.Fatal(err)
			}
			if err := securefile.WriteOwnerOnlyFileAt(filepath.Join(unsafeParent, "diag.json"), []byte("x")); err == nil {
				t.Fatal("expected error for non-sticky group-writable parent directory")
			}
		}

		symTargetDir := filepath.Join(dir, "real-out")
		if err := os.Mkdir(symTargetDir, 0o700); err != nil {
			t.Fatal(err)
		}
		symParent := filepath.Join(dir, "sym-out")
		if err := os.Symlink(symTargetDir, symParent); err == nil {
			if err := securefile.WriteOwnerOnlyFileAt(filepath.Join(symParent, "diag.json"), []byte("x")); err == nil {
				t.Fatal("expected error for symlinked parent directory")
			}
		}

		victim := filepath.Join(dir, "victim.json")
		if err := os.WriteFile(victim, []byte("keep-victim"), 0o600); err != nil {
			t.Fatal(err)
		}
		sym := filepath.Join(dir, "sym.json")
		if err := os.Symlink(victim, sym); err == nil {
			if err := securefile.WriteOwnerOnlyFileAt(sym, []byte("overwrite")); !errors.Is(err, securefile.ErrSymlink) {
				t.Fatalf("WriteOwnerOnlyFileAt(live symlink) err = %v, want ErrSymlink", err)
			}
			gotVictim, err := os.ReadFile(victim)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotVictim) != "keep-victim" {
				t.Fatalf("victim modified through symlink: %q", gotVictim)
			}
		}

		danglingTarget := filepath.Join(dir, "dangling-target.json")
		danglingSym := filepath.Join(dir, "dangling.json")
		if err := os.Symlink(danglingTarget, danglingSym); err == nil {
			if err := securefile.WriteOwnerOnlyFileAt(danglingSym, []byte("overwrite")); !errors.Is(err, securefile.ErrSymlink) {
				t.Fatalf("WriteOwnerOnlyFileAt(dangling symlink) err = %v, want ErrSymlink", err)
			}
			if _, err := os.Lstat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("dangling symlink target unexpectedly created: err=%v", err)
			}
		}
	})
}

func TestReadOwnerOnlyFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "private", "client.link")
	want := []byte("rdpbroker://secret@example.com:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
	if err := securefile.WriteOwnerOnlyFile(target, want); err != nil {
		t.Fatalf("WriteOwnerOnlyFile: %v", err)
	}

	t.Run("happy_path_and_exact_limit", func(t *testing.T) {
		got, err := securefile.ReadOwnerOnlyFile(target, int64(len(want)))
		if err != nil {
			t.Fatalf("ReadOwnerOnlyFile(exact): %v", err)
		}
		if string(got) != string(want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("rejects_invalid_args_and_missing_file", func(t *testing.T) {
		if _, err := securefile.ReadOwnerOnlyFile("   ", 1024); err == nil {
			t.Fatal("expected error for empty path")
		}
		if _, err := securefile.ReadOwnerOnlyFile(target, 0); err == nil {
			t.Fatal("expected error for zero maxBytes")
		}
		if _, err := securefile.ReadOwnerOnlyFile(target, -5); err == nil {
			t.Fatal("expected error for negative maxBytes")
		}
		missing := filepath.Join(dir, "missing.link")
		if _, err := securefile.ReadOwnerOnlyFile(missing, 1024); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing file err = %v, want os.ErrNotExist", err)
		}
		if _, err := securefile.ReadOwnerOnlyFile(filepath.Dir(target), 1024); err == nil {
			t.Fatal("expected error when path is a directory")
		}
	})

	t.Run("rejects_oversized_file", func(t *testing.T) {
		_, err := securefile.ReadOwnerOnlyFile(target, int64(len(want)-1))
		if !errors.Is(err, securefile.ErrFileTooLarge) {
			t.Fatalf("oversized err = %v, want ErrFileTooLarge", err)
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("unix_rejects_group_or_other_permissions_and_allows_0400", func(t *testing.T) {
			for _, badMode := range []os.FileMode{0o640, 0o644, 0o660, 0o604, 0o700} {
				if badMode == 0o700 {
					// 0700 has no group/other bits, skip; test 0755 instead.
					badMode = 0o755
				}
				p := filepath.Join(dir, "bad-mode.link")
				if err := os.WriteFile(p, want, badMode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(p, badMode); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(p)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm()&0o077 == 0 {
					t.Skipf("umask prevented mode %#o (got %#o)", badMode, info.Mode().Perm())
				}
				if _, err := securefile.ReadOwnerOnlyFile(p, 1024); !errors.Is(err, securefile.ErrInsecurePermissions) {
					t.Fatalf("mode %#o err = %v, want ErrInsecurePermissions", badMode, err)
				}
				_ = os.Remove(p)
			}

			ro := filepath.Join(dir, "ro.link")
			if err := os.WriteFile(ro, want, 0o400); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(ro, 0o400); err != nil {
				t.Fatal(err)
			}
			got, err := securefile.ReadOwnerOnlyFile(ro, 1024)
			if err != nil {
				t.Fatalf("ReadOwnerOnlyFile(0400): %v", err)
			}
			if string(got) != string(want) {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}

	t.Run("rejects_symlink_on_read_and_write", func(t *testing.T) {
		victim := filepath.Join(dir, "victim.link")
		if err := securefile.WriteOwnerOnlyFile(victim, []byte("original-victim")); err != nil {
			t.Fatal(err)
		}
		sym := filepath.Join(dir, "sym.link")
		if err := os.Symlink(victim, sym); err != nil {
			t.Skipf("os.Symlink unavailable: %v", err)
		}
		if _, err := securefile.ReadOwnerOnlyFile(sym, 1024); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("ReadOwnerOnlyFile(symlink) err = %v, want ErrSymlink", err)
		}
		if err := securefile.WriteOwnerOnlyFile(sym, []byte("overwrite")); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("WriteOwnerOnlyFile(symlink) err = %v, want ErrSymlink", err)
		}
		still, err := os.ReadFile(victim)
		if err != nil {
			t.Fatal(err)
		}
		if string(still) != "original-victim" {
			t.Fatalf("victim modified through symlink: got %q", still)
		}
	})
}

func TestReplaceFileDurable(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	dstPath := filepath.Join(dir, "durable.dat")
	if err := os.WriteFile(dstPath, []byte("old-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmpFile, err := os.CreateTemp(dir, ".tmp-durable-*")
	if err != nil {
		t.Fatal(err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write([]byte("new-data")); err != nil {
		_ = tmpFile.Close()
		t.Fatal(err)
	}
	if err := tmpFile.Close(); err != nil {
		t.Fatal(err)
	}

	if err := securefile.ReplaceFileDurable(tmpPath, dstPath); err != nil {
		t.Fatalf("ReplaceFileDurable: %v", err)
	}
	got, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", dstPath, err)
	}
	if string(got) != "new-data" {
		t.Fatalf("dst content = %q, want %q", got, "new-data")
	}
	if _, err := os.Stat(tmpPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp file %q still exists after ReplaceFileDurable: err=%v", tmpPath, err)
	}

	longDir := dir
	for len(longDir) < 260 {
		longDir = filepath.Join(longDir, "nested-long-segment-1234567890")
	}
	if err := os.MkdirAll(longDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(longDir): %v", err)
	}
	longDst := filepath.Join(longDir, "durable-long.dat")
	if err := os.WriteFile(longDst, []byte("old-long"), 0o600); err != nil {
		t.Fatalf("WriteFile(longDst): %v", err)
	}
	longTmpFile, err := os.CreateTemp(longDir, ".tmp-long-*")
	if err != nil {
		t.Fatalf("CreateTemp(longDir): %v", err)
	}
	longTmp := longTmpFile.Name()
	if _, err := longTmpFile.Write([]byte("new-long")); err != nil {
		_ = longTmpFile.Close()
		t.Fatal(err)
	}
	if err := longTmpFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := securefile.ReplaceFileDurable(longTmp, longDst); err != nil {
		t.Fatalf("ReplaceFileDurable(long path len=%d): %v", len(longDst), err)
	}
	gotLong, err := os.ReadFile(longDst)
	if err != nil {
		t.Fatalf("ReadFile(longDst): %v", err)
	}
	if string(gotLong) != "new-long" {
		t.Fatalf("longDst content = %q, want %q", gotLong, "new-long")
	}
}

func TestStageFileAndSyncDir(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	// 0600 staging writes bytes, sets 0600 on POSIX, and does not enforce private-dir on parent.
	secretTmp, err := securefile.StageFile(dir, ".stage-secret-*", []byte("secret-payload"), 0o600)
	if err != nil {
		t.Fatalf("StageFile(0600): %v", err)
	}
	defer func() { _ = os.Remove(secretTmp) }()

	gotSecret, err := os.ReadFile(secretTmp)
	if err != nil {
		t.Fatalf("ReadFile(secretTmp): %v", err)
	}
	if string(gotSecret) != "secret-payload" {
		t.Fatalf("secretTmp content = %q, want %q", gotSecret, "secret-payload")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(secretTmp)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("secretTmp mode = %#o, want 0600", info.Mode().Perm())
		}
	}

	// 0644 staging writes bytes and sets 0644 on POSIX.
	pubTmp, err := securefile.StageFile(dir, ".stage-pub-*", []byte("public-cert"), 0o644)
	if err != nil {
		t.Fatalf("StageFile(0644): %v", err)
	}
	defer func() { _ = os.Remove(pubTmp) }()

	gotPub, err := os.ReadFile(pubTmp)
	if err != nil {
		t.Fatalf("ReadFile(pubTmp): %v", err)
	}
	if string(gotPub) != "public-cert" {
		t.Fatalf("pubTmp content = %q, want %q", gotPub, "public-cert")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(pubTmp)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("pubTmp mode = %#o, want 0644", info.Mode().Perm())
		}
	}

	// Missing directory fails cleanly.
	if _, err := securefile.StageFile(filepath.Join(dir, "missing"), ".stage-*", []byte("x"), 0o600); err == nil {
		t.Fatal("expected StageFile on missing dir to fail")
	}

	// SyncDir succeeds on existing dir.
	if err := securefile.SyncDir(dir); err != nil {
		t.Fatalf("SyncDir(%q): %v", dir, err)
	}
	if runtime.GOOS != "windows" {
		if err := securefile.SyncDir(filepath.Join(dir, "missing")); err == nil {
			t.Fatal("expected SyncDir on missing dir to fail on POSIX")
		}
	}
}

func TestEnsureOwnerOnlyFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	if err := securefile.EnsureOwnerOnlyFile("   "); err == nil {
		t.Fatal("expected EnsureOwnerOnlyFile on empty path to fail")
	}
	if err := securefile.EnsureOwnerOnlyFile(filepath.Join(dir, "missing.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("EnsureOwnerOnlyFile(missing) = %v, want os.ErrNotExist", err)
	}
	if err := securefile.EnsureOwnerOnlyFile(dir); err == nil {
		t.Fatal("expected EnsureOwnerOnlyFile on directory to fail")
	}

	// Regular file starts with broad permissions; EnsureOwnerOnlyFile tightens it.
	target := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(target, []byte("private-key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := securefile.EnsureOwnerOnlyFile(target); err != nil {
		t.Fatalf("EnsureOwnerOnlyFile(broad): %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("after EnsureOwnerOnlyFile mode = %#o, want 0600", info.Mode().Perm())
		}

		// Preserves 0600 even inside a 0500 read-only directory.
		roDir := filepath.Join(dir, "ro-dir")
		if err := os.Mkdir(roDir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
		roKey := filepath.Join(roDir, "ro.key")
		if err := os.WriteFile(roKey, []byte("ro-key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		if err := securefile.EnsureOwnerOnlyFile(roKey); err != nil {
			t.Fatalf("EnsureOwnerOnlyFile in 0500 dir: %v", err)
		}

		// Write-only (0200) file is tightened via O_WRONLY+f.Chmod without unsafe path Chmod.
		woKey := filepath.Join(dir, "wo.key")
		if err := os.WriteFile(woKey, []byte("wo-key"), 0o200); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(woKey, 0o200); err != nil {
			t.Fatal(err)
		}
		if err := securefile.EnsureOwnerOnlyFile(woKey); err != nil {
			t.Fatalf("EnsureOwnerOnlyFile(0200): %v", err)
		}
		woInfo, err := os.Stat(woKey)
		if err != nil {
			t.Fatal(err)
		}
		if woInfo.Mode().Perm() != 0o600 {
			t.Fatalf("0200 file mode after EnsureOwnerOnlyFile = %#o, want 0600", woInfo.Mode().Perm())
		}

		// Sticky bit is cleared by EnsureOwnerOnlyFile.
		stickyKey := filepath.Join(dir, "sticky.key")
		if err := os.WriteFile(stickyKey, []byte("sticky-key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(stickyKey, 0o600|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
		if err := securefile.EnsureOwnerOnlyFile(stickyKey); err != nil {
			t.Fatalf("EnsureOwnerOnlyFile(sticky): %v", err)
		}
		stickyInfo, err := os.Stat(stickyKey)
		if err != nil {
			t.Fatal(err)
		}
		if stickyInfo.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o600 {
			t.Fatalf("sticky file mode after EnsureOwnerOnlyFile = %v, want 0600 without special bits", stickyInfo.Mode())
		}
	}

	// Rejects symlink without mutating target permissions.
	victim := filepath.Join(dir, "victim.pem")
	if err := os.WriteFile(victim, []byte("victim"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(victim, 0o644)
	}
	sym := filepath.Join(dir, "sym.pem")
	if err := os.Symlink(victim, sym); err == nil {
		if err := securefile.EnsureOwnerOnlyFile(sym); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("EnsureOwnerOnlyFile(symlink) = %v, want ErrSymlink", err)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(victim)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() == 0o600 {
				t.Fatal("victim permissions were mutated through symlink")
			}
		}
	}
}

func TestOpenOwnerOnlyAppendFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	if f, err := securefile.OpenOwnerOnlyAppendFile("   "); err == nil {
		_ = f.Close()
		t.Fatal("expected OpenOwnerOnlyAppendFile on empty path to fail")
	}
	if f, err := securefile.OpenOwnerOnlyAppendFile(dir); err == nil {
		_ = f.Close()
		t.Fatal("expected OpenOwnerOnlyAppendFile on directory to fail")
	}

	// Creates new append file, enforces 0600 on POSIX, and appends across reopens.
	logPath := filepath.Join(dir, "replay.log")
	f1, err := securefile.OpenOwnerOnlyAppendFile(logPath)
	if err != nil {
		t.Fatalf("OpenOwnerOnlyAppendFile(create): %v", err)
	}
	if _, err := f1.WriteString("line1\n"); err != nil {
		_ = f1.Close()
		t.Fatal(err)
	}
	if err := f1.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("created append file mode = %#o, want 0600", info.Mode().Perm())
		}
	}

	// Reopen existing broad-mode file: preserves existing content, appends, tightens to 0600.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(logPath, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f2, err := securefile.OpenOwnerOnlyAppendFile(logPath)
	if err != nil {
		t.Fatalf("OpenOwnerOnlyAppendFile(reopen): %v", err)
	}
	if _, err := f2.WriteString("line2\n"); err != nil {
		_ = f2.Close()
		t.Fatal(err)
	}
	if err := f2.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "line1\nline2\n" {
		t.Fatalf("append file content = %q, want %q", got, "line1\nline2\n")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("reopened append file mode = %#o, want 0600", info.Mode().Perm())
		}
	}

	// Rejects live and dangling symlinks without creating or modifying targets.
	victim := filepath.Join(dir, "victim.log")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym.log")
	if err := os.Symlink(victim, sym); err == nil {
		if f, err := securefile.OpenOwnerOnlyAppendFile(sym); !errors.Is(err, securefile.ErrSymlink) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("OpenOwnerOnlyAppendFile(live symlink) = %v, want ErrSymlink", err)
		}
		gotVictim, err := os.ReadFile(victim)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotVictim) != "keep\n" {
			t.Fatalf("victim modified through symlink: %q", gotVictim)
		}
	}
	danglingTarget := filepath.Join(dir, "dangling-target.log")
	danglingSym := filepath.Join(dir, "dangling.log")
	if err := os.Symlink(danglingTarget, danglingSym); err == nil {
		if f, err := securefile.OpenOwnerOnlyAppendFile(danglingSym); !errors.Is(err, securefile.ErrSymlink) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("OpenOwnerOnlyAppendFile(dangling symlink) = %v, want ErrSymlink", err)
		}
		if _, err := os.Lstat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dangling symlink target unexpectedly created: err=%v", err)
		}
	}
}

func TestReadAndTruncateOpenFileNoFollow(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "ledger.log")
	openF, err := securefile.OpenOwnerOnlyAppendFile(target)
	if err != nil {
		t.Fatalf("OpenOwnerOnlyAppendFile: %v", err)
	}
	if _, err := openF.WriteString("line1\npartial"); err != nil {
		_ = openF.Close()
		t.Fatal(err)
	}
	got, err := securefile.ReadRegularWritableFileNoFollow(target, 1024)
	if err != nil || string(got) != "line1\npartial" {
		_ = openF.Close()
		t.Fatalf("ReadRegularWritableFileNoFollow = (%q, %v), want (%q, nil)", got, err, "line1\npartial")
	}
	if err := securefile.TruncateOpenFileNoFollow(openF, target, 6); err != nil {
		_ = openF.Close()
		t.Fatalf("TruncateOpenFileNoFollow: %v", err)
	}
	got2, err := securefile.ReadRegularWritableFileNoFollow(target, 1024)
	if err != nil || string(got2) != "line1\n" {
		_ = openF.Close()
		t.Fatalf("after TruncateOpenFileNoFollow = (%q, %v), want (%q, nil)", got2, err, "line1\n")
	}
	if _, err := openF.WriteString("line2\n"); err != nil {
		_ = openF.Close()
		t.Fatal(err)
	}
	_ = openF.Close()
	got3, err := securefile.ReadRegularWritableFileNoFollow(target, 1024)
	if err != nil || string(got3) != "line1\nline2\n" {
		t.Fatalf("after append post-truncate = (%q, %v), want (%q, nil)", got3, err, "line1\nline2\n")
	}
	if _, err := securefile.ReadRegularWritableFileNoFollow(target, 2); !errors.Is(err, securefile.ErrFileTooLarge) {
		t.Fatalf("ReadRegularWritableFileNoFollow(too large) = %v, want ErrFileTooLarge", err)
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(target, 0o600) })
		if _, err := securefile.ReadRegularWritableFileNoFollow(target, 1024); err == nil {
			t.Fatal("expected ReadRegularWritableFileNoFollow on 0400 file to fail closed")
		}
	}

	sym := filepath.Join(dir, "sym-ledger.log")
	if err := os.Symlink(target, sym); err == nil {
		if _, err := securefile.ReadRegularWritableFileNoFollow(sym, 1024); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("ReadRegularWritableFileNoFollow(symlink) = %v, want ErrSymlink", err)
		}
		if err := securefile.TruncateOpenFileNoFollow(nil, sym, 0); err == nil {
			t.Fatal("TruncateOpenFileNoFollow(nil) succeeded, want error")
		}
	}

	// Verify file-identity check rejects truncating a replaced file at the same pathname.
	swappedTarget := filepath.Join(dir, "identity.log")
	openOrig, err := securefile.OpenOwnerOnlyAppendFile(swappedTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer openOrig.Close()
	if _, err := openOrig.WriteString("orig\n"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// Rename swappedTarget away while holding openOrig (FILE_SHARE_DELETE), then write
		// a new file at swappedTarget; file identity differs so TruncateOpenFileNoFollow refuses.
		if err := os.Rename(swappedTarget, filepath.Join(dir, "moved-identity.log")); err != nil {
			t.Fatal(err)
		}
		if err := securefile.WriteOwnerOnlyFile(swappedTarget, []byte("new-victim-data\n")); err != nil {
			t.Fatal(err)
		}
		if err := securefile.TruncateOpenFileNoFollow(openOrig, swappedTarget, 0); !errors.Is(err, securefile.ErrFileIdentityChanged) {
			t.Fatalf("TruncateOpenFileNoFollow(swapped file identity) = %v, want ErrFileIdentityChanged", err)
		}
		gotVictim, err := os.ReadFile(swappedTarget)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotVictim) != "new-victim-data\n" {
			t.Fatalf("swapped file was truncated/modified: %q", string(gotVictim))
		}
	}
}
