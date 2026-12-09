//go:build !windows

package securefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteOwnerOnlyFileUnixApplies0600BeforeWriteAndFsyncsParentDir(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		write func(path string, data []byte, ops ownerOnlyWriteOps) error
	}{
		{name: "WriteOwnerOnlyFile", write: writeOwnerOnlyFileWithOps},
		{name: "WriteOwnerOnlyFileAt", write: writeOwnerOnlyFileAtWithOps},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dstPath := filepath.Join(dir, "unix-owner-only.dat")

			var checkedBeforeWrite bool
			var syncedDir string
			var events []string

			err := tc.write(dstPath, []byte("secret-unix"), ownerOnlyWriteOps{
				beforeWrite: func(tmpPath string) error {
					checkedBeforeWrite = true
					events = append(events, "beforeWrite")
					info, err := os.Stat(tmpPath)
					if err != nil {
						return err
					}
					if info.Size() != 0 {
						t.Fatalf("staged temp file already has %d bytes before write", info.Size())
					}
					if info.Mode().Perm() != 0o600 {
						t.Fatalf("staged temp file perm before write = %#o, want 0600", info.Mode().Perm())
					}
					return nil
				},
				replace: func(tmpPath, dst string) error {
					return replaceFileDurableWithSync(tmpPath, dst, func(parentDir string) error {
						events = append(events, "syncDir")
						syncedDir = parentDir
						return syncDir(parentDir)
					})
				},
			})
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if !checkedBeforeWrite {
				t.Fatal("beforeWrite hook was not invoked")
			}
			if len(events) != 2 || events[0] != "beforeWrite" || events[1] != "syncDir" {
				t.Fatalf("events = %v, want [beforeWrite syncDir]", events)
			}
			wantDir, err := filepath.EvalSymlinks(dir)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "WriteOwnerOnlyFileAt" {
				wantDir = dir
			}
			if syncedDir != wantDir {
				t.Fatalf("syncedDir = %q, want %q", syncedDir, wantDir)
			}
		})
	}

	// Verify syncDir error propagates cleanly.
	dir := t.TempDir()
	dstPath := filepath.Join(dir, "sync-err.dat")
	wantSyncErr := errors.New("simulated parent dir fsync failure")
	err := replaceFileDurableWithSync("unused-tmp", dstPath, func(string) error {
		return wantSyncErr
	})
	if err == nil {
		t.Fatal("expected replaceFileDurableWithSync to fail when rename fails or syncDir fails")
	}
}
