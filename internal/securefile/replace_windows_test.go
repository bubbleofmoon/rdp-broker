//go:build windows

package securefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestReplaceFileDurableWithMoveRetry(t *testing.T) {
	t.Parallel()

	t.Run("recovers_from_transient_access_denied", func(t *testing.T) {
		attempts := 0
		var sleeps []time.Duration
		err := replaceFileDurableWithMove("tmp", "dst", func(from, to string) error {
			attempts++
			if attempts <= 3 {
				return windows.ERROR_ACCESS_DENIED
			}
			return nil
		}, func(d time.Duration) {
			sleeps = append(sleeps, d)
		})
		if err != nil {
			t.Fatalf("replaceFileDurableWithMove: %v", err)
		}
		if attempts != 4 {
			t.Fatalf("attempts = %d, want 4", attempts)
		}
		if len(sleeps) != 3 {
			t.Fatalf("sleeps = %v, want 3 backoff sleeps", sleeps)
		}
	})

	t.Run("recovers_on_final_retry_from_sharing_violation", func(t *testing.T) {
		attempts := 0
		err := replaceFileDurableWithMove("tmp", "dst", func(from, to string) error {
			attempts++
			if attempts <= len(replaceFileRetryDelays) {
				return windows.ERROR_SHARING_VIOLATION
			}
			return nil
		}, func(time.Duration) {})
		if err != nil {
			t.Fatalf("replaceFileDurableWithMove: %v", err)
		}
		if attempts != len(replaceFileRetryDelays)+1 {
			t.Fatalf("attempts = %d, want %d", attempts, len(replaceFileRetryDelays)+1)
		}
	})

	t.Run("fails_closed_after_bounded_retries", func(t *testing.T) {
		for _, wantErr := range []error{windows.ERROR_ACCESS_DENIED, windows.ERROR_SHARING_VIOLATION} {
			attempts := 0
			err := replaceFileDurableWithMove("tmp", "dst", func(from, to string) error {
				attempts++
				return wantErr
			}, func(time.Duration) {})
			if !errors.Is(err, wantErr) {
				t.Fatalf("err = %v, want %v", err, wantErr)
			}
			if attempts != len(replaceFileRetryDelays)+1 {
				t.Fatalf("attempts = %d, want %d", attempts, len(replaceFileRetryDelays)+1)
			}
		}
	})

	t.Run("does_not_retry_non_transient_error", func(t *testing.T) {
		attempts := 0
		err := replaceFileDurableWithMove("tmp", "dst", func(from, to string) error {
			attempts++
			return windows.ERROR_FILE_NOT_FOUND
		}, func(time.Duration) {})
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			t.Fatalf("err = %v, want ERROR_FILE_NOT_FOUND", err)
		}
		if attempts != 1 {
			t.Fatalf("attempts = %d, want 1", attempts)
		}
	})
}

func TestWriteOwnerOnlyFileWindowsAppliesDACLBeforeWrite(t *testing.T) {
	t.Parallel()

	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid

	for _, tc := range []struct {
		name  string
		write func(path string, data []byte, ops ownerOnlyWriteOps) error
	}{
		{name: "WriteOwnerOnlyFile", write: writeOwnerOnlyFileWithOps},
		{name: "WriteOwnerOnlyFileAt", write: writeOwnerOnlyFileAtWithOps},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dstPath := filepath.Join(dir, "before-write.dat")

			var checkedBeforeWrite bool
			err := tc.write(dstPath, []byte("sensitive"), ownerOnlyWriteOps{
				beforeWrite: func(tmpPath string) error {
					checkedBeforeWrite = true
					info, err := os.Stat(tmpPath)
					if err != nil {
						return err
					}
					if info.Size() != 0 {
						t.Fatalf("staged temp file already has %d bytes before DACL check", info.Size())
					}
					winPath, err := ToWinLongPath(tmpPath)
					if err != nil {
						return err
					}
					sd, err := windows.GetNamedSecurityInfo(winPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
					if err != nil {
						return err
					}
					control, _, err := sd.Control()
					if err != nil {
						return err
					}
					if control&windows.SE_DACL_PROTECTED == 0 {
						t.Fatalf("staged temp %q DACL is not protected before write", tmpPath)
					}
					dacl, _, err := sd.DACL()
					if err != nil || dacl == nil || dacl.AceCount == 0 {
						t.Fatalf("staged temp %q missing DACL before write (err=%v)", tmpPath, err)
					}
					for i := uint32(0); i < uint32(dacl.AceCount); i++ {
						var ace *windows.ACCESS_ALLOWED_ACE
						if err := windows.GetAce(dacl, i, &ace); err != nil {
							return err
						}
						aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
						if !aceSID.Equals(ownerSID) {
							t.Fatalf("staged temp %q ACE[%d] SID = %s before write, want %s", tmpPath, i, aceSID.String(), ownerSID.String())
						}
					}
					return nil
				},
				replace: replaceFileDurable,
			})
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if !checkedBeforeWrite {
				t.Fatal("beforeWrite hook was not invoked")
			}
		})
	}
}
