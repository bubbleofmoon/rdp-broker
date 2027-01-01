package securefile

import (
	"errors"
	"os"
)

// SnapshotRegularFile captures the file ID now, even when the image is in
// use. Request metadata only, with reparse points disabled and all sharing
// modes enabled. A nil snapshot with no error records an absent file.
func SnapshotRegularFile(path string) (os.FileInfo, error) {
	return retryWindowsDeletePending(func() (os.FileInfo, error) {
		h, _, name, err := openRegularFileNoReparse(path, 0, "inspect", true)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(h), name)
		defer f.Close()
		return f.Stat()
	})
}
