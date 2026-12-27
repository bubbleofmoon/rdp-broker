//go:build !windows

package securefile

import "os"

// SnapshotRegularFile returns the identity from lstat. A nil snapshot with
// no error records an absent file.
func SnapshotRegularFile(path string) (os.FileInfo, error) {
	info, _, err := StatRegularFileNoFollow(path)
	return info, err
}
