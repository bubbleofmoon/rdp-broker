package securefile

import (
	"errors"
	"os"
)

// SnapshotRegularFile records the identity of a regular file for a later
// replacement check. A nil snapshot with no error records an absent file.
func SnapshotRegularFile(path string) (os.FileInfo, error) {
	info, exists, err := StatRegularFileNoFollow(path)
	if err != nil || !exists {
		return nil, err
	}
	// Windows Lstat can defer fetching the file ID. Capture the ID from
	// an open handle now, before a different file can occupy the path.
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errors.New("file changed during update, check again")
	}
	return current, nil
}

// CheckRegularFileSnapshot rejects a changed identity, size, write time
// or presence. Callers validate the directory and access policy separately.
func CheckRegularFileSnapshot(path string, before os.FileInfo) error {
	after, present, err := StatRegularFileNoFollow(path)
	if err != nil {
		return err
	}
	if before == nil && !present {
		return nil
	}
	if before == nil || !present || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return errors.New("file changed during update, check again")
	}
	return nil
}
