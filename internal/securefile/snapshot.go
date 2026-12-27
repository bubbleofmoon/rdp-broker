package securefile

import "os"

// CheckRegularFileSnapshot rejects a changed identity, size, write time
// or presence. Callers validate the directory and access policy separately.
func CheckRegularFileSnapshot(path string, before os.FileInfo) error {
	after, err := SnapshotRegularFile(path)
	if err != nil {
		return err
	}
	if before == nil && after == nil {
		return nil
	}
	if before == nil || after == nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return ErrFileIdentityChanged
	}
	return nil
}
