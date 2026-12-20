package history

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// File is scoped to the user's application config directory. A disabled
// client without a record must not create directories, files or locks.
type File string

const FileName = "diagnostic-history.json"

func (f File) Load() ([]byte, error) {
	path := string(f)
	if _, err := securefile.ValidateExistingSafeDir(filepath.Dir(path)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	data, err := securefile.ReadOwnerOnlyFile(path, MaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func (f File) Save(previous, data []byte) error {
	path, err := securefile.EnsurePrivateDirForFile(string(f))
	if err != nil {
		return err
	}
	lock, err := securefile.AcquireFileLockWait(path+".lock", time.Second, 20*time.Millisecond, nil)
	if err != nil {
		return err
	}
	defer lock.Release()
	current, err := File(path).Load()
	if err != nil {
		return err
	}
	// An older process must not reintroduce events cleared by a newer one.
	if !bytes.Equal(current, previous) {
		return errors.New("history changed in another client")
	}
	return securefile.WriteOwnerOnlyFile(path, data)
}
