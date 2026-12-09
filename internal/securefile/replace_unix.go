//go:build !windows

package securefile

import (
	"fmt"
	"os"
	"strings"
)

func replaceFileDurable(tmpPath, dstPath string) error {
	return replaceFileDurableWithSync(tmpPath, dstPath, syncDir)
}

func replaceFileDurableWithSync(tmpPath, dstPath string, syncFn func(string) error) error {
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	dir := rawParentDir(dstPath)
	if err := syncFn(dir); err != nil {
		return fmt.Errorf("sync dir %q: %w", dir, err)
	}
	return nil
}

func rawParentDir(p string) string {
	if p == "" {
		return "."
	}
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		if idx == 0 {
			return "/"
		}
		return p[:idx]
	}
	return "."
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
