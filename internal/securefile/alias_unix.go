//go:build !windows

package securefile

import "path/filepath"

func evalExistingPrefix(cur string) (string, error) {
	return filepath.EvalSymlinks(cur)
}
