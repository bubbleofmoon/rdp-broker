//go:build !windows

package server

import "path/filepath"

func evalExistingPrefix(cur string) (string, error) {
	return filepath.EvalSymlinks(cur)
}
