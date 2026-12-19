//go:build !windows && !darwin

package securefile

import "os"

// POSIX access ACLs on Linux are constrained by the group mode mask.
func checkPathIntegrityACL(string, os.FileInfo) error { return nil }
