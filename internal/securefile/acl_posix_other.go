//go:build !windows && !linux && !darwin

package securefile

func checkPOSIXAccessACL(int, string, int) error { return nil }
