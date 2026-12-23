//go:build darwin && !ios

package client

import "golang.org/x/sys/unix"

func systemRelease() string {
	if value, err := unix.Sysctl("kern.osproductversion"); err == nil {
		if v := releaseNumber.FindString(value); v != "" {
			return "macOS " + v
		}
	}
	return "macOS"
}
