//go:build (!windows && !linux && !darwin) || android || ios

package client

import "runtime"

func systemRelease() string {
	switch runtime.GOOS {
	case "android":
		return "Android"
	case "ios":
		return "iOS"
	case "freebsd":
		return "FreeBSD"
	}
	return "Other"
}
