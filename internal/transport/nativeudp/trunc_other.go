//go:build nativeudp && !windows

package nativeudp

func isDatagramTruncated(error) bool {
	return false
}
