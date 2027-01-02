//go:build !nativeudp

package transport

func nativeUDPAvailable() bool {
	return false
}
