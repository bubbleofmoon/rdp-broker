//go:build !windows

package transport

func isPlatformTerminalAcceptError(error) bool { return false }
