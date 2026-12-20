//go:build !linux

package server

import (
	"net"
)

func checkBBR() error                      { return errBBRUnsupported }
func setCongestion(net.Conn, string) error { return checkBBR() }
