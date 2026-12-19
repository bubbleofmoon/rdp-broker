//go:build !linux

package server

import (
	"errors"
	"net"
)

func checkBBR() error                      { return errors.New("the BBR option is available on Linux only") }
func setCongestion(net.Conn, string) error { return checkBBR() }
