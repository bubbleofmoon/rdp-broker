//go:build nativeudp

package transport

import (
	"net"

	"github.com/bubbleofmoon/rdp-broker/internal/transport/nativeudp"
)

func nativeUDPAvailable() bool {
	return true
}

func newNativeUDPPath(
	conn net.PacketConn,
	remote net.Addr,
	keys *nativeudp.SessionKeySource,
	cfg nativeudp.Config,
) (*nativeudp.Path, uint32, error) {
	codec, epoch, err := keys.NextCodec()
	if err != nil {
		return nil, 0, err
	}
	p, err := nativeudp.NewPath(conn, remote, codec, cfg)
	if err != nil {
		return nil, 0, err
	}
	return p, epoch, nil
}

var _ = nativeudp.NewSessionKeySource
