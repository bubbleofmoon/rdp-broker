package transport

import (
	"log"
	"net"
)

const udpSocketBufferBytes = 4 * 1024 * 1024

// configureUDPSocketBuffers requests 4 MiB OS receive/send buffers on any
// underlying UDP PacketConn implementing SetReadBuffer/SetWriteBuffer. It is
// best-effort: unexpected errors are logged as warnings without failing setup,
// and in-memory test PacketConns without those methods are silently ignored.
func configureUDPSocketBuffers(conn net.PacketConn, logger *log.Logger) {
	if conn == nil {
		return
	}
	if logger == nil {
		logger = log.Default()
	}
	if rb, ok := conn.(interface{ SetReadBuffer(int) error }); ok {
		if err := rb.SetReadBuffer(udpSocketBufferBytes); err != nil {
			logger.Printf("[udp] warning: SetReadBuffer(%d) failed: %v", udpSocketBufferBytes, err)
		}
	}
	if wb, ok := conn.(interface{ SetWriteBuffer(int) error }); ok {
		if err := wb.SetWriteBuffer(udpSocketBufferBytes); err != nil {
			logger.Printf("[udp] warning: SetWriteBuffer(%d) failed: %v", udpSocketBufferBytes, err)
		}
	}
}
