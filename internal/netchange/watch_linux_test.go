package netchange

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRoutingMessages(t *testing.T) {
	packet := func(typ uint16, prefix byte) []byte {
		msg := make([]byte, unix.NLMSG_HDRLEN+unix.SizeofRtMsg)
		binary.NativeEndian.PutUint32(msg, uint32(len(msg)))
		binary.NativeEndian.PutUint16(msg[4:], typ)
		msg[unix.NLMSG_HDRLEN] = unix.AF_INET
		msg[unix.NLMSG_HDRLEN+1] = prefix
		return msg
	}
	if !relevant(packet(unix.RTM_NEWADDR, 24)) ||
		!relevant(packet(unix.RTM_DELROUTE, 1)) ||
		!relevant(append(packet(unix.RTM_NEWROUTE, 32), packet(unix.RTM_NEWROUTE, 0)...)) {
		t.Fatal("missed a change of address or default route")
	}
	if relevant(packet(unix.RTM_NEWROUTE, 32)) || relevant(packet(unix.RTM_NEWROUTE, 0)[:8]) {
		t.Fatal("host route or partial message triggered a reconnect")
	}
}
