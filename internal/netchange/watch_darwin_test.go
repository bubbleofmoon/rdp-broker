package netchange

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinRouteChanges(t *testing.T) {
	buf := make([]byte, unix.SizeofRtMsghdr)
	buf[2], buf[3] = unix.RTM_VERSION, unix.RTM_ADD
	if !relevant(buf) {
		t.Fatal("missing route change")
	}
	buf[8] = unix.RTF_HOST
	if relevant(buf) || relevant(buf[:3]) {
		t.Fatal("reacted to a host route or partial message")
	}
	buf[3] = unix.RTM_NEWADDR
	if !relevant(buf) {
		t.Fatal("missing new address")
	}
}
