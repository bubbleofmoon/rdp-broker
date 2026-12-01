package server

import (
	"testing"
)

func FuzzReplayLogParse(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte("aabbccddeeff001122334455 1760000000"))
	f.Add([]byte("aabbccddeeff001122334455 1760000000\n00112233445566778899aabb 1759999939\r\n112233445566778899aabbcc 1759999940\ndeadbeef1234"))
	f.Add([]byte("aabbccddeeff00112233445 1760000000"))
	f.Add([]byte("zzzzzzzzzzzzzzzzzzzzzzzz 1760000000"))
	f.Add([]byte("aabbccddeeff001122334455 notanumber"))
	f.Add([]byte("aabbccddeeff001122334455 1760000000 extra"))
	f.Add([]byte("deadbeef\n\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = parseReplayLine(string(data))
		rg := &replayGuard{seen: make(map[[12]byte]int64)}
		_ = rg.loadReplayLines(data, 1759999940)
	})
}
