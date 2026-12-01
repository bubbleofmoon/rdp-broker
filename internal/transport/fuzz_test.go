package transport

import (
	"crypto/cipher"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	fuzzUDPPSK  = []byte("rdp-broker-udp-fuzz-psk-0123456789ab")
	fuzzUDPSID  = uint32(0x11223344)
	fuzzUDPAEAD = mustFuzzAEAD()
)

func mustFuzzAEAD() cipher.AEAD {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		panic(err)
	}
	return aead
}

func FuzzUDPPacketOpen(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{0x00, 0x01, 0x02, 0x03})
	f.Add(make([]byte, udpHeaderLen+2+chacha20poly1305.Overhead-1))

	f.Add(sealUDP(fuzzUDPAEAD, fuzzUDPPSK, fuzzUDPSID, udpFlagSYN, dirClientToSv, randomCoverPayload()))
	f.Add(sealUDP(fuzzUDPAEAD, fuzzUDPPSK, fuzzUDPSID, udpFlagSYNACK, dirSvToClient, randomCoverPayload()))
	f.Add(sealUDP(fuzzUDPAEAD, fuzzUDPPSK, fuzzUDPSID, udpFlagACK, dirClientToSv, randomCoverPayload()))
	f.Add(sealUDP(fuzzUDPAEAD, fuzzUDPPSK, fuzzUDPSID, udpFlagDATA, dirClientToSv, encodeUDPDataPayload([]byte("kcp-data"))))
	f.Add(sealUDP(fuzzUDPAEAD, fuzzUDPPSK, fuzzUDPSID, udpFlagDATA, dirClientToSv, encodeUDPProbePayload(123456789, 500_000)))
	f.Add(sealUDP(fuzzUDPAEAD, fuzzUDPPSK, fuzzUDPSID, udpFlagDATA, dirSvToClient, encodeUDPDataPayload(make([]byte, bulkPadThreshold))))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = unmaskUDPHeader(fuzzUDPPSK, data, chacha20poly1305.Overhead)
		for _, dir := range []uint8{dirClientToSv, dirSvToClient} {
			flags, plain, err := openUDP(fuzzUDPAEAD, data, dir)
			if err == nil && flags == udpFlagDATA {
				if innerType, body, ok := decodeUDPDataInner(plain); ok && innerType == udpInnerProbe {
					_, _ = decodeUDPProbeBody(body)
				}
			}
		}
	})
}

func FuzzUDPInnerFrame(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(encodeUDPDataPayload(nil))
	f.Add(encodeUDPDataPayload([]byte("kcp-segment")))
	f.Add(encodeUDPProbePayload(0x0102030405060708, 0x11223344))
	f.Add([]byte{udpInnerProbe, 1, 2, 3})
	f.Add(append([]byte{udpInnerProbe}, make([]byte, udpProbeBodyLen+1)...))
	f.Add([]byte{0x7f, 0x01, 0x02})

	probeOnly := make([]byte, udpProbeBodyLen)
	binary.BigEndian.PutUint64(probeOnly[0:8], 99)
	binary.BigEndian.PutUint32(probeOnly[8:12], 1234)
	f.Add(probeOnly)

	f.Fuzz(func(t *testing.T, data []byte) {
		if innerType, body, ok := decodeUDPDataInner(data); ok && innerType == udpInnerProbe {
			_, _ = decodeUDPProbeBody(body)
		}
		_, _ = decodeUDPProbeBody(data)
	})
}
