package transport

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

const (
	// udpHeaderLen is the 20-byte obfuscated MS-RDPEUDP-shaped header:
	// 4B maskedSnSourceAck + 2B ReceiveWindowSize + 2B uFlags + 12B randomNonce.
	udpHeaderLen = 20
	// nonceOff/nonceLen describe the AEAD nonce slice inside the header.
	nonceOff = 8
	nonceLen = 12
	aadLen   = 9 // 4B maskedSnSourceAck + 2B ReceiveWindowSize + 2B uFlags + 1B dir

	udpReceiveWindowSize       = uint16(0x0400)
	maxUDPPadLen               = 128
	bulkPadThreshold           = 1000
	maxBulkUDPPadLen           = 16
	defaultUDPHandshakeTimeout = 1200 * time.Millisecond
	defaultUDPHandshakeRetry   = 600 * time.Millisecond
	udpHandshakeMaxNoncePad    = 32

	dirClientToSv = uint8(0x01)
	dirSvToClient = uint8(0x02)

	udpFlagSYN    = uint16(0x0001)
	udpFlagACK    = uint16(0x0002)
	udpFlagSYNACK = uint16(0x0003)
	udpFlagDATA   = uint16(0x0008)

	udpInnerData    = uint8(0x00)
	udpInnerProbe   = uint8(0x01)
	udpProbeBodyLen = 12 // 8B BE timestampNs + 4B BE advisedRateBps

	// maxUDPPacket bounds a single encrypted datagram (KCP MTU + FEC + header + pad).
	maxUDPPacket = 2048
)

type udpProbeMsg struct {
	timestamp      uint64
	advisedRateBps uint32
}

func encodeUDPDataPayload(p []byte) []byte {
	out := make([]byte, 1+len(p))
	out[0] = udpInnerData
	copy(out[1:], p)
	return out
}

func encodeUDPProbePayload(timestamp uint64, advisedRateBps uint32) []byte {
	out := make([]byte, 1+udpProbeBodyLen)
	out[0] = udpInnerProbe
	binary.BigEndian.PutUint64(out[1:9], timestamp)
	binary.BigEndian.PutUint32(out[9:13], advisedRateBps)
	return out
}

func decodeUDPDataInner(plain []byte) (innerType uint8, body []byte, ok bool) {
	if len(plain) == 0 {
		return 0, nil, false
	}
	return plain[0], plain[1:], true
}

func decodeUDPProbeBody(body []byte) (udpProbeMsg, bool) {
	if len(body) != udpProbeBodyLen {
		return udpProbeMsg{}, false
	}
	return udpProbeMsg{
		timestamp:      binary.BigEndian.Uint64(body[0:8]),
		advisedRateBps: binary.BigEndian.Uint32(body[8:12]),
	}, true
}

func sidMask(psk []byte, uFlags uint16, nonce []byte) uint32 {
	var msg [7 + 2 + nonceLen]byte
	copy(msg[:7], "udp-sid")
	binary.BigEndian.PutUint16(msg[7:9], uFlags)
	copy(msg[9:], nonce[:nonceLen])
	mac := hmac.New(sha256.New, psk)
	mac.Write(msg[:])
	return binary.BigEndian.Uint32(mac.Sum(nil)[:4])
}

func maxPadForPayload(payloadLen int) int {
	if payloadLen >= bulkPadThreshold {
		return maxBulkUDPPadLen
	}
	return maxUDPPadLen
}

func randomPadLen(maxPad int) int {
	if maxPad <= 0 {
		return 0
	}
	mod := uint32(maxPad + 1)
	limit := (uint32(65536) / mod) * mod
	var b [2]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0
		}
		v := uint32(binary.BigEndian.Uint16(b[:]))
		if v < limit {
			return int(v % mod)
		}
	}
}

func randomCoverPayload() []byte {
	n := randomPadLen(udpHandshakeMaxNoncePad)
	if n == 0 {
		return nil
	}
	p := make([]byte, n)
	_, _ = rand.Read(p)
	return p
}

func unmaskUDPHeader(psk []byte, pkt []byte, overhead int) (sid uint32, uFlags uint16, ok bool) {
	if len(pkt) < udpHeaderLen+2+overhead {
		return 0, 0, false
	}
	uFlags = binary.BigEndian.Uint16(pkt[6:8])
	sid = binary.BigEndian.Uint32(pkt[0:4]) ^ sidMask(psk, uFlags, pkt[nonceOff:nonceOff+nonceLen])
	return sid, uFlags, true
}

func sealUDP(aead cipher.AEAD, psk []byte, sid uint32, uFlags uint16, dir uint8, payload []byte) []byte {
	padLen := randomPadLen(maxPadForPayload(len(payload)))
	plainLen := 2 + len(payload) + padLen
	out := make([]byte, udpHeaderLen, udpHeaderLen+plainLen+aead.Overhead())
	nonce := out[nonceOff : nonceOff+nonceLen]
	_, _ = rand.Read(nonce)

	maskedSID := sid ^ sidMask(psk, uFlags, nonce)
	binary.BigEndian.PutUint32(out[0:4], maskedSID)
	binary.BigEndian.PutUint16(out[4:6], udpReceiveWindowSize)
	binary.BigEndian.PutUint16(out[6:8], uFlags)

	var aad [aadLen]byte
	copy(aad[:8], out[:8])
	aad[8] = dir

	plain := make([]byte, plainLen)
	binary.BigEndian.PutUint16(plain[0:2], uint16(len(payload)))
	copy(plain[2:], payload)
	if padLen > 0 {
		_, _ = rand.Read(plain[2+len(payload):])
	}
	return aead.Seal(out, nonce, plain, aad[:])
}

func openUDP(aead cipher.AEAD, pkt []byte, expectedDir uint8) (uint16, []byte, error) {
	if len(pkt) < udpHeaderLen+2+aead.Overhead() {
		return 0, nil, errors.New("short packet")
	}
	uFlags := binary.BigEndian.Uint16(pkt[6:8])
	var aad [aadLen]byte
	copy(aad[:8], pkt[:8])
	aad[8] = expectedDir

	plain, err := aead.Open(nil, pkt[nonceOff:nonceOff+nonceLen], pkt[udpHeaderLen:], aad[:])
	if err != nil {
		return 0, nil, err
	}
	if len(plain) < 2 {
		return 0, nil, errors.New("short plaintext")
	}
	payloadLen := int(binary.BigEndian.Uint16(plain[0:2]))
	if 2+payloadLen > len(plain) || len(plain)-(2+payloadLen) > maxPadForPayload(payloadLen) {
		return 0, nil, errors.New("invalid payload length")
	}
	return uFlags, plain[2 : 2+payloadLen], nil
}
