package transport

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

// hopSchedule defines deterministic HMAC-SHA256 UDP port rotation parameters
// shared via the v3 session grant.
type hopSchedule struct {
	Key        [32]byte
	PortMin    uint16
	PortMax    uint16
	HopSeconds uint16
}

// hopScheduleFromGrant constructs a hopSchedule from a v3 SessionGrant,
// returning the zero value when port hopping is disabled.
func hopScheduleFromGrant(g proto.SessionGrant) hopSchedule {
	if g.Flags&proto.GrantFlagHop == 0 {
		return hopSchedule{}
	}
	return hopSchedule{
		Key:        g.UDPKey,
		PortMin:    g.PortMin,
		PortMax:    g.PortMax,
		HopSeconds: g.HopSeconds,
	}
}

// Enabled reports whether port hopping is active and parameters are valid.
func (h hopSchedule) Enabled() bool {
	return h.PortMin >= 1 && h.PortMin < h.PortMax && h.HopSeconds >= 1
}

// Bucket returns the UTC hop bucket index for now.
func (h hopSchedule) Bucket(now time.Time) uint64 {
	if !h.Enabled() {
		return 0
	}
	sec := now.UTC().Unix()
	if sec < 0 {
		return 0
	}
	return uint64(sec) / uint64(h.HopSeconds)
}

// PortForBucket deterministically derives the server UDP port for bucket:
// portMin + uint16(HMAC-SHA256(Key, "udp-hop" || bigEndianUint64(bucket))[0:8] % span).
func (h hopSchedule) PortForBucket(bucket uint64) uint16 {
	if !h.Enabled() {
		return 0
	}
	var msg [15]byte
	copy(msg[:7], "udp-hop")
	binary.BigEndian.PutUint64(msg[7:], bucket)

	mac := hmac.New(sha256.New, h.Key[:])
	mac.Write(msg[:])
	digest := mac.Sum(nil)

	span := uint64(h.PortMax-h.PortMin) + 1
	return h.PortMin + uint16(binary.BigEndian.Uint64(digest[0:8])%span)
}

// WindowPorts returns the 3-bucket port window [bucket-1, bucket, bucket+1]
// for now, clamping bucket-1 to 0 when bucket == 0.
func (h hopSchedule) WindowPorts(now time.Time) [3]uint16 {
	if !h.Enabled() {
		return [3]uint16{}
	}
	b := h.Bucket(now)
	prev := uint64(0)
	if b > 0 {
		prev = b - 1
	}
	return [3]uint16{
		h.PortForBucket(prev),
		h.PortForBucket(b),
		h.PortForBucket(b + 1),
	}
}
