package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	// GrantVersion is the wire version of the v3 SessionGrant.
	GrantVersion uint8 = 3
	// GrantLen is the fixed wire size of a v3 SessionGrant.
	GrantLen = 48

	// GrantFlagUDP indicates the UDP data plane is enabled.
	GrantFlagUDP uint32 = 1 << 0
	// GrantFlagHop indicates UDP port hopping is enabled.
	GrantFlagHop uint32 = 1 << 1

	// DefaultFECData and DefaultFECParity are the default Reed-Solomon shard counts.
	DefaultFECData   uint8 = 10
	DefaultFECParity uint8 = 3
	// DefaultFEC is the canonical string form of the default FEC configuration.
	DefaultFEC = "10:3"

	// DefaultHopSeconds and MaxHopSeconds bound the UDP hop-bucket interval.
	DefaultHopSeconds uint16 = 180
	MaxHopSeconds     uint16 = 3600
	// DefaultHopInterval is the default UDP hop-bucket duration.
	DefaultHopInterval = time.Duration(DefaultHopSeconds) * time.Second
)

// SessionGrant is sent server -> client immediately inside the authenticated TLS
// control channel to convey UDP credentials, FEC parameters, and port-hopping
// schedule.
type SessionGrant struct {
	Version    uint8
	Flags      uint32
	SessionID  uint32
	UDPKey     [32]byte
	FECData    uint8
	FECParity  uint8
	PortMin    uint16
	PortMax    uint16
	HopSeconds uint16
}

// ValidateSessionGrant verifies version, flag range, FEC shard constraints, and
// port-hopping schedule consistency.
func ValidateSessionGrant(g SessionGrant) error {
	if g.Version != GrantVersion {
		return fmt.Errorf("unsupported grant version %d (want %d)", g.Version, GrantVersion)
	}
	if g.Flags > 0xFFFFFF {
		return fmt.Errorf("grant flags 0x%x exceed 24 bits", g.Flags)
	}
	if err := validateFECPair(g.FECData, g.FECParity); err != nil {
		return err
	}
	if g.Flags&GrantFlagHop != 0 {
		if g.PortMin < 1 || g.PortMin >= g.PortMax {
			return fmt.Errorf("invalid hop port range %d-%d", g.PortMin, g.PortMax)
		}
		if g.HopSeconds < 1 || g.HopSeconds > MaxHopSeconds {
			return fmt.Errorf("invalid hop interval %ds (want 1..%d)", g.HopSeconds, MaxHopSeconds)
		}
	}
	return nil
}

// WriteSessionGrant validates and serializes a v3 SessionGrant into the
// 48-byte big-endian wire format.
func WriteSessionGrant(w io.Writer, g SessionGrant) error {
	if err := ValidateSessionGrant(g); err != nil {
		return err
	}
	var buf [GrantLen]byte
	buf[0] = g.Version
	buf[1] = byte(g.Flags >> 16)
	buf[2] = byte(g.Flags >> 8)
	buf[3] = byte(g.Flags)
	binary.BigEndian.PutUint32(buf[4:8], g.SessionID)
	copy(buf[8:40], g.UDPKey[:])
	buf[40] = g.FECData
	buf[41] = g.FECParity
	binary.BigEndian.PutUint16(buf[42:44], g.PortMin)
	binary.BigEndian.PutUint16(buf[44:46], g.PortMax)
	binary.BigEndian.PutUint16(buf[46:48], g.HopSeconds)
	_, err := w.Write(buf[:])
	return err
}

// ReadSessionGrant reads and validates a 48-byte big-endian v3 SessionGrant
// from r.
func ReadSessionGrant(r io.Reader) (SessionGrant, error) {
	var buf [GrantLen]byte
	var g SessionGrant
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return g, err
	}
	g.Version = buf[0]
	g.Flags = uint32(buf[1])<<16 | uint32(buf[2])<<8 | uint32(buf[3])
	g.SessionID = binary.BigEndian.Uint32(buf[4:8])
	copy(g.UDPKey[:], buf[8:40])
	g.FECData = buf[40]
	g.FECParity = buf[41]
	g.PortMin = binary.BigEndian.Uint16(buf[42:44])
	g.PortMax = binary.BigEndian.Uint16(buf[44:46])
	g.HopSeconds = binary.BigEndian.Uint16(buf[46:48])
	if err := ValidateSessionGrant(g); err != nil {
		return SessionGrant{}, err
	}
	return g, nil
}

func validateFECPair(data, parity uint8) error {
	if (data == 0) != (parity == 0) {
		return fmt.Errorf("invalid half-zero FEC pair %d:%d", data, parity)
	}
	if int(data)+int(parity) > 256 {
		return fmt.Errorf("FEC shards %d+%d exceed GF(2^8) maximum 256", data, parity)
	}
	return nil
}

// ParseFEC parses a "<data>:<parity>" Reed-Solomon FEC specification ("0:0"
// disables FEC). Rejects empty, malformed, negative, >255, half-zero, or
// pairs whose sum exceeds GF(2^8)'s 256-shard limit.
func ParseFEC(s string) (data, parity uint8, err error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid FEC format %q: expected <data>:<parity>", s)
	}
	d, err := parseFECShard(parts[0])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid FEC %q: %w", s, err)
	}
	p, err := parseFECShard(parts[1])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid FEC %q: %w", s, err)
	}
	if err := validateFECPair(d, p); err != nil {
		return 0, 0, err
	}
	return d, p, nil
}

func parseFECShard(s string) (uint8, error) {
	if s == "" {
		return 0, errors.New("empty shard count")
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("negative shard count %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid shard count %q", s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v > 255 {
		return 0, fmt.Errorf("shard count %q out of range 0..255", s)
	}
	return uint8(v), nil
}

// ValidateHopInterval verifies that d is a whole number of seconds in
// [1s, MaxHopSeconds] and returns the interval in seconds.
func ValidateHopInterval(d time.Duration) (uint16, error) {
	maxDur := time.Duration(MaxHopSeconds) * time.Second
	if d < time.Second || d > maxDur || d%time.Second != 0 {
		return 0, fmt.Errorf("invalid hop interval %v: must be whole seconds in 1s..%ds", d, MaxHopSeconds)
	}
	return uint16(d / time.Second), nil
}

// ParsePortRange parses "<min>-<max>" for UDP port hopping. An empty string
// disables hopping and returns (0, 0, nil); otherwise requires 1 <= min < max <= 65535.
func ParsePortRange(s string) (minPort, maxPort uint16, err error) {
	if s == "" {
		return 0, 0, nil
	}
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid port range %q: expected <min>-<max>", s)
	}
	lo, err := parsePortNumber(parts[0])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid port range %q: %w", s, err)
	}
	hi, err := parsePortNumber(parts[1])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid port range %q: %w", s, err)
	}
	if lo >= hi {
		return 0, 0, fmt.Errorf("invalid port range %q: min (%d) must be less than max (%d)", s, lo, hi)
	}
	return lo, hi, nil
}

func parsePortNumber(s string) (uint16, error) {
	if s == "" {
		return 0, fmt.Errorf("empty port")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("port %q out of range 1..65535", s)
	}
	return uint16(v), nil
}
