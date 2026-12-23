package proto

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// GrantVersion stays at v4 for compatibility with TCP-only clients.
	GrantVersion uint8 = 4
	// GrantLen is the fixed wire size of a v4 SessionGrant.
	GrantLen = 8

	// GrantUDP means this authenticated session accepts application datagrams.
	// Older peers send zero or ignore the capability field.
	GrantUDP uint32 = 1 << 0
	// GrantClientInfo accepts a single optional report after authentication.
	GrantClientInfo uint32 = 1 << 1
)

// SessionGrant is sent server -> client immediately inside the authenticated TLS
// control channel to confirm the knock and assign an ephemeral session ID.
type SessionGrant struct {
	Version   uint8
	Flags     uint32
	SessionID uint32
}

// ValidateSessionGrant verifies grant version and 24-bit flag bounds.
func ValidateSessionGrant(g SessionGrant) error {
	if g.Version != GrantVersion {
		return fmt.Errorf("unsupported grant version %d (want %d)", g.Version, GrantVersion)
	}
	if g.Flags > 0xFFFFFF {
		return fmt.Errorf("grant flags 0x%x exceed 24 bits", g.Flags)
	}
	return nil
}

// WriteSessionGrant validates and serializes a v4 SessionGrant into the
// 8-byte big-endian wire format.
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
	_, err := w.Write(buf[:])
	return err
}

// ReadSessionGrant reads and validates an 8-byte big-endian v4 SessionGrant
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
	if err := ValidateSessionGrant(g); err != nil {
		return SessionGrant{}, err
	}
	return g, nil
}
