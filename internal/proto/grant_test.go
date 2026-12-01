package proto

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestSessionGrantRoundTripAndWireLayout(t *testing.T) {
	if GrantLen != 8 {
		t.Fatalf("GrantLen = %d, want 8", GrantLen)
	}
	if GrantVersion != 4 {
		t.Fatalf("GrantVersion = %d, want 4", GrantVersion)
	}

	want := SessionGrant{
		Version:   GrantVersion,
		Flags:     0x120003,
		SessionID: 0xdeadbeef,
	}

	var buf bytes.Buffer
	if err := WriteSessionGrant(&buf, want); err != nil {
		t.Fatalf("WriteSessionGrant: %v", err)
	}
	if buf.Len() != 8 {
		t.Fatalf("wire len = %d, want 8", buf.Len())
	}

	raw := buf.Bytes()
	var wantWire [8]byte
	wantWire[0] = 4
	wantWire[1] = 0x12
	wantWire[2] = 0x00
	wantWire[3] = 0x03
	binary.BigEndian.PutUint32(wantWire[4:8], 0xdeadbeef)
	if !bytes.Equal(raw, wantWire[:]) {
		t.Fatalf("wire bytes mismatch:\n got: %x\nwant: %x", raw, wantWire[:])
	}

	got, err := ReadSessionGrant(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	if got != want {
		t.Fatalf("round-trip mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func validBaseGrant() SessionGrant {
	return SessionGrant{
		Version:   GrantVersion,
		SessionID: 0x11223344,
	}
}

func marshalGrantUnchecked(g SessionGrant) []byte {
	var buf [GrantLen]byte
	buf[0] = g.Version
	buf[1] = byte(g.Flags >> 16)
	buf[2] = byte(g.Flags >> 8)
	buf[3] = byte(g.Flags)
	binary.BigEndian.PutUint32(buf[4:8], g.SessionID)
	return buf[:]
}

func TestValidateSessionGrant(t *testing.T) {
	t.Run("valid/zero_flags", func(t *testing.T) {
		if err := ValidateSessionGrant(validBaseGrant()); err != nil {
			t.Fatalf("ValidateSessionGrant unexpected error: %v", err)
		}
	})
	t.Run("valid/max_24bit_flags", func(t *testing.T) {
		g := validBaseGrant()
		g.Flags = 0xFFFFFF
		if err := ValidateSessionGrant(g); err != nil {
			t.Fatalf("ValidateSessionGrant unexpected error: %v", err)
		}
	})

	invalidCases := []struct {
		name     string
		wireTest bool
		mod      func(*SessionGrant)
	}{
		{name: "version_0", wireTest: true, mod: func(g *SessionGrant) { g.Version = 0 }},
		{name: "version_3", wireTest: true, mod: func(g *SessionGrant) { g.Version = 3 }},
		{name: "version_5", wireTest: true, mod: func(g *SessionGrant) { g.Version = 5 }},
		{name: "flags_overflow_24bit", wireTest: false, mod: func(g *SessionGrant) { g.Flags = 0x01000000 }},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			g := validBaseGrant()
			tc.mod(&g)
			if err := ValidateSessionGrant(g); err == nil {
				t.Fatal("ValidateSessionGrant accepted invalid grant")
			}
			var out bytes.Buffer
			if err := WriteSessionGrant(&out, g); err == nil {
				t.Fatal("WriteSessionGrant accepted invalid grant")
			}
			if out.Len() != 0 {
				t.Fatalf("WriteSessionGrant wrote %d bytes on error", out.Len())
			}
			if tc.wireTest {
				wire := marshalGrantUnchecked(g)
				if _, err := ReadSessionGrant(bytes.NewReader(wire)); err == nil {
					t.Fatal("ReadSessionGrant accepted malformed wire grant")
				}
			}
		})
	}
}

func TestReadSessionGrantTruncated(t *testing.T) {
	wire := marshalGrantUnchecked(validBaseGrant())
	if _, err := ReadSessionGrant(bytes.NewReader(wire[:7])); err == nil {
		t.Fatal("ReadSessionGrant accepted truncated 7-byte grant")
	}
}
