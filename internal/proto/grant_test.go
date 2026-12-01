package proto

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestSessionGrantRoundTripAndWireLayout(t *testing.T) {
	if GrantLen != 48 {
		t.Fatalf("GrantLen = %d, want 48", GrantLen)
	}
	if GrantVersion != 3 {
		t.Fatalf("GrantVersion = %d, want 3", GrantVersion)
	}

	want := SessionGrant{
		Version:    GrantVersion,
		Flags:      GrantFlagUDP | GrantFlagHop | 0x120000,
		SessionID:  0xdeadbeef,
		FECData:    10,
		FECParity:  3,
		PortMin:    42100,
		PortMax:    42199,
		HopSeconds: 180,
	}
	for i := range want.UDPKey {
		want.UDPKey[i] = byte(i + 1)
	}

	var buf bytes.Buffer
	if err := WriteSessionGrant(&buf, want); err != nil {
		t.Fatalf("WriteSessionGrant: %v", err)
	}
	if buf.Len() != 48 {
		t.Fatalf("wire len = %d, want 48", buf.Len())
	}

	// Verify exact big-endian 48-byte layout against spec offsets.
	raw := buf.Bytes()
	var wantWire [48]byte
	wantWire[0] = 3
	wantWire[1] = 0x12
	wantWire[2] = 0x00
	wantWire[3] = 0x03
	binary.BigEndian.PutUint32(wantWire[4:8], 0xdeadbeef)
	for i := 0; i < 32; i++ {
		wantWire[8+i] = byte(i + 1)
	}
	wantWire[40] = 10
	wantWire[41] = 3
	binary.BigEndian.PutUint16(wantWire[42:44], 42100)
	binary.BigEndian.PutUint16(wantWire[44:46], 42199)
	binary.BigEndian.PutUint16(wantWire[46:48], 180)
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

func TestSessionGrantZeroedHopAndDisabledFEC(t *testing.T) {
	want := SessionGrant{
		Version:   GrantVersion,
		Flags:     GrantFlagUDP,
		SessionID: 0x01020304,
		FECData:   0,
		FECParity: 0,
	}
	var buf bytes.Buffer
	if err := WriteSessionGrant(&buf, want); err != nil {
		t.Fatalf("WriteSessionGrant: %v", err)
	}
	got, err := ReadSessionGrant(&buf)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func validBaseGrant() SessionGrant {
	return SessionGrant{
		Version:   GrantVersion,
		Flags:     GrantFlagUDP,
		SessionID: 0x11223344,
		FECData:   10,
		FECParity: 3,
	}
}

func marshalGrantUnchecked(g SessionGrant) []byte {
	var buf [48]byte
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
	return buf[:]
}

func TestValidateSessionGrant(t *testing.T) {
	validCases := []struct {
		name string
		mod  func(*SessionGrant)
	}{
		{name: "default_fec_no_hop", mod: func(g *SessionGrant) {}},
		{name: "disabled_fec", mod: func(g *SessionGrant) { g.FECData, g.FECParity = 0, 0 }},
		{name: "max_gf256_sum", mod: func(g *SessionGrant) { g.FECData, g.FECParity = 255, 1 }},
		{name: "hop_min_bounds", mod: func(g *SessionGrant) {
			g.Flags |= GrantFlagHop
			g.PortMin, g.PortMax, g.HopSeconds = 1, 65535, 1
		}},
		{name: "hop_max_interval", mod: func(g *SessionGrant) {
			g.Flags |= GrantFlagHop
			g.PortMin, g.PortMax, g.HopSeconds = 42100, 42199, 3600
		}},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			g := validBaseGrant()
			tc.mod(&g)
			if err := ValidateSessionGrant(g); err != nil {
				t.Fatalf("ValidateSessionGrant unexpected error: %v", err)
			}
		})
	}

	invalidCases := []struct {
		name     string
		wireTest bool
		mod      func(*SessionGrant)
	}{
		{name: "version_0", wireTest: true, mod: func(g *SessionGrant) { g.Version = 0 }},
		{name: "version_1", wireTest: true, mod: func(g *SessionGrant) { g.Version = 1 }},
		{name: "version_2", wireTest: true, mod: func(g *SessionGrant) { g.Version = 2 }},
		{name: "flags_overflow_24bit", wireTest: false, mod: func(g *SessionGrant) { g.Flags = 0x01000000 }},
		{name: "half_zero_fec_data", wireTest: true, mod: func(g *SessionGrant) { g.FECData, g.FECParity = 10, 0 }},
		{name: "half_zero_fec_parity", wireTest: true, mod: func(g *SessionGrant) { g.FECData, g.FECParity = 0, 3 }},
		{name: "fec_sum_over_256", wireTest: true, mod: func(g *SessionGrant) { g.FECData, g.FECParity = 200, 100 }},
		{name: "fec_sum_257", wireTest: true, mod: func(g *SessionGrant) { g.FECData, g.FECParity = 255, 2 }},
		{name: "hop_port_min_zero", wireTest: true, mod: func(g *SessionGrant) {
			g.Flags |= GrantFlagHop
			g.PortMin, g.PortMax, g.HopSeconds = 0, 42199, 180
		}},
		{name: "hop_port_min_eq_max", wireTest: true, mod: func(g *SessionGrant) {
			g.Flags |= GrantFlagHop
			g.PortMin, g.PortMax, g.HopSeconds = 42100, 42100, 180
		}},
		{name: "hop_port_min_gt_max", wireTest: true, mod: func(g *SessionGrant) {
			g.Flags |= GrantFlagHop
			g.PortMin, g.PortMax, g.HopSeconds = 42199, 42100, 180
		}},
		{name: "hop_seconds_zero", wireTest: true, mod: func(g *SessionGrant) {
			g.Flags |= GrantFlagHop
			g.PortMin, g.PortMax, g.HopSeconds = 42100, 42199, 0
		}},
		{name: "hop_seconds_over_3600", wireTest: true, mod: func(g *SessionGrant) {
			g.Flags |= GrantFlagHop
			g.PortMin, g.PortMax, g.HopSeconds = 42100, 42199, 3601
		}},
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
	if _, err := ReadSessionGrant(bytes.NewReader(wire[:47])); err == nil {
		t.Fatal("ReadSessionGrant accepted truncated 47-byte grant")
	}
}

func TestParseFEC(t *testing.T) {
	valid := []struct {
		in     string
		data   uint8
		parity uint8
	}{
		{"10:3", 10, 3},
		{"4:1", 4, 1},
		{"0:0", 0, 0},
		{"255:1", 255, 1},
		{"128:128", 128, 128},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.in, func(t *testing.T) {
			d, p, err := ParseFEC(tc.in)
			if err != nil {
				t.Fatalf("ParseFEC(%q) error: %v", tc.in, err)
			}
			if d != tc.data || p != tc.parity {
				t.Fatalf("ParseFEC(%q) = (%d, %d), want (%d, %d)", tc.in, d, p, tc.data, tc.parity)
			}
		})
	}

	invalid := []string{
		"",
		"10",
		"10:",
		":3",
		"10:3:1",
		"abc:3",
		"10:xyz",
		" 10:3",
		"10:3 ",
		"+10:3",
		"-1:3",
		"10:-1",
		"-1:-1",
		"256:1",
		"10:256",
		"999999999999999999999:1",
		"10:0",
		"0:3",
		"200:100",
		"255:2",
	}
	for _, in := range invalid {
		t.Run("invalid/"+in, func(t *testing.T) {
			if d, p, err := ParseFEC(in); err == nil {
				t.Fatalf("ParseFEC(%q) succeeded with (%d, %d), want error", in, d, p)
			}
		})
	}
}

func TestParsePortRange(t *testing.T) {
	valid := []struct {
		in      string
		minPort uint16
		maxPort uint16
	}{
		{"", 0, 0},
		{"42100-42199", 42100, 42199},
		{"1-2", 1, 2},
		{"1-65535", 1, 65535},
		{"65534-65535", 65534, 65535},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.in, func(t *testing.T) {
			minP, maxP, err := ParsePortRange(tc.in)
			if err != nil {
				t.Fatalf("ParsePortRange(%q) unexpected error: %v", tc.in, err)
			}
			if minP != tc.minPort || maxP != tc.maxPort {
				t.Fatalf("ParsePortRange(%q) = (%d, %d), want (%d, %d)", tc.in, minP, maxP, tc.minPort, tc.maxPort)
			}
		})
	}

	invalid := []string{
		"0-100",
		"100-100",
		"200-100",
		"1-65536",
		"65536-65537",
		"100",
		"100-",
		"-100",
		"-1-100",
		"100--200",
		"100-200-300",
		"abc-def",
		" 42100-42199",
		"42100-42199 ",
		"+42100-42199",
		"42100-+42199",
		"99999999999999999999-42199",
	}
	for _, in := range invalid {
		t.Run("invalid/"+in, func(t *testing.T) {
			if minP, maxP, err := ParsePortRange(in); err == nil {
				t.Fatalf("ParsePortRange(%q) succeeded with (%d, %d), want error", in, minP, maxP)
			}
		})
	}
}

func TestValidateHopInterval(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want uint16
	}{
		{time.Second, 1},
		{180 * time.Second, 180},
		{3600 * time.Second, 3600},
	} {
		got, err := ValidateHopInterval(tc.d)
		if err != nil || got != tc.want {
			t.Fatalf("ValidateHopInterval(%v) = (%d, %v), want (%d, nil)", tc.d, got, err, tc.want)
		}
	}
	for _, bad := range []time.Duration{0, -time.Second, 500 * time.Millisecond, 1500 * time.Millisecond, 3601 * time.Second} {
		if got, err := ValidateHopInterval(bad); err == nil {
			t.Fatalf("ValidateHopInterval(%v) = %d, want error", bad, got)
		}
	}
}
