package securefile

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDarwinACLRecord(t *testing.T) {
	put := binary.NativeEndian.PutUint32
	absent := make([]byte, 24)
	put(absent, uint32(len(absent)))
	put(absent[4:], darwinReturnedAttrs)
	// kauth_filesec with a single read grant. The attribute reference is
	// relative to its own address at byte 24; the filesec starts at 32.
	grant := make([]byte, 32+44+24)
	put(grant, uint32(len(grant)))
	put(grant[4:], darwinReturnedAttrs|darwinExtendedSecurity)
	put(grant[24:], 8)
	put(grant[28:], 44+24)
	put(grant[32:], 0x012cc16d)
	put(grant[32+36:], 1)
	put(grant[32+44+16:], 1)
	put(grant[32+44+20:], 1<<1)
	deny := bytes.Clone(grant)
	put(deny[32+44+16:], 2)
	noACL := bytes.Clone(grant[:32+44])
	put(noACL, uint32(len(noACL)))
	put(noACL[28:], 44)
	put(noACL[32+36:], 0xffffffff)
	empty := bytes.Clone(noACL)
	put(empty[32+36:], 0)
	badOffset := bytes.Clone(grant)
	put(badOffset[24:], 0xfffffffc)
	badSize := bytes.Clone(grant)
	put(badSize[28:], 0xffffffff)
	swappedMagic := bytes.Clone(grant)
	put(swappedMagic[32:], 0x6dc12c01)

	for _, tc := range []struct {
		name    string
		record  []byte
		allowed uint32
		want    bool
	}{
		{"absent attribute", absent, 0, true},
		{"no ACL sentinel", noACL, 0, true},
		{"empty ACL", empty, 0, true},
		{"deny only", deny, 0, true},
		{"secret with read grant", grant, 0, false},
		{"executable with read grant", grant, 1 << 1, true},
		{"truncated", grant[:len(grant)-1], 0, false},
		{"invalid reference offset", badOffset, 0, false},
		{"invalid attribute size", badSize, 0, false},
		{"byte swapped filesec", swappedMagic, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := darwinACLAllowsOnly(tc.record, tc.allowed); got != tc.want {
				t.Errorf("darwinACLAllowsOnly = %t, want %t", got, tc.want)
			}
		})
	}
}
