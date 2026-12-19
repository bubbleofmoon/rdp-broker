package securefile

import "encoding/binary"

// Attribute bitmap values from Darwin <sys/attr.h>.
const (
	darwinReturnedAttrs    = 0x80000000
	darwinExtendedSecurity = 0x00400000
)

func darwinACLAllowsOnly(buf []byte, allowedRights uint32) bool {
	// <sys/attr.h>: total length, attribute_set_t (five uint32 fields),
	// then attrreference_t pointing to a variable-length kauth_filesec.
	const ref = 24
	word := binary.NativeEndian.Uint32
	if len(buf) < ref {
		return false
	}
	total := word(buf)
	if total < ref || uint64(total) > uint64(len(buf)) || word(buf[4:])&darwinReturnedAttrs == 0 {
		return false
	}
	if word(buf[4:])&darwinExtendedSecurity == 0 {
		return true
	}
	if total < ref+8 {
		return false
	}
	offset := word(buf[ref:])
	size := word(buf[ref+4:])
	const headerSize, entrySize = 44, 24 // kauth_filesec and kauth_ace
	if offset < 8 || offset > total-ref || size < headerSize || size > total-ref-offset {
		return false
	}
	start := ref + offset
	acl := buf[start : start+size]
	if word(acl) != 0x012cc16d { // KAUTH_FILESEC_MAGIC
		return false
	}
	count := word(acl[36:])
	if count == 0xffffffff { // KAUTH_FILESEC_NOACL
		return size == headerSize
	}
	if count > 128 || size != headerSize+count*entrySize {
		return false
	}
	for entry := acl[headerSize:]; len(entry) > 0; entry = entry[entrySize:] {
		kind := word(entry[16:]) & 0xf
		if kind == 2 { // KAUTH_ACE_DENY
			continue
		}
		if kind != 1 || word(entry[20:])&^allowedRights != 0 {
			return false
		}
	}
	return true
}
