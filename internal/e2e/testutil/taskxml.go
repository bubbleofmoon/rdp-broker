package testutil

import (
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
)

// TaskXML validates the byte format presented to schtasks by the adapter.
func TaskXML(raw []byte) (string, error) {
	if len(raw) < 2 || len(raw)%2 != 0 || raw[0] != 0xff || raw[1] != 0xfe {
		return "", errors.New("scheduled task needs UTF-16LE with a byte order mark")
	}
	units := make([]uint16, len(raw)/2-1)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2+2*i:])
	}
	doc := string(utf16.Decode(units))
	if !strings.HasPrefix(doc, `<?xml version="1.0" encoding="UTF-16"?>`) {
		return "", errors.New("incorrect scheduled task XML declaration")
	}
	return doc, nil
}
