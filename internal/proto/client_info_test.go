package proto

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestClientReportBounds(t *testing.T) {
	original := ClientInfo{Instance: [16]byte{1, 2, 3}, App: "v0.7.4", System: "Windows 11 26100"}
	var b bytes.Buffer
	if err := WriteClientInfo(&b, original); err != nil {
		t.Fatal(err)
	}
	got, err := ReadClientInfo(bytes.NewReader(b.Bytes()))
	if err != nil || got != original {
		t.Fatal("client report did not round trip")
	}
	serialized, err := json.Marshal(original)
	if err != nil || string(serialized) != "{}" {
		t.Fatal("internal report appeared in JSON")
	}
	for i := 0; i < b.Len(); i++ {
		if _, err := ReadClientInfo(bytes.NewReader(b.Bytes()[:i])); err == nil {
			t.Fatalf("accepted %d byte prefix", i)
		}
	}
	for _, idx := range []int{0, 1, 18, 19, 20, b.Len() - 1} {
		raw := bytes.Clone(b.Bytes())
		raw[idx] = 255
		if _, err := ReadClientInfo(bytes.NewReader(raw)); err == nil {
			t.Fatalf("accepted invalid report byte %d", idx)
		}
	}
	if _, err := ReadClientInfo(bytes.NewReader(append(bytes.Clone(b.Bytes()), make([]byte, 1024)...))); err == nil {
		t.Fatal("trailing data accepted")
	}
	bad := original
	bad.Instance = [16]byte{}
	if WriteClientInfo(&b, bad) == nil {
		t.Fatal("zero ID accepted")
	}
	for _, label := range []string{"private.example", "Linux 1\n", "Windows 11 \x1b[2J", "Linux " + strings.Repeat("1", 512)} {
		bad = original
		bad.System = label
		if WriteClientInfo(&b, bad) == nil {
			t.Fatal("unrestricted label accepted")
		}
	}
}
