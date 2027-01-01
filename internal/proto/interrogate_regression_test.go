package proto

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestReadDatagramTruncatedPayloadReturnsUnexpectedEOF(t *testing.T) {
	r := bytes.NewReader([]byte{0, 2})
	_, err := ReadDatagram(r, make([]byte, 2))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("length=2, payload=0: got %v, want %v", err, io.ErrUnexpectedEOF)
	}
	n, err := ReadDatagram(bytes.NewReader([]byte{0, 0}), make([]byte, 2))
	if err != nil || n != 0 {
		t.Fatalf("zero-length datagram: got n=%d err=%v, want 0, nil", n, err)
	}
}

func TestLinkRejectsSignedPortAndHostDelimiters(t *testing.T) {
	pin := CertPinFromDER([]byte("test-leaf-cert"))
	psk := []byte("real-secret-psk-123456")

	badAddrs := []string{
		"edge.example:+443",
		"edge.example:-1",
		"decoy@attacker.example:3389",
		"example.com#frag",
		"example.com/path",
		"example.com?pin=" + pin.Hex(),
		"example.com%2fbad:3389",
		"[example.com:3389",
		"host:with:colon:3389",
	}
	for _, rawHost := range badAddrs {
		if resolved, err := ResolvePublicServerAddr(rawHost, ":3389"); err == nil {
			t.Errorf("ResolvePublicServerAddr(%q) = %q, want error", rawHost, resolved)
		}
		if uri, err := FormatConnectionLink(ConnectionLink{
			ServerAddr: rawHost,
			PSK:        psk,
			CertPins:   []CertPin{pin},
		}); err == nil {
			t.Errorf("FormatConnectionLink(%q) = %q, want error", rawHost, uri)
		}
	}

	if got, err := ResolvePublicServerAddr("[::1]", ":3389"); err != nil || got != "[::1]:3389" {
		t.Fatalf("ResolvePublicServerAddr([::1]) = %q, %v; want [::1]:3389, nil", got, err)
	}
}

func TestParseX224ConnConfirmMinimalAndNegFailure(t *testing.T) {
	minimalCC := []byte{
		0x03, 0x00, 0x00, 0x0b,
		0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
	}
	if _, err := ParseX224ConnConfirm(minimalCC); !errors.Is(err, ErrDecoyProtocolRDP) {
		t.Fatalf("minimal 11-byte CC: got %v, want ErrDecoyProtocolRDP", err)
	}

	negFailureCC := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		0x03, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00,
	}
	if _, err := ParseX224ConnConfirm(negFailureCC); !errors.Is(err, ErrDecoyNegFailure) {
		t.Fatalf("RDP_NEG_FAILURE CC: got %v, want ErrDecoyNegFailure", err)
	}
}
