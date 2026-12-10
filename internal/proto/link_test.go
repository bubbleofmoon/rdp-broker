package proto

import (
	"bytes"
	"strings"
	"testing"
)

func TestFormatAndParseConnectionLink(t *testing.T) {
	t.Parallel()

	p1, err := ParseCertPin("sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ParseCertPin("2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		in   ConnectionLink
	}{
		{
			name: "ipv4_basic",
			in: ConnectionLink{
				ServerAddr: "64.90.7.239:3389",
				PSK:        []byte("778173269481ede578c29311991cf338"),
				CertPins:   []CertPin{p1},
			},
		},
		{
			name: "special_psk_multi_pin_sni_label",
			in: ConnectionLink{
				ServerAddr: "rdp.example.com:443",
				PSK:        []byte("p@ss:/?#word+1"),
				CertPins:   []CertPin{p1, p2},
				SNI:        "rdp.example.com",
				Label:      "prod node 1",
			},
		},
		{
			name: "ipv6_host",
			in: ConnectionLink{
				ServerAddr: "[2001:db8::1]:3389",
				PSK:        []byte("hexsecret"),
				CertPins:   []CertPin{p1},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uri, err := FormatConnectionLink(tc.in)
			if err != nil {
				t.Fatalf("FormatConnectionLink: %v", err)
			}
			if !strings.HasPrefix(uri, LinkScheme+"://") {
				t.Fatalf("uri %q missing %s:// prefix", uri, LinkScheme)
			}
			got, err := ParseConnectionLink("  " + uri + "\n")
			if err != nil {
				t.Fatalf("ParseConnectionLink(%q): %v", uri, err)
			}
			if got.ServerAddr != tc.in.ServerAddr ||
				!bytes.Equal(got.PSK, tc.in.PSK) ||
				len(got.CertPins) != len(tc.in.CertPins) ||
				got.SNI != tc.in.SNI ||
				got.Label != tc.in.Label {
				t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, tc.in)
			}
			for i := range tc.in.CertPins {
				if got.CertPins[i] != tc.in.CertPins[i] {
					t.Fatalf("pin[%d] = %s, want %s", i, got.CertPins[i], tc.in.CertPins[i])
				}
			}
		})
	}
}

func TestParseConnectionLinkAcceptsPrefixedPinAndRejectsInvalid(t *testing.T) {
	t.Parallel()

	const hexPin = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	got, err := ParseConnectionLink("RDPBROKER://secret@127.0.0.1:3389/?pin=sha256:" + hexPin)
	if err != nil {
		t.Fatalf("ParseConnectionLink prefixed pin: %v", err)
	}
	if len(got.CertPins) != 1 || got.CertPins[0].Hex() != hexPin {
		t.Fatalf("unexpected pins: %+v", got.CertPins)
	}

	bad := []string{
		"",
		"http://secret@127.0.0.1:3389?pin=" + hexPin,
		"rdpbroker://127.0.0.1:3389?pin=" + hexPin,
		"rdpbroker://:pass@127.0.0.1:3389?pin=" + hexPin,
		"rdpbroker://secret:pass@127.0.0.1:3389?pin=" + hexPin,
		"rdpbroker://secret@127.0.0.1?pin=" + hexPin,
		"rdpbroker://secret@:3389?pin=" + hexPin,
		"rdpbroker://secret@127.0.0.1:0?pin=" + hexPin,
		"rdpbroker://secret@127.0.0.1:70000?pin=" + hexPin,
		"rdpbroker://secret@127.0.0.1:3389/extra?pin=" + hexPin,
		"rdpbroker://secret@127.0.0.1:3389",
		"rdpbroker://secret@127.0.0.1:3389?pin=bad",
		"rdpbroker://secret@127.0.0.1:3389?pin=" + hexPin + "&foo=bar",
	}
	for _, raw := range bad {
		if _, err := ParseConnectionLink(raw); err == nil {
			t.Fatalf("ParseConnectionLink(%q) succeeded, want error", raw)
		}
	}
}

func TestConnectionLinkEqual(t *testing.T) {
	t.Parallel()

	p1, err := ParseCertPin("sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ParseCertPin("2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824")
	if err != nil {
		t.Fatal(err)
	}

	base := ConnectionLink{
		ServerAddr: "203.0.113.10:3389",
		PSK:        []byte("secret-psk"),
		CertPins:   []CertPin{p1, p2},
		SNI:        "rdp.example.com",
		Label:      "prod",
	}

	// Same connection fields with a different display Label are equal.
	sameDiffLabel := ConnectionLink{
		ServerAddr: "203.0.113.10:3389",
		PSK:        []byte("secret-psk"),
		CertPins:   []CertPin{p1, p2},
		SNI:        "rdp.example.com",
		Label:      "other-label",
	}
	if !base.Equal(sameDiffLabel) {
		t.Fatal("expected ConnectionLinks differing only in Label to be equal")
	}

	// Nil vs empty slices behave identically.
	noSNINil := ConnectionLink{
		ServerAddr: "203.0.113.10:3389",
		PSK:        nil,
		CertPins:   nil,
	}
	noSNIEmpty := ConnectionLink{
		ServerAddr: "203.0.113.10:3389",
		PSK:        []byte{},
		CertPins:   []CertPin{},
	}
	if !noSNINil.Equal(noSNIEmpty) {
		t.Fatal("expected nil and empty PSK/CertPins slices to be equal")
	}

	diffs := []struct {
		name  string
		other ConnectionLink
	}{
		{
			name: "server_addr",
			other: ConnectionLink{
				ServerAddr: "203.0.113.11:3389",
				PSK:        []byte("secret-psk"),
				CertPins:   []CertPin{p1, p2},
				SNI:        "rdp.example.com",
			},
		},
		{
			name: "psk",
			other: ConnectionLink{
				ServerAddr: "203.0.113.10:3389",
				PSK:        []byte("different-psk"),
				CertPins:   []CertPin{p1, p2},
				SNI:        "rdp.example.com",
			},
		},
		{
			name: "sni",
			other: ConnectionLink{
				ServerAddr: "203.0.113.10:3389",
				PSK:        []byte("secret-psk"),
				CertPins:   []CertPin{p1, p2},
				SNI:        "other.example.com",
			},
		},
		{
			name: "cert_pin_count",
			other: ConnectionLink{
				ServerAddr: "203.0.113.10:3389",
				PSK:        []byte("secret-psk"),
				CertPins:   []CertPin{p1},
				SNI:        "rdp.example.com",
			},
		},
		{
			name: "cert_pin_order",
			other: ConnectionLink{
				ServerAddr: "203.0.113.10:3389",
				PSK:        []byte("secret-psk"),
				CertPins:   []CertPin{p2, p1},
				SNI:        "rdp.example.com",
			},
		},
	}

	for _, tc := range diffs {
		t.Run(tc.name, func(t *testing.T) {
			if base.Equal(tc.other) {
				t.Fatalf("expected ConnectionLinks differing in %s not to be equal", tc.name)
			}
		})
	}
}

func TestParseConnectionLinkRejectsDuplicateParamsControlCharsAndNilHandshakeErr(t *testing.T) {
	t.Parallel()

	const pinHex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	badLinks := []string{
		"rdpbroker://psk@203.0.113.10:3389?pin=" + pinHex + "&pin=" + pinHex,
		"rdpbroker://psk@203.0.113.10:3389?pin=" + pinHex + "&sni=a.example&sni=b.example",
		"rdpbroker://psk@203.0.113.10:3389?pin=" + pinHex + "\x00",
		"rdpbroker://psk @203.0.113.10:3389?pin=" + pinHex,
	}
	for i, bad := range badLinks {
		if _, err := ParseConnectionLink(bad); err == nil {
			t.Fatalf("case %d ParseConnectionLink unexpectedly succeeded", i)
		}
	}

	for i, leak := range []string{
		"rdpbroker://my secret psk@203.0.113.10:3389?pin=" + pinHex,
		"rdpbroker://secret\"psk@203.0.113.10:3389?pin=" + pinHex,
	} {
		_, err := ParseConnectionLink(leak)
		if err == nil {
			t.Fatalf("leak case %d ParseConnectionLink unexpectedly succeeded", i)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "203.0.113.10") {
			t.Fatalf("leak case %d ParseConnectionLink error echoed raw link/PSK: %v", i, err)
		}
	}

	var nilErr *HandshakeError
	if got := nilErr.Error(); got != "" {
		t.Fatalf("(*HandshakeError)(nil).Error() = %q, want empty", got)
	}
}

func TestParseConnectionLinkStripsLeadingUTF8BOM(t *testing.T) {
	t.Parallel()

	const pinHex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	withBOM := "\xef\xbb\xbf  rdpbroker://bom-psk@203.0.113.10:3389?pin=" + pinHex + "  \n"
	parsed, err := ParseConnectionLink(withBOM)
	if err != nil {
		t.Fatalf("ParseConnectionLink(BOM): %v", err)
	}
	if string(parsed.PSK) != "bom-psk" || parsed.ServerAddr != "203.0.113.10:3389" {
		t.Fatalf("unexpected parsed link: %+v", parsed)
	}

	if _, err := ParseConnectionLink("\xef\xbb\xbf   \r\n"); err == nil {
		t.Fatal("expected BOM+whitespace-only link to be rejected")
	}
}
