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
