package proto

import (
	"testing"
)

func TestCertPinFormatAndFromDER(t *testing.T) {
	// Independent SHA-256 test vector for "abc".
	const want = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

	pin := CertPinFromDER([]byte("abc"))
	if got := pin.String(); got != want {
		t.Fatalf("CertPin.String() = %q, want %q", got, want)
	}
}

func TestParseCertPin(t *testing.T) {
	const hexLower = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	const hexUpper = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
	const canonical = "sha256:" + hexLower

	validInputs := []string{
		canonical,
		"SHA256:" + hexUpper,
		"Sha256:Ba7816bf8F01cfea414140de5dae2223b00361a396177a9cb410ff61f20015AD",
		hexLower,
		hexUpper,
		"  \t" + canonical + "\n ",
	}
	for _, in := range validInputs {
		got, err := ParseCertPin(in)
		if err != nil {
			t.Fatalf("ParseCertPin(%q) unexpected error: %v", in, err)
		}
		if got.String() != canonical {
			t.Fatalf("ParseCertPin(%q) = %s, want %s", in, got.String(), canonical)
		}
	}

	invalidInputs := []string{
		"",
		"   ",
		"sha256:",
		"sha256:ba78",
		hexLower[:62],
		hexLower + "00",
		"sha256:" + "zz" + hexLower[2:],
		"sha512:" + hexLower,
		"sha256:ba:78:16:bf:8f:01:cf:ea:41:41:40:de:5d:ae:22:23:b0:03:61:a3:96:17:7a:9c:b4:10:ff:61:f2:00:15:ad",
	}
	for _, in := range invalidInputs {
		if got, err := ParseCertPin(in); err == nil {
			t.Fatalf("ParseCertPin(%q) succeeded with %s, want error", in, got)
		}
	}
}

func TestParseCertPins(t *testing.T) {
	const p1 = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	const p2Upper = "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"
	const p2Canonical = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

	for _, empty := range []string{"", "   \t\n"} {
		pins, err := ParseCertPins(empty)
		if err != nil {
			t.Fatalf("ParseCertPins(%q) unexpected error: %v", empty, err)
		}
		if pins != nil {
			t.Fatalf("ParseCertPins(%q) = %v, want nil", empty, pins)
		}
	}

	pins, err := ParseCertPins(" " + p1 + " , " + p2Upper + " ")
	if err != nil {
		t.Fatalf("ParseCertPins multi unexpected error: %v", err)
	}
	if len(pins) != 2 || pins[0].String() != p1 || pins[1].String() != p2Canonical {
		t.Fatalf("ParseCertPins multi = %v, want [%s %s]", pins, p1, p2Canonical)
	}

	for _, bad := range []string{
		",",
		p1 + ",",
		"," + p1,
		p1 + ",," + p2Upper,
		p1 + ", , " + p2Upper,
		p1 + ",not-a-pin",
	} {
		if got, err := ParseCertPins(bad); err == nil {
			t.Fatalf("ParseCertPins(%q) succeeded with %v, want error", bad, got)
		}
	}
}

func TestMatchCertPin(t *testing.T) {
	abcPin, err := ParseCertPin("sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
	if err != nil {
		t.Fatal(err)
	}
	otherPin, err := ParseCertPin("sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
	if err != nil {
		t.Fatal(err)
	}
	emptySHA256, err := ParseCertPin("sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	if err != nil {
		t.Fatal(err)
	}

	if !MatchCertPin([]byte("abc"), []CertPin{abcPin}) {
		t.Fatal("expected single matching pin to succeed")
	}
	if !MatchCertPin([]byte("abc"), []CertPin{otherPin, abcPin}) {
		t.Fatal("expected second matching pin in list to succeed")
	}
	if MatchCertPin([]byte("abc"), []CertPin{otherPin}) {
		t.Fatal("expected mismatched pin to fail")
	}
	if MatchCertPin([]byte("abc"), nil) {
		t.Fatal("expected empty allowed list to fail closed")
	}
	if MatchCertPin(nil, []CertPin{emptySHA256}) {
		t.Fatal("expected empty DER slice to be rejected")
	}
}
