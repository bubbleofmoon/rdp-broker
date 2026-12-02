package obs

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"
)

func TestUnconditionalSecretRedaction(t *testing.T) {
	t.Parallel()

	psk := []byte("super-secret-psk-value-99")
	udpKey := []byte{
		0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
		0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
	}
	nonce := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a}

	var plain bytes.Buffer
	store := NewLogStore(LogStoreOptions{
		Level:       slog.LevelDebug,
		PlainWriter: &plain,
	})
	store.Redactor().RegisterSecret(psk)
	store.Redactor().RegisterSecret(udpKey)
	store.Redactor().RegisterSecret(nonce)
	const rawLink = "rdpbroker://link-only-secret@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	store.Redactor().RegisterSecretString(rawLink)

	subCh, cancel := store.Subscribe(16)
	defer cancel()

	l := store.Logger("auth")
	l.Info("secret key check",
		"psk", string(psk),
		"udp_key", hex.EncodeToString(udpKey),
		"udpkey", base64.StdEncoding.EncodeToString(udpKey),
		"knock_nonce", hex.EncodeToString(nonce),
		"nonce", "deadbeef",
		"admin_token", "tok-123",
		"link", "rdpbroker://attr-link@1.2.3.4:3389?pin=abcd",
		"detail", "leaked "+string(psk)+" and "+hex.EncodeToString(udpKey)+" and "+base64.StdEncoding.EncodeToString(nonce)+" "+rawLink,
		"safe", "cert_pin=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	)
	l.Debug("inline secret " + string(psk) + " hex=" + hex.EncodeToString(nonce))

	entries := store.Entries()
	if len(entries) != 2 {
		t.Fatalf("len(Entries()) = %d, want 2", len(entries))
	}

	forbidden := []string{
		string(psk),
		hex.EncodeToString(psk),
		base64.StdEncoding.EncodeToString(psk),
		hex.EncodeToString(udpKey),
		base64.StdEncoding.EncodeToString(udpKey),
		hex.EncodeToString(nonce),
		base64.StdEncoding.EncodeToString(nonce),
		"deadbeef",
		"tok-123",
		"attr-link",
		rawLink,
	}

	checkClean := func(where, s string) {
		t.Helper()
		for _, bad := range forbidden {
			if strings.Contains(s, bad) {
				t.Fatalf("%s leaked forbidden secret %q in:\n%s", where, bad, s)
			}
		}
	}

	checkClean("plain output", plain.String())
	for _, e := range entries {
		checkClean("ring buffer msg", e.Message)
		checkClean("ring buffer formatted", e.FormatPlain())
		for _, a := range e.Attrs {
			checkClean("attr "+a.Key, a.Value)
		}
	}
	for i := 0; i < 2; i++ {
		e := <-subCh
		checkClean("subscriber", e.FormatPlain())
	}
	if !strings.Contains(plain.String(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in plain output:\n%s", plain.String())
	}
	if !strings.Contains(plain.String(), "cert_pin=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Fatalf("safe cert_pin should not be redacted at info level:\n%s", plain.String())
	}
}

func TestShortSecretRedactionDoesNotClobberUnrelatedTokens(t *testing.T) {
	t.Parallel()

	r := &Redactor{}
	r.RegisterSecret([]byte("psk"))
	// Exact attribute value matching short secret is redacted; key-matched is redacted.
	if got := r.StripAttrValue("custom", "psk"); got != RedactedPlaceholder {
		t.Fatalf("StripAttrValue exact short secret = %q, want %q", got, RedactedPlaceholder)
	}
	if got := r.StripAttrValue("psk", "anything"); got != RedactedPlaceholder {
		t.Fatalf("StripAttrValue psk key = %q, want %q", got, RedactedPlaceholder)
	}
	// Substring in normal message should not corrupt "RDP_BROKER_PSK" or "psk-file".
	if got := r.StripSecrets("failed reading psk-file"); got != "failed reading psk-file" {
		t.Fatalf("StripSecrets corrupted benign text: %q", got)
	}
}

func TestPrivacyRedactionPass(t *testing.T) {
	t.Parallel()

	r := &Redactor{}
	pin := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	if got := r.MaskHost("203.0.113.10:3389"); got != "<redacted-host>:3389" {
		t.Fatalf("MaskHost(ipv4:port) = %q", got)
	}
	if got := r.MaskHost("vpn.example.com:443"); got != "<redacted-host>:443" {
		t.Fatalf("MaskHost(host:port) = %q", got)
	}
	if got := r.MaskHost("[2001:db8::1]:3389"); got != "<redacted-host>:3389" {
		t.Fatalf("MaskHost(ipv6:port) = %q", got)
	}
	if got := r.MaskHost("203.0.113.10"); got != "<redacted-host>" {
		t.Fatalf("MaskHost(bare) = %q", got)
	}
	if got := r.MaskCertPin(pin); got != "sha256:<redacted>" {
		t.Fatalf("MaskCertPin = %q", got)
	}
	if got := r.MaskTarget("secret.corp.local:8443"); got != "<redacted-host>:8443" {
		t.Fatalf("MaskTarget = %q", got)
	}
	if got := r.PrivacyText("loaded rdp-broker-cert.pem and rdp-broker-key.pem from 2001:db8::1"); !strings.Contains(got, "rdp-broker-cert.pem") || !strings.Contains(got, "rdp-broker-key.pem") || strings.Contains(got, "2001:db8::1") {
		t.Fatalf("PrivacyText bare ipv6 / filename handling = %q", got)
	}

	entry := LogEntry{
		Seq:       1,
		Level:     "INFO",
		Component: "client",
		Message:   "[client] connected to 203.0.113.10:3389 (sessionID=deadbeef, primary=UDP, fec=10:3, cert_pin=" + pin + ") proxy=app.private.net:443",
		Attrs: []LogAttr{
			{Key: "server_addr", Value: "203.0.113.10:3389"},
			{Key: "cert_pin", Value: pin},
			{Key: "target", Value: "app.private.net:443"},
			{Key: "primary", Value: "UDP"},
			{Key: "fec", Value: "10:3"},
		},
	}

	nonPrivacy := r.RedactEntry(entry, false)
	if !strings.Contains(nonPrivacy.Message, "203.0.113.10:3389") || !strings.Contains(nonPrivacy.Message, pin) {
		t.Fatalf("non-privacy RedactEntry masked host/pin unexpectedly: %+v", nonPrivacy)
	}

	priv := r.RedactEntry(entry, true)
	for _, secretInfo := range []string{"203.0.113.10", "0123456789abcdef", "app.private.net"} {
		if strings.Contains(priv.Message, secretInfo) {
			t.Fatalf("privacy RedactEntry leaked %q in Message: %s", secretInfo, priv.Message)
		}
		for _, a := range priv.Attrs {
			if strings.Contains(a.Value, secretInfo) {
				t.Fatalf("privacy RedactEntry leaked %q in Attr %s=%s", secretInfo, a.Key, a.Value)
			}
		}
	}
	if !strings.Contains(priv.Message, "fec=10:3") || !strings.Contains(priv.Message, "primary=UDP") {
		t.Fatalf("privacy RedactEntry corrupted non-sensitive fields: %s", priv.Message)
	}
	if priv.Attrs[0].Value != "<redacted-host>:3389" || priv.Attrs[1].Value != "sha256:<redacted>" || priv.Attrs[2].Value != "<redacted-host>:443" {
		t.Fatalf("unexpected privacy attr masking: %+v", priv.Attrs)
	}
}

func TestConnectionLinkAndRawPinRedaction(t *testing.T) {
	t.Parallel()

	const rawPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const psk = "shared-embedded-secret"
	samePSKLink := "rdpbroker://" + psk + "@198.51.100.77:3389?pin=" + rawPin + "&sni=vpn.test#node"

	r := &Redactor{}
	// Register PSK before full link (longest-first must strip whole URI instead of breaking pattern).
	r.RegisterLink(samePSKLink, []byte(psk))

	stripped := r.StripSecrets("connecting via " + samePSKLink + " with fallback=" + psk)
	for _, leak := range []string{samePSKLink, psk, "198.51.100.77", rawPin, "vpn.test"} {
		if strings.Contains(stripped, leak) {
			t.Fatalf("StripSecrets leaked %q in %q", leak, stripped)
		}
	}

	// Unregistered rdpbroker:// URIs are stripped unconditionally.
	unregistered := "rdpbroker://othersecret@203.0.113.1:443?pin=" + rawPin
	if got := r.StripSecrets("using " + unregistered); strings.Contains(got, "othersecret") || strings.Contains(got, "203.0.113.1") || strings.Contains(got, rawPin) {
		t.Fatalf("unregistered connection link leaked in %q", got)
	}

	// PrivacyText masks raw pin=<64-hex> even without sha256: prefix.
	priv := r.PrivacyText("dial pin=" + rawPin + " done")
	if strings.Contains(priv, rawPin) || !strings.Contains(priv, "pin=<redacted>") {
		t.Fatalf("PrivacyText failed to mask raw hex pin: %q", priv)
	}
}

func TestRedactorConvenienceHelpers(t *testing.T) {
	t.Parallel()

	r := &Redactor{}
	r.RegisterSecret([]byte("my-secret-psk-99"))
	const pin = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// RedactText strips secrets unconditionally and masks hosts/pins when privacy=true.
	noPriv := r.RedactText("psk=my-secret-psk-99 server=203.0.113.10:3389", false)
	if strings.Contains(noPriv, "my-secret-psk-99") || !strings.Contains(noPriv, "203.0.113.10:3389") {
		t.Fatalf("RedactText(privacy=false) = %q", noPriv)
	}
	withPriv := r.RedactText("psk=my-secret-psk-99 server=203.0.113.10:3389", true)
	if strings.Contains(withPriv, "my-secret-psk-99") || strings.Contains(withPriv, "203.0.113.10") || !strings.Contains(withPriv, "<redacted-host>:3389") {
		t.Fatalf("RedactText(privacy=true) = %q", withPriv)
	}

	// MaskHostIf / MaskCertPinIf respect privacy flag and strip secrets when false.
	if got := r.MaskHostIf("203.0.113.10:3389", false); got != "203.0.113.10:3389" {
		t.Fatalf("MaskHostIf(false) = %q", got)
	}
	if got := r.MaskHostIf("203.0.113.10:3389", true); got != "<redacted-host>:3389" {
		t.Fatalf("MaskHostIf(true) = %q", got)
	}
	if got := r.MaskCertPinIf(pin, false); got != pin {
		t.Fatalf("MaskCertPinIf(false) = %q", got)
	}
	if got := r.MaskCertPinIf(pin, true); got != "sha256:<redacted>" {
		t.Fatalf("MaskCertPinIf(true) = %q", got)
	}
}

func TestSanitizeTerminalControlAndANSIInjection(t *testing.T) {
	t.Parallel()

	r := &Redactor{}
	entry := LogEntry{
		Level:     "WARN",
		Component: "server",
		Message:   "dial failed \x1b[31mRED\x1b[0m and \x1b]52;c;cHdu\x07\r\nforged line",
		Attrs: []LogAttr{
			{Key: "target", Value: "evil\x9b2J\x7f.example.com:80"},
		},
	}

	for _, s := range []string{
		entry.FormatPlain(),
		entry.FormatBody(),
		r.RedactEntry(entry, false).FormatPlain(),
		r.RedactEntry(entry, true).FormatPlain(),
	} {
		for _, forbidden := range []string{"\x1b", "\x07", "\r", "\n", "\x7f", "\x9b"} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("formatted log contained raw control byte %q in %q", forbidden, s)
			}
		}
		if !strings.Contains(s, `\x1b`) || !strings.Contains(s, `\n`) {
			t.Fatalf("expected escaped control markers in %q", s)
		}
	}

	// Valid UTF-8 punctuation / symbols must be preserved intact.
	const utf8Msg = "✓ connected → 127.0.0.1:3389 — ok"
	if got := SanitizeTerminal(utf8Msg); got != utf8Msg {
		t.Fatalf("SanitizeTerminal(%q) = %q", utf8Msg, got)
	}
}
