package obs

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"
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

	// Delimited short secrets (<6 chars) must still be redacted across messages and errors.
	r2 := &Redactor{}
	r2.RegisterSecret([]byte("psk"))
	r2.RegisterSecretString("tok12")
	r2.RegisterSecretString("a")
	r2.RegisterSecretString("1234")
	r2.RegisterSecretString("RED")
	r2.RegisterSecretString("super-long-secret-token")
	r2.RegisterSecretString("=") // punctuation-only secret stays exact-only

	redactCases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "standalone_short",
			in:   "tok12",
			want: RedactedPlaceholder,
		},
		{
			name: "key_value_and_bearer",
			in:   "secret=psk key=tok12 Authorization: Bearer tok12",
			want: "secret=" + RedactedPlaceholder + " key=" + RedactedPlaceholder + " Authorization: Bearer " + RedactedPlaceholder,
		},
		{
			name: "short_base64_and_1byte",
			in:   "header Bearer cHNr token=a b64=YQ== id=1234",
			want: "header Bearer " + RedactedPlaceholder + " token=" + RedactedPlaceholder + " b64=" + RedactedPlaceholder + " id=" + RedactedPlaceholder,
		},
		{
			name: "delimiters_quotes_parens_query",
			in:   "bad=\"psk\", group=(tok12); ?k=a&n=1234",
			want: "bad=\"" + RedactedPlaceholder + "\", group=(" + RedactedPlaceholder + "); ?k=" + RedactedPlaceholder + "&n=" + RedactedPlaceholder,
		},
		{
			name: "preserve_compounds_and_paths",
			in:   "failed reading psk-file from /etc/psk or C:\\tmp\\psk PORT=12345 tag=tok123 RDP_BROKER_PSK=ok rdp-broker.psk",
			want: "failed reading psk-file from /etc/psk or C:\\tmp\\psk PORT=12345 tag=tok123 RDP_BROKER_PSK=ok rdp-broker.psk",
		},
		{
			name: "preserve_unicode_word_neighbors",
			in:   "日本語tok12日本語 and tok12!",
			want: "日本語tok12日本語 and " + RedactedPlaceholder + "!",
		},
		{
			name: "do_not_corrupt_placeholder_with_RED",
			in:   "val=super-long-secret-token err=RED color=RED-flag",
			want: "val=" + RedactedPlaceholder + " err=" + RedactedPlaceholder + " color=RED-flag",
		},
	}
	for _, tc := range redactCases {
		if got := r2.StripSecrets(tc.in); got != tc.want {
			t.Fatalf("%s: StripSecrets(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
	if got := r2.StripAttrValue("op", "="); got != RedactedPlaceholder {
		t.Fatalf("StripAttrValue exact punctuation secret = %q, want %q", got, RedactedPlaceholder)
	}

	// Decomposed combining marks must stay treated as word characters, not delimiters.
	rMark := &Redactor{}
	rMark.RegisterSecretString("cafe")
	if got := rMark.StripSecrets("order=cafe\u0301 item=cafe!"); got != "order=cafe\u0301 item=[REDACTED]!" {
		t.Fatalf("StripSecrets combining-mark handling = %q, want %q", got, "order=cafe\u0301 item=[REDACTED]!")
	}

	// Short invalid-UTF-8 binary secrets must not slice valid multibyte UTF-8 log text;
	// their hex, base64, and exact forms still redact.
	rBin := &Redactor{}
	binSuffix := []byte{'a', 0xc3}
	binPrefix := []byte{0xc3, 'a'}
	rBin.RegisterSecret(binSuffix)
	rBin.RegisterSecret(binPrefix)
	utf8Line := "token=a\u00e9 and token=\u00e9a"
	gotUTF8 := rBin.StripSecrets(utf8Line)
	if !utf8.ValidString(gotUTF8) || gotUTF8 != utf8Line {
		t.Fatalf("StripSecrets corrupted valid UTF-8 with binary short secret: got %q (%x), want %q", gotUTF8, gotUTF8, utf8Line)
	}
	if got := rBin.StripSecrets("hex=" + hex.EncodeToString(binSuffix) + " b64=" + base64.StdEncoding.EncodeToString(binSuffix)); got != "hex=[REDACTED] b64=[REDACTED]" {
		t.Fatalf("StripSecrets failed to redact encoded binary short secret forms: %q", got)
	}
	if got := rBin.StripAttrValue("bin", string(binSuffix)); got != RedactedPlaceholder {
		t.Fatalf("StripAttrValue exact binary short secret = %q, want %q", got, RedactedPlaceholder)
	}
}

func TestShortSecretStripZeroAllocs(t *testing.T) {
	r := &Redactor{}
	r.RegisterSecret([]byte("psk"))
	r.RegisterSecretString("tok12")
	const benignCompound = "failed reading psk-file for RDP_BROKER_PSK"
	allocs := testing.AllocsPerRun(50, func() {
		if got := r.StripSecrets(benignCompound); got != benignCompound {
			t.Fatalf("unexpected mutation: %q", got)
		}
	})
	if allocs != 0 {
		t.Fatalf("StripSecrets(benignCompound with short secrets) allocs = %.1f, want 0", allocs)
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

func TestStripSecretsFastPathParityAndZeroAllocs(t *testing.T) {
	r := &Redactor{}
	const secret = "super-secret-psk-12345"
	const rawLink = "rdpbroker://link-secret@203.0.113.10:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	r.RegisterLink(rawLink, []byte(secret))

	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "benign_no_scheme",
			in:   "[client] connected to 203.0.113.10:3389 (sessionID=deadbeef, transport=TCP)",
			want: "[client] connected to 203.0.113.10:3389 (sessionID=deadbeef, transport=TCP)",
		},
		{
			name: "secret_without_scheme",
			in:   "handshake failed for psk=" + secret + " on 203.0.113.10:3389",
			want: "handshake failed for psk=" + RedactedPlaceholder + " on 203.0.113.10:3389",
		},
		{
			name: "partial_colon_slash_no_scheme",
			in:   "path rdpbroker:/not-a-link ok",
			want: "path rdpbroker:/not-a-link ok",
		},
		{
			name: "uppercase_connection_link",
			in:   "uri=RDPBROKER://other@198.51.100.2:3389?pin=abcd done",
			want: "uri=" + RedactedPlaceholder + " done",
		},
		{
			name: "other_scheme_preserved",
			in:   "see https://example.com/docs and " + rawLink,
			want: "see https://example.com/docs and " + RedactedPlaceholder,
		},
	}
	for _, tc := range cases {
		if got := r.StripSecrets(tc.in); got != tc.want {
			t.Fatalf("%s: StripSecrets(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}

	// Nil redactor still strips connection links and passes through benign lines.
	if got := (*Redactor)(nil).StripSecrets("plain line"); got != "plain line" {
		t.Fatalf("nil StripSecrets(plain) = %q", got)
	}
	if got := (*Redactor)(nil).StripSecrets("x " + rawLink); got != "x "+RedactedPlaceholder {
		t.Fatalf("nil StripSecrets(link) = %q", got)
	}

	const normalLine = "[client] connected to 203.0.113.10:3389 (sessionID=deadbeef, transport=TCP)"
	allocs := testing.AllocsPerRun(100, func() {
		if got := r.StripSecrets(normalLine); got != normalLine {
			t.Fatalf("unexpected mutation: %q", got)
		}
	})
	if allocs != 0 {
		t.Fatalf("StripSecrets(normalLine) allocs = %.1f, want 0", allocs)
	}
}

func TestRedactorSanitizeError(t *testing.T) {
	if got := (*Redactor)(nil).SanitizeError(nil); got != "" {
		t.Fatalf("nil.SanitizeError(nil) = %q, want empty", got)
	}
	if got := (&Redactor{}).SanitizeError(nil); got != "" {
		t.Fatalf("SanitizeError(nil) = %q, want empty", got)
	}

	linkErr := errString("dial rdpbroker://psk-val@203.0.113.1:3389?pin=abcd \x1b[31mboom\x07")
	nilGot := (*Redactor)(nil).SanitizeError(linkErr)
	if strings.Contains(nilGot, "psk-val") || strings.Contains(nilGot, "\x1b") || strings.Contains(nilGot, "\x07") {
		t.Fatalf("nil.SanitizeError leaked secret/control bytes: %q", nilGot)
	}
	if !strings.Contains(nilGot, RedactedPlaceholder) || !strings.Contains(nilGot, `\x1b`) {
		t.Fatalf("nil.SanitizeError missing redaction/escape markers: %q", nilGot)
	}

	r := &Redactor{}
	r.RegisterSecretString("bearer-tok-99")
	got := r.SanitizeError(errString("auth failed \r\nBearer bearer-tok-99"))
	if strings.Contains(got, "bearer-tok-99") || strings.Contains(got, "\r") || strings.Contains(got, "\n") {
		t.Fatalf("SanitizeError leaked secret/newline: %q", got)
	}
	if !strings.Contains(got, RedactedPlaceholder) || !strings.Contains(got, `\r\n`) {
		t.Fatalf("SanitizeError unexpected output: %q", got)
	}

	benignErr := errString("connection refused")
	allocs := testing.AllocsPerRun(50, func() {
		if s := r.SanitizeError(benignErr); s != "connection refused" {
			t.Fatalf("unexpected: %q", s)
		}
	})
	if allocs != 0 {
		t.Fatalf("SanitizeError(benignErr) allocs = %.1f, want 0", allocs)
	}
}

func TestRedactEntryMasksHostBeforeSanitizeTerminal(t *testing.T) {
	t.Parallel()

	r := &Redactor{}
	entry := LogEntry{
		Seq:       1,
		Level:     "INFO",
		Component: "client",
		Message:   "dial 198.51.100.42:3389 failed",
		Attrs: []LogAttr{
			{Key: "addr", Value: "198.51.100.42:3389"},
			{Key: "target", Value: "198.51.100.42:3389"},
			{Key: "cert_pin", Value: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		},
	}
	got := r.RedactEntry(entry, true)
	if strings.Contains(got.Message, "198.51.100.42") || strings.Contains(got.Attrs[0].Value, "198.51.100.42") || strings.Contains(got.Attrs[1].Value, "198.51.100.42") {
		t.Fatalf("RedactEntry(privacy=true) failed to mask public IP: %+v", got)
	}

	priv := r.RedactText("[client] [PASS] connect psk=my-secret-val [2001:db8::1]:3389 [fe80::1%eth0]:8080 203.0.113.10:3389", true)
	r2 := &Redactor{}
	r2.RegisterSecretString("my-secret-val")
	priv2 := r2.RedactText("[client] [PASS] psk=my-secret-val [2001:db8::1]:3389 [fe80::1%eth0]:8080 203.0.113.10:3389", true)
	for _, wantKeep := range []string{"[client]", "[PASS]", "[REDACTED]", "<redacted-host>:3389", "<redacted-host>:8080"} {
		if !strings.Contains(priv2, wantKeep) {
			t.Fatalf("RedactText(privacy=true) corrupted or missed %q in %q", wantKeep, priv2)
		}
	}
	if strings.Contains(priv, "203.0.113.10") || strings.Contains(priv2, "2001:db8::1") {
		t.Fatalf("RedactText leaked IP: %q / %q", priv, priv2)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestRegisterLinkMalformedUserinfo(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		rawLink   string
		errText   string
		forbidden []string
	}{
		{
			name:      "nil_psk_control_char_in_userinfo",
			rawLink:   "rdpbroker://secret-psk-1\x00tail@203.0.113.10:3389",
			errText:   `parse "rdpbroker://secret-psk-1\x00tail@203.0.113.10:3389": net/url: invalid control character in URL (user secret-psk-1)`,
			forbidden: []string{"secret-psk-1"},
		},
		{
			name:      "nil_psk_percent_encoded_userinfo",
			rawLink:   "rdpbroker://sec%20ret-psk-2@bad host:3389",
			errText:   "invalid userinfo sec%20ret-psk-2 or decoded sec ret-psk-2 in link",
			forbidden: []string{"sec%20ret-psk-2", "sec ret-psk-2"},
		},
		{
			name:      "nil_psk_multibyte_prefix_before_uppercase_scheme",
			rawLink:   strings.Repeat("\u0130", 8) + "RDPBROKER://secret-psk-3@203.0.113.10:bad",
			errText:   "bad port for user secret-psk-3",
			forbidden: []string{"secret-psk-3"},
		},
		{
			name:      "nil_psk_space_separated_userinfo",
			rawLink:   "rdpbroker://alpha-token secret-psk-4@203.0.113.10:3389",
			errText:   "token secret-psk-4 rejected",
			forbidden: []string{"alpha-token", "secret-psk-4"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var r Redactor
			r.RegisterLink(tc.rawLink, nil)
			got := r.SanitizeError(errString(tc.errText))
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Fatalf("SanitizeError leaked %q in %q", bad, got)
				}
			}
		})
	}
}

func TestRegisterLinkBoundsSubSecretsAndDynamicCap(t *testing.T) {
	t.Parallel()

	// 1. Canonical rdpbroker:// links with varying hosts/ports must not accumulate in subSecrets.
	r := &Redactor{}
	const sharedPSK = "shared-server-psk-01"
	r.RegisterLink(fmt.Sprintf("rdpbroker://%s@198.51.100.1:3389?pin=%064x", sharedPSK, 1), []byte(sharedPSK))
	r.mu.RLock()
	afterFirst := len(r.subSecrets)
	r.mu.RUnlock()
	for i := 1; i < maxDynamicLinkSecrets+32; i++ {
		pin := fmt.Sprintf("%064x", i+1)
		link := fmt.Sprintf("rdpbroker://%s@198.51.100.%d:%d?pin=%s", sharedPSK, (i%200)+1, 3389+i, pin)
		r.RegisterLink(link, []byte(sharedPSK))
	}
	r.mu.RLock()
	canonicalSubCount := len(r.subSecrets)
	r.mu.RUnlock()
	if canonicalSubCount != afterFirst {
		t.Fatalf("canonical RegisterLink grew subSecrets from %d to %d across varying hosts", afterFirst, canonicalSubCount)
	}

	// 2. Malformed/unparsed links hit maxDynamicLinkSecrets cap.
	r2 := &Redactor{}
	for i := 0; i < maxDynamicLinkSecrets+32; i++ {
		r2.RegisterLink(fmt.Sprintf("bad-link %04d", i), nil)
	}
	r2.mu.RLock()
	gotLinks := len(r2.dynQueue)
	r2.mu.RUnlock()
	if gotLinks != maxDynamicLinkSecrets {
		t.Fatalf("dynamicLinks = %d, want %d", gotLinks, maxDynamicLinkSecrets)
	}

	// 3. Keep the newest remote PSK redacted at capacity.
	r3 := &Redactor{}
	for i := 0; i < maxDynamicLinkSecrets; i++ {
		psk := fmt.Sprintf("remote-psk-cap-%04d", i)
		r3.RegisterDynamicLink(fmt.Sprintf("rdpbroker://%s@198.51.100.10:3389", psk), []byte(psk))
	}
	r3.mu.RLock()
	atCapDyn := len(r3.dynQueue)
	atCapSubs := len(r3.subSecrets)
	r3.mu.RUnlock()
	if atCapDyn != maxDynamicLinkSecrets {
		t.Fatalf("at cap dynamicLinks = %d, want %d", atCapDyn, maxDynamicLinkSecrets)
	}
	for i := maxDynamicLinkSecrets; i < maxDynamicLinkSecrets+32; i++ {
		psk := fmt.Sprintf("remote-psk-cap-%04d", i)
		r3.RegisterDynamicLink(fmt.Sprintf("rdpbroker://%s@198.51.100.10:3389", psk), []byte(psk))
	}
	r3.mu.RLock()
	gotDyn3 := len(r3.dynQueue)
	subCount3 := len(r3.subSecrets)
	r3.mu.RUnlock()
	if gotDyn3 != maxDynamicLinkSecrets {
		t.Fatalf("dynamicLinks = %d, want %d", gotDyn3, maxDynamicLinkSecrets)
	}
	if subCount3 != atCapSubs {
		t.Fatalf("subSecrets grew past cap: got %d, want %d", subCount3, atCapSubs)
	}
	newest := fmt.Sprintf("remote-psk-cap-%04d", maxDynamicLinkSecrets+31)
	if got := r3.StripSecrets("received " + newest); got != "received "+RedactedPlaceholder {
		t.Fatalf("newest PSK was not redacted: %q", got)
	}
	oldest := "remote-psk-cap-0000"
	if got := r3.StripSecrets(oldest); got != oldest {
		t.Fatalf("evicted PSK still registered: %q", got)
	}
}

func TestRegisterDynamicLinkEvictionPreservesStaticSecrets(t *testing.T) {
	t.Parallel()
	var r Redactor
	const secret = "promoted-remote-psk"
	r.RegisterDynamicLink("", []byte(secret))
	r.RegisterSecretString(secret)
	for i := range maxDynamicLinkSecrets {
		r.RegisterDynamicLink("", []byte(fmt.Sprintf("remote-secret-%d", i)))
	}
	for _, representation := range secretRepresentations(secret) {
		if got := r.StripSecrets(representation); got != RedactedPlaceholder {
			t.Fatalf("static secret was evicted: %q", got)
		}
	}
}

func TestRedactEntryStripsSecretsInComponentAttrKeyAndNonNumericPort(t *testing.T) {
	t.Parallel()

	const sec = "top-secret-diag-token"
	var r Redactor
	r.RegisterSecretString(sec)

	if got := r.MaskHost("example.com:" + sec); strings.Contains(got, sec) || got != "<redacted-host>" {
		t.Fatalf("MaskHost(secret port) = %q, want <redacted-host>", got)
	}
	if got := r.MaskHost("example.com:nonnumeric"); got != "<redacted-host>:<redacted-port>" {
		t.Fatalf("MaskHost(nonnumeric port) = %q, want <redacted-host>:<redacted-port>", got)
	}
	if got := r.MaskHost(":notaport"); got != ":<redacted-port>" {
		t.Fatalf("MaskHost(:notaport) = %q", got)
	}

	entry := LogEntry{
		Level:     "INFO-" + sec,
		Component: "comp-" + sec,
		Message:   "ok",
		Attrs: []LogAttr{
			{Key: "k-" + sec, Value: "v-" + sec},
		},
	}
	for _, priv := range []bool{false, true} {
		clean := r.RedactEntry(entry, priv)
		if strings.Contains(clean.Level, sec) || strings.Contains(clean.Component, sec) ||
			strings.Contains(clean.Attrs[0].Key, sec) || strings.Contains(clean.Attrs[0].Value, sec) {
			t.Fatalf("RedactEntry(privacy=%v) leaked secret: %+v", priv, clean)
		}
	}
}
