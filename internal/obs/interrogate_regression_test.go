package obs

import (
	"strings"
	"testing"
)

func TestPrivacyTextRedactsBareIPv6AdjacentToPunctuation(t *testing.T) {
	t.Parallel()

	r := &Redactor{}
	cases := []struct {
		name string
		in   string
		leak string
		want string
	}{
		{
			name: "trailing_colon",
			in:   "dial tcp 2001:db8:85a3::8a2e:370:7334: i/o timeout",
			leak: "2001:db8:85a3::8a2e:370:7334",
			want: "dial tcp <redacted-host>: i/o timeout",
		},
		{
			name: "trailing_period",
			in:   "unable to reach peer 2001:db8::42.",
			leak: "2001:db8::42",
			want: "unable to reach peer <redacted-host>.",
		},
		{
			name: "leading_colon",
			in:   "peer:2001:db8::42 unreachable",
			leak: "2001:db8::42",
			want: "peer:<redacted-host> unreachable",
		},
		{
			name: "loopback",
			in:   "connect ::1 failed",
			leak: "::1",
			want: "connect <redacted-host> failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.PrivacyText(tc.in)
			if strings.Contains(got, tc.leak) || got != tc.want {
				t.Fatalf("PrivacyText(%q) = %q, want %q", tc.in, got, tc.want)
			}
			entry := LogEntry{
				Seq:       1,
				Level:     "WARN",
				Component: "client",
				Message:   tc.in,
				Attrs:     []LogAttr{{Key: "err", Value: tc.in}},
			}
			redacted := r.RedactEntry(entry, true)
			if strings.Contains(redacted.Message, tc.leak) || strings.Contains(redacted.Attrs[0].Value, tc.leak) {
				t.Fatalf("RedactEntry(privacy=true) leaked %q: msg=%q attr=%q", tc.leak, redacted.Message, redacted.Attrs[0].Value)
			}
		})
	}
	t.Run("long_malformed_colon_token", func(t *testing.T) {
		in := strings.Repeat(":", 4000) + "not-an-ip"
		if got := r.PrivacyText(in); got != in {
			t.Fatalf("unexpected rewrite of malformed token (len %d -> %d)", len(in), len(got))
		}
	})
}
