package transport

import "testing"

func TestParseTransportMode(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw  string
		want TransportMode
	}{
		{"", TransportAuto},
		{"auto", TransportAuto},
		{"AUTO", TransportAuto},
		{"udp", TransportUDP},
		{"UDP", TransportUDP},
		{"tcp", TransportTCP},
		{" Tcp ", TransportTCP},
	}
	for _, tc := range cases {
		got, err := ParseTransportMode(tc.raw)
		if err != nil {
			t.Fatalf("ParseTransportMode(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParseTransportMode(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	if _, err := ParseTransportMode("quic"); err == nil {
		t.Fatal("ParseTransportMode(\"quic\") succeeded, want error")
	}
}
