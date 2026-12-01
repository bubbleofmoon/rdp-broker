package main

import (
	"bytes"
	"testing"
	"time"
)

func TestServerCLIHopFlags(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		var stderr bytes.Buffer
		cfg, err := parseServerArgs(nil, &stderr)
		if err != nil {
			t.Fatalf("parseServerArgs(nil): %v", err)
		}
		if cfg.UDPPorts != "" {
			t.Fatalf("default UDPPorts = %q, want empty", cfg.UDPPorts)
		}
		if cfg.HopInterval != 180*time.Second {
			t.Fatalf("default HopInterval = %v, want 180s", cfg.HopInterval)
		}
	})

	t.Run("valid_ports_and_intervals", func(t *testing.T) {
		cases := []struct {
			args     []string
			wantPort string
			wantInt  time.Duration
		}{
			{[]string{"-udp-ports", "42100-42199", "-hop-interval", "1s"}, "42100-42199", 1 * time.Second},
			{[]string{"-udp-ports", "1-65535", "-hop-interval", "3600s"}, "1-65535", 3600 * time.Second},
			{[]string{"-udp-ports", "", "-hop-interval", "180s"}, "", 180 * time.Second},
		}
		for _, tc := range cases {
			var stderr bytes.Buffer
			cfg, err := parseServerArgs(tc.args, &stderr)
			if err != nil {
				t.Fatalf("parseServerArgs(%v): %v", tc.args, err)
			}
			if cfg.UDPPorts != tc.wantPort || cfg.HopInterval != tc.wantInt {
				t.Fatalf("got (%q, %v), want (%q, %v)", cfg.UDPPorts, cfg.HopInterval, tc.wantPort, tc.wantInt)
			}
		}
	})

	t.Run("invalid_udp_ports", func(t *testing.T) {
		for _, bad := range []string{"0-100", "100-100", "200-100", "1-65536", "42100", "abc-def"} {
			var stderr bytes.Buffer
			if _, err := parseServerArgs([]string{"-udp-ports", bad}, &stderr); err == nil {
				t.Fatalf("parseServerArgs(-udp-ports %q) succeeded, want error", bad)
			}
		}
	})

	t.Run("invalid_hop_interval", func(t *testing.T) {
		for _, bad := range []string{"0s", "-1s", "500ms", "1500ms", "3601s"} {
			var stderr bytes.Buffer
			if _, err := parseServerArgs([]string{"-hop-interval", bad}, &stderr); err == nil {
				t.Fatalf("parseServerArgs(-hop-interval %q) succeeded, want error", bad)
			}
		}
	})
}
