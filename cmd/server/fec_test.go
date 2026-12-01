package main

import (
	"bytes"
	"testing"
)

func TestServerCLIFECFlag(t *testing.T) {
	t.Run("default_10_3", func(t *testing.T) {
		var stderr bytes.Buffer
		cfg, err := parseServerArgs(nil, &stderr)
		if err != nil {
			t.Fatalf("parseServerArgs(nil): %v", err)
		}
		if cfg.FEC != "10:3" {
			t.Fatalf("default FEC = %q, want %q", cfg.FEC, "10:3")
		}
	})

	for _, valid := range []string{"10:3", "4:1", "0:0", "255:1"} {
		t.Run("valid/"+valid, func(t *testing.T) {
			var stderr bytes.Buffer
			cfg, err := parseServerArgs([]string{"-fec", valid}, &stderr)
			if err != nil {
				t.Fatalf("parseServerArgs(-fec %q): %v", valid, err)
			}
			if cfg.FEC != valid {
				t.Fatalf("cfg.FEC = %q, want %q", cfg.FEC, valid)
			}
		})
	}

	invalid := []string{
		"",
		"10",
		"10:0",
		"0:3",
		"-1:3",
		"10:-1",
		"256:1",
		"10:256",
		"200:100",
		"abc:def",
	}
	for _, bad := range invalid {
		t.Run("invalid/"+bad, func(t *testing.T) {
			var stderr bytes.Buffer
			if _, err := parseServerArgs([]string{"-fec", bad}, &stderr); err == nil {
				t.Fatalf("parseServerArgs(-fec %q) succeeded, want error", bad)
			}
		})
	}
}
