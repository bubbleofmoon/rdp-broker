package main

import (
	"io"
	"testing"
)

func TestServerMbpsFlagDefaultAndValidation(t *testing.T) {
	cfg, err := parseServerArgs(nil, io.Discard)
	if err != nil {
		t.Fatalf("parseServerArgs(nil): %v", err)
	}
	if cfg.MaxMbps != 50 {
		t.Fatalf("default -mbps = %d, want 50", cfg.MaxMbps)
	}

	cfg0, err := parseServerArgs([]string{"-mbps", "0"}, io.Discard)
	if err != nil {
		t.Fatalf("parseServerArgs(-mbps 0): %v", err)
	}
	if cfg0.MaxMbps != 0 {
		t.Fatalf("-mbps 0 = %d, want 0", cfg0.MaxMbps)
	}

	if _, err := parseServerArgs([]string{"-mbps", "-1"}, io.Discard); err == nil {
		t.Fatal("parseServerArgs accepted negative -mbps")
	}
}
