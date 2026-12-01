package main

import (
	"io"
	"testing"
)

func TestClientMbpsFlagDefaultAndValidation(t *testing.T) {
	cfg, err := parseClientArgs([]string{"-insecure"}, io.Discard)
	if err != nil {
		t.Fatalf("parseClientArgs(-insecure): %v", err)
	}
	if cfg.MaxMbps != 50 {
		t.Fatalf("default -mbps = %d, want 50", cfg.MaxMbps)
	}

	cfg0, err := parseClientArgs([]string{"-insecure", "-mbps", "0"}, io.Discard)
	if err != nil {
		t.Fatalf("parseClientArgs(-insecure -mbps 0): %v", err)
	}
	if cfg0.MaxMbps != 0 {
		t.Fatalf("-mbps 0 = %d, want 0", cfg0.MaxMbps)
	}

	if _, err := parseClientArgs([]string{"-insecure", "-mbps", "-1"}, io.Discard); err == nil {
		t.Fatal("parseClientArgs accepted negative -mbps")
	}
}
