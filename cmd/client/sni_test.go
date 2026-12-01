package main

import (
	"io"
	"testing"
)

func TestClientDefaultSNIIsEmpty(t *testing.T) {
	cfg, err := parseClientArgs([]string{"-insecure"}, io.Discard)
	if err != nil {
		t.Fatalf("parseClientArgs(-insecure): %v", err)
	}
	if cfg.SNI != "" {
		t.Fatalf("default SNI = %q, want empty", cfg.SNI)
	}

	cfgWithSNI, err := parseClientArgs([]string{"-insecure", "-sni", "rdp.example.test"}, io.Discard)
	if err != nil {
		t.Fatalf("parseClientArgs(-sni): %v", err)
	}
	if cfgWithSNI.SNI != "rdp.example.test" {
		t.Fatalf("explicit SNI = %q, want %q", cfgWithSNI.SNI, "rdp.example.test")
	}
}
