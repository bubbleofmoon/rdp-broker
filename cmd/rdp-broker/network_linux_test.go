package main

import (
	"slices"
	"testing"
)

func TestServiceNetworkSettings(t *testing.T) {
	unit := []byte("  -listen :4443 \\\n  -public-host example.test \\\n  -bbr \\\n  -stream-idle 2h \\\n")
	cfg := readUnitSettings(unit)
	if !cfg.BBR || cfg.StreamIdle != "2h" || cfg.Port != 4443 || cfg.Host != "example.test" {
		t.Fatalf("settings readback = %+v", cfg)
	}
	if args := serviceNetworkArgs(cfg); !slices.Equal(args, []string{"--listen", ":4443", "--public-host", "example.test", "--bbr", "--stream-idle", "2h"}) {
		t.Fatal(args)
	}
	cfg.BBR = false
	cfg.StreamIdle = ""
	if args := serviceNetworkArgs(cfg); !slices.Contains(args, "--no-bbr") || !slices.Contains(args, "30m") {
		t.Fatal(args)
	}
}
