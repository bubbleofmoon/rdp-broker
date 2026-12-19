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

func TestServiceAutomaticHostReadback(t *testing.T) {
	cfg := readUnitSettings([]byte("  -listen 127.0.0.1:8443 \\\n  -bbr \\\n  -stream-idle 2h \\\n"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "" || cfg.Port != 8443 || !cfg.BBR || cfg.StreamIdle != "2h" {
		t.Fatal("auto host settings lost")
	}
	if args := serviceNetworkArgs(cfg); slices.Contains(args, "--public-host") || slices.Contains(args, "") {
		t.Fatal(args)
	}
}

func TestServiceBBRLastArgument(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		want bool
	}{{"-bbr", true}, {"-bbr=true", true}, {"-bbr=false", false}} {
		s := readUnitSettings([]byte("  " + tc.arg + "\nExecReload=/usr/local/bin/rdp-broker -systemd-reload\n"))
		if s.BBR != tc.want {
			t.Errorf("%s parsed as %t", tc.arg, s.BBR)
		}
	}
}
