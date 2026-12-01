package server

import (
	"testing"
	"time"
)

func TestServerConfigMaxMbpsValidation(t *testing.T) {
	if _, err := New(Config{PSK: []byte("psk"), MaxMbps: -1}); err == nil {
		t.Fatal("server.New accepted negative MaxMbps")
	}
	srv, err := New(Config{PSK: []byte("psk"), MaxMbps: 50})
	if err != nil {
		t.Fatalf("server.New(MaxMbps=50): %v", err)
	}
	_ = srv.Close()

	unlim, err := New(Config{PSK: []byte("psk")})
	if err != nil {
		t.Fatalf("server.New(default MaxMbps=0): %v", err)
	}
	_ = unlim.Close()
}

func TestServerConfigValidate(t *testing.T) {
	valid := []Config{
		{PSK: []byte("psk")},
		{PSK: []byte("psk"), FEC: "4:1", MaxMbps: 50, UDPPorts: "42200-42299"},
		{PSK: []byte("psk"), FEC: "0:0", UDPPorts: "42200-42299", HopInterval: 1 * time.Second},
		{PSK: []byte("psk"), UDPPorts: "", HopInterval: 3600 * time.Second},
	}
	for i, cfg := range valid {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("valid case %d (%+v): Validate() = %v", i, cfg, err)
		}
	}

	invalid := []struct {
		name string
		cfg  Config
	}{
		{name: "empty_psk", cfg: Config{}},
		{name: "negative_mbps", cfg: Config{PSK: []byte("psk"), MaxMbps: -1}},
		{name: "half_zero_fec", cfg: Config{PSK: []byte("psk"), FEC: "10:0"}},
		{name: "gf256_overflow_fec", cfg: Config{PSK: []byte("psk"), FEC: "200:100"}},
		{name: "bad_fec_syntax", cfg: Config{PSK: []byte("psk"), FEC: "bad"}},
		{name: "bad_udp_ports_zero", cfg: Config{PSK: []byte("psk"), UDPPorts: "0-100"}},
		{name: "bad_udp_ports_equal", cfg: Config{PSK: []byte("psk"), UDPPorts: "100-100"}},
		{name: "bad_hop_subsecond", cfg: Config{PSK: []byte("psk"), HopInterval: 1500 * time.Millisecond}},
		{name: "bad_hop_negative", cfg: Config{PSK: []byte("psk"), HopInterval: -1 * time.Second}},
		{name: "bad_hop_over_max", cfg: Config{PSK: []byte("psk"), HopInterval: 3601 * time.Second}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("Validate() succeeded for %s (%+v), want error", tc.name, tc.cfg)
			}
		})
	}
}
