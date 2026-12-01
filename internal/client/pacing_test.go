package client

import "testing"

func TestClientConfigMaxMbpsValidation(t *testing.T) {
	c := New(Config{
		ServerAddr: "127.0.0.1:3389",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("psk"),
		Insecure:   true,
		MaxMbps:    -1,
	})
	defer c.Close()

	if err := c.Start(); err == nil {
		t.Fatal("Client.Start accepted negative MaxMbps")
	}
	if _, err := c.tunnel.ensureRouter(); err == nil {
		t.Fatal("tunnel.ensureRouter accepted negative MaxMbps")
	}

	// Valid zero (library default) passes config validation (Start binds SOCKS5).
	c0 := New(Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        []byte("psk"),
		Insecure:   true,
	})
	if err := c0.Start(); err != nil {
		t.Fatalf("Client.Start with default MaxMbps=0 failed: %v", err)
	}
	_ = c0.Close()

	// Empty PSK must be rejected by Config.Validate.
	emptyPSK := Config{
		ServerAddr: "127.0.0.1:1",
		SOCKSAddr:  "127.0.0.1:0",
		Insecure:   true,
	}
	if err := emptyPSK.Validate(); err == nil {
		t.Fatal("Config.Validate accepted empty PSK")
	}
}
