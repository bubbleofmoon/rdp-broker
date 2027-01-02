package updateapi

import "testing"

func TestBinaryRoleName(t *testing.T) {
	t.Parallel()
	if got := RoleClient.BinaryName(); got != "rdp-broker-client" {
		t.Fatalf("RoleClient.BinaryName() = %q", got)
	}
	if got := RoleServer.BinaryName(); got != "rdp-broker-server" {
		t.Fatalf("RoleServer.BinaryName() = %q", got)
	}
	if got := RoleBroker.BinaryName(); got != "rdp-broker" {
		t.Fatalf("RoleBroker.BinaryName() = %q", got)
	}
}

func TestLocalProxyAddr(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw  string
		want string
		ok   bool
	}{
		{"127.0.0.1:1080", "127.0.0.1:1080", true},
		{"[::1]:1080", "[::1]:1080", true},
		{"localhost:1080", "localhost:1080", true},
		{"0.0.0.0:1080", "", false},
		{"127.0.0.1:0", "", false},
		{"198.51.100.20:1080", "", false},
		{"evil.example:1080", "", false},
		{"bad-addr", "", false},
	} {
		got, err := LocalProxyAddr(tc.raw)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("LocalProxyAddr(%q) = (%q, %v), want (%q, ok=%v)", tc.raw, got, err, tc.want, tc.ok)
		}
	}
}

func TestStableUpgrade(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{"v0.6.4", "v0.7.2", true},
		{"v0.7.2", "v0.7.10", true},
		{"v0.7.2", "v0.7.2", false},
		{"v0.7.10", "v0.7.2", false},
		{"v0.7.2-rc.1", "v0.7.2", false},
		{"v0.7.2", "v0.7.3-rc.1", false},
		{"dev", "v0.7.2", false},
		{"", "v0.7.2", false},
		{"unknown", "v0.7.2", false},
	} {
		if got := StableUpgrade(tc.from, tc.to); got != tc.want {
			t.Errorf("StableUpgrade(%q, %q) = %v, want %v", tc.from, tc.to, got, tc.want)
		}
	}
}
