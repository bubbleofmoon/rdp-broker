//go:build nativeudp

package transport

import "testing"

func TestNativeUDPEnabledWithBuildTag(t *testing.T) {
	if !nativeUDPAvailable() {
		t.Fatal("expected nativeUDPAvailable() == true with nativeudp tag")
	}
}
