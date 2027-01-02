//go:build !nativeudp

package transport

import "testing"

func TestNativeUDPDisabledByDefault(t *testing.T) {
	if nativeUDPAvailable() {
		t.Fatal("expected nativeUDPAvailable() == false without nativeudp tag")
	}
}
