//go:build !windows && !linux && !darwin

package netchange

import "errors"

func subscribe(chan struct{}) (func(), error) {
	return nil, errors.New("network notifications unavailable on this platform")
}
