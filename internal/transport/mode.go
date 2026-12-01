package transport

import (
	"fmt"
	"strings"
)

// TransportMode selects how a client chooses between the UDP data plane and
// the TCP control channel.
type TransportMode string

const (
	TransportAuto TransportMode = "auto"
	TransportUDP  TransportMode = "udp"
	TransportTCP  TransportMode = "tcp"
)

// ParseTransportMode trims, lowercases, and validates a client transport mode,
// mapping empty strings to TransportAuto.
func ParseTransportMode(raw string) (TransportMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(TransportAuto):
		return TransportAuto, nil
	case string(TransportUDP):
		return TransportUDP, nil
	case string(TransportTCP):
		return TransportTCP, nil
	default:
		return "", fmt.Errorf("invalid transport mode %q (want auto, udp, or tcp)", raw)
	}
}
