package updateapi

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
)

// LocalProxyAddr validates an already bound local endpoint. A configured
// port zero or wildcard bind is not an address to which we can safely dial.
func LocalProxyAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("invalid updater SOCKS address %q", raw)
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid updater SOCKS port %q", portStr)
	}
	if !adminapi.IsLoopbackHost(host) {
		return "", fmt.Errorf("updater SOCKS address %q must be loopback", raw)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}
