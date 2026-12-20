package tui

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

// The key deliberately excludes the ephemeral source port. Parse only
// known input warnings. Never fold rejected credentials, replays, TLS
// failures or resource warnings into a summary.
type probeKey struct {
	host   netip.Addr
	kind   string
	minute int64
}

func classifyProbe(e obs.LogEntry) (probeKey, bool) {
	if e.Component != "server" || e.Level != "WARN" {
		return probeKey{}, false
	}
	var remote, reason string
	for _, a := range e.Attrs {
		switch a.Key {
		case "remote":
			remote = a.Value
		case "reason":
			reason = a.Value
		}
	}
	switch e.Message {
	case "[probe] non-tunnel RDP connection -> fallback":
		reason = "non-tunnel RDP"
	case "[probe] unauthenticated/replayed connection -> fallback":
		if reason != "invalid_client_hello" {
			return probeKey{}, false
		}
	default:
		return probeKey{}, false
	}
	addr, err := netip.ParseAddrPort(remote)
	if err != nil {
		return probeKey{}, false
	}
	return probeKey{host: addr.Addr().Unmap(), kind: reason, minute: e.Time.Unix() / 60}, true
}

// Summaries are a projection of the bounded ring. The most recent event
// anchors each row. Never write back to the log or its attribute slices.
func groupProbeWarnings(src []obs.LogEntry) []obs.LogEntry {
	type group struct{ row, count int }
	seen := make(map[probeKey]group)
	rows := make([]obs.LogEntry, 0, len(src))
	for i := len(src) - 1; i >= 0; i-- {
		e := src[i]
		if k, ok := classifyProbe(e); ok {
			if g, found := seen[k]; found {
				g.count++
				seen[k] = g
				continue
			}
			seen[k] = group{row: len(rows), count: 1}
		}
		rows = append(rows, e)
	}
	for key, g := range seen {
		if g.count < 2 {
			continue
		}
		rows[g.row].Message = fmt.Sprintf("[probe] ×%d %s", g.count, key.kind)
		rows[g.row].Attrs = []obs.LogAttr{{Key: "remote", Value: key.host.String()}}
	}
	slices.Reverse(rows)
	return rows
}
