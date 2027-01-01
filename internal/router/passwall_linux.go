package router

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The entire PassWall policy stays inside the adapter. Only a summary is
// exposed to LuCI. A change always names one local node and its prior state.
type NodeStore interface {
	Load(context.Context) (PassWallConfig, error)
	Change(context.Context, NodeChange) error
}
type PassWallConfig struct {
	Sections               map[string]map[string]any
	Xray, SingBox, Pending bool
	Unavailable            bool
}
type NodeChange struct {
	ID, Engine         string
	PreviousPort, Port int
	Remove             bool
}
type NodeStatus struct {
	Managed bool   `json:"managed"`
	InUse   bool   `json:"in_use"`
	Engine  string `json:"engine,omitempty"`
	Issue   string `json:"issue,omitempty"`
}

var localNodeID = regexp.MustCompile("^rdpb[a-z2-7]{12}$")

func (ch NodeChange) options() map[string]string {
	return map[string]string{
		"rdp_broker_id": ch.ID, "type": ch.Engine, "protocol": "socks",
		"remarks": "RDP Broker", "address": "127.0.0.1", "port": fmt.Sprint(ch.Port),
	}
}

func (cfg PassWallConfig) inspect(p Profile) NodeStatus {
	s := NodeStatus{Managed: p.NodeID != "", Engine: p.Engine}
	if cfg.Pending {
		s.Issue = "pending"
		return s
	}
	if !s.Managed {
		switch {
		case cfg.Unavailable:
			s.Issue = "passwall"
			return s
		case cfg.SingBox:
			s.Engine = "sing-box"
		case cfg.Xray:
			s.Engine = "Xray"
		default:
			s.Issue = "engine"
		}
	}
	for name, values := range cfg.Sections {
		if name == p.NodeID {
			continue
		}
		if values[".type"] == "nodes" && values["remarks"] == "RDP Broker" && !s.Managed {
			s.Issue = "foreign"
			return s
		}
		if s.Managed && referencesNode(values, p.NodeID) {
			s.InUse = true
		}
	}
	if !s.Managed {
		return s
	}
	if !localNodeID.MatchString(p.NodeID) || (p.Engine != "Xray" && p.Engine != "sing-box") {
		s.Issue = "foreign"
		return s
	}
	row, ok := cfg.Sections[p.NodeID]
	if !ok {
		s.Issue = "deleted"
		return s
	}
	fields := NodeChange{ID: p.NodeID, Engine: p.Engine, Port: p.Port}.options()
	if row[".type"] != "nodes" {
		s.Issue = "foreign"
		return s
	}
	for k, v := range fields {
		if row[k] != v {
			s.Issue = "foreign"
			return s
		}
	}
	for k := range row {
		if _, known := fields[k]; !known && !strings.HasPrefix(k, ".") {
			s.Issue = "foreign"
			return s
		}
	}
	if cfg.Unavailable {
		s.Issue = "passwall_removed"
	} else if (p.Engine == "Xray" && !cfg.Xray) || (p.Engine == "sing-box" && !cfg.SingBox) {
		s.Issue = "engine"
	}
	return s
}

func referencesNode(val any, nodeID string) bool {
	switch v := val.(type) {
	case string:
		if v == nodeID {
			return true
		}
		for _, tok := range strings.FieldsFunc(v, func(r rune) bool {
			return r == ' ' || r == ',' || r == '\t'
		}) {
			if tok == nodeID {
				return true
			}
		}
	case []string:
		for _, elem := range v {
			if referencesNode(elem, nodeID) {
				return true
			}
		}
	case []any:
		for _, elem := range v {
			if referencesNode(elem, nodeID) {
				return true
			}
		}
	case map[string]any:
		for k, elem := range v {
			if k == "remarks" || strings.HasPrefix(k, ".") {
				continue
			}
			if referencesNode(elem, nodeID) {
				return true
			}
		}
	}
	return false
}

// A missing program does not prevent removal of a verified, unused
// registration. A failed read, pending edits and unknown ownership do.
func (s NodeStatus) removable() bool {
	return !s.InUse && (s.Issue == "" || s.Issue == "engine" || s.Issue == "passwall_removed")
}

func (c Controller) nodeStatus(ctx context.Context, p Profile) NodeStatus {
	if c.Network != nil {
		if cfg, err := c.Network.Load(ctx); err == nil {
			return cfg.inspect(p)
		}
	}
	return NodeStatus{Managed: p.NodeID != "", Issue: "passwall"}
}

// planNode runs before touching the service. The OS adapter repeats the
// ownership and reference checks immediately before committing its delta.
func (c Controller) planNode(ctx context.Context, old Profile, next *Profile, add bool) (NodeChange, string) {
	if old.NodeID == "" && !add {
		return NodeChange{}, ""
	}
	state := c.nodeStatus(ctx, old)
	remove := next.Link == ""
	if state.InUse && (remove || next.Port != old.Port) {
		return NodeChange{}, "node_in_use"
	}
	if state.Issue != "" {
		if remove && state.Issue == "deleted" {
			return NodeChange{}, ""
		}
		if !remove || !state.removable() {
			return NodeChange{}, state.Issue
		}
	}
	ch := NodeChange{ID: old.NodeID, Engine: state.Engine, PreviousPort: old.Port, Port: next.Port, Remove: remove}
	if remove {
		return ch, ""
	}
	if !state.Managed {
		ch.ID = "rdpb" + strings.ToLower(rand.Text()[:12])
		ch.PreviousPort = 0
	}
	next.NodeID = ch.ID
	next.Engine = ch.Engine
	if state.Managed && next.Port == old.Port {
		return NodeChange{}, ""
	}
	return ch, ""
}

var errNodeConflict = errors.New("PassWall settings changed during apply")

func (ch NodeChange) check(cfg PassWallConfig) error {
	if !localNodeID.MatchString(ch.ID) || (ch.Engine != "Xray" && ch.Engine != "sing-box") {
		return errNodeConflict
	}
	if !ch.Remove && (ch.Port < 1024 || ch.Port > 65535) {
		return errNodeConflict
	}
	if ch.PreviousPort == 0 {
		if _, ok := cfg.Sections[ch.ID]; ok || ch.Remove {
			return errNodeConflict
		}
		current := cfg.inspect(Profile{})
		if current.Issue != "" || current.Engine != ch.Engine {
			return errNodeConflict
		}
		return nil
	}
	info := cfg.inspect(Profile{NodeID: ch.ID, Engine: ch.Engine, Port: ch.PreviousPort})
	if info.InUse || (info.Issue != "" && !(ch.Remove && info.removable())) {
		return errNodeConflict
	}
	return nil
}
