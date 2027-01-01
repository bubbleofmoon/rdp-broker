package router

import (
	"context"
	"testing"
)

type stubPassWallPolicy struct{ PassWallConfig }

func (p stubPassWallPolicy) Load(context.Context) (PassWallConfig, error) {
	return p.PassWallConfig, nil
}

func (stubPassWallPolicy) Change(context.Context, NodeChange) error {
	panic("planning should never write")
}

func TestPassWallIgnoresUnrelatedRemarksReference(t *testing.T) {
	old := Profile{NodeID: "rdpbabcdefghijkl", Engine: "Xray", Port: 1080, Link: "saved"}
	ch := NodeChange{ID: old.NodeID, Engine: old.Engine, Port: old.Port}
	row := map[string]any{".type": "nodes"}
	for k, v := range ch.options() {
		row[k] = v
	}
	other := map[string]any{".type": "nodes", "remarks": "Backup of " + ch.ID, "address": "example.org"}
	cfg := PassWallConfig{Xray: true, Sections: map[string]map[string]any{
		ch.ID: row, "other": other,
	}}
	c := Controller{Network: stubPassWallPolicy{cfg}}
	plan := func(next Profile) string {
		_, issue := c.planNode(t.Context(), old, &next, false)
		return issue
	}
	if issue := plan(Profile{}); issue != "" {
		t.Fatalf("remarks falsely blocked removal: %s", issue)
	}
	if issue := plan(Profile{Link: old.Link, Port: 1081}); issue != "" {
		t.Fatalf("remarks falsely blocked port edit: %s", issue)
	}
	cfg.Sections["acl"] = map[string]any{".type": "acl_rule", "node": ch.ID}
	if issue := plan(Profile{}); issue != "node_in_use" {
		t.Fatalf("real ACL reference did not block removal: got %q", issue)
	}
	delete(cfg.Sections, "acl")
	cfg.Sections["group"] = map[string]any{".type": "nodes", "balancing_node": []any{"other", ch.ID}}
	if issue := plan(Profile{}); issue != "node_in_use" {
		t.Fatalf("list reference did not block removal: got %q", issue)
	}
}
