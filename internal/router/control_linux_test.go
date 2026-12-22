package router_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/router"
)

// Stand in for procd only. Read the actual connection profile on each launch.
type service struct {
	store       router.Store
	running     int
	boots       bool
	blockedPort int
}

func (s *service) Status(context.Context) (router.Status, error) {
	if s.running == 0 {
		return router.Status{State: "stopped"}, nil
	}
	return router.Status{State: "connected", PID: 401, Port: s.running, UDP: "available"}, nil
}
func (s *service) Stop(context.Context) error { s.running = 0; return nil }
func (s *service) Start(context.Context) error {
	cfg, err := s.store.Load()
	if err != nil {
		return err
	}
	if cfg.Port == s.blockedPort {
		return errors.New("should never expose service details")
	}
	s.running = cfg.Port
	return nil
}
func (s *service) Boot(_ context.Context, enable bool) error { s.boots = enable; return nil }

func controller(t *testing.T) (router.Controller, *service, router.Request) {
	t.Helper()
	store := router.Store{Dir: t.TempDir()}
	svc := &service{store: store}
	return router.Controller{Store: store, Service: svc}, svc, router.Request{
		Link: "rdpbroker://never-echo-private@router.example:3389?pin=" + strings.Repeat("e", 64),
		Port: testPort(t), Boot: true,
	}
}
func safeReply(t *testing.T, r router.Reply) {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil || strings.Contains(string(b), "never-echo-private") || strings.Contains(string(b), "rdpbroker://") || strings.Contains(string(b), "should never expose") || strings.Contains(string(b), strings.Repeat("e", 64)) {
		t.Fatal("unsafe response")
	}
}

func TestRouterApplyAndRecovery(t *testing.T) {
	api, svc, in := controller(t)
	ctx := t.Context()
	preview := api.Call(ctx, "preview", in)
	safeReply(t, preview)
	if !preview.OK || preview.Endpoint != "router.example:3389" {
		t.Fatal("safe endpoint preview missing")
	}
	if api.Call(ctx, "apply", in).OK || svc.boots || svc.running != 0 {
		t.Fatal("unconfirmed change")
	}
	if _, err := api.Store.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preview or cancellation persisted data")
	}
	in.Confirm = true
	got := api.Call(ctx, "apply", in)
	safeReply(t, got)
	if !got.OK || !got.Boot || !got.Configured || got.Revision == "" || got.State != "connected" || svc.running != in.Port || !svc.boots {
		t.Fatalf("save failed: %+v", got)
	}
	if api.Call(ctx, "stop", in).OK || svc.running != in.Port {
		t.Fatal("accepted stale settings")
	}
	old, err := api.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	in.Revision = got.Revision
	in.Link = ""
	in.Boot = false
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	in.Port = l.Addr().(*net.TCPAddr).Port
	if api.Call(ctx, "apply", in).OK || svc.running != old.Port || !svc.boots {
		t.Fatal("port conflict disturbed existing connection")
	}
	in.Port = testPort(t)
	for in.Port == old.Port {
		in.Port = testPort(t)
	}
	svc.blockedPort = in.Port
	failed := api.Call(ctx, "apply", in)
	safeReply(t, failed)
	if failed.OK || svc.running != old.Port || !svc.boots {
		t.Fatal("failed activation lost previous service")
	}
	if current, err := api.Store.Load(); err != nil || current != old {
		t.Fatal("rollback lost settings")
	}
	svc.blockedPort = 0
	got = api.Call(ctx, "apply", in)
	if !got.OK || svc.boots || svc.running != in.Port {
		t.Fatalf("reuse and replace failed: %+v", got)
	}
	if cfg, err := api.Store.Load(); err != nil || cfg.Link != old.Link {
		t.Fatal("saved link not preserved")
	}
	in.Revision = got.Revision
	for _, action := range []string{"stop", "start", "restart", "forget"} {
		out := api.Call(ctx, action, in)
		if !out.OK {
			t.Fatalf("%s failed: %+v", action, out)
		}
		safeReply(t, out)
	}
	if svc.running != 0 || svc.boots {
		t.Fatal("forget left service running")
	}
	if _, err := api.Store.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("forget left profile")
	}
}

func TestRouterRPCRejectsMalformedOrUnconfirmedRequests(t *testing.T) {
	api, svc, req := controller(t)
	ctx := t.Context()
	for _, body := range []string{
		"{", strings.Repeat("x", 32769),
		"{\"link\":\"never-echo-private\"}",
		"{\"confirm\":true,\"port\":65537}",
		"{\"confirm\":true,\"port\":1080,\"link\":\"bad://never-echo-private\"}",
	} {
		var r router.Reply
		if err := json.Unmarshal(api.Handle(ctx, "apply", strings.NewReader(body)), &r); err != nil || r.OK || r.Error == "" {
			t.Fatalf("RPC did not return a safe error %v", err)
		}
		safeReply(t, r)
	}
	if svc.running != 0 || svc.boots {
		t.Fatal("accepted malformed request")
	}
	req.Confirm = true
	input, _ := json.Marshal(req)
	var r router.Reply
	if err := json.Unmarshal(api.Handle(ctx, "apply", strings.NewReader(string(input))), &r); err != nil || !r.OK {
		t.Fatalf("RPC save failed %v %s", err, r.Error)
	}
	safeReply(t, r)
}

func TestRouterRPCPartialChangeKeepsWorkingConnection(t *testing.T) {
	api, svc, req := controller(t)
	req.Confirm = true
	saved := api.Call(t.Context(), "apply", req)
	if !saved.OK {
		t.Fatal("could not prepare saved configuration")
	}
	for _, field := range []string{"link", "boot", "node", "port"} {
		for _, omit := range []bool{true, false} {
			body := map[string]any{"link": "", "port": req.Port, "boot": false, "node": false, "revision": saved.Revision, "confirm": true}
			if omit {
				delete(body, field)
			} else {
				body[field] = nil
			}
			data, _ := json.Marshal(body)
			for _, action := range []string{"preview", "apply"} {
				var got router.Reply
				err := json.Unmarshal(api.Handle(t.Context(), action, strings.NewReader(string(data))), &got)
				if err != nil || got.OK || got.Error != "invalid_request" {
					t.Fatalf("%s accepted partial field %s (omitted %t)", action, field, omit)
				}
			}
		}
	}
	current, err := api.Store.Load()
	if err != nil || current.Revision != saved.Revision || svc.running != req.Port || !svc.boots {
		t.Fatal("partial save touched working connection")
	}
}

type failingStart struct{ *service }

func (s failingStart) Start(ctx context.Context) error {
	if err := s.service.Start(ctx); err != nil {
		return err
	}
	return errors.New("process exists but did not authenticate")
}

func TestRouterExplicitStartCleansUpAfterReadinessFailure(t *testing.T) {
	api, svc, r := controller(t)
	r.Confirm = true
	result := api.Call(t.Context(), "apply", r)
	r.Revision = result.Revision
	if !result.OK || !api.Call(t.Context(), "stop", r).OK {
		t.Fatal("prepare stopped client")
	}
	api.Service = failingStart{svc}
	if got := api.Call(t.Context(), "start", r); got.Error != "start" || svc.running != 0 {
		t.Fatal("a failed manual start left a new process running")
	}
	if got := api.Call(t.Context(), "status", router.Request{}); !got.OK || !got.Boot || got.State != "stopped" || got.Revision != r.Revision {
		t.Fatal("failed start changed the profile or boot preference")
	}
}

type policy struct {
	nodes       map[string]map[string]any
	busy        bool
	fail        bool
	edits       int
	unavailable bool
}

func (p *policy) Load(context.Context) (router.PassWallConfig, error) {
	return router.PassWallConfig{Sections: p.nodes, Xray: true, Pending: p.busy, Unavailable: p.unavailable}, nil
}
func (p *policy) Change(_ context.Context, change router.NodeChange) error {
	if p.fail {
		return errors.New("do not expose system failure details")
	}
	p.edits++
	if change.Remove {
		delete(p.nodes, change.ID)
		return nil
	}
	p.nodes[change.ID] = map[string]any{
		".type": "nodes", "type": "Xray", "protocol": "socks", "address": "127.0.0.1", "port": fmt.Sprint(change.Port),
		"remarks": "RDP Broker", "rdp_broker_id": change.ID,
	}
	return nil
}

func TestPassWallSingleNodeAndRemoval(t *testing.T) {
	api, svc, r := controller(t)
	policy := &policy{nodes: map[string]map[string]any{"global": {".type": "global", "node": "existing"}, "existing": {".type": "nodes", "remarks": "personal", "address": "example.test"}}}
	api.Network = policy
	r.Node = true
	ctx := t.Context()
	if p := api.Call(ctx, "preview", r); !p.OK || policy.edits != 0 {
		t.Fatal("preview must be read-only")
	}
	r.Confirm = true
	before := api.Call(ctx, "apply", r)
	if !before.OK || !before.PassWall.Managed || policy.edits != 1 || len(policy.nodes) != 3 {
		t.Fatalf("one new node expected: %+v", before)
	}
	safeReply(t, before)
	cfg, err := api.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	id := cfg.NodeID
	if id == "" || policy.nodes["global"]["node"] != "existing" {
		t.Fatal("unrelated policy touched")
	}
	r.Revision = before.Revision
	r.Link = ""
	after := api.Call(ctx, "apply", r)
	if !after.OK || policy.edits != 1 {
		t.Fatal("identical save rewrote node")
	}
	r.Revision = after.Revision
	policy.nodes["device"] = map[string]any{".type": "acl_rule", "node": id}
	if bad := api.Call(ctx, "forget", r); bad.Error != "node_in_use" || svc.running != cfg.Port {
		t.Fatalf("expected reference warning: %+v", bad)
	}
	delete(policy.nodes, "device")
	policy.busy = true
	if bad := api.Call(ctx, "forget", r); bad.Error != "pending" {
		t.Fatal("ignored pending edits")
	}
	policy.busy = false
	policy.nodes[id]["username"] = "another operator"
	if bad := api.Call(ctx, "forget", r); bad.Error != "foreign" {
		t.Fatal("removed changed node")
	}
	delete(policy.nodes[id], "username")
	policy.fail = true
	if bad := api.Call(ctx, "forget", r); bad.OK || svc.running != cfg.Port || !svc.boots {
		t.Fatal("lost previous service on node error")
	}
	policy.fail = false
	if result := api.Call(ctx, "forget", r); !result.OK || len(policy.nodes) != 2 || policy.nodes["existing"]["remarks"] != "personal" {
		t.Fatal("failed to remove only the owned node")
	}
}

func TestPassWallMissingDependencyAndForeignNode(t *testing.T) {
	api, svc, req := controller(t)
	req.Confirm = true
	req.Node = true
	ctx := t.Context()
	if got := api.Call(ctx, "apply", req); got.Error != "passwall" || svc.running != 0 {
		t.Fatal("missing PassWall should not change state")
	}
	policy := &policy{nodes: map[string]map[string]any{"foreign": {".type": "nodes", "remarks": "RDP Broker", "address": "other.example"}}}
	api.Network = policy
	if got := api.Call(ctx, "apply", req); got.Error != "foreign" || policy.edits != 0 || svc.running != 0 {
		t.Fatal("replaced a foreign node")
	}
	req.Node = false
	got := api.Call(ctx, "apply", req)
	if !got.OK || got.PassWall.Managed || policy.edits != 0 {
		t.Fatal("independent client installation must remain possible")
	}
	req.Revision = got.Revision
	req.Link = ""
	req.Node = true
	delete(policy.nodes, "foreign")
	got = api.Call(ctx, "apply", req)
	if !got.OK || !got.PassWall.Managed || policy.edits != 1 {
		t.Fatal("did not add node after setup")
	}
	cfg, err := api.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	req.Revision = got.Revision
	req.Port = testPort(t)
	for req.Port == cfg.Port {
		req.Port = testPort(t)
	}
	got = api.Call(ctx, "apply", req)
	if !got.OK || policy.edits != 2 || len(policy.nodes) != 1 || policy.nodes[cfg.NodeID]["port"] != fmt.Sprint(req.Port) {
		t.Fatal("port edit changed the node identity or missed its port")
	}
	req.Revision = got.Revision
	policy.nodes["group"] = map[string]any{".type": "nodes", "members": []string{"another", cfg.NodeID}}
	if r := api.Call(ctx, "forget", req); r.Error != "node_in_use" {
		t.Fatal("broke a group reference")
	}
}

func TestRemoveAfterPassWallIsUninstalled(t *testing.T) {
	for _, withFile := range []bool{true, false} {
		t.Run(fmt.Sprintf("retained_config_%t", withFile), func(t *testing.T) {
			api, svc, r := controller(t)
			p := &policy{nodes: map[string]map[string]any{"other": {".type": "nodes", "remarks": "untouched"}}}
			api.Network = p
			r.Node, r.Confirm = true, true
			ctx := t.Context()
			s := api.Call(ctx, "apply", r)
			if !s.OK || !s.PassWall.Managed {
				t.Fatal("expected a managed node")
			}
			cfg, err := api.Store.Load()
			if err != nil {
				t.Fatal(err)
			}
			r.Revision = s.Revision
			p.unavailable = true
			if withFile {
				p.nodes["device"] = map[string]any{".type": "acl_rule", "node": cfg.NodeID}
				if got := api.Call(ctx, "forget", r); got.Error != "node_in_use" || svc.running != r.Port {
					t.Fatal("a missing package must not bypass reference checks")
				}
				delete(p.nodes, "device")
				p.nodes[cfg.NodeID]["remarks"] = "manually edited"
				if got := api.Call(ctx, "forget", r); got.Error != "foreign" {
					t.Fatal("a missing package must not bypass ownership checks")
				}
				p.nodes[cfg.NodeID]["remarks"] = "RDP Broker"
				if got := api.Call(ctx, "apply", r); got.Error != "passwall_removed" {
					t.Fatal("allowed updating a node without PassWall")
				}
			} else {
				p.nodes = nil
			}
			if got := api.Call(ctx, "forget", r); !got.OK || got.Configured || svc.running != 0 || svc.boots {
				t.Fatal("could not clear a private connection after removing PassWall")
			}
			if withFile && (len(p.nodes) != 1 || p.nodes["other"]["remarks"] != "untouched") {
				t.Fatal("unexpected change to residual settings")
			}
			if !withFile && p.edits != 1 {
				t.Fatal("tried to recreate a removed configuration")
			}
			r.Revision = ""
			if got := api.Call(ctx, "apply", r); got.Error != "passwall" {
				t.Fatal("allowed creating a node after removal")
			}
		})
	}
}
