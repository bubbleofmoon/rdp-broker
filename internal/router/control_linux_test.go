package router_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/router"
)

// Stand in for procd only. Read the actual saved profile on each launch.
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
