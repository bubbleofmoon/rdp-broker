package router

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

const (
	binary     = "/usr/bin/rdp-broker-core"
	initScript = "/etc/init.d/rdp-broker"
	maxRequest = 32 << 10
)

func Methods() map[string]any {
	return map[string]any{
		"status":  struct{}{},
		"preview": Request{},
		"apply":   Request{},
		"start":   Request{},
		"stop":    Request{},
		"restart": Request{},
		"forget":  Request{},
	}
}

// Handle accepts the object rpcd provides over stdin. Never propagate
// raw parser errors, link contents or subprocess output to LuCI.
func (c Controller) Handle(ctx context.Context, method string, stdin io.Reader) []byte {
	data, err := io.ReadAll(io.LimitReader(stdin, maxRequest+1))
	if len(data) > maxRequest {
		return []byte(`{"ok":false,"error":"invalid_request"}`)
	}
	data = bytes.TrimSpace(data)
	if method == "status" && len(data) == 0 {
		data = []byte("{}")
	}
	var req Request
	reply := failed("invalid_request")
	if err == nil && len(data) > 0 && data[0] == '{' && json.Unmarshal(data, &req) == nil &&
		(method != "preview" && method != "apply" || completeSettings(data)) {
		reply = c.Call(ctx, method, req)
	}
	encoded, _ := json.Marshal(reply)
	return encoded
}

// An explicit empty link means reuse, and explicit false means off. JSON
// null and absent fields must not silently take either meaning.
func completeSettings(data []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return false
	}
	for _, name := range []string{"link", "port", "boot", "node"} {
		if value := fields[name]; len(value) == 0 || string(value) == "null" {
			return false
		}
	}
	return true
}

type Procd struct{}

// Status runs the authenticated lookup as the unprivileged service
// account, even for a request from an administrative LuCI session.
func (Procd) Status(ctx context.Context) (Status, error) {
	var s Status
	b, err := exec.CommandContext(ctx, binary, "status").Output()
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &s) != nil {
		return Status{}, ErrStatus
	}
	return s, nil
}

func (Procd) Boot(ctx context.Context, on bool) error {
	action := "disable"
	if on {
		action = "enable"
	}
	return exec.CommandContext(ctx, initScript, action).Run()
}

func (p Procd) Start(ctx context.Context) error {
	if err := exec.CommandContext(ctx, initScript, "start").Run(); err != nil {
		return err
	}
	return p.wait(ctx, true, 9*time.Second)
}
func (p Procd) Stop(ctx context.Context) error {
	err := exec.CommandContext(ctx, initScript, "stop").Run()
	if err != nil {
		if s, e := p.Status(ctx); e != nil || s.PID != 0 {
			return err
		}
	}
	return p.wait(ctx, false, 4*time.Second)
}
func (p Procd) wait(ctx context.Context, wantUp bool, limit time.Duration) error {
	check, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		status, err := p.Status(check)
		if err == nil {
			if !wantUp && status.State == "stopped" || wantUp && status.State == "connected" {
				return nil
			}
			if wantUp && status.State == "error" && status.Failure == proto.ErrCatCertPin {
				return errors.New("server identity mismatch")
			}
		}
		select {
		case <-check.Done():
			return check.Err()
		case <-tick.C:
		}
	}
}
