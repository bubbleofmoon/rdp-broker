package router

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// Supervisor is the router OS boundary. Start returns only after an
// authenticated connection and Stop waits for that instance to leave.
type Supervisor interface {
	Status(context.Context) (Status, error)
	Stop(context.Context) error
	Start(context.Context) error
	Boot(context.Context, bool) error
}

type Controller struct {
	Network NodeStore
	Store   Store
	Service Supervisor
}

// Request never goes to a system command or a log.
type Request struct {
	Node     bool   `json:"node"`
	Link     string `json:"link"`
	Port     int    `json:"port"`
	Boot     bool   `json:"boot"`
	Confirm  bool   `json:"confirm"`
	Revision string `json:"revision"`
}

type Reply struct {
	PassWall NodeStatus `json:"passwall"`
	Status
	OK             bool   `json:"ok"`
	Error          string `json:"error,omitempty"`
	Revision       string `json:"revision,omitempty"`
	Configured     bool   `json:"configured"`
	ConfiguredPort int    `json:"configured_port"`
	Boot           bool   `json:"boot"`
	Endpoint       string `json:"endpoint,omitempty"`
}

func failed(reason string) Reply { return Reply{Error: reason} }

// Read-only requests never create a profile directory. Mutations serialize
// across rpcd instances and check the revision the operator actually saw.
func (c Controller) Call(ctx context.Context, action string, r Request) Reply {
	switch action {
	case "status", "preview":
	case "apply", "start", "stop", "restart", "forget":
		if !r.Confirm {
			return failed("confirmation_required")
		}
		if _, err := securefile.EnsurePrivateDir(c.Store.Dir); err != nil {
			return failed("storage")
		}
		lock, err := securefile.AcquireFileLock(filepath.Join(c.Store.Dir, "change.lock"))
		if err != nil {
			return failed("busy")
		}
		defer lock.Release()
	default:
		return failed("unknown_action")
	}
	old, err := c.Store.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return failed("storage")
	}
	if action != "status" && r.Revision != old.Revision {
		return failed("changed")
	}
	if action == "apply" || action == "preview" {
		next := Profile{Link: proto.TrimConnectionLink(r.Link), Port: r.Port, Boot: r.Boot}
		if r.Link == "" {
			next.Link = old.Link
		}
		link, err := next.connection()
		if errors.Is(err, ErrPort) {
			return failed("invalid_port")
		}
		if err != nil {
			return failed("invalid_link")
		}
		node, issue := c.planNode(ctx, old, &next, r.Node)
		if issue != "" {
			return failed(issue)
		}
		if action == "preview" {
			return Reply{OK: true, Endpoint: link.ServerAddr, ConfiguredPort: next.Port, Boot: next.Boot, Revision: old.Revision, PassWall: NodeStatus{Managed: next.NodeID != "", Engine: next.Engine}}
		}
		return c.apply(ctx, old, next, node)
	}
	if action == "status" {
		return c.view(ctx, old)
	}
	if old.Link == "" {
		return failed("not_configured")
	}
	if action == "forget" {
		var empty Profile
		node, issue := c.planNode(ctx, old, &empty, false)
		if issue != "" {
			return failed(issue)
		}
		return c.apply(ctx, old, empty, node)
	}
	live, err := c.Service.Status(ctx)
	if err != nil {
		return failed("status")
	}
	if live.PID != 0 && old.Port != live.Port {
		return failed("changed")
	}
	if action == "stop" || action == "restart" {
		if live.PID != 0 && c.Service.Stop(ctx) != nil {
			return failed("stop")
		}
		live = Status{}
	}
	if action != "stop" && live.PID == 0 {
		if client.CheckLocalPort(old.Address()) != nil {
			return failed("port_in_use")
		}
		if c.Service.Start(ctx) != nil {
			// procd may have launched a process before the readiness check
			// failed. Don't leave a manual start retrying after reporting failure.
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if c.Service.Stop(cleanup) != nil {
				return failed("stop")
			}
			return failed("start")
		}
	}
	return c.view(ctx, old)
}

func (c Controller) view(ctx context.Context, p Profile) Reply {
	r := Reply{OK: true, PassWall: c.nodeStatus(ctx, p), Configured: p.Link != "", Boot: p.Boot, Revision: p.Revision, ConfiguredPort: p.Port}
	if !r.Configured {
		r.ConfiguredPort = DefaultPort
		r.State = "stopped"
		return r
	}
	state, err := c.Service.Status(ctx)
	if err != nil {
		r.State = "unknown"
		r.Error = "status"
		r.OK = false
		return r
	}
	r.Status = state
	return r
}

func (s Store) replace(p Profile) error {
	if p.Link != "" {
		return s.Save(p)
	}
	if _, err := s.Load(); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if os.Remove(s.path()) != nil {
		return ErrStorage
	}
	return nil
}

func (c Controller) apply(ctx context.Context, old, next Profile, node NodeChange) Reply {
	live, err := c.Service.Status(ctx)
	if err != nil {
		return failed("status")
	}
	active := live.PID != 0
	if active && (old.Link == "" || old.Port != live.Port) {
		return failed("changed")
	}
	remove := next.Link == ""
	restart := !remove && (!active || old.Port != next.Port || old.Link != next.Link)
	if restart && (!active || live.Port != next.Port) && client.CheckLocalPort(next.Address()) != nil {
		return failed("port_in_use")
	}
	stopped := active && (remove || restart)
	if stopped && c.Service.Stop(ctx) != nil {
		return failed("stop")
	}
	var written, attempted bool
	undo := func(reason string) Reply {
		// Finish recovery even when the submitting browser went away.
		rollback, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if attempted && c.Service.Stop(rollback) != nil {
			return failed("rollback")
		}
		if written && c.Store.replace(old) != nil {
			return failed("rollback")
		}
		bootErr := c.Service.Boot(rollback, old.Boot)
		if stopped && c.Service.Start(rollback) != nil {
			return failed("rollback")
		}
		if bootErr != nil {
			return failed("rollback")
		}
		return failed(reason)
	}
	if !remove {
		next.Revision = rand.Text()
	}
	if c.Store.replace(next) != nil {
		return undo("storage")
	}
	written = true
	if c.Service.Boot(ctx, next.Boot) != nil {
		return undo("boot")
	}
	if restart {
		attempted = true
		if c.Service.Start(ctx) != nil {
			return undo("start")
		}
	}
	if node.ID != "" {
		if err := c.Network.Change(ctx, node); err != nil {
			if errors.Is(err, errNodeConflict) {
				return undo("changed")
			}
			return undo("node_failed")
		}
	}
	return c.view(ctx, next)
}
