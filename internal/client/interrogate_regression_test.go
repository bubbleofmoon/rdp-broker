package client

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

type noopHistoryStore struct{}

func (noopHistoryStore) Load() ([]byte, error)     { return nil, nil }
func (noopHistoryStore) Save([]byte, []byte) error { return nil }

func TestDialContextTargetRefusalClassification(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	go func() {
		defer remote.Close()
		grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 17}
		server, err := transport.OpenServerSession(remote, grant, log)
		if err != nil {
			return
		}
		server.Serve(func(stream net.Conn, _ string) {
			defer stream.Close()
			_ = proto.WriteProxyDialStatus(stream, false)
		})
	}()
	grant, err := proto.ReadSessionGrant(local)
	if err != nil {
		t.Fatal(err)
	}
	rec := history.New(noopHistoryStore{}, history.Foreground)
	if _, err := rec.Manage(history.Enable); err != nil {
		t.Fatal(err)
	}
	c := New(Config{History: rec})
	c.tunnel.Close()
	c.tunnel = transport.NewTunnel(transport.TunnelOptions{
		PoolSize: 1,
		Logger:   log,
		DialSession: func(context.Context) (*transport.ClientSession, proto.ErrorCategory, error) {
			session, err := transport.DialClientSession(local, grant, transport.ClientSessionOptions{Logger: log})
			return session, "", err
		},
	})
	defer c.Close()
	if _, err = c.DialContext(t.Context(), "tcp", "127.0.0.1:80"); !errors.Is(err, proto.ErrTargetUnreachable) {
		t.Fatalf("expected target refusal, got %v", err)
	}
	streams, events := c.Snapshot().RecentStreams, rec.Snapshot().Events
	if len(streams) != 1 || len(events) != 2 {
		t.Fatalf("recent streams=%d history events=%d", len(streams), len(events))
	}
	if streams[0].Outcome != "unreachable" || events[1].Kind != history.Refused {
		t.Fatalf("got outcome=%q event=%q, want unreachable and %q", streams[0].Outcome, events[1].Kind, history.Refused)
	}
}
