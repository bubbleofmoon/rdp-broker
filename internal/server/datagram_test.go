package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

type expiredLookup struct{}

func (expiredLookup) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	<-ctx.Done()
	// Make the resolver return after both simultaneous deadline callbacks.
	time.Sleep(time.Millisecond)
	return nil, ctx.Err()
}

func TestUDPStatusSurvivesResolverTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A full dial timeout must still produce the one-byte destination
		// refusal. Observe the stream, without relying on wall-clock timing.
		client, stream := net.Pipe()
		defer client.Close()
		s := &Server{
			egress:      newEgressDialer(egressDialerOptions{Resolver: expiredLookup{}}),
			datagramSem: make(chan struct{}, 1),
		}
		go s.handleDatagrams(t.Context(), stream, "timeout.invalid:1234", nil)
		if err := proto.ReadProxyDialStatus(client); !errors.Is(err, proto.ErrTargetUnreachable) {
			t.Fatalf("resolver timeout lost its status response: %v", err)
		}
	})
}
