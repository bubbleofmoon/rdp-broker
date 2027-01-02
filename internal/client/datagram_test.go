package client

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

func TestDatagramQueueDropsStalePacketsWithoutByteDrift(t *testing.T) {
	t.Parallel()

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	received := make(chan []byte, 8)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		grant := proto.SessionGrant{Version: proto.GrantVersion, Flags: proto.GrantUDP, SessionID: 77}
		ss, err := transport.OpenServerSession(sConn, grant, slog.New(slog.DiscardHandler))
		if err != nil {
			return
		}
		defer ss.Close()
		ss.ServeStreams(nil, func(stream net.Conn, _ string) {
			defer stream.Close()
			if err := proto.WriteProxyDialStatus(stream, true); err != nil {
				return
			}
			buf := make([]byte, proto.MaxDatagram)
			for {
				n, err := proto.ReadDatagram(stream, buf)
				if err != nil {
					return
				}
				received <- bytes.Clone(buf[:n])
				if err := proto.WriteDatagram(stream, buf[:n]); err != nil {
					return
				}
			}
		}, nil)
	}()

	gotGrant, err := proto.ReadSessionGrant(cConn)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := transport.DialClientSession(cConn, gotGrant, transport.ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer cs.Close()

	tun := transport.NewTunnel(transport.TunnelOptions{
		ServerAddr: "127.0.0.1:3389",
		PoolSize:   1,
		Logger:     slog.New(slog.DiscardHandler),
		DialSession: func(context.Context) (*transport.ClientSession, proto.ErrorCategory, error) {
			return cs, "", nil
		},
	})
	defer tun.Close()

	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()

	peerSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peerSock.Close()

	c := &Client{
		tunnel:        tun,
		activeStreams: make(map[uint64]*activeStream),
		closed:        make(chan struct{}),
		udpFlows:      make(chan struct{}, maxUDPFlows),
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	assoc := &udpAssociation{
		client: c,
		socket: sock,
		source: peerSock.LocalAddr().(*net.UDPAddr).AddrPort(),
		ctx:    ctx,
		idle:   5 * time.Second,
		queues: make(map[string]*datagramQueue),
	}

	rawAddr, err := proto.EncodeSOCKS5Addr("127.0.0.1:5353")
	if err != nil {
		t.Fatal(err)
	}

	q := &datagramQueue{packets: make(chan queuedDatagram, udpQueueDepth)}
	stale1 := bytes.Repeat([]byte("S"), 4096)
	stale2 := bytes.Repeat([]byte("T"), 8192)
	fresh1 := []byte("fresh-packet-1")
	fresh2 := []byte("fresh-packet-2")

	now := time.Now()
	enqueueItem := func(payload []byte, at time.Time) {
		q.bytes.Add(int64(len(payload)))
		q.packets <- queuedDatagram{payload: payload, enqueuedAt: at}
	}
	enqueueItem(stale1, now.Add(-maxDatagramQueueAge-500*time.Millisecond))
	enqueueItem(stale2, now.Add(-maxDatagramQueueAge-200*time.Millisecond))
	enqueueItem(fresh1, now)
	enqueueItem(fresh2, now)

	done := make(chan struct{})
	go func() {
		defer close(done)
		assoc.forward(rawAddr, q)
	}()

	for i, want := range [][]byte{fresh1, fresh2} {
		select {
		case got := <-received:
			if !bytes.Equal(got, want) {
				t.Fatalf("received[%d] = %q, want %q", i, got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for fresh packet %d", i)
		}
		// Verify reply arrives on peerSock as well.
		_ = peerSock.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 2048)
		n, _, err := peerSock.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("peerSock read %d: %v", i, err)
		}
		_, payload, err := proto.SplitSOCKSDatagram(buf[:n])
		if err != nil || !bytes.Equal(payload, want) {
			t.Fatalf("echoed UDP payload[%d] = %q err=%v, want %q", i, payload, err, want)
		}
	}

	// Ensure byte accounting returned cleanly to 0 after dropping stale packets and sending fresh ones.
	deadline := time.Now().Add(time.Second)
	for q.bytes.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := q.bytes.Load(); got != 0 {
		t.Fatalf("q.bytes = %d after draining stale + fresh packets, want 0", got)
	}

	// Verify capacity was reclaimed: enqueueing a large fresh packet up to maxQueueBytes succeeds.
	bigFresh := bytes.Repeat([]byte("F"), 32<<10)
	enqueueItem(bigFresh, time.Now())
	select {
	case got := <-received:
		if !bytes.Equal(got, bigFresh) {
			t.Fatalf("bigFresh mismatch: got %d bytes", len(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bigFresh after stale drop reclaimed queue budget")
	}
	for q.bytes.Load() != 0 && time.Now().Before(time.Now().Add(time.Second)) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := q.bytes.Load(); got != 0 {
		t.Fatalf("q.bytes = %d after bigFresh, want 0", got)
	}

	// Ensure no unexpected stale packets slipped through.
	select {
	case extra := <-received:
		t.Fatalf("unexpected stale packet delivered: len=%d", len(extra))
	default:
	}

	cancel()
	<-done
	_ = cs.Close()
	_ = cConn.Close()
	_ = sConn.Close()
	<-srvDone
	_ = io.EOF
}
