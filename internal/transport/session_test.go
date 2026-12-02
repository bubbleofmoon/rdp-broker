package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func TestOpenServerAndDialClientSessionWithRelay(t *testing.T) {
	t.Parallel()

	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	grant := proto.SessionGrant{
		Version:   proto.GrantVersion,
		SessionID: 0x11223344,
	}

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, grant, log.New(io.Discard, "", 0))
		if err != nil {
			t.Errorf("OpenServerSession: %v", err)
			return
		}
		defer ss.Close()
		ss.Serve(func(stream net.Conn, target string) {
			defer stream.Close()
			if target != "10.0.0.1:80" {
				_ = proto.WriteProxyDialStatus(stream, false)
				return
			}
			_ = proto.WriteProxyDialStatus(stream, true)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Errorf("listen: %v", err)
				return
			}
			defer ln.Close()
			go func() {
				b, err := ln.Accept()
				if err != nil {
					return
				}
				defer b.Close()
				buf, _ := io.ReadAll(b)
				_, _ = b.Write(bytes.ToUpper(buf))
			}()
			a, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Errorf("dial: %v", err)
				return
			}
			defer a.Close()
			Relay(stream, a)
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	var logBuf bytes.Buffer
	cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		TCPRTT:     15 * time.Millisecond,
		Logger:     log.New(&logBuf, "", 0),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer cs.Close()

	if cs.SessionID() != 0x11223344 {
		t.Fatalf("SessionID = %#x, want 0x11223344", cs.SessionID())
	}
	if cs.TCPRTT() != 15*time.Millisecond {
		t.Fatalf("TCPRTT = %v, want 15ms", cs.TCPRTT())
	}
	if cs.IsClosed() {
		t.Fatal("IsClosed() = true immediately after dial")
	}
	if !strings.Contains(logBuf.String(), "transport=TCP") {
		t.Fatalf("dial log = %q, want transport=TCP", logBuf.String())
	}

	// 1. Target unreachable returns ErrTargetUnreachable without closing the session.
	if _, err := cs.OpenProxyStream(context.Background(), []byte{0x01, 10, 0, 0, 2, 0x00, 0x50}); !errors.Is(err, proto.ErrTargetUnreachable) {
		t.Fatalf("unreachable err = %v, want ErrTargetUnreachable", err)
	}
	if cs.IsClosed() {
		t.Fatal("session closed after ErrTargetUnreachable")
	}

	// 2. Reachable target relays with half-close propagation over TCP smux.
	s, err := cs.OpenProxyStream(context.Background(), []byte{0x01, 10, 0, 0, 1, 0x00, 0x50})
	if err != nil {
		t.Fatalf("OpenProxyStream: %v", err)
	}
	_, _ = s.Write([]byte("hello"))
	if cw, ok := s.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(s)
	_ = s.Close()
	if err != nil || string(got) != "HELLO" {
		t.Fatalf("relay got %q err=%v, want HELLO", got, err)
	}

	_ = cs.Close()
	if !cs.IsClosed() {
		t.Fatal("IsClosed() = false after Close")
	}
	_ = cSide.Close()
	_ = sSide.Close()
	<-srvDone
}

func TestOpenProxyStreamContextCancellationAndTimeout(t *testing.T) {
	t.Parallel()

	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0x55667788}
	releaseHandlers := make(chan struct{})

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, grant, log.New(io.Discard, "", 0))
		if err != nil {
			return
		}
		defer ss.Close()
		ss.Serve(func(stream net.Conn, _ string) {
			defer stream.Close()
			// Deliberately stall before WriteProxyDialStatus.
			<-releaseHandlers
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer cs.Close()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}

	// 1. Caller cancellation aborts stalled dial status wait promptly.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	start := time.Now()
	if _, err := cs.OpenProxyStream(ctx, rawAddr); err == nil {
		t.Fatal("expected error when OpenProxyStream context is canceled")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("OpenProxyStream cancellation took too long: %v", time.Since(start))
	}

	// 2. Caller deadline aborts stalled dial status wait promptly.
	dCtx, dCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer dCancel()
	start = time.Now()
	if _, err := cs.OpenProxyStream(dCtx, rawAddr); err == nil {
		t.Fatal("expected error when OpenProxyStream context times out")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("OpenProxyStream deadline took too long: %v", time.Since(start))
	}

	close(releaseHandlers)
	_ = cs.Close()
	_ = cSide.Close()
	_ = sSide.Close()
	<-srvDone
}

func TestServerSessionEnforcesMaxConcurrentStreams(t *testing.T) {
	t.Parallel()

	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0x99887766}
	release := make(chan struct{})
	var active atomic.Int32
	var reachedCap sync.WaitGroup
	reachedCap.Add(DefaultMaxConcurrentStreams)

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, grant, log.New(io.Discard, "", 0))
		if err != nil {
			return
		}
		defer ss.Close()
		ss.Serve(func(stream net.Conn, _ string) {
			defer stream.Close()
			_ = proto.WriteProxyDialStatus(stream, true)
			if active.Add(1) <= DefaultMaxConcurrentStreams {
				reachedCap.Done()
			}
			<-release
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer cs.Close()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}
	opened := make([]net.Conn, 0, DefaultMaxConcurrentStreams)
	for i := 0; i < DefaultMaxConcurrentStreams; i++ {
		s, err := cs.OpenProxyStream(context.Background(), rawAddr)
		if err != nil {
			t.Fatalf("OpenProxyStream(%d): %v", i, err)
		}
		opened = append(opened, s)
	}
	reachedCap.Wait()

	// Stream #257 must be rejected/closed immediately while 256 streams are active.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if extra, err := cs.OpenProxyStream(ctx, rawAddr); err == nil {
		_ = extra.Close()
		t.Fatalf("expected excess stream beyond %d to be rejected", DefaultMaxConcurrentStreams)
	}

	// Releasing held streams allows new streams again.
	close(release)
	for _, s := range opened {
		_ = s.Close()
	}

	_ = cs.Close()
	_ = cSide.Close()
	_ = sSide.Close()
	<-srvDone
}

type stallWriteConn struct {
	net.Conn
	stall   atomic.Bool
	unblock chan struct{}
	sawFIN  atomic.Bool
}

func (s *stallWriteConn) Write(p []byte) (int, error) {
	if s.stall.Load() {
		<-s.unblock
	}
	if len(p) >= 2 && p[1] == 1 { // smux cmdFIN emitted by stream.Close()
		s.sawFIN.Store(true)
	}
	return s.Conn.Write(p)
}

func TestOpenProxyStreamAbortsStalledOpenStreamAndClosesOrphan(t *testing.T) {
	t.Parallel()

	cRaw, sSide := net.Pipe()
	defer cRaw.Close()
	defer sSide.Close()

	cSide := &stallWriteConn{
		Conn:    cRaw,
		unblock: make(chan struct{}),
	}

	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0x12345678}

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, grant, log.New(io.Discard, "", 0))
		if err != nil {
			return
		}
		defer ss.Close()
		ss.Serve(func(stream net.Conn, _ string) {
			_ = proto.WriteProxyDialStatus(stream, true)
			_ = stream.Close()
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer cs.Close()

	// Stall underlying writes so smux.OpenStream blocks instead of returning immediately.
	cSide.stall.Store(true)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = cs.OpenProxyStream(ctx, []byte{0x01, 10, 0, 0, 1, 0x00, 0x50})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("OpenProxyStream err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("OpenProxyStream waited %v on stalled OpenStream, want prompt timeout", elapsed)
	}

	// Unblock underlying write so OpenStream finishes returning the stream; OpenProxyStream's
	// cleanup goroutine must close the orphaned stream (emitting cmdFIN) rather than leaking it.
	cSide.stall.Store(false)
	close(cSide.unblock)

	deadline := time.Now().Add(2 * time.Second)
	for !cSide.sawFIN.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !cSide.sawFIN.Load() {
		t.Fatal("orphaned stream was not closed after OpenStream returned post-timeout")
	}

	// Session remains usable for subsequent streams.
	s2, err := cs.OpenProxyStream(context.Background(), []byte{0x01, 10, 0, 0, 1, 0x00, 0x50})
	if err != nil {
		t.Fatalf("subsequent OpenProxyStream failed: %v", err)
	}
	_ = s2.Close()

	_ = cs.Close()
	_ = cRaw.Close()
	_ = sSide.Close()
	<-srvDone
}

func TestOpenProxyStreamCleanupDoesNotStallPastDeadline(t *testing.T) {
	t.Parallel()

	cRaw, sSide := net.Pipe()
	defer cRaw.Close()
	defer sSide.Close()

	cSide := &stallWriteConn{
		Conn:    cRaw,
		unblock: make(chan struct{}),
	}
	var unblockOnce sync.Once
	unblock := func() {
		unblockOnce.Do(func() {
			cSide.stall.Store(false)
			close(cSide.unblock)
		})
	}
	defer unblock()

	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0x87654321}

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, grant, log.New(io.Discard, "", 0))
		if err != nil {
			return
		}
		defer ss.Close()
		ss.Serve(func(stream net.Conn, _ string) {
			// OpenStream and WriteProxyHeader have succeeded; now stall client writes
			// while withholding dial status so ReadProxyDialStatus hits dialCtx deadline
			// and cleanup stream.Close() tries to write cmdFIN on the stalled conn.
			cSide.stall.Store(true)
			<-cSide.unblock
			_ = stream.Close()
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer cs.Close()

	// Safety fuse so buggy synchronous stream.Close() fails in ~1.5s instead of 30s.
	safety := time.AfterFunc(1500*time.Millisecond, unblock)
	defer safety.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = cs.OpenProxyStream(ctx, []byte{0x01, 10, 0, 0, 1, 0x00, 0x50})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error when ReadProxyDialStatus times out")
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("OpenProxyStream cleanup stalled %v past 50ms dialCtx deadline", elapsed)
	}
	safety.Stop()

	// Unblock transport and confirm async cleanup finishes emitting cmdFIN cleanly.
	unblock()
	deadline := time.Now().Add(2 * time.Second)
	for !cSide.sawFIN.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !cSide.sawFIN.Load() {
		t.Fatal("aborted stream was not closed after transport unblocked")
	}

	_ = cs.Close()
	_ = cRaw.Close()
	_ = sSide.Close()
	<-srvDone
}
