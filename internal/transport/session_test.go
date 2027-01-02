package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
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

	var srvLogBuf bytes.Buffer
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, grant, slog.New(slog.NewTextHandler(&srvLogBuf, nil)))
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
			RelayOptions{}.Relay(stream, a)
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	clientStore := obs.NewLogStore(obs.LogStoreOptions{Level: slog.LevelInfo})
	cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		TCPRTT:     15 * time.Millisecond,
		Logger:     clientStore.Logger("client"),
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
	entries := clientStore.Entries()
	if len(entries) != 1 {
		t.Fatalf("client log entries = %d, want 1: %+v", len(entries), entries)
	}
	if plain := entries[0].FormatPlain(); !strings.Contains(plain, "transport=TCP") || !strings.Contains(plain, "connected to") {
		t.Fatalf("dial log = %q, want connected to + transport=TCP", plain)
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
	if !strings.Contains(srvLogBuf.String(), "authenticated") || !strings.Contains(srvLogBuf.String(), "11223344") {
		t.Fatalf("server log = %q, want authenticated + sessionID", srvLogBuf.String())
	}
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
		ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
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
		Logger:     slog.New(slog.DiscardHandler),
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
		ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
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
		Logger:     slog.New(slog.DiscardHandler),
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
	stall     atomic.Bool
	unblock   chan struct{}
	entered   chan struct{}
	enterOnce sync.Once
	sawFIN    atomic.Bool
}

func (s *stallWriteConn) Write(p []byte) (int, error) {
	if s.stall.Load() {
		if s.entered != nil {
			s.enterOnce.Do(func() { close(s.entered) })
		}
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
		ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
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
		Logger:     slog.New(slog.DiscardHandler),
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
		ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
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
		Logger:     slog.New(slog.DiscardHandler),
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

func TestServerSessionServeBufferedReadAndPipelinedPayload(t *testing.T) {
	t.Parallel()

	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0x33445566}
	gotTypeCh := make(chan bool, 2)
	gotPayloadCh := make(chan string, 2)

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
		if err != nil {
			return
		}
		defer ss.Close()
		ss.Serve(func(stream net.Conn, target string) {
			defer stream.Close()
			_, isPrefix := stream.(*proto.PrefixConn)
			gotTypeCh <- isPrefix
			if err := proto.WriteProxyDialStatus(stream, true); err != nil {
				return
			}
			// Wait for client payload + half-close.
			data, _ := io.ReadAll(stream)
			gotPayloadCh <- string(data)
			_, _ = stream.Write([]byte("ACK"))
			if cw, ok := stream.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer cs.Close()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}

	// 1. Normal stream (no pipelined payload): handleProxy receives bare *smux.Stream (not *PrefixConn).
	s1, err := cs.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("OpenProxyStream: %v", err)
	}
	_, _ = s1.Write([]byte("ping1"))
	if cw, ok := s1.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	ack1, _ := io.ReadAll(s1)
	_ = s1.Close()
	if string(ack1) != "ACK" {
		t.Fatalf("ack1 = %q, want ACK", ack1)
	}
	if isPrefix := <-gotTypeCh; isPrefix {
		t.Fatal("expected bare stream without PrefixConn when br.Buffered() == 0")
	}
	if p := <-gotPayloadCh; p != "ping1" {
		t.Fatalf("payload1 = %q, want ping1", p)
	}

	// 2. Pipelined stream: header + payload written in a single Write before server parses header.
	s2, err := cs.tcpMux.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	var hdrBuf bytes.Buffer
	if err := proto.WriteProxyHeader(&hdrBuf, rawAddr); err != nil {
		t.Fatal(err)
	}
	const pipelined = "GET /pipelined HTTP/1.1\r\n"
	hdrBuf.WriteString(pipelined)
	if _, err := s2.Write(hdrBuf.Bytes()); err != nil {
		t.Fatalf("write pipelined header+payload: %v", err)
	}
	if err := s2.CloseWrite(); err != nil {
		t.Fatalf("s2.CloseWrite: %v", err)
	}
	if err := proto.ReadProxyDialStatus(s2); err != nil {
		t.Fatalf("ReadProxyDialStatus: %v", err)
	}
	ack2, _ := io.ReadAll(s2)
	_ = s2.Close()
	if string(ack2) != "ACK" {
		t.Fatalf("ack2 = %q, want ACK", ack2)
	}
	if isPrefix := <-gotTypeCh; !isPrefix {
		t.Fatal("expected *proto.PrefixConn when pipelined bytes were buffered during header read")
	}
	if p := <-gotPayloadCh; p != pipelined {
		t.Fatalf("pipelined payload = %q, want %q", p, pipelined)
	}

	_ = cs.Close()
	_ = cSide.Close()
	_ = sSide.Close()
	<-srvDone
}

func TestOpenProxyStreamZeroSteadyPathGoroutines(t *testing.T) {
	// Not parallel so runtime.NumGoroutine() stays deterministic.
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0x2468ace0}
	preSessionBaseline := runtime.NumGoroutine()

	handlerDone := make(chan struct{}, 8)
	var midGoroutines atomic.Int32
	var measureNext atomic.Bool

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
		if err != nil {
			return
		}
		defer ss.Close()
		ss.Serve(func(stream net.Conn, _ string) {
			defer func() {
				_ = stream.Close()
				handlerDone <- struct{}{}
			}()
			if measureNext.Load() {
				// Record goroutine count while OpenProxyStream is blocked in ReadProxyDialStatus.
				midGoroutines.Store(int32(runtime.NumGoroutine()))
			}
			_ = proto.WriteProxyDialStatus(stream, true)
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer cs.Close()

	rawAddr := []byte{0x01, 10, 0, 0, 1, 0x00, 0x50}

	// Warm up pool / smux / openLoop goroutines and wait for warm-up handler exit.
	warm, err := cs.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("warmup OpenProxyStream: %v", err)
	}
	_ = warm.Close()
	<-handlerDone
	time.Sleep(100 * time.Millisecond)

	steadyBaseline := runtime.NumGoroutine()
	measureNext.Store(true)
	s, err := cs.OpenProxyStream(context.Background(), rawAddr)
	if err != nil {
		t.Fatalf("measured OpenProxyStream: %v", err)
	}
	_ = s.Close()
	<-handlerDone

	// Only the single ServerSession.Serve stream handler (+1) should exist mid-call;
	// OpenProxyStream must spawn 0 per-stream goroutines on the steady path.
	if got := int(midGoroutines.Load()); got > steadyBaseline+1 {
		t.Fatalf("mid-OpenProxyStream goroutines = %d, steadyBaseline = %d (want <= %d; spawned %d per-stream goroutines)",
			got, steadyBaseline, steadyBaseline+1, got-(steadyBaseline+1))
	}

	_ = cs.Close()
	_ = cSide.Close()
	_ = sSide.Close()
	<-srvDone

	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > preSessionBaseline && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > preSessionBaseline {
		t.Fatalf("goroutine leak after ClientSession.Close: got %d, baseline %d", got, preSessionBaseline)
	}
}

func TestSmuxConfigBuffersAndClientSessionStreamCount(t *testing.T) {
	t.Parallel()

	cfg := newSmuxConfig()
	if cfg.Version != 2 {
		t.Fatalf("smux Version = %d, want 2", cfg.Version)
	}
	if cfg.MaxStreamBuffer != 4*1024*1024 {
		t.Fatalf("MaxStreamBuffer = %d, want %d (4 MiB)", cfg.MaxStreamBuffer, 4*1024*1024)
	}
	if cfg.MaxReceiveBuffer != 16*1024*1024 {
		t.Fatalf("MaxReceiveBuffer = %d, want %d (16 MiB)", cfg.MaxReceiveBuffer, 16*1024*1024)
	}

	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0x0a0b0c0d}
	release := make(chan struct{})
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
		if err != nil {
			return
		}
		defer ss.Close()
		ss.Serve(func(stream net.Conn, _ string) {
			defer stream.Close()
			_ = proto.WriteProxyDialStatus(stream, true)
			<-release
		})
	}()

	gotGrant, err := proto.ReadSessionGrant(cSide)
	if err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
		ServerAddr: "127.0.0.1:3389",
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("DialClientSession: %v", err)
	}
	defer cs.Close()

	if got := cs.numStreams(); got != 0 {
		t.Fatalf("initial numStreams = %d, want 0", got)
	}

	s1, err := cs.OpenProxyStream(context.Background(), []byte{0x01, 10, 0, 0, 1, 0x00, 0x50})
	if err != nil {
		t.Fatalf("OpenProxyStream: %v", err)
	}
	if got := cs.numStreams(); got != 1 {
		t.Fatalf("active numStreams = %d, want 1", got)
	}

	_ = s1.Close()
	if got := cs.numStreams(); got != 0 {
		t.Fatalf("after stream Close numStreams = %d, want 0", got)
	}

	// Closing the underlying server connection marks ClientSession closed.
	close(release)
	_ = sSide.Close()
	deadline := time.Now().Add(2 * time.Second)
	for !cs.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !cs.IsClosed() {
		t.Fatal("IsClosed() = false after underlying peer connection closed")
	}

	_ = cs.Close()
	_ = cSide.Close()
	<-srvDone
}

func TestServerSessionDoneClosesOnClose(t *testing.T) {
	t.Parallel()

	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	grant := proto.SessionGrant{Version: proto.GrantVersion, SessionID: 0xfeedface}
	ssCh := make(chan *ServerSession, 1)
	errCh := make(chan error, 1)
	go func() {
		ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
		if err != nil {
			errCh <- err
			return
		}
		ssCh <- ss
	}()
	if _, err := proto.ReadSessionGrant(cSide); err != nil {
		t.Fatalf("ReadSessionGrant: %v", err)
	}
	var ss *ServerSession
	select {
	case err := <-errCh:
		t.Fatalf("OpenServerSession: %v", err)
	case ss = <-ssCh:
	}

	select {
	case <-ss.Done():
		t.Fatal("Done() closed before Close()")
	default:
	}
	if err := ss.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-ss.Done():
	case <-time.After(time.Second):
		t.Fatal("Done() remained open after Close()")
	}
}

func TestReportClientAsyncNonBlockingAndCleanClose(t *testing.T) {
	// Not parallel so runtime.NumGoroutine() leak check stays deterministic.
	info := proto.NewClientInfo([16]byte{7}, "v0.8.0", "Windows 11")

	t.Run("delivers_async_and_joins_on_close", func(t *testing.T) {
		cSide, sSide := net.Pipe()
		defer cSide.Close()
		defer sSide.Close()

		grant := proto.SessionGrant{Version: proto.GrantVersion, Flags: proto.GrantClientInfo, SessionID: 0x4242}
		gotInfo := make(chan proto.ClientInfo, 1)
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
			if err != nil {
				return
			}
			defer ss.Close()
			ss.ServeStreams(func(stream net.Conn, _ string) {
				_ = proto.WriteProxyDialStatus(stream, true)
				_ = stream.Close()
			}, nil, func(ci proto.ClientInfo) { gotInfo <- ci })
		}()
		gotGrant, err := proto.ReadSessionGrant(cSide)
		if err != nil {
			t.Fatal(err)
		}
		cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
			ServerAddr: "127.0.0.1:3389",
			Logger:     slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatal(err)
		}
		cs.reportClientAsync(info)
		select {
		case got := <-gotInfo:
			if got != info {
				t.Fatalf("got ClientInfo %+v, want %+v", got, info)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for async ClientInfo")
		}
		_ = cs.Close()
		_ = cSide.Close()
		_ = sSide.Close()
		<-srvDone
	})

	t.Run("stalled_transport_does_not_block_caller_or_leak_on_close", func(t *testing.T) {
		runOnce := func() {
			cRaw, sSide := net.Pipe()
			entered := make(chan struct{})
			cSide := &stallWriteConn{Conn: cRaw, unblock: make(chan struct{}), entered: entered}
			grant := proto.SessionGrant{Version: proto.GrantVersion, Flags: proto.GrantClientInfo, SessionID: 0x4343}
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				ss, err := OpenServerSession(sSide, grant, slog.New(slog.DiscardHandler))
				if err != nil {
					return
				}
				defer ss.Close()
				ss.ServeStreams(func(stream net.Conn, _ string) { _ = stream.Close() }, nil, func(proto.ClientInfo) {})
			}()
			gotGrant, err := proto.ReadSessionGrant(cSide)
			if err != nil {
				t.Fatal(err)
			}
			cs, err := DialClientSession(cSide, gotGrant, ClientSessionOptions{
				ServerAddr: "127.0.0.1:3389",
				Logger:     slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatal(err)
			}
			cSide.stall.Store(true)
			start := time.Now()
			cs.reportClientAsync(info)
			if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
				t.Fatalf("reportClientAsync blocked caller for %v", elapsed)
			}
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				close(cSide.unblock)
				t.Fatal("reportClientAsync never entered stalled transport write")
			}
			closeDone := make(chan struct{})
			go func() {
				defer close(closeDone)
				_ = cs.Close()
			}()
			close(cSide.unblock)
			select {
			case <-closeDone:
			case <-time.After(2 * time.Second):
				t.Fatal("ClientSession.Close timed out joining stalled reportClientAsync")
			}
			_ = cRaw.Close()
			_ = sSide.Close()
			select {
			case <-srvDone:
			case <-time.After(2 * time.Second):
				t.Fatal("server session did not exit after close")
			}
		}
		runOnce()
		baseline := runtime.NumGoroutine()
		runOnce()
		deadline := time.Now().Add(2 * time.Second)
		for runtime.NumGoroutine() > baseline && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := runtime.NumGoroutine(); got > baseline {
			t.Fatalf("goroutine leak after stalled reportClientAsync + Close: got %d, baseline %d", got, baseline)
		}
	})
}
