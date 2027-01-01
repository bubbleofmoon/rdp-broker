package server

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/usage"
)

type pausedDeadlineStream struct {
	net.Conn
	calls atomic.Int32
}

func (s *pausedDeadlineStream) SetReadDeadline(d time.Time) error {
	err := s.Conn.SetReadDeadline(d)
	if s.calls.Add(1) == 2 {
		time.Sleep(20 * time.Millisecond)
	}
	return err
}

func TestRelayDatagramsDeadlineIsMonotonic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, stream := net.Pipe()
		defer client.Close()
		peer, dst := net.Pipe()
		defer peer.Close()
		const idle = 2 * time.Minute
		account := usage.New("", nil).Open()
		defer account.Close()
		done := make(chan time.Time, 1)
		go func() {
			relayDatagrams(t.Context(), &pausedDeadlineStream{Conn: stream}, dst, idle, account)
			done <- time.Now()
		}()
		if err := proto.WriteDatagram(client, []byte{1}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(10 * time.Millisecond)
		last := time.Now()
		if _, err := peer.Write([]byte{2}); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1)
		if _, err := proto.ReadDatagram(client, b); err != nil || b[0] != 2 {
			t.Fatalf("download: %v, %v", b, err)
		}
		if _, err := peer.Read(b); err != nil || b[0] != 1 {
			t.Fatalf("upload: %v, %v", b, err)
		}
		if elapsed := (<-done).Sub(last); elapsed < idle {
			t.Fatalf("relay closed %v after last packet, want at least %v", elapsed, idle)
		}
	})
}

func TestControlGateMinimalNonTLSX224CC(t *testing.T) {
	minimalCC := []byte{
		0x03, 0x00, 0x00, 0x0b,
		0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
	}
	decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen decoy: %v", err)
	}
	defer decoyLn.Close()

	decoyDone := make(chan []byte, 1)
	go func() {
		conn, err := decoyLn.Accept()
		if err != nil {
			decoyDone <- nil
			return
		}
		defer conn.Close()
		_, _ = proto.ReadTPKT(conn)
		_, _ = conn.Write(minimalCC)
		buf := make([]byte, 4)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := io.ReadFull(conn, buf)
		if n > 0 {
			_, _ = conn.Write([]byte("OK"))
		}
		decoyDone <- buf[:n]
	}()

	rg, err := newReplayGuard([]byte("0123456789abcdef"), replayGuardOptions{})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	defer rg.Close()

	preAuth := 400 * time.Millisecond
	gate := newControlGate(controlGateOptions{
		Replay: rg,
		DialDecoy: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", decoyLn.Addr().String())
		},
		PreAuthTimeout:      preAuth,
		FallbackIdleTimeout: time.Second,
		FallbackMaxLifetime: 2 * time.Second,
	})

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	if !gate.tryAcquirePending(serverSide.RemoteAddr()) {
		t.Fatal("tryAcquirePending failed")
	}
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		defer serverSide.Close()
		gate.accept(serverSide)
	}()

	if _, err := clientSide.Write(proto.X224ConnReq); err != nil {
		t.Fatalf("write CR: %v", err)
	}
	if cc, err := proto.ReadTPKT(clientSide); err != nil || len(cc) != 11 {
		t.Fatalf("read CC: len=%d err=%v", len(cc), err)
	}

	start := time.Now()
	if _, err := clientSide.Write([]byte("PING")); err != nil {
		t.Fatalf("write PING: %v", err)
	}
	reply := make([]byte, 2)
	_ = clientSide.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = clientSide.Read(reply)
	elapsed := time.Since(start)
	_ = clientSide.Close()
	<-acceptDone
	gotAtDecoy := <-decoyDone

	stats := gate.decoyStats()
	if err != nil || string(reply) != "OK" || string(gotAtDecoy) != "PING" || elapsed >= preAuth/2 || stats.NonTLSX224 != 1 || stats.MalformedHello != 0 {
		t.Fatalf("unexpected fallback: reply=%q err=%v decoy=%q elapsed=%v stats=%+v", string(reply), err, string(gotAtDecoy), elapsed, stats)
	}
}

func TestControlGateDecoyNegFailureClosesImmediately(t *testing.T) {
	negFailureCC := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		0x03, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00,
	}
	decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen decoy: %v", err)
	}
	defer decoyLn.Close()

	go func() {
		conn, err := decoyLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = proto.ReadTPKT(conn)
		_, _ = conn.Write(negFailureCC)
		time.Sleep(time.Second)
	}()

	rg, err := newReplayGuard([]byte("0123456789abcdef"), replayGuardOptions{})
	if err != nil {
		t.Fatalf("newReplayGuard: %v", err)
	}
	defer rg.Close()

	preAuth := 400 * time.Millisecond
	gate := newControlGate(controlGateOptions{
		Replay: rg,
		DialDecoy: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", decoyLn.Addr().String())
		},
		PreAuthTimeout:      preAuth,
		FallbackIdleTimeout: time.Second,
		FallbackMaxLifetime: 2 * time.Second,
	})

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	if !gate.tryAcquirePending(serverSide.RemoteAddr()) {
		t.Fatal("tryAcquirePending failed")
	}
	acceptDone := make(chan time.Duration, 1)
	go func() {
		defer serverSide.Close()
		start := time.Now()
		gate.accept(serverSide)
		acceptDone <- time.Since(start)
	}()

	if _, err := clientSide.Write(proto.X224ConnReq); err != nil {
		t.Fatalf("write CR: %v", err)
	}
	if _, err := proto.ReadTPKT(clientSide); err != nil {
		t.Fatalf("read CC: %v", err)
	}
	if elapsed := <-acceptDone; elapsed >= preAuth/2 {
		t.Fatalf("held pending permit for %v (preAuth=%v) after RDP_NEG_FAILURE", elapsed, preAuth)
	}
}

func TestReplayGuardRejectsMalformedTrailingLineAndPreservesFile(t *testing.T) {
	path := filepath.Join(testutil.ExecutableDir(t), "not-a-replay-file.json")
	original := []byte(`{"important":"config-data"}`)
	if err := securefile.WriteOwnerOnlyFile(path, original); err != nil {
		t.Fatalf("WriteOwnerOnlyFile: %v", err)
	}
	rg, err := newReplayGuard([]byte("0123456789abcdef"), replayGuardOptions{ReplayFile: path})
	if err == nil {
		rg.Close()
		t.Fatal("newReplayGuard accepted non-replay single-line file")
	}
	after, rerr := os.ReadFile(path)
	if rerr != nil || string(after) != string(original) {
		t.Fatalf("file modified: after=%q err=%v", string(after), rerr)
	}

	tornPath := filepath.Join(testutil.ExecutableDir(t), "torn.log")
	torn := []byte("0102030405060708090a0b0c 1700000000\n01020304")
	if err := securefile.WriteOwnerOnlyFile(tornPath, torn); err != nil {
		t.Fatalf("WriteOwnerOnlyFile torn: %v", err)
	}
	rg2, err := newReplayGuard([]byte("0123456789abcdef"), replayGuardOptions{ReplayFile: tornPath})
	if err != nil {
		t.Fatalf("newReplayGuard rejected genuinely torn trailing replay prefix: %v", err)
	}
	rg2.Close()

	overflowPath := filepath.Join(testutil.ExecutableDir(t), "overflow.log")
	overflow := []byte("0102030405060708090a0b0c 9999999999999999999999999999999")
	if err := securefile.WriteOwnerOnlyFile(overflowPath, overflow); err != nil {
		t.Fatalf("WriteOwnerOnlyFile overflow: %v", err)
	}
	if rg3, err := newReplayGuard([]byte("0123456789abcdef"), replayGuardOptions{ReplayFile: overflowPath}); err == nil {
		rg3.Close()
		t.Fatal("newReplayGuard accepted overflowing trailing timestamp")
	}
	afterOverflow, rerr := os.ReadFile(overflowPath)
	if rerr != nil || string(afterOverflow) != string(overflow) {
		t.Fatalf("overflow file modified: after=%q err=%v", string(afterOverflow), rerr)
	}
}

func TestBuildConnectionLinkRejectsHostInjection(t *testing.T) {
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PSK:        []byte("real-server-psk-0123456789"),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()

	for _, host := range []string{"decoy@attacker.example:3389", "example.com#frag", "edge.example:+443"} {
		if link, err := srv.BuildConnectionLink(host); err == nil {
			t.Errorf("BuildConnectionLink(%q) succeeded -> %q", host, link)
		}
	}
}
