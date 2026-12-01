package transport

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"strings"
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
	if _, err := cs.OpenProxyStream([]byte{0x01, 10, 0, 0, 2, 0x00, 0x50}); !errors.Is(err, proto.ErrTargetUnreachable) {
		t.Fatalf("unreachable err = %v, want ErrTargetUnreachable", err)
	}
	if cs.IsClosed() {
		t.Fatal("session closed after ErrTargetUnreachable")
	}

	// 2. Reachable target relays with half-close propagation over TCP smux.
	s, err := cs.OpenProxyStream([]byte{0x01, 10, 0, 0, 1, 0x00, 0x50})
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
