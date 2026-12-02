package proto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestProxyHeaderRoundTripIPv4(t *testing.T) {
	raw := []byte{0x01, 10, 1, 2, 3, 0x1f, 0x90}
	var buf bytes.Buffer
	if err := WriteProxyHeader(&buf, raw); err != nil {
		t.Fatal(err)
	}
	if buf.Len() < 1+len(raw)+1+32 {
		t.Fatalf("padded header too short: %d", buf.Len())
	}
	st, target, err := ReadStreamHeader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if st != StreamTypeProxy {
		t.Fatalf("stream type = %d", st)
	}
	if target != "10.1.2.3:8080" {
		t.Fatalf("target = %q", target)
	}
	if buf.Len() != 0 {
		t.Fatalf("padding not fully consumed: %d bytes left", buf.Len())
	}
}

func TestProxyHeaderRoundTripDomain(t *testing.T) {
	host := "example.com"
	raw := append([]byte{0x03, byte(len(host))}, []byte(host)...)
	raw = append(raw, 0x01, 0xbb) // port 443

	var buf bytes.Buffer
	if err := WriteProxyHeader(&buf, raw); err != nil {
		t.Fatal(err)
	}
	_, target, err := ReadStreamHeader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if target != "example.com:443" {
		t.Fatalf("target = %q", target)
	}
}

func TestProxyDialStatusRoundTrip(t *testing.T) {
	var okBuf bytes.Buffer
	if err := WriteProxyDialStatus(&okBuf, true); err != nil {
		t.Fatal(err)
	}
	if err := ReadProxyDialStatus(&okBuf); err != nil {
		t.Fatalf("ReadProxyDialStatus(ok) = %v, want nil", err)
	}

	var errBuf bytes.Buffer
	if err := WriteProxyDialStatus(&errBuf, false); err != nil {
		t.Fatal(err)
	}
	if err := ReadProxyDialStatus(&errBuf); !errors.Is(err, ErrTargetUnreachable) {
		t.Fatalf("ReadProxyDialStatus(err) = %v, want ErrTargetUnreachable", err)
	}

	if err := ReadProxyDialStatus(bytes.NewReader(nil)); err == nil || errors.Is(err, ErrTargetUnreachable) {
		t.Fatalf("ReadProxyDialStatus(EOF) = %v, want I/O EOF error", err)
	}
}

func TestUnknownStreamType(t *testing.T) {
	if _, _, err := ReadStreamHeader(bytes.NewReader([]byte{0x7f})); err == nil {
		t.Fatal("accepted unknown stream type")
	}
}

func TestAcceptSOCKS5(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		done := make(chan []byte, 1)
		errCh := make(chan error, 1)
		go func() {
			raw, err := AcceptSOCKS5(s)
			if err != nil {
				errCh <- err
				return
			}
			done <- raw
		}()

		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var method [2]byte
		if _, err := io.ReadFull(c, method[:]); err != nil || method != [2]byte{0x05, 0x00} {
			t.Fatalf("method reply = %x err=%v", method, err)
		}
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50})

		select {
		case err := <-errCh:
			t.Fatalf("AcceptSOCKS5: %v", err)
		case raw := <-done:
			want := []byte{0x01, 1, 2, 3, 4, 0x00, 0x50}
			if !bytes.Equal(raw, want) {
				t.Fatalf("rawAddr = %x, want %x", raw, want)
			}
		}
	})

	t.Run("domain", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		done := make(chan []byte, 1)
		go func() {
			raw, err := AcceptSOCKS5(s)
			if err == nil {
				done <- raw
			}
		}()

		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x02})
		var method [2]byte
		_, _ = io.ReadFull(c, method[:])
		req := append([]byte{0x05, 0x01, 0x00, 0x03, 11}, []byte("example.com")...)
		req = append(req, 0x01, 0xbb)
		_, _ = c.Write(req)

		raw := <-done
		want := append([]byte{0x03, 11}, []byte("example.com")...)
		want = append(want, 0x01, 0xbb)
		if !bytes.Equal(raw, want) {
			t.Fatalf("rawAddr = %x, want %x", raw, want)
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		done := make(chan []byte, 1)
		go func() {
			raw, err := AcceptSOCKS5(s)
			if err == nil {
				done <- raw
			}
		}()

		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var method [2]byte
		_, _ = io.ReadFull(c, method[:])
		ip6 := net.ParseIP("2001:db8::1").To16()
		req := append([]byte{0x05, 0x01, 0x00, 0x04}, ip6...)
		req = append(req, 0x01, 0xbb)
		_, _ = c.Write(req)

		raw := <-done
		want := append([]byte{0x04}, ip6...)
		want = append(want, 0x01, 0xbb)
		if !bytes.Equal(raw, want) {
			t.Fatalf("rawAddr = %x, want %x", raw, want)
		}
	})

	t.Run("bad_version", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		go func() { _, _ = c.Write([]byte{0x04, 0x01}) }()
		if _, err := AcceptSOCKS5(s); err == nil {
			t.Fatal("accepted SOCKS4 version")
		}
	})

	t.Run("no_acceptable_auth_method_sends_0xff", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		errCh := make(chan error, 1)
		go func() {
			_, err := AcceptSOCKS5(s)
			errCh <- err
		}()
		_, _ = c.Write([]byte{0x05, 0x01, 0x02}) // only username/password auth (0x02)
		var method [2]byte
		if _, err := io.ReadFull(c, method[:]); err != nil {
			t.Fatalf("read method reply: %v", err)
		}
		if method != [2]byte{0x05, 0xff} {
			t.Fatalf("method reply = %x, want 05ff", method)
		}
		if <-errCh == nil {
			t.Fatal("expected error when 0x00 no-auth method is not offered")
		}
	})

	t.Run("non_connect_sends_0x07", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		errCh := make(chan error, 1)
		go func() {
			_, err := AcceptSOCKS5(s)
			errCh <- err
		}()
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var method [2]byte
		_, _ = io.ReadFull(c, method[:])
		_, _ = c.Write([]byte{0x05, 0x03, 0x00, 0x01}) // UDP ASSOCIATE (0x03)
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if rep[1] != 0x07 {
			t.Fatalf("reply code = %#x, want 0x07", rep[1])
		}
		if <-errCh == nil {
			t.Fatal("expected error for non-CONNECT command")
		}
	})

	t.Run("unsupported_atyp_sends_0x08", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		errCh := make(chan error, 1)
		go func() {
			_, err := AcceptSOCKS5(s)
			errCh <- err
		}()
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var method [2]byte
		_, _ = io.ReadFull(c, method[:])
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x09}) // unknown ATYP 0x09
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if rep[1] != 0x08 {
			t.Fatalf("reply code = %#x, want 0x08", rep[1])
		}
		if <-errCh == nil {
			t.Fatal("expected error for unsupported ATYP")
		}
	})

	t.Run("half_open_client_times_out", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			partial []byte
		}{
			{"silent", nil},
			{"partial_greeting", []byte{0x05}},
			{"partial_connect", []byte{0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 127}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c, s := net.Pipe()
				defer c.Close()
				defer s.Close()

				errCh := make(chan error, 1)
				go func() {
					_, err := acceptSOCKS5(s, 30*time.Millisecond)
					errCh <- err
				}()

				if len(tc.partial) > 0 {
					go func() {
						_, _ = c.Write(tc.partial[:1])
						if len(tc.partial) > 3 {
							var method [2]byte
							_, _ = io.ReadFull(c, method[:])
							_, _ = c.Write(tc.partial[3:])
						}
					}()
				}

				select {
				case err := <-errCh:
					if err == nil {
						t.Fatal("acceptSOCKS5 succeeded for half-open client")
					}
					var ne net.Error
					if !errors.As(err, &ne) || !ne.Timeout() {
						t.Fatalf("acceptSOCKS5 err = %v, want timeout net.Error", err)
					}
				case <-time.After(time.Second):
					t.Fatal("acceptSOCKS5 hung on half-open client")
				}
			})
		}
	})

	t.Run("sets_and_clears_bounded_read_deadline", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		spy := &deadlineSpyConn{Conn: s}
		done := make(chan error, 1)
		go func() {
			_, err := AcceptSOCKS5(spy)
			done <- err
		}()

		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var method [2]byte
		if _, err := io.ReadFull(c, method[:]); err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50})

		if err := <-done; err != nil {
			t.Fatalf("AcceptSOCKS5: %v", err)
		}

		deadlines := spy.ReadDeadlines()
		if len(deadlines) < 2 {
			t.Fatalf("expected >= 2 SetReadDeadline calls (set + clear), got %v", deadlines)
		}
		if deadlines[0].IsZero() || time.Until(deadlines[0]) > defaultSOCKS5HandshakeTimeout+time.Second {
			t.Fatalf("initial read deadline = %v, want bounded <= %v", deadlines[0], defaultSOCKS5HandshakeTimeout)
		}
		if !deadlines[len(deadlines)-1].IsZero() {
			t.Fatalf("final read deadline = %v, want zero (cleared for relay)", deadlines[len(deadlines)-1])
		}
	})
}

type deadlineSpyConn struct {
	net.Conn
	mu            sync.Mutex
	readDeadlines []time.Time
}

func (d *deadlineSpyConn) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.readDeadlines = append(d.readDeadlines, t)
	d.mu.Unlock()
	return d.Conn.SetReadDeadline(t)
}

func (d *deadlineSpyConn) ReadDeadlines() []time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]time.Time(nil), d.readDeadlines...)
}

func TestEncodeSOCKS5Addr(t *testing.T) {
	t.Run("valid_ipv4_ipv6_and_domain", func(t *testing.T) {
		raw4, err := EncodeSOCKS5Addr("127.0.0.1:8080")
		if err != nil {
			t.Fatalf("EncodeSOCKS5Addr(ipv4): %v", err)
		}
		want4 := []byte{0x01, 127, 0, 0, 1, 0x1f, 0x90}
		if !bytes.Equal(raw4, want4) {
			t.Fatalf("raw4 = %x, want %x", raw4, want4)
		}

		raw6, err := EncodeSOCKS5Addr("[2001:db8::1]:443")
		if err != nil {
			t.Fatalf("EncodeSOCKS5Addr(ipv6): %v", err)
		}
		ip6 := net.ParseIP("2001:db8::1").To16()
		want6 := append(append([]byte{0x04}, ip6...), 0x01, 0xbb)
		if !bytes.Equal(raw6, want6) {
			t.Fatalf("raw6 = %x, want %x", raw6, want6)
		}

		rawDom, err := EncodeSOCKS5Addr("example.test:443")
		if err != nil {
			t.Fatalf("EncodeSOCKS5Addr(domain): %v", err)
		}
		wantDom := append(append([]byte{0x03, byte(len("example.test"))}, "example.test"...), 0x01, 0xbb)
		if !bytes.Equal(rawDom, wantDom) {
			t.Fatalf("rawDom = %x, want %x", rawDom, wantDom)
		}

		// Round-trip through WriteProxyHeader + ReadStreamHeader.
		var buf bytes.Buffer
		if err := WriteProxyHeader(&buf, rawDom); err != nil {
			t.Fatal(err)
		}
		st, target, err := ReadStreamHeader(&buf)
		if err != nil || st != StreamTypeProxy || target != "example.test:443" {
			t.Fatalf("round-trip = (%d, %q, %v)", st, target, err)
		}
	})

	t.Run("invalid_targets", func(t *testing.T) {
		longHost := make([]byte, 256)
		for i := range longHost {
			longHost[i] = 'a'
		}
		bad := []string{
			"",
			"example.test",
			":443",
			"example.test:0",
			"example.test:65536",
			"example.test:abc",
			string(longHost) + ":443",
		}
		for _, target := range bad {
			if _, err := EncodeSOCKS5Addr(target); err == nil {
				t.Fatalf("EncodeSOCKS5Addr(%q) succeeded, want error", target)
			}
		}
	})
}

func TestDialSOCKS5Context(t *testing.T) {
	t.Parallel()

	t.Run("happy_path_and_domain_reply", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvErr := make(chan error, 1)
		go func() {
			s, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			defer s.Close()
			raw, err := AcceptSOCKS5(s)
			if err != nil {
				srvErr <- err
				return
			}
			target, err := FormatSOCKS5Addr(raw)
			if err != nil || target != "api.github.com:443" {
				srvErr <- errors.New("unexpected target: " + target)
				return
			}
			// Reply with domain bound address (0x03) to exercise domain reply drain.
			if _, err := s.Write([]byte{0x05, 0x00, 0x00, 0x03, 4, 'h', 'o', 's', 't', 0x01, 0xbb}); err != nil {
				srvErr <- err
				return
			}
			var ping [4]byte
			if _, err := io.ReadFull(s, ping[:]); err != nil {
				srvErr <- err
				return
			}
			_, err = s.Write([]byte("pong"))
			srvErr <- err
		}()

		conn, err := DialSOCKS5Context(context.Background(), ln.Addr().String(), "tcp", "api.github.com:443")
		if err != nil {
			t.Fatalf("DialSOCKS5Context: %v", err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatalf("conn.Write: %v", err)
		}
		var pong [4]byte
		if _, err := io.ReadFull(conn, pong[:]); err != nil {
			t.Fatalf("conn.Read: %v", err)
		}
		if string(pong[:]) != "pong" {
			t.Fatalf("pong = %q, want pong", pong[:])
		}
		if err := <-srvErr; err != nil {
			t.Fatalf("server err: %v", err)
		}
	})

	t.Run("rejects_bad_network_and_connect_failure", func(t *testing.T) {
		if _, err := DialSOCKS5Context(context.Background(), "127.0.0.1:1", "udp", "example.com:443"); err == nil {
			t.Fatal("expected error for udp network")
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			defer s.Close()
			_, _ = AcceptSOCKS5(s)
			_ = SendSOCKS5Reply(s, 0x05)
		}()
		if _, err := DialSOCKS5Context(context.Background(), ln.Addr().String(), "tcp", "example.com:443"); err == nil {
			t.Fatal("expected error on SOCKS5 reply 0x05")
		}
	})

	t.Run("context_cancellation_aborts_stalled_handshake", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		accepted := make(chan net.Conn, 1)
		go func() {
			s, err := ln.Accept()
			if err == nil {
				accepted <- s
			}
		}()

		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(30*time.Millisecond, cancel)
		_, err = DialSOCKS5Context(ctx, ln.Addr().String(), "tcp", "example.com:443")
		if err == nil {
			t.Fatal("expected error on canceled context")
		}
		select {
		case s := <-accepted:
			_ = s.Close()
		default:
		}
	})
}

func TestSOCKS5RejectsControlCharsAndWhitespaceDomains(t *testing.T) {
	t.Parallel()

	badDomains := []string{
		"   ",
		"\t\r\n",
		"evil\x1b[31m.example.com",
		"evil\x1b]52;c;YQ==\x07.com",
		"evil\r\n.com",
		"evil\x7f.com",
		"evil\u009b31m.com",
		"bad host.com",
	}

	for _, dom := range badDomains {
		if _, err := EncodeSOCKS5Addr(dom + ":80"); err == nil {
			t.Fatalf("EncodeSOCKS5Addr(%q) succeeded, want error", dom)
		}

		raw := append([]byte{0x03, byte(len(dom))}, []byte(dom)...)
		raw = append(raw, 0x00, 0x50)
		if _, err := FormatSOCKS5Addr(raw); err == nil {
			t.Fatalf("FormatSOCKS5Addr(%q) succeeded, want error", dom)
		}

		var hdr bytes.Buffer
		_ = WriteProxyHeader(&hdr, raw)
		if _, _, err := ReadStreamHeader(&hdr); err == nil {
			t.Fatalf("ReadStreamHeader(%q) succeeded, want error", dom)
		}

		c, s := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			_, aerr := AcceptSOCKS5(s)
			errCh <- aerr
			_ = s.Close()
		}()
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var method [2]byte
		_, _ = io.ReadFull(c, method[:])
		req := append([]byte{0x05, 0x01, 0x00}, raw...)
		_, _ = c.Write(req)
		var rep [10]byte
		_, _ = io.ReadFull(c, rep[:])
		_ = c.Close()
		if aerr := <-errCh; aerr == nil {
			t.Fatalf("AcceptSOCKS5(%q) succeeded, want error", dom)
		}
	}
}
