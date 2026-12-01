package proto

import (
	"bytes"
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

func TestPingHeader(t *testing.T) {
	var buf bytes.Buffer
	if _, err := buf.Write([]byte{StreamTypePing}); err != nil {
		t.Fatal(err)
	}
	st, target, err := ReadStreamHeader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if st != StreamTypePing || target != "" {
		t.Fatalf("got %d %q", st, target)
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

func TestPingFrameRoundTrip(t *testing.T) {
	if PingHeaderLen != 13 {
		t.Fatalf("PingHeaderLen = %d, want 13", PingHeaderLen)
	}
	if PingMaxPad != 96 {
		t.Fatalf("PingMaxPad = %d, want 96", PingMaxPad)
	}

	const wantTS = uint64(0x0102030405060708)
	const wantRate = uint32(0x11223344)

	seenLens := make(map[int]bool)
	for i := 0; i < 64; i++ {
		pkt, err := encodePingFrame(wantTS, wantRate)
		if err != nil {
			t.Fatalf("encodePingFrame: %v", err)
		}
		if len(pkt) < 13 || len(pkt) > 109 {
			t.Fatalf("encoded len = %d, want in [13, 109]", len(pkt))
		}
		padLen := int(pkt[12])
		if padLen > 96 || len(pkt) != 13+padLen {
			t.Fatalf("padLen = %d, total len = %d", padLen, len(pkt))
		}
		wantHdr := []byte{
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			0x11, 0x22, 0x33, 0x44, byte(padLen),
		}
		if !bytes.Equal(pkt[:13], wantHdr) {
			t.Fatalf("header = %x, want %x", pkt[:13], wantHdr)
		}
		seenLens[len(pkt)] = true

		gotTS, gotRate, err := ReadPingFrame(bytes.NewReader(pkt))
		if err != nil {
			t.Fatalf("ReadPingFrame: %v", err)
		}
		if gotTS != wantTS || gotRate != wantRate {
			t.Fatalf("decoded = (%#x, %#x), want (%#x, %#x)", gotTS, gotRate, wantTS, wantRate)
		}
	}
	if len(seenLens) < 2 {
		t.Fatalf("encodePingFrame produced only %d distinct lengths across 64 samples", len(seenLens))
	}

	// WritePingFrame + ReadPingFrame over a concatenated stream must consume exact frame boundaries.
	var stream bytes.Buffer
	if err := WritePingFrame(&stream, wantTS, wantRate); err != nil {
		t.Fatalf("WritePingFrame #1: %v", err)
	}
	if err := WritePingFrame(&stream, wantTS+1, wantRate+2); err != nil {
		t.Fatalf("WritePingFrame #2: %v", err)
	}
	ts1, r1, err := ReadPingFrame(&stream)
	if err != nil || ts1 != wantTS || r1 != wantRate {
		t.Fatalf("ReadPingFrame #1 = (%#x, %#x, %v)", ts1, r1, err)
	}
	ts2, r2, err := ReadPingFrame(&stream)
	if err != nil || ts2 != wantTS+1 || r2 != wantRate+2 {
		t.Fatalf("ReadPingFrame #2 = (%#x, %#x, %v)", ts2, r2, err)
	}
	if stream.Len() != 0 {
		t.Fatalf("unread bytes left in stream: %d", stream.Len())
	}

	// Reject malformed lengths and oversized padLen (> 96).
	oversized := make([]byte, 13+97)
	oversized[12] = 97
	for _, bad := range [][]byte{
		nil,
		make([]byte, 12),
		{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 5, 0xaa, 0xbb}, // truncated pad
		oversized,
	} {
		if _, _, err := ReadPingFrame(bytes.NewReader(bad)); err == nil {
			t.Fatalf("ReadPingFrame accepted invalid frame len=%d", len(bad))
		}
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
