package transport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUDPPathBothDirections(t *testing.T) {
	router, vc, cli, _ := newUDPPair(t)
	defer router.Close()

	addr := router.raw.LocalAddr()

	if _, err := cli.WriteTo([]byte("hello-server"), addr); err != nil {
		t.Fatal(err)
	}
	got := readWithTimeout(t, vc)
	if string(got) != "hello-server" {
		t.Fatalf("server got %q", got)
	}

	// Server replies to the learned client address.
	if _, err := vc.WriteTo([]byte("hello-client"), nil); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = cli.raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := cli.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "hello-client" {
		t.Fatalf("client got %q", buf[:n])
	}
}

func TestWrongKeyDropped(t *testing.T) {
	router, vc, cli, _ := newUDPPair(t)
	defer router.Close()

	addr := router.raw.LocalAddr()

	// Attacker with the right SessionID but the wrong key.
	var badKey [32]byte
	_, _ = rand.Read(badKey[:])
	rawBad, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawBad.Close()
	bad, err := newClientUDPConn(rawBad, 0x11223344, badKey, clientUDPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.WriteTo([]byte("forged"), addr); err != nil {
		t.Fatal(err)
	}

	// Unknown SessionID.
	var other [32]byte
	_, _ = rand.Read(other[:])
	rawOther, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawOther.Close()
	unknown, err := newClientUDPConn(rawOther, 0x99999999, other, clientUDPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unknown.WriteTo([]byte("unknown"), addr); err != nil {
		t.Fatal(err)
	}

	// Neither should be delivered; the genuine packet should be.
	if _, err := cli.WriteTo([]byte("genuine"), addr); err != nil {
		t.Fatal(err)
	}
	if got := readWithTimeout(t, vc); string(got) != "genuine" {
		t.Fatalf("server delivered %q, expected only the genuine packet", got)
	}
}

func TestNoAmplificationOnUnknownSID(t *testing.T) {
	router, _, _, _ := newUDPPair(t)
	defer router.Close()

	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	var key [32]byte
	_, _ = rand.Read(key[:])
	probe, err := newClientUDPConn(raw, 0x01020304, key, clientUDPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probe.WriteTo([]byte("probe"), router.raw.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 64)
	_ = raw.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := raw.ReadFrom(buf); err == nil {
		t.Fatalf("router answered an unknown SessionID with %d bytes", n)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	var key [32]byte
	_, _ = rand.Read(key[:])
	psk := []byte("v3-test-psk")
	cli, err := newClientUDPConn(nil, 0x11223344, key, clientUDPOptions{PSK: psk})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("payload")

	seenMasked := make(map[uint32]bool)
	seenNonces := make(map[[12]byte]bool)
	seenLens := make(map[int]bool)

	for i := 0; i < 40; i++ {
		pkt := sealUDP(cli.aead, psk, 0x11223344, udpFlagDATA, dirClientToSv, payload)

		// 20-byte header + 2-byte payloadLen + payload + 0..128B pad + 16B Poly1305 tag.
		minLen := 20 + 2 + len(payload) + 16
		maxLen := minLen + 128
		if len(pkt) < minLen || len(pkt) > maxLen {
			t.Fatalf("pkt len = %d, want in [%d, %d]", len(pkt), minLen, maxLen)
		}
		if binary.BigEndian.Uint16(pkt[4:6]) == 0 {
			t.Fatal("ReceiveWindowSize must be non-zero")
		}
		if binary.BigEndian.Uint16(pkt[6:8]) != udpFlagDATA {
			t.Fatalf("uFlags = %#04x, want %#04x", binary.BigEndian.Uint16(pkt[6:8]), udpFlagDATA)
		}

		// Verify maskedSnSourceAck against independent HMAC-SHA256 calculation.
		var msg [7 + 2 + 12]byte
		copy(msg[:7], "udp-sid")
		copy(msg[7:9], pkt[6:8])
		copy(msg[9:21], pkt[8:20])
		mac := hmac.New(sha256.New, psk)
		mac.Write(msg[:])
		wantMask := binary.BigEndian.Uint32(mac.Sum(nil)[:4])
		gotSID := binary.BigEndian.Uint32(pkt[0:4]) ^ wantMask
		if gotSID != 0x11223344 {
			t.Fatalf("unmasked SessionID = %#08x, want %#08x", gotSID, 0x11223344)
		}
		if binary.BigEndian.Uint32(pkt[0:4]) == 0x11223344 {
			t.Fatal("SessionID appeared unmasked on the wire")
		}
		if bytes.Contains(pkt, payload) {
			t.Fatal("payload appears in cleartext")
		}

		seenMasked[binary.BigEndian.Uint32(pkt[0:4])] = true
		var nonce [12]byte
		copy(nonce[:], pkt[8:20])
		seenNonces[nonce] = true
		seenLens[len(pkt)] = true

		gotFlags, plain, err := openUDP(cli.aead, pkt, dirClientToSv)
		if err != nil {
			t.Fatalf("openUDP: %v", err)
		}
		if gotFlags != udpFlagDATA {
			t.Fatalf("openUDP flags = %#04x, want %#04x", gotFlags, udpFlagDATA)
		}
		if !bytes.Equal(plain, payload) {
			t.Fatalf("round trip mismatch: %q", plain)
		}

		if _, _, err := openUDP(cli.aead, pkt, dirSvToClient); err == nil {
			t.Fatal("accepted packet with wrong direction")
		}

		tamperHdr := append([]byte(nil), pkt...)
		tamperHdr[4] ^= 0x01
		if _, _, err := openUDP(cli.aead, tamperHdr, dirClientToSv); err == nil {
			t.Fatal("accepted packet with tampered ReceiveWindowSize")
		}

		tamperBody := append([]byte(nil), pkt...)
		tamperBody[len(tamperBody)-1] ^= 0x01
		if _, _, err := openUDP(cli.aead, tamperBody, dirClientToSv); err == nil {
			t.Fatal("tampered packet accepted")
		}
	}

	if len(seenMasked) < 38 {
		t.Fatalf("expected per-packet maskedSnSourceAck variation, got %d unique out of 40", len(seenMasked))
	}
	if len(seenNonces) < 40 {
		t.Fatalf("expected 40 unique 12B nonces, got %d", len(seenNonces))
	}
	if len(seenLens) < 5 {
		t.Fatalf("expected variable random tail padding across 40 packets, got only %d distinct sizes", len(seenLens))
	}
}

func TestSealOpenSizeAdaptivePadding(t *testing.T) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	psk := []byte("adaptive-pad-psk")
	cli, err := newClientUDPConn(nil, 0x11223344, key, clientUDPOptions{PSK: psk})
	if err != nil {
		t.Fatal(err)
	}

	const frameOverhead = 20 + 2 + 16 // header + 2B len + Poly1305 tag

	for _, sz := range []int{100, 999} {
		payload := bytes.Repeat([]byte("s"), sz)
		var sawOver16 bool
		for i := 0; i < 200; i++ {
			pkt := sealUDP(cli.aead, psk, 0x11223344, udpFlagDATA, dirClientToSv, payload)
			padLen := len(pkt) - (frameOverhead + sz)
			if padLen < 0 || padLen > 128 {
				t.Fatalf("small payload (%dB) padLen = %d, want in [0, 128]", sz, padLen)
			}
			if padLen > 16 {
				sawOver16 = true
			}
			flags, got, err := openUDP(cli.aead, pkt, dirClientToSv)
			if err != nil {
				t.Fatalf("openUDP(small %dB): %v", sz, err)
			}
			if flags != udpFlagDATA || !bytes.Equal(got, payload) {
				t.Fatalf("round-trip mismatch for %dB payload", sz)
			}
		}
		if !sawOver16 {
			t.Fatalf("small payload (%dB) never produced >16B padding across 200 samples", sz)
		}
	}

	for _, sz := range []int{1000, 1240} {
		payload := bytes.Repeat([]byte("b"), sz)
		seenPads := make(map[int]bool)
		for i := 0; i < 200; i++ {
			pkt := sealUDP(cli.aead, psk, 0x11223344, udpFlagDATA, dirClientToSv, payload)
			padLen := len(pkt) - (frameOverhead + sz)
			if padLen < 0 || padLen > 16 {
				t.Fatalf("bulk payload (%dB) padLen = %d, want in [0, 16]", sz, padLen)
			}
			seenPads[padLen] = true
			flags, got, err := openUDP(cli.aead, pkt, dirClientToSv)
			if err != nil {
				t.Fatalf("openUDP(bulk %dB): %v", sz, err)
			}
			if flags != udpFlagDATA || !bytes.Equal(got, payload) {
				t.Fatalf("round-trip mismatch for %dB payload", sz)
			}
		}
		if len(seenPads) < 4 {
			t.Fatalf("expected varied bulk padding in [0, 16] for %dB payload, got %d distinct lengths", sz, len(seenPads))
		}
	}

	// openUDP must reject bulk payloads (>= 1000 B) carrying >16 B of tail padding.
	craftWithPad := func(payloadLen, padLen int) []byte {
		out := make([]byte, udpHeaderLen, udpHeaderLen+2+payloadLen+padLen+cli.aead.Overhead())
		nonce := out[nonceOff : nonceOff+nonceLen]
		_, _ = rand.Read(nonce)
		maskedSID := uint32(0x11223344) ^ sidMask(psk, udpFlagDATA, nonce)
		binary.BigEndian.PutUint32(out[0:4], maskedSID)
		binary.BigEndian.PutUint16(out[4:6], udpReceiveWindowSize)
		binary.BigEndian.PutUint16(out[6:8], udpFlagDATA)
		var aad [aadLen]byte
		copy(aad[:8], out[:8])
		aad[8] = dirClientToSv
		plain := make([]byte, 2+payloadLen+padLen)
		binary.BigEndian.PutUint16(plain[0:2], uint16(payloadLen))
		return cli.aead.Seal(out, nonce, plain, aad[:])
	}
	if _, _, err := openUDP(cli.aead, craftWithPad(1000, 16), dirClientToSv); err != nil {
		t.Fatalf("openUDP rejected valid 1000B payload with 16B pad: %v", err)
	}
	if _, _, err := openUDP(cli.aead, craftWithPad(1000, 17), dirClientToSv); err == nil {
		t.Fatal("openUDP accepted 1000B payload with 17B pad, want rejection")
	}
}

func TestWrongPSKRejectedSilently(t *testing.T) {
	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverPSK := []byte("server-psk")
	router := NewServerUDPRouter(srvRaw, ServerUDPRouterOptions{PSK: serverPSK})
	defer router.Close()

	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	const sid = uint32(0x11223344)
	vc, err := router.registerWithHop(sid, key, hopSchedule{})
	if err != nil {
		t.Fatal(err)
	}

	badRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer badRaw.Close()
	badCli, err := newClientUDPConn(badRaw, sid, key, clientUDPOptions{PSK: []byte("wrong-psk")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badCli.WriteTo([]byte("wrong-psk-msg"), srvRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	goodRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer goodRaw.Close()
	goodCli, err := newClientUDPConn(goodRaw, sid, key, clientUDPOptions{PSK: serverPSK})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := goodCli.WriteTo([]byte("good-psk-msg"), srvRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	if got := readWithTimeout(t, vc); string(got) != "good-psk-msg" {
		t.Fatalf("server delivered %q, want %q", got, "good-psk-msg")
	}

	_ = badRaw.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var buf [64]byte
	if n, _, err := badRaw.ReadFrom(buf[:]); err == nil {
		t.Fatalf("server replied %d bytes to wrong-PSK packet", n)
	}
}

func TestReflectedPacketDropped(t *testing.T) {
	router, vc, cli, _ := newUDPPair(t)
	defer router.Close()

	addr := router.raw.LocalAddr()
	reflected := sealUDP(cli.aead, cli.psk, 0x11223344, udpFlagDATA, dirSvToClient, []byte("reflected"))
	if _, _, err := openUDP(cli.aead, reflected, dirClientToSv); err == nil {
		t.Fatal("openUDP accepted packet with wrong direction")
	}
	if _, err := cli.raw.WriteTo(reflected, addr); err != nil {
		t.Fatal(err)
	}

	if _, err := cli.WriteTo([]byte("real"), addr); err != nil {
		t.Fatal(err)
	}
	if got := readWithTimeout(t, vc); string(got) != "real" {
		t.Fatalf("server delivered %q, want %q", got, "real")
	}
}

func TestNATRoaming(t *testing.T) {
	router, vc, cli, key := newUDPPair(t)
	defer router.Close()

	addr := router.raw.LocalAddr()
	if _, err := cli.WriteTo([]byte("addr-1"), addr); err != nil {
		t.Fatal(err)
	}
	if got := readWithTimeout(t, vc); string(got) != "addr-1" {
		t.Fatalf("first read = %q", got)
	}
	if _, err := vc.WriteTo([]byte("reply-1"), nil); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = cli.raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := cli.ReadFrom(buf)
	if err != nil {
		t.Fatalf("initial client read failed: %v", err)
	}
	if string(buf[:n]) != "reply-1" {
		t.Fatalf("initial client got %q, want %q", buf[:n], "reply-1")
	}

	raw2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw2.Close()
	cli2, err := newClientUDPConn(raw2, 0x11223344, key, clientUDPOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cli2.WriteTo([]byte("addr-2"), addr); err != nil {
		t.Fatal(err)
	}
	if got := readWithTimeout(t, vc); string(got) != "addr-2" {
		t.Fatalf("roamed read = %q", got)
	}

	if _, err := vc.WriteTo([]byte("reply-2"), nil); err != nil {
		t.Fatal(err)
	}
	_ = cli2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = cli2.ReadFrom(buf)
	if err != nil {
		t.Fatalf("roamed client read failed: %v", err)
	}
	if string(buf[:n]) != "reply-2" {
		t.Fatalf("roamed client got %q, want %q", buf[:n], "reply-2")
	}
	_ = cli.raw.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _, err := cli.ReadFrom(buf); err == nil {
		t.Fatalf("old client socket unexpectedly received %d bytes after roam", n)
	}
}

func newUDPPair(t *testing.T) (*ServerUDPRouter, *virtualSessionConn, *clientUDPConn, [32]byte) {
	t.Helper()
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	router := NewServerUDPRouter(srv, ServerUDPRouterOptions{})

	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	vc, err := router.registerWithHop(0x11223344, key, hopSchedule{})
	if err != nil {
		t.Fatal(err)
	}
	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cliRaw.Close() })
	cli, err := newClientUDPConn(cliRaw, 0x11223344, key, clientUDPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return router, vc, cli, key
}

type capturedDatagram struct {
	dir    string
	uFlags uint16
	raw    []byte
	ts     time.Time
}

type interceptPacketConn struct {
	net.PacketConn
	mu       sync.Mutex
	captured []capturedDatagram
	dropFn   func(dir string, uFlags uint16, pkt []byte) bool
}

func (i *interceptPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	var flags uint16
	if len(p) >= 8 {
		flags = binary.BigEndian.Uint16(p[6:8])
	}
	i.mu.Lock()
	drop := i.dropFn != nil && i.dropFn("c2s", flags, p)
	if !drop {
		i.captured = append(i.captured, capturedDatagram{
			dir:    "c2s",
			uFlags: flags,
			raw:    append([]byte(nil), p...),
			ts:     time.Now(),
		})
	}
	i.mu.Unlock()
	if drop {
		return len(p), nil
	}
	return i.PacketConn.WriteTo(p, addr)
}

func (i *interceptPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := i.PacketConn.ReadFrom(p)
	if err == nil && n > 0 {
		var flags uint16
		if n >= 8 {
			flags = binary.BigEndian.Uint16(p[6:8])
		}
		i.mu.Lock()
		i.captured = append(i.captured, capturedDatagram{
			dir:    "s2c",
			uFlags: flags,
			raw:    append([]byte(nil), p[:n]...),
			ts:     time.Now(),
		})
		i.mu.Unlock()
	}
	return n, addr, err
}

func (i *interceptPacketConn) Captured() []capturedDatagram {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]capturedDatagram(nil), i.captured...)
}

func TestUDPCoverHandshakeSequenceAndNoKCPPollution(t *testing.T) {
	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	psk := []byte("cover-handshake-psk")
	router := NewServerUDPRouter(srvRaw, ServerUDPRouterOptions{PSK: psk})
	defer router.Close()

	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	const sid = uint32(0x12345678)
	vc, err := router.registerWithHop(sid, key, hopSchedule{})
	if err != nil {
		t.Fatal(err)
	}

	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	tap := &interceptPacketConn{PacketConn: cliRaw}
	cli, err := newClientUDPConn(tap, sid, key, clientUDPOptions{PSK: psk})
	if err != nil {
		t.Fatal(err)
	}
	if cli.handshakeRetry != 600*time.Millisecond || cli.handshakeTimeout != 1200*time.Millisecond {
		t.Fatalf("default handshake timings = (%v, %v), want (600ms, 1200ms)", cli.handshakeRetry, cli.handshakeTimeout)
	}

	if _, err := cli.Handshake(context.Background(), srvRaw.LocalAddr()); err != nil {
		t.Fatalf("Handshake: %v", err)
	}

	if _, err := cli.WriteTo([]byte("first-kcp-data"), srvRaw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if got := readWithTimeout(t, vc); string(got) != "first-kcp-data" {
		t.Fatalf("vc delivered %q, want %q", got, "first-kcp-data")
	}

	pkts := tap.Captured()
	if len(pkts) != 4 {
		t.Fatalf("captured %d packets, want 4 (SYN, SYN|ACK, ACK, DATA)", len(pkts))
	}
	wantSeq := []struct {
		dir   string
		flags uint16
	}{
		{"c2s", udpFlagSYN},
		{"s2c", udpFlagSYNACK},
		{"c2s", udpFlagACK},
		{"c2s", udpFlagDATA},
	}
	for idx, w := range wantSeq {
		if pkts[idx].dir != w.dir || pkts[idx].uFlags != w.flags {
			t.Fatalf("pkt[%d] = (%s, %#04x), want (%s, %#04x)", idx, pkts[idx].dir, pkts[idx].uFlags, w.dir, w.flags)
		}
	}
}

func TestUDPCoverHandshakeRetryTimeoutAndLostACK(t *testing.T) {
	t.Run("retry_after_dropped_syn", func(t *testing.T) {
		srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		psk := []byte("retry-psk")
		router := NewServerUDPRouter(srvRaw, ServerUDPRouterOptions{PSK: psk})
		defer router.Close()

		var key [32]byte
		_, _ = rand.Read(key[:])
		vc, err := router.registerWithHop(0x22223333, key, hopSchedule{})
		if err != nil {
			t.Fatal(err)
		}

		cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliRaw.Close()
		var droppedSYN bool
		tap := &interceptPacketConn{
			PacketConn: cliRaw,
			dropFn: func(dir string, uFlags uint16, _ []byte) bool {
				if dir == "c2s" && uFlags == udpFlagSYN && !droppedSYN {
					droppedSYN = true
					return true
				}
				return false
			},
		}
		cli, err := newClientUDPConn(tap, 0x22223333, key, clientUDPOptions{
			PSK:              psk,
			HandshakeRetry:   50 * time.Millisecond,
			HandshakeTimeout: 200 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		if _, err := cli.Handshake(context.Background(), srvRaw.LocalAddr()); err != nil {
			t.Fatalf("Handshake after single dropped SYN failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed < 35*time.Millisecond {
			t.Fatalf("Handshake returned too early (%v) after dropped first SYN", elapsed)
		}

		if _, err := cli.WriteTo([]byte("after-retry"), srvRaw.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		if got := readWithTimeout(t, vc); string(got) != "after-retry" {
			t.Fatalf("vc got %q", got)
		}
	})

	t.Run("timeout_after_one_retry", func(t *testing.T) {
		sink, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()

		cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliRaw.Close()
		tap := &interceptPacketConn{PacketConn: cliRaw}
		var key [32]byte
		_, _ = rand.Read(key[:])
		cli, err := newClientUDPConn(tap, 0x33334444, key, clientUDPOptions{
			PSK:              []byte("psk"),
			HandshakeRetry:   40 * time.Millisecond,
			HandshakeTimeout: 90 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}

		_, err = cli.Handshake(context.Background(), sink.LocalAddr())
		if err == nil {
			t.Fatal("Handshake succeeded against silent sink, want timeout error")
		}
		var synCount int
		for _, p := range tap.Captured() {
			if p.dir == "c2s" && p.uFlags == udpFlagSYN {
				synCount++
			}
		}
		if synCount != 2 {
			t.Fatalf("sent %d SYN packets, want 2 (initial + 1 retry)", synCount)
		}
	})

	t.Run("lost_ack_data_still_accepted", func(t *testing.T) {
		srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		psk := []byte("lost-ack-psk")
		router := NewServerUDPRouter(srvRaw, ServerUDPRouterOptions{PSK: psk})
		defer router.Close()

		var key [32]byte
		_, _ = rand.Read(key[:])
		vc, err := router.registerWithHop(0x44445555, key, hopSchedule{})
		if err != nil {
			t.Fatal(err)
		}

		cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliRaw.Close()
		tap := &interceptPacketConn{
			PacketConn: cliRaw,
			dropFn: func(dir string, uFlags uint16, _ []byte) bool {
				return dir == "c2s" && uFlags == udpFlagACK
			},
		}
		cli, err := newClientUDPConn(tap, 0x44445555, key, clientUDPOptions{PSK: psk})
		if err != nil {
			t.Fatal(err)
		}

		if _, err := cli.Handshake(context.Background(), srvRaw.LocalAddr()); err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if _, err := cli.WriteTo([]byte("data-without-ack"), srvRaw.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		if got := readWithTimeout(t, vc); string(got) != "data-without-ack" {
			t.Fatalf("vc got %q, want %q", got, "data-without-ack")
		}
	})
}

func TestUDPCoverHandshakeSilentDropUnauthenticatedSYN(t *testing.T) {
	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	psk := []byte("auth-syn-psk")
	router := NewServerUDPRouter(srvRaw, ServerUDPRouterOptions{PSK: psk})
	defer router.Close()

	var key [32]byte
	_, _ = rand.Read(key[:])
	const sid = uint32(0x55556666)
	if _, err := router.registerWithHop(sid, key, hopSchedule{}); err != nil {
		t.Fatal(err)
	}

	probeRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer probeRaw.Close()

	var wrongKey [32]byte
	_, _ = rand.Read(wrongKey[:])
	badKeyConn, _ := newClientUDPConn(probeRaw, sid, wrongKey, clientUDPOptions{PSK: psk})
	badPSKConn, _ := newClientUDPConn(probeRaw, sid, key, clientUDPOptions{PSK: []byte("bad-psk")})
	unknownSIDConn, _ := newClientUDPConn(probeRaw, 0x99999999, wrongKey, clientUDPOptions{PSK: psk})

	_, _ = probeRaw.WriteTo(sealUDP(badKeyConn.aead, psk, sid, udpFlagSYN, dirClientToSv, []byte("probe")), srvRaw.LocalAddr())
	_, _ = probeRaw.WriteTo(sealUDP(badPSKConn.aead, []byte("bad-psk"), sid, udpFlagSYN, dirClientToSv, []byte("probe")), srvRaw.LocalAddr())
	_, _ = probeRaw.WriteTo(sealUDP(unknownSIDConn.aead, psk, 0x99999999, udpFlagSYN, dirClientToSv, []byte("probe")), srvRaw.LocalAddr())
	goodCli, _ := newClientUDPConn(probeRaw, sid, key, clientUDPOptions{PSK: psk})
	_, _ = probeRaw.WriteTo(sealUDP(goodCli.aead, psk, sid, udpFlagSYNACK, dirSvToClient, []byte("probe")), srvRaw.LocalAddr())
	_, _ = probeRaw.WriteTo([]byte{0x00, 0x01, 0x02, 0x03}, srvRaw.LocalAddr())

	_ = probeRaw.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var buf [128]byte
	if n, _, err := probeRaw.ReadFrom(buf[:]); err == nil {
		t.Fatalf("server amplified %d bytes to unauthenticated SYN/junk probes", n)
	}

	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	cli, err := newClientUDPConn(cliRaw, sid, key, clientUDPOptions{PSK: psk})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Handshake(context.Background(), srvRaw.LocalAddr()); err != nil {
		t.Fatalf("genuine Handshake failed after probes: %v", err)
	}
}

type handshakeClockConn struct {
	net.PacketConn
	onReadTimeout func()
	onSYNACK      func()
	dropFirstSYN  bool
	dropped       bool
}

func (c *handshakeClockConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.dropFirstSYN && !c.dropped {
		c.dropped = true
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *handshakeClockConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && c.onReadTimeout != nil {
			c.onReadTimeout()
		}
		return n, addr, err
	}
	if c.onSYNACK != nil {
		c.onSYNACK()
	}
	return n, addr, nil
}

func TestUDPCoverHandshakeRTTMeasurement(t *testing.T) {
	t.Run("clean_syn_to_synack_rtt", func(t *testing.T) {
		srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		psk := []byte("rtt-clean-psk")
		router := NewServerUDPRouter(srvRaw, ServerUDPRouterOptions{PSK: psk})
		defer router.Close()

		var key [32]byte
		_, _ = rand.Read(key[:])
		const sid = uint32(0x61626364)
		if _, err := router.registerWithHop(sid, key, hopSchedule{}); err != nil {
			t.Fatal(err)
		}

		cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliRaw.Close()

		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		conn := &handshakeClockConn{
			PacketConn: cliRaw,
			onSYNACK:   func() { clk.Advance(37 * time.Millisecond) },
		}
		cli, err := newClientUDPConn(conn, sid, key, clientUDPOptions{
			PSK: psk,
			Now: clk.Now,
		})
		if err != nil {
			t.Fatal(err)
		}

		rtt, err := cli.Handshake(context.Background(), srvRaw.LocalAddr())
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if rtt != 37*time.Millisecond {
			t.Fatalf("Handshake RTT = %v, want 37ms", rtt)
		}
	})

	t.Run("sub_tick_non_retried_returns_positive_rtt", func(t *testing.T) {
		srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		psk := []byte("rtt-subtick-psk")
		router := NewServerUDPRouter(srvRaw, ServerUDPRouterOptions{PSK: psk})
		defer router.Close()

		var key [32]byte
		_, _ = rand.Read(key[:])
		const sid = uint32(0x61626365)
		if _, err := router.registerWithHop(sid, key, hopSchedule{}); err != nil {
			t.Fatal(err)
		}

		cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliRaw.Close()

		// Frozen fake clock simulates coarse OS timer returning zero elapsed delta.
		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		cli, err := newClientUDPConn(cliRaw, sid, key, clientUDPOptions{
			PSK: psk,
			Now: clk.Now,
		})
		if err != nil {
			t.Fatal(err)
		}

		rtt, err := cli.Handshake(context.Background(), srvRaw.LocalAddr())
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if rtt <= 0 {
			t.Fatalf("sub-tick non-retried Handshake RTT = %v, want > 0", rtt)
		}
	})

	t.Run("retry_syn_returns_zero_rtt", func(t *testing.T) {
		srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		psk := []byte("rtt-retry-psk")
		router := NewServerUDPRouter(srvRaw, ServerUDPRouterOptions{PSK: psk})
		defer router.Close()

		var key [32]byte
		_, _ = rand.Read(key[:])
		const sid = uint32(0x65666768)
		if _, err := router.registerWithHop(sid, key, hopSchedule{}); err != nil {
			t.Fatal(err)
		}

		cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliRaw.Close()

		clk := newFakeClock(time.Unix(1_700_000_000, 0))
		conn := &handshakeClockConn{
			PacketConn:    cliRaw,
			dropFirstSYN:  true,
			onReadTimeout: func() { clk.Advance(60 * time.Millisecond) },
			onSYNACK:      func() { clk.Advance(23 * time.Millisecond) },
		}
		cli, err := newClientUDPConn(conn, sid, key, clientUDPOptions{
			PSK:              psk,
			Now:              clk.Now,
			HandshakeRetry:   40 * time.Millisecond,
			HandshakeTimeout: 300 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}

		rtt, err := cli.Handshake(context.Background(), srvRaw.LocalAddr())
		if err != nil {
			t.Fatalf("Handshake after retry: %v", err)
		}
		if rtt != 0 {
			t.Fatalf("Handshake RTT after retry = %v, want 0", rtt)
		}
	})
}

func readWithTimeout(t *testing.T, vc *virtualSessionConn) []byte {
	t.Helper()
	type res struct {
		n   int
		buf []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		buf := make([]byte, 64)
		n, _, err := vc.ReadFrom(buf)
		ch <- res{n, buf[:n], err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.buf
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for datagram")
		return nil
	}
}

type sockBufSpyConn struct {
	net.PacketConn
	mu         sync.Mutex
	readSizes  []int
	writeSizes []int
	readErr    error
	writeErr   error
}

func (s *sockBufSpyConn) SetReadBuffer(n int) error {
	s.mu.Lock()
	s.readSizes = append(s.readSizes, n)
	err := s.readErr
	s.mu.Unlock()
	return err
}

func (s *sockBufSpyConn) SetWriteBuffer(n int) error {
	s.mu.Lock()
	s.writeSizes = append(s.writeSizes, n)
	err := s.writeErr
	s.mu.Unlock()
	return err
}

func (s *sockBufSpyConn) Sizes() (reads, writes []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.readSizes...), append([]int(nil), s.writeSizes...)
}

type plainPacketConn struct {
	net.PacketConn
}

func TestConfigureUDPSocketBuffers(t *testing.T) {
	t.Run("real_udp_conn", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()

		var logs bytes.Buffer
		logger := log.New(&logs, "", 0)
		configureUDPSocketBuffers(pc, logger)
		if logs.Len() != 0 {
			t.Fatalf("unexpected log output on real UDPConn: %q", logs.String())
		}
	})

	t.Run("requests_4mib_and_logs_only_on_error", func(t *testing.T) {
		var logs bytes.Buffer
		logger := log.New(&logs, "", 0)

		okConn := &sockBufSpyConn{}
		configureUDPSocketBuffers(okConn, logger)
		const wantBytes = 4 * 1024 * 1024
		if len(okConn.readSizes) != 1 || okConn.readSizes[0] != wantBytes {
			t.Fatalf("read buffer requests = %v, want [%d]", okConn.readSizes, wantBytes)
		}
		if len(okConn.writeSizes) != 1 || okConn.writeSizes[0] != wantBytes {
			t.Fatalf("write buffer requests = %v, want [%d]", okConn.writeSizes, wantBytes)
		}
		if logs.Len() != 0 {
			t.Fatalf("unexpected log output on success: %q", logs.String())
		}

		errConn := &sockBufSpyConn{
			readErr:  errors.New("rcvbuf clamped"),
			writeErr: errors.New("sndbuf clamped"),
		}
		configureUDPSocketBuffers(errConn, logger)
		gotLogs := logs.String()
		if !strings.Contains(gotLogs, "rcvbuf clamped") || !strings.Contains(gotLogs, "sndbuf clamped") {
			t.Fatalf("expected warnings for both buffer errors, got %q", gotLogs)
		}
	})

	t.Run("non_udp_packet_conn_no_op", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()

		var logs bytes.Buffer
		configureUDPSocketBuffers(plainPacketConn{PacketConn: pc}, log.New(&logs, "", 0))
		configureUDPSocketBuffers(nil, nil)
		if logs.Len() != 0 {
			t.Fatalf("expected silent no-op for non-UDP PacketConn, got %q", logs.String())
		}
	})
}

func TestSocketBuffersConfiguredOnRouterAndHopPool(t *testing.T) {
	hub := newMemPacketHub()
	baseRaw, err := hub.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseSpy := &sockBufSpyConn{PacketConn: baseRaw}

	var hopMu sync.Mutex
	var hopSpies []*sockBufSpyConn
	router := newServerUDPRouter(baseSpy, serverUDPRouterInternalOpts{
		ServerUDPRouterOptions: ServerUDPRouterOptions{PSK: []byte("sockbuf-psk")},
		ListenPacket: func(network, addr string) (net.PacketConn, error) {
			c, err := hub.ListenPacket(network, addr)
			if err != nil {
				return nil, err
			}
			spy := &sockBufSpyConn{PacketConn: c}
			hopMu.Lock()
			hopSpies = append(hopSpies, spy)
			hopMu.Unlock()
			return spy, nil
		},
	})
	defer router.Close()

	const wantBytes = 4 * 1024 * 1024
	r, w := baseSpy.Sizes()
	if len(r) != 1 || r[0] != wantBytes || len(w) != 1 || w[0] != wantBytes {
		t.Fatalf("router base socket buffer requests = (read=%v, write=%v), want ([%d], [%d])", r, w, wantBytes, wantBytes)
	}

	var key [32]byte
	_, _ = rand.Read(key[:])
	sched := hopSchedule{Key: key, PortMin: 42100, PortMax: 42149, HopSeconds: 10}
	if _, err := router.registerWithHop(0xabcdef01, key, sched); err != nil {
		t.Fatal(err)
	}

	hopMu.Lock()
	defer hopMu.Unlock()
	if len(hopSpies) == 0 {
		t.Fatal("expected hopPool to bind at least one hop socket")
	}
	for i, spy := range hopSpies {
		hr, hw := spy.Sizes()
		if len(hr) != 1 || hr[0] != wantBytes || len(hw) != 1 || hw[0] != wantBytes {
			t.Fatalf("hop socket[%d] buffer requests = (read=%v, write=%v), want ([%d], [%d])", i, hr, hw, wantBytes, wantBytes)
		}
	}
}

func TestUDPInnerFramingEncodeDecode(t *testing.T) {
	t.Parallel()
	data := []byte("kcp-frame-bytes")
	encData := encodeUDPDataPayload(data)
	if len(encData) != 1+len(data) || encData[0] != udpInnerData {
		t.Fatalf("encodeUDPDataPayload = %x", encData)
	}
	tag, body, ok := decodeUDPDataInner(encData)
	if !ok || tag != udpInnerData || !bytes.Equal(body, data) {
		t.Fatalf("decodeUDPDataInner(data) = (%#x, %q, %v)", tag, body, ok)
	}

	// Empty data payload must still carry the 1B inner tag and decode cleanly.
	encEmpty := encodeUDPDataPayload(nil)
	tag, body, ok = decodeUDPDataInner(encEmpty)
	if !ok || tag != udpInnerData || len(body) != 0 {
		t.Fatalf("decodeUDPDataInner(empty data) = (%#x, %x, %v)", tag, body, ok)
	}

	if _, _, ok := decodeUDPDataInner(nil); ok {
		t.Fatal("decodeUDPDataInner(nil) succeeded, want false")
	}

	const wantTS = uint64(0x0102030405060708)
	const wantRate = uint32(0x11223344)
	encProbe := encodeUDPProbePayload(wantTS, wantRate)
	if len(encProbe) != 1+udpProbeBodyLen || encProbe[0] != udpInnerProbe {
		t.Fatalf("encodeUDPProbePayload len=%d tag=%#x", len(encProbe), encProbe[0])
	}
	tag, pBody, ok := decodeUDPDataInner(encProbe)
	if !ok || tag != udpInnerProbe {
		t.Fatalf("decodeUDPDataInner(probe) = (%#x, len=%d, %v)", tag, len(pBody), ok)
	}
	msg, ok := decodeUDPProbeBody(pBody)
	if !ok || msg.timestamp != wantTS || msg.advisedRateBps != wantRate {
		t.Fatalf("decodeUDPProbeBody = (%+v, %v), want (%#x, %#x)", msg, ok, wantTS, wantRate)
	}

	// Malformed probe body lengths (!= 12) must be rejected.
	for _, badLen := range []int{0, 1, 11, 13, 24} {
		if _, ok := decodeUDPProbeBody(make([]byte, badLen)); ok {
			t.Fatalf("decodeUDPProbeBody accepted len=%d, want false", badLen)
		}
	}
}

func TestUDPOOBProbeMuxDemuxAndSilentDrops(t *testing.T) {
	t.Parallel()
	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	psk := []byte("oob-probe-psk")
	router := NewServerUDPRouter(srvRaw, ServerUDPRouterOptions{
		PSK:    psk,
		Logger: log.New(io.Discard, "", 0),
	})
	defer router.Close()

	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	const sid = uint32(0x11223344)
	vc, err := router.registerWithHop(sid, key, hopSchedule{})
	if err != nil {
		t.Fatal(err)
	}

	rateCh := make(chan uint32, 16)
	vc.setOnProbeRate(func(bps uint32) {
		rateCh <- bps
	})

	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cliRaw.Close()
	tap := &interceptPacketConn{PacketConn: cliRaw}
	srvAddr := srvRaw.LocalAddr().(*net.UDPAddr)
	cli, err := newClientUDPConn(tap, sid, key, clientUDPOptions{
		PSK:     psk,
		KCPAddr: srvAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	cliDataCh := make(chan string, 16)
	cliErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, maxUDPPacket)
		for {
			n, _, err := cli.ReadFrom(buf)
			if err != nil {
				cliErrCh <- err
				return
			}
			cliDataCh <- string(buf[:n])
		}
	}()

	done := make(chan struct{})
	defer close(done)

	// 1. Single-port OOB probe round-trip.
	const ts1 = uint64(123456789)
	const rate1 = uint32(625_000)
	gotProbe, err := cli.Probe(done, 2*time.Second, ts1, rate1)
	if err != nil {
		t.Fatalf("cli.Probe: %v", err)
	}
	if gotProbe.timestamp != ts1 || gotProbe.advisedRateBps != rate1 {
		t.Fatalf("Probe reply = %+v, want (%d, %d)", gotProbe, ts1, rate1)
	}
	select {
	case gotRate := <-rateCh:
		if gotRate != rate1 {
			t.Fatalf("onProbeRate = %d, want %d", gotRate, rate1)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for onProbeRate callback")
	}

	// Verify wire tap saw only uFlags=0x0008 and sizes in [51, 179].
	pkts := tap.Captured()
	if len(pkts) != 2 {
		t.Fatalf("captured %d packets for 1 probe, want 2", len(pkts))
	}
	for i, p := range pkts {
		if p.uFlags != udpFlagDATA {
			t.Fatalf("pkt[%d] uFlags = %#04x, want %#04x", i, p.uFlags, udpFlagDATA)
		}
		if len(p.raw) < 51 || len(p.raw) > 179 {
			t.Fatalf("pkt[%d] len = %d, want in [51, 179]", i, len(p.raw))
		}
	}

	// Verify zero probe leakage into vc.ReadFrom or cli.ReadFrom.
	select {
	case pkt := <-vc.rxCh:
		t.Fatalf("probe leaked into vc.rxCh: %x", pkt)
	case msg := <-cliDataCh:
		t.Fatalf("probe leaked into cli.ReadFrom: %q", msg)
	case <-time.After(30 * time.Millisecond):
	}

	// 2. Normal 0x00 data muxed on same connection works in both directions.
	if _, err := cli.WriteTo([]byte("kcp-up"), srvAddr); err != nil {
		t.Fatal(err)
	}
	if got := readWithTimeout(t, vc); string(got) != "kcp-up" {
		t.Fatalf("vc got %q, want kcp-up", got)
	}
	if _, err := vc.WriteTo([]byte("kcp-down"), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-cliDataCh:
		if got != "kcp-down" {
			t.Fatalf("cli got %q, want kcp-down", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for kcp-down")
	}

	// 3. Server silently drops bad PSK, bad key, wrong dir, malformed 0x01, unknown inner tag, empty plaintext.
	badRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer badRaw.Close()
	var wrongKey [32]byte
	_, _ = rand.Read(wrongKey[:])
	badKeyCli, _ := newClientUDPConn(badRaw, sid, wrongKey, clientUDPOptions{PSK: psk})
	badPSKCli, _ := newClientUDPConn(badRaw, sid, key, clientUDPOptions{PSK: []byte("wrong-psk")})

	for _, pkt := range [][]byte{
		sealUDP(badKeyCli.aead, psk, sid, udpFlagDATA, dirClientToSv, encodeUDPProbePayload(1, 2)),
		sealUDP(badPSKCli.aead, []byte("wrong-psk"), sid, udpFlagDATA, dirClientToSv, encodeUDPProbePayload(1, 2)),
		sealUDP(cli.aead, psk, sid, udpFlagDATA, dirSvToClient, encodeUDPProbePayload(1, 2)),
		sealUDP(cli.aead, psk, sid, udpFlagDATA, dirClientToSv, []byte{udpInnerProbe, 1, 2, 3}),
		sealUDP(cli.aead, psk, sid, udpFlagDATA, dirClientToSv, append([]byte{udpInnerProbe}, make([]byte, 13)...)),
		sealUDP(cli.aead, psk, sid, udpFlagDATA, dirClientToSv, []byte{0x7f, 1, 2, 3}),
		sealUDP(cli.aead, psk, sid, udpFlagDATA, dirClientToSv, nil),
	} {
		if _, err := badRaw.WriteTo(pkt, srvAddr); err != nil {
			t.Fatal(err)
		}
	}
	_ = badRaw.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var junk [256]byte
	if n, _, rerr := badRaw.ReadFrom(junk[:]); rerr == nil {
		t.Fatalf("server amplified %d bytes to invalid probe/inner frames", n)
	}
	select {
	case pkt := <-vc.rxCh:
		t.Fatalf("invalid frame leaked into vc.rxCh: %x", pkt)
	case r := <-rateCh:
		t.Fatalf("invalid probe triggered onProbeRate(%d)", r)
	default:
	}

	// 4. Client ignores wrong-dir/malformed/unknown-inner packets and stale mismatched probe replies.
	for _, pkt := range [][]byte{
		sealUDP(cli.aead, psk, sid, udpFlagDATA, dirClientToSv, encodeUDPProbePayload(99, 99)),
		sealUDP(cli.aead, psk, sid, udpFlagDATA, dirSvToClient, []byte{udpInnerProbe, 1, 2}),
		sealUDP(cli.aead, psk, sid, udpFlagDATA, dirSvToClient, []byte{0x42, 9, 8, 7}),
		sealUDP(cli.aead, psk, sid, udpFlagDATA, dirSvToClient, encodeUDPProbePayload(ts1-1, rate1)), // stale reply
	} {
		if _, err := srvRaw.WriteTo(pkt, cliRaw.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	// Overflow probeCh (>16 entries) without blocking ReadFrom, then Probe with fresh ts2.
	for i := 0; i < 20; i++ {
		stale := sealUDP(cli.aead, psk, sid, udpFlagDATA, dirSvToClient, encodeUDPProbePayload(uint64(1000+i), 777))
		_, _ = srvRaw.WriteTo(stale, cliRaw.LocalAddr())
	}
	const ts2 = uint64(987654321)
	const rate2 = uint32(500_000)
	gotProbe2, err := cli.Probe(done, 2*time.Second, ts2, rate2)
	if err != nil {
		t.Fatalf("cli.Probe after stale/overflow: %v", err)
	}
	if gotProbe2.timestamp != ts2 || gotProbe2.advisedRateBps != rate2 {
		t.Fatalf("Probe2 = %+v, want (%d, %d)", gotProbe2, ts2, rate2)
	}
	<-rateCh // consume rate2

	// 5. NAT roaming via OOB probe updates server reply target without touching KCP.
	raw2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw2.Close()
	cli2, err := newClientUDPConn(raw2, sid, key, clientUDPOptions{
		PSK:     psk,
		KCPAddr: srvAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli2.Close()
	cli2DataCh := make(chan string, 8)
	go func() {
		buf := make([]byte, maxUDPPacket)
		for {
			n, _, err := cli2.ReadFrom(buf)
			if err != nil {
				return
			}
			cli2DataCh <- string(buf[:n])
		}
	}()

	const ts3 = uint64(555666777)
	const rate3 = uint32(400_000)
	gotProbe3, err := cli2.Probe(done, 2*time.Second, ts3, rate3)
	if err != nil {
		t.Fatalf("roamed cli2.Probe: %v", err)
	}
	if gotProbe3.timestamp != ts3 || gotProbe3.advisedRateBps != rate3 {
		t.Fatalf("Probe3 = %+v, want (%d, %d)", gotProbe3, ts3, rate3)
	}
	<-rateCh

	if _, err := vc.WriteTo([]byte("after-probe-roam"), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-cli2DataCh:
		if got != "after-probe-roam" {
			t.Fatalf("cli2 got %q, want after-probe-roam", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for data on roamed cli2")
	}
	select {
	case msg := <-cliDataCh:
		t.Fatalf("old cli unexpectedly received %q after probe roam", msg)
	case <-time.After(50 * time.Millisecond):
	}
}

type failWritePacketConn struct {
	net.PacketConn
	failWrites atomic.Bool
}

func (f *failWritePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if f.failWrites.Load() {
		return 0, errors.New("injected write error")
	}
	return f.PacketConn.WriteTo(p, addr)
}

func TestServerUDPRouterDropStats(t *testing.T) {
	t.Parallel()
	rawSock, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	failConn := &failWritePacketConn{PacketConn: rawSock}
	psk := []byte("drop-stats-psk")
	router := NewServerUDPRouter(failConn, ServerUDPRouterOptions{
		PSK:    psk,
		Logger: log.New(io.Discard, "", 0),
	})
	defer router.Close()

	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	const sid = uint32(0x44556677)
	vc, err := router.registerWithHop(sid, key, hopSchedule{})
	if err != nil {
		t.Fatal(err)
	}
	aead := vc.aead

	sender, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	dst := rawSock.LocalAddr()

	// 1. bad_header: truncated packet shorter than minimum header + overhead
	if _, err := sender.WriteTo([]byte{0x01, 0x02, 0x03}, dst); err != nil {
		t.Fatal(err)
	}

	// 2. unknown_sid: valid header format for unregistered SID
	unknownPkt := sealUDP(aead, psk, sid^0xffffffff, udpFlagDATA, dirClientToSv, encodeUDPDataPayload([]byte("x")))
	if _, err := sender.WriteTo(unknownPkt, dst); err != nil {
		t.Fatal(err)
	}

	// 3. bad_aead: known SID, tampered ciphertext/tag
	badAEAD := sealUDP(aead, psk, sid, udpFlagDATA, dirClientToSv, encodeUDPDataPayload([]byte("x")))
	badAEAD[len(badAEAD)-1] ^= 0xff
	if _, err := sender.WriteTo(badAEAD, dst); err != nil {
		t.Fatal(err)
	}

	// 4. bad_inner: known SID, valid AEAD, unknown inner tag 0x99 and malformed probe
	badInner := sealUDP(aead, psk, sid, udpFlagDATA, dirClientToSv, []byte{0x99, 0x01})
	if _, err := sender.WriteTo(badInner, dst); err != nil {
		t.Fatal(err)
	}
	badProbe := sealUDP(aead, psk, sid, udpFlagDATA, dirClientToSv, []byte{udpInnerProbe, 0x01, 0x02})
	if _, err := sender.WriteTo(badProbe, dst); err != nil {
		t.Fatal(err)
	}

	// 5. rx_queue_full: fill vc.rxCh (cap 2048) then send one more valid data packet
	for i := 0; i < cap(vc.rxCh); i++ {
		vc.rxCh <- []byte("fill")
	}
	overflowPkt := sealUDP(aead, psk, sid, udpFlagDATA, dirClientToSv, encodeUDPDataPayload([]byte("overflow")))
	if _, err := sender.WriteTo(overflowPkt, dst); err != nil {
		t.Fatal(err)
	}

	// Wait until all 6 inbound drops are observed by readLoop.
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := router.DropStats()
		if st.BadHeader >= 1 && st.UnknownSID >= 1 && st.BadAEAD >= 1 && st.BadInner >= 2 && st.RXQueueFull >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for inbound drop counters, got %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 6. write_error: trigger WriteTo failure on vc.WriteTo (after reply target learned from overflowPkt)
	failConn.failWrites.Store(true)
	if _, err := vc.WriteTo([]byte("reply-fail"), nil); err == nil {
		t.Fatal("expected WriteTo error when failWrites=true")
	}
	st := router.DropStats()
	if st.WriteError != 1 {
		t.Fatalf("WriteError = %d, want 1 (stats=%+v)", st.WriteError, st)
	}
}

func TestClientUDPConnDropCountersAndHopStats(t *testing.T) {
	rawCli, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawCli.Close()

	rawPeer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawPeer.Close()

	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	psk := []byte("drop-counter-test-psk")
	hopNow := time.Unix(1_700_000_000, 0).UTC()
	hop := hopSchedule{
		Key:        key,
		PortMin:    42400,
		PortMax:    42499,
		HopSeconds: 30,
	}
	cli, err := newClientUDPConn(rawCli, 0x11223344, key, clientUDPOptions{
		PSK:     psk,
		Hop:     hop,
		KCPAddr: rawPeer.LocalAddr().(*net.UDPAddr),
		Now:     func() time.Time { return hopNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 1. Short/malformed packet -> BadHeader
	if _, err := rawPeer.WriteTo([]byte{1, 2, 3}, rawCli.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// 2. Different SID -> UnknownSID
	wrongSID := sealUDP(cli.aead, psk, 0x99887766, udpFlagDATA, dirSvToClient, encodeUDPDataPayload([]byte("x")))
	if _, err := rawPeer.WriteTo(wrongSID, rawCli.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// 3. Wrong direction / corrupted AEAD -> BadAEAD
	badAEAD := sealUDP(cli.aead, psk, 0x11223344, udpFlagDATA, dirClientToSv, encodeUDPDataPayload([]byte("x")))
	if _, err := rawPeer.WriteTo(badAEAD, rawCli.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// 4. Valid AEAD but non-DATA flag -> BadFlags
	badFlags := sealUDP(cli.aead, psk, 0x11223344, udpFlagSYNACK, dirSvToClient, randomCoverPayload())
	if _, err := rawPeer.WriteTo(badFlags, rawCli.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// 5. Valid DATA flag but invalid inner type (0x7f) -> BadInner
	badInner := sealUDP(cli.aead, psk, 0x11223344, udpFlagDATA, dirSvToClient, []byte{0x7f, 0x01, 0x02})
	if _, err := rawPeer.WriteTo(badInner, rawCli.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// 6. Valid DATA packet terminates ReadFrom cleanly
	good := sealUDP(cli.aead, psk, 0x11223344, udpFlagDATA, dirSvToClient, encodeUDPDataPayload([]byte("ok")))
	if _, err := rawPeer.WriteTo(good, rawCli.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 128)
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := cli.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "ok" {
		t.Fatalf("ReadFrom = %q, want ok", buf[:n])
	}

	st := cli.Stats()
	if st.Drops.BadHeader != 1 || st.Drops.UnknownSID != 1 || st.Drops.BadAEAD != 1 || st.Drops.BadFlags != 1 || st.Drops.BadInner != 1 {
		t.Fatalf("unexpected drop counters: %+v", st.Drops)
	}
	if !st.HopEnabled || st.HopPortMin != 42400 || st.HopPortMax != 42499 || st.HopSeconds != 30 {
		t.Fatalf("unexpected hop metadata: %+v", st)
	}
	wantBucket := hop.Bucket(hopNow)
	wantPort := hop.PortForBucket(wantBucket)
	if st.CurrentBucket != wantBucket || st.CurrentPort != wantPort {
		t.Fatalf("hop bucket/port = (%d, %d), want (%d, %d)", st.CurrentBucket, st.CurrentPort, wantBucket, wantPort)
	}
}
