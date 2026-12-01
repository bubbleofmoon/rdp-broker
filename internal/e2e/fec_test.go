package e2e

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func classifyFECDataSizes(sizes []int, minData int) (dataCount, probeCount int, err error) {
	for _, n := range sizes {
		if n < 51 || n > 1346 {
			return 0, 0, fmt.Errorf("unexpected DATA datagram len %d (want in [51, 1346])", n)
		}
		if n >= minData {
			dataCount++
		} else {
			probeCount++
		}
	}
	return dataCount, probeCount, nil
}

func TestServerRejectsInvalidFECConfig(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"", "10:3", "4:1", "0:0"} {
		srv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PSK:        testPSK,
			FEC:        valid,
		})
		if err != nil {
			t.Fatalf("server.New(FEC=%q) failed: %v", valid, err)
		}
		_ = srv.Close()
	}

	for _, bad := range []string{"10:0", "0:3", "-1:3", "256:1", "200:100", "bad"} {
		if _, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PSK:        testPSK,
			FEC:        bad,
		}); err == nil {
			t.Fatalf("server.New(FEC=%q) succeeded, want error", bad)
		}
	}
}

func TestTunnelFECConfigurationsOverUDP(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		fec       string
		expectFEC bool
	}{
		{name: "default_10_3", fec: "", expectFEC: true},
		{name: "custom_4_1", fec: "4:1", expectFEC: true},
		{name: "disabled_0_0", fec: "0:0", expectFEC: false},
	}

	payload := strings.Repeat("rdp-broker-fec-payload-", 1024) // ~19 KB

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			logger, logBuf := newLogger(t)
			srv, err := server.New(server.Config{
				ListenAddr:   "127.0.0.1:0",
				PSK:          testPSK,
				FEC:          tc.fec,
				AllowPrivate: true,
				Logger:       logger,
			})
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}
			if err := srv.Start(); err != nil {
				t.Fatalf("server.Start: %v", err)
			}
			t.Cleanup(func() { _ = srv.Close() })

			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/bulk" {
					_, _ = io.WriteString(w, payload)
					return
				}
				_, _ = fmt.Fprintf(w, "ok %s", r.URL.Path)
			}))
			t.Cleanup(ts.Close)

			proxy := startUDPObserverProxy(t, srv.Addr().String())
			cl := startClient(t, logger, srv.Addr().String(), proxy.Addr())

			got := socksHTTPGet(t, cl.Addr().String(), ts.Listener.Addr().String(), "/bulk")
			if got != payload {
				t.Fatalf("bulk body len = %d, want %d", len(got), len(payload))
			}
			if ping := socksHTTPGet(t, cl.Addr().String(), ts.Listener.Addr().String(), "/ping"); ping != "ok /ping" {
				t.Fatalf("ping body = %q", ping)
			}

			waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)
			if strings.Contains(logBuf.String(), "TCP fallback") || strings.Contains(logBuf.String(), "TCP only") {
				t.Fatalf("unexpected TCP fallback during FEC test:\n%s", logBuf.String())
			}

			// Verify wire-level DATA datagram bounds under v4 obfuscated framing
			// (20B hdr + 2B len + 1B inner tag + 16B tag + 0..128B pad):
			// OOB health probes carry uFlags = 0x0008 and are 51..179 B;
			// without FEC, 24B KCP ACKs start at 63B; with FEC, every KCP+FEC
			// datagram includes the 8-byte FEC header (>= 71B).
			deadline := time.Now().Add(3 * time.Second)
			for {
				c2s, s2c := proxy.DataStats()
				minWant := 62
				if tc.expectFEC {
					minWant = 70
				}
				c2sData, c2sProbes, err := classifyFECDataSizes(c2s, minWant)
				if err != nil {
					t.Fatalf("c2s (expectFEC=%v): %v", tc.expectFEC, err)
				}
				s2cData, s2cProbes, err := classifyFECDataSizes(s2c, minWant)
				if err != nil {
					t.Fatalf("s2c (expectFEC=%v): %v", tc.expectFEC, err)
				}
				if c2sProbes+s2cProbes > 6 {
					t.Fatalf("too many sub-%dB packets (%d) during short FEC test", minWant, c2sProbes+s2cProbes)
				}
				if c2sData >= 2 && s2cData >= 2 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("insufficient UDP DATA datagrams observed: c2s=%v s2c=%v", c2s, s2c)
				}
				time.Sleep(50 * time.Millisecond)
			}
		})
	}
}

func TestE2EUDPMultiMegabyteTransferDefaultFEC(t *testing.T) {
	t.Parallel()
	logger, logBuf := newLogger(t)
	srv, err := server.New(server.Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          testPSK,
		AllowPrivate: true,
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const totalBytes = 3 * 1024 * 1024               // 3 MiB
	const chunk = "rdp-broker-3mib-udp-bulk-payload" // 32 bytes
	payload := strings.Repeat(chunk, totalBytes/len(chunk))
	if len(payload) != totalBytes {
		t.Fatalf("test setup error: payload len = %d, want %d", len(payload), totalBytes)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	t.Cleanup(ts.Close)

	proxy := startUDPObserverProxy(t, srv.Addr().String())
	cl := startClient(t, logger, srv.Addr().String(), proxy.Addr())

	got := socksHTTPGet(t, cl.Addr().String(), ts.Listener.Addr().String(), "/3mib")
	if len(got) != len(payload) || got != payload {
		t.Fatalf("3 MiB body mismatch: got len=%d, want len=%d", len(got), len(payload))
	}

	waitLogContains(t, logBuf, "primary=UDP", 5*time.Second)
	waitLogContains(t, logBuf, "fec=10:3", 5*time.Second)
	if strings.Contains(logBuf.String(), "TCP fallback") || strings.Contains(logBuf.String(), "TCP only") {
		t.Fatalf("unexpected TCP failover during 3 MiB UDP transfer:\n%s", logBuf.String())
	}

	c2s, s2c := proxy.DataStats()
	c2sData, c2sProbes, err := classifyFECDataSizes(c2s, 70)
	if err != nil {
		t.Fatalf("c2s: %v", err)
	}
	s2cData, s2cProbes, err := classifyFECDataSizes(s2c, 70)
	if err != nil {
		t.Fatalf("s2c: %v", err)
	}
	if s2cData < 1000 || c2sData < 20 {
		t.Fatalf("expected heavy UDP data plane traffic for 3 MiB transfer, got c2s=%d s2c=%d (oobProbes=%d)", c2sData, s2cData, c2sProbes+s2cProbes)
	}
}

func TestClientRejectsMalformedGrant(t *testing.T) {
	t.Parallel()
	cert := mustSelfSignedTLSCert(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	makeRawGrant := func(mod func([]byte)) []byte {
		b := make([]byte, proto.GrantLen)
		b[0] = proto.GrantVersion
		b[3] = byte(proto.GrantFlagUDP)
		binary.BigEndian.PutUint32(b[4:8], 0x12345678)
		b[40] = 10
		b[41] = 3
		mod(b)
		return b
	}

	serveGrant := func(t *testing.T, rawGrant []byte) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					if _, err := proto.ReadTPKT(c); err != nil {
						return
					}
					if _, err := c.Write(proto.X224ConnConfirm); err != nil {
						return
					}
					tlsConn := tls.Server(c, tlsCfg)
					if err := tlsConn.Handshake(); err != nil {
						return
					}
					defer tlsConn.Close()
					if _, err := tlsConn.Write(rawGrant); err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, tlsConn)
				}(c)
			}
		}()
		return ln.Addr().String()
	}

	// Control: a valid 48-byte v3 grant must succeed.
	t.Run("valid_control", func(t *testing.T) {
		addr := serveGrant(t, makeRawGrant(func(b []byte) { b[3] = 0 }))
		logger, logBuf := newLogger(t)
		cl := client.New(client.Config{
			ServerAddr: addr,
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			Insecure:   true,
			Logger:     logger,
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("client.Start: %v", err)
		}
		defer cl.Close()
		waitLogContains(t, logBuf, "connected to", 5*time.Second)
	})

	malformed := []struct {
		name string
		mod  func([]byte)
	}{
		{name: "unsupported_version_1", mod: func(b []byte) { b[0] = 1 }},
		{name: "unsupported_version_2", mod: func(b []byte) { b[0] = 2 }},
		{name: "half_zero_fec_data", mod: func(b []byte) { b[40], b[41] = 10, 0 }},
		{name: "half_zero_fec_parity", mod: func(b []byte) { b[40], b[41] = 0, 3 }},
		{name: "fec_sum_over_256", mod: func(b []byte) { b[40], b[41] = 200, 100 }},
		{name: "hop_flag_with_zero_ports", mod: func(b []byte) {
			b[3] = byte(proto.GrantFlagUDP | proto.GrantFlagHop)
			binary.BigEndian.PutUint16(b[46:48], 180)
		}},
		{name: "hop_flag_with_inverted_ports", mod: func(b []byte) {
			b[3] = byte(proto.GrantFlagUDP | proto.GrantFlagHop)
			binary.BigEndian.PutUint16(b[42:44], 42199)
			binary.BigEndian.PutUint16(b[44:46], 42100)
			binary.BigEndian.PutUint16(b[46:48], 180)
		}},
		{name: "hop_flag_with_zero_interval", mod: func(b []byte) {
			b[3] = byte(proto.GrantFlagUDP | proto.GrantFlagHop)
			binary.BigEndian.PutUint16(b[42:44], 42100)
			binary.BigEndian.PutUint16(b[44:46], 42199)
			binary.BigEndian.PutUint16(b[46:48], 0)
		}},
	}

	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveGrant(t, makeRawGrant(tc.mod))
			logger, logBuf := newLogger(t)
			cl := client.New(client.Config{
				ServerAddr: addr,
				SOCKSAddr:  "127.0.0.1:0",
				PSK:        testPSK,
				Insecure:   true,
				Logger:     logger,
			})
			if err := cl.Start(); err != nil {
				t.Fatalf("client.Start: %v", err)
			}
			defer cl.Close()
			if rep := socksConnectExpectReply(t, cl.Addr().String(), 0x01, net.IPv4(127, 0, 0, 1).To4(), 80); rep == 0x00 {
				t.Fatalf("client accepted malformed grant (%s)", tc.name)
			}
			waitLogContains(t, logBuf, "read session grant", 5*time.Second)
		})
	}
}
