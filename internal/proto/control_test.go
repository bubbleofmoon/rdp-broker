package proto

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func selfSignedControlCert(t *testing.T) (tls.Certificate, CertPin) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "CONTROL-TEST"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, CertPinFromDER(der)
}

func makeTestCC(negType uint8, sel uint32) []byte {
	b := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
		negType, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	binary.LittleEndian.PutUint32(b[15:19], sel)
	return b
}

func TestClientControlHandshakeSuccessAndSelectedProtocols(t *testing.T) {
	psk := []byte("control-test-psk")
	cert, pin := selfSignedControlCert(t)
	wantGrant := SessionGrant{
		Version:   GrantVersion,
		Flags:     0,
		SessionID: 0xaabbccdd,
	}

	// A TLS 1.3 peer can select a later key share. Exercise P-384 even if
	// Go's default curve order changes again.
	for _, test := range []struct {
		protocol uint32
		curves   []tls.CurveID
	}{
		{RDPProtocolSSL, nil},
		{RDPProtocolHybrid, nil},
		{RDPProtocolHybridEx, nil},
		{RDPProtocolSSL, []tls.CurveID{tls.CurveP384}},
	} {
		sel := test.protocol
		tlsCfg := &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: test.curves,
		}
		if test.curves != nil {
			tlsCfg.MinVersion = tls.VersionTLS13
		}
		cSide, sSide := net.Pipe()
		srvErr := make(chan error, 1)
		go func() {
			defer sSide.Close()
			cr, err := ReadTPKT(sSide)
			if err != nil {
				srvErr <- err
				return
			}
			if !bytes.Equal(cr, X224ConnReq) {
				srvErr <- context.Canceled
				return
			}
			if _, err := sSide.Write(makeTestCC(0x02, sel)); err != nil {
				srvErr <- err
				return
			}
			rawHello, body, err := ReadTLSClientHello(sSide)
			if err != nil {
				srvErr <- err
				return
			}
			if _, ok := verifyKnock(psk, body, time.Now()); !ok {
				srvErr <- context.DeadlineExceeded
				return
			}
			tc := tls.Server(NewPrefixConn(sSide, rawHello), tlsCfg)
			if err := tc.Handshake(); err != nil {
				srvErr <- err
				return
			}
			defer tc.Close()
			if err := WriteSessionGrant(tc, wantGrant); err != nil {
				srvErr <- err
				return
			}
			var ping [2]byte
			_, _ = tc.Read(ping[:])
			srvErr <- nil
		}()

		conn, grant, err := ClientControlHandshake(context.Background(), cSide, ControlClientOptions{
			PSK:      psk,
			CertPins: []CertPin{pin},
		})
		if err != nil {
			_ = cSide.Close()
			t.Fatalf("sel=%#x curves=%v: ClientControlHandshake: %v", sel, test.curves, err)
		}
		if grant != wantGrant {
			_ = conn.Close()
			t.Fatalf("sel=%#x: grant = %+v, want %+v", sel, grant, wantGrant)
		}
		_ = conn.Close()
		if err := <-srvErr; err != nil {
			t.Fatalf("sel=%#x: server err: %v", sel, err)
		}
	}
}

func TestClientControlHandshakePinMismatchAndInvalidCC(t *testing.T) {
	psk := []byte("control-test-psk")
	cert, _ := selfSignedControlCert(t)
	wrongPin, _ := ParseCertPin("sha256:" + strings.Repeat("0", 64))

	t.Run("pin_mismatch_aborts_before_grant", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		grantAttempted := make(chan bool, 1)
		go func() {
			sSide, err := ln.Accept()
			if err != nil {
				grantAttempted <- false
				return
			}
			defer sSide.Close()
			_, _ = ReadTPKT(sSide)
			_, _ = sSide.Write(X224ConnConfirm)
			tc := tls.Server(sSide, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			if err := tc.Handshake(); err != nil {
				grantAttempted <- false
				return
			}
			grantAttempted <- true
		}()

		cSide, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cSide.Close()

		_, _, err = ClientControlHandshake(context.Background(), cSide, ControlClientOptions{
			PSK:      psk,
			CertPins: []CertPin{wrongPin},
		})
		if err == nil || !strings.Contains(err.Error(), "pin mismatch") {
			t.Fatalf("err = %v, want pin mismatch", err)
		}
		_ = cSide.Close()
		if <-grantAttempted {
			t.Fatal("server completed handshake despite wrong pin")
		}
	})

	t.Run("rejects_non_tls_and_neg_failure_cc", func(t *testing.T) {
		for _, cc := range [][]byte{makeTestCC(0x02, 0x00), makeTestCC(0x03, 0x01)} {
			cSide, sSide := net.Pipe()
			go func() {
				defer sSide.Close()
				_, _ = ReadTPKT(sSide)
				_, _ = sSide.Write(cc)
			}()
			_, _, err := ClientControlHandshake(context.Background(), cSide, ControlClientOptions{
				PSK:      psk,
				Insecure: true,
			})
			_ = cSide.Close()
			if err == nil {
				t.Fatalf("accepted invalid CC %x", cc)
			}
		}
	})

	t.Run("rejects_malformed_grant", func(t *testing.T) {
		cSide, sSide := net.Pipe()
		defer cSide.Close()
		go func() {
			defer sSide.Close()
			_, _ = ReadTPKT(sSide)
			_, _ = sSide.Write(X224ConnConfirm)
			tc := tls.Server(sSide, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			if err := tc.Handshake(); err != nil {
				return
			}
			defer tc.Close()
			bad := make([]byte, GrantLen)
			bad[0] = 2 // wrong grant version
			_, _ = tc.Write(bad)
		}()
		_, _, err := ClientControlHandshake(context.Background(), cSide, ControlClientOptions{
			PSK:      psk,
			Insecure: true,
		})
		if err == nil {
			t.Fatal("accepted malformed grant")
		}
		var hsErr *HandshakeError
		if !errors.As(err, &hsErr) || hsErr.Category != ErrCatSessionGrant {
			t.Fatalf("malformed grant HandshakeError = %+v, want ErrCatSessionGrant", hsErr)
		}
	})

	t.Run("context_cancellation_closes_conn", func(t *testing.T) {
		cSide, sSide := net.Pipe()
		defer cSide.Close()
		defer sSide.Close()
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(25*time.Millisecond, cancel)
		_, _, err := ClientControlHandshake(ctx, cSide, ControlClientOptions{
			PSK:      psk,
			Insecure: true,
		})
		if err == nil {
			t.Fatal("expected error on canceled context")
		}
	})
}

func TestClientControlHandshakeStageHooksAndRemediation(t *testing.T) {
	psk := []byte("control-stage-hook-psk")
	cert, pin := selfSignedControlCert(t)
	wrongPin, _ := ParseCertPin("sha256:" + strings.Repeat("a", 64))
	wantGrant := SessionGrant{Version: GrantVersion, SessionID: 0x01020304}

	t.Run("on_stage_success_reports_all_stages", func(t *testing.T) {
		cSide, sSide := net.Pipe()
		defer cSide.Close()
		go func() {
			defer sSide.Close()
			_, _ = ReadTPKT(sSide)
			_, _ = sSide.Write(makeTestCC(0x02, RDPProtocolHybrid))
			rawHello, body, err := ReadTLSClientHello(sSide)
			if err != nil {
				return
			}
			if _, ok := verifyKnock(psk, body, time.Now()); !ok {
				return
			}
			tc := tls.Server(NewPrefixConn(sSide, rawHello), &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			})
			if err := tc.Handshake(); err != nil {
				return
			}
			defer tc.Close()
			_ = WriteSessionGrant(tc, wantGrant)
			var ping [1]byte
			_, _ = tc.Read(ping[:])
		}()

		var events []StageEvent
		conn, grant, err := ClientControlHandshake(context.Background(), cSide, ControlClientOptions{
			PSK:          psk,
			CertPins:     []CertPin{pin},
			StageTimeout: 2 * time.Second,
			OnStage: func(ev StageEvent) {
				events = append(events, ev)
			},
		})
		if err != nil {
			t.Fatalf("ClientControlHandshake: %v", err)
		}
		_ = conn.Close()
		if grant != wantGrant {
			t.Fatalf("grant = %+v, want %+v", grant, wantGrant)
		}
		if len(events) != 3 {
			t.Fatalf("events len = %d, want 3: %+v", len(events), events)
		}
		if events[0].Stage != StageX224 || events[0].Err != nil || events[0].SelectedProtocol != RDPProtocolHybrid {
			t.Fatalf("stage 0 = %+v", events[0])
		}
		if events[1].Stage != StageTLS || events[1].Err != nil || events[1].PresentedPin != pin {
			t.Fatalf("stage 1 = %+v", events[1])
		}
		if events[2].Stage != StageSessionGrant || events[2].Err != nil || events[2].SessionGrant != wantGrant {
			t.Fatalf("stage 2 = %+v", events[2])
		}
	})

	t.Run("on_stage_reports_pin_mismatch_with_presented_pin", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			sConn, err := ln.Accept()
			if err != nil {
				return
			}
			defer sConn.Close()
			_, _ = ReadTPKT(sConn)
			_, _ = sConn.Write(X224ConnConfirm)
			tc := tls.Server(sConn, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			})
			_ = tc.Handshake()
		}()
		cConn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cConn.Close()

		var events []StageEvent
		_, _, err = ClientControlHandshake(context.Background(), cConn, ControlClientOptions{
			PSK:      psk,
			CertPins: []CertPin{wrongPin},
			OnStage:  func(ev StageEvent) { events = append(events, ev) },
		})
		if err == nil {
			t.Fatal("expected pin mismatch error")
		}
		if len(events) != 2 || events[1].Stage != StageTLS || events[1].Category != ErrCatCertPin || events[1].PresentedPin != pin {
			t.Fatalf("events = %+v, want StageTLS ErrCatCertPin with PresentedPin=%s", events, pin)
		}
	})

	t.Run("remediation_covers_all_categories", func(t *testing.T) {
		cats := []ErrorCategory{
			ErrCatConfig, ErrCatServerDNS, ErrCatTCPDial, ErrCatX224, ErrCatCertPin,
			ErrCatTLS, ErrCatSessionGrant, ErrCatTransport,
			ErrCatSOCKS5Handshake, ErrCatTargetUnreachable, ErrorCategory("unknown"),
		}
		for _, cat := range cats {
			if got := Remediation(cat); strings.TrimSpace(got) == "" {
				t.Fatalf("Remediation(%q) is empty", cat)
			}
		}
		if !strings.Contains(strings.ToLower(Remediation(ErrCatCertPin)), "preflight") {
			t.Fatalf("ErrCatCertPin remediation = %q, want mention of preflight", Remediation(ErrCatCertPin))
		}
	})
}

func TestExchangeX224AndHandshakeControlTLS(t *testing.T) {
	psk := []byte("control-stage-psk")
	cert, pin := selfSignedControlCert(t)
	wrongPin, _ := ParseCertPin("sha256:" + strings.Repeat("a", 64))

	t.Run("exchange_x224_decoy_protocol_rdp", func(t *testing.T) {
		cSide, sSide := net.Pipe()
		defer cSide.Close()
		go func() {
			defer sSide.Close()
			_, _ = ReadTPKT(sSide)
			_, _ = sSide.Write(makeTestCC(0x02, 0x00))
		}()
		_, err := exchangeX224(cSide)
		if !errors.Is(err, ErrDecoyProtocolRDP) {
			t.Fatalf("exchangeX224 err = %v, want ErrDecoyProtocolRDP", err)
		}
		var x224Err *HandshakeError
		if !errors.As(err, &x224Err) || x224Err.Category != ErrCatX224 {
			t.Fatalf("exchangeX224 HandshakeError = %+v, want ErrCatX224", x224Err)
		}
	})

	t.Run("handshake_tls_returns_presented_pin_and_mismatch_details", func(t *testing.T) {
		// Pass with matching pin returns presented pin.
		cSide, sSide := net.Pipe()
		go func() {
			defer sSide.Close()
			rawHello, body, err := ReadTLSClientHello(sSide)
			if err != nil {
				return
			}
			if _, ok := verifyKnock(psk, body, time.Now()); !ok {
				return
			}
			tc := tls.Server(NewPrefixConn(sSide, rawHello), &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			})
			_ = tc.Handshake()
		}()
		tlsConn, gotPin, err := handshakeControlTLS(cSide, ControlClientOptions{
			PSK:      psk,
			CertPins: []CertPin{pin},
		})
		if err != nil {
			_ = cSide.Close()
			t.Fatalf("handshakeControlTLS: %v", err)
		}
		_ = tlsConn.Close()
		if gotPin != pin {
			t.Fatalf("presented pin = %s, want %s", gotPin, pin)
		}

		// Mismatch returns CertPinMismatchError with both presented and configured pins.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			sConn, err := ln.Accept()
			if err != nil {
				return
			}
			defer sConn.Close()
			tc := tls.Server(sConn, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			})
			_ = tc.Handshake()
		}()
		c2, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()
		_, _, err = handshakeControlTLS(c2, ControlClientOptions{
			PSK:      psk,
			CertPins: []CertPin{wrongPin},
		})
		var mismatch *CertPinMismatchError
		if !errors.As(err, &mismatch) {
			t.Fatalf("err = %v, want *CertPinMismatchError", err)
		}
		var pinHSErr *HandshakeError
		if !errors.As(err, &pinHSErr) || pinHSErr.Category != ErrCatCertPin {
			t.Fatalf("pin mismatch HandshakeError = %+v, want ErrCatCertPin", pinHSErr)
		}
		if mismatch.Presented != pin {
			t.Fatalf("Presented = %s, want %s", mismatch.Presented, pin)
		}
		if len(mismatch.Configured) != 1 || mismatch.Configured[0] != wrongPin {
			t.Fatalf("Configured = %v, want [%s]", mismatch.Configured, wrongPin)
		}
	})
}
