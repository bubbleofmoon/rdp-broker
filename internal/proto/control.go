package proto

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

const defaultControlHandshakeTimeout = 20 * time.Second

// ErrorCategory identifies the control-handshake or client failure layer for
// structured diagnostics and remediation hints.
type ErrorCategory string

const (
	ErrCatConfig            ErrorCategory = "config"
	ErrCatTCPDial           ErrorCategory = "tcp_dial"
	ErrCatX224              ErrorCategory = "x224"
	ErrCatCertPin           ErrorCategory = "cert_pin"
	ErrCatTLS               ErrorCategory = "tls"
	ErrCatSessionGrant      ErrorCategory = "session_grant"
	ErrCatTransport         ErrorCategory = "transport"
	ErrCatSOCKS5Handshake   ErrorCategory = "socks5_handshake"
	ErrCatTargetUnreachable ErrorCategory = "target_unreachable"
)

// HandshakeError wraps an error from a control-handshake stage with its typed
// ErrorCategory while preserving wrapped sentinel/typed errors via Unwrap.
type HandshakeError struct {
	Category ErrorCategory
	Err      error
}

func (e *HandshakeError) Error() string { return e.Err.Error() }
func (e *HandshakeError) Unwrap() error { return e.Err }

// CertPinMismatchError reports a TLS leaf certificate pin verification failure,
// carrying both the server-presented pin and the client-configured pins.
type CertPinMismatchError struct {
	Presented  CertPin
	Configured []CertPin
}

func (e *CertPinMismatchError) Error() string {
	return fmt.Sprintf("TLS certificate pin mismatch (got %s)", e.Presented)
}

// ControlClientOptions configures the RDP-shaped client control-channel
// handshake: Win11 SChannel uTLS profile, ClientHello.Random knock, fail-closed
// certificate pinning, and v3 SessionGrant receipt.
type ControlClientOptions struct {
	PSK      []byte
	SNI      string
	CertPins []CertPin
	Insecure bool
	Timeout  time.Duration
}

// ExchangeX224 sends the client X.224 Connection Request PDU over rw, reads
// the server's X.224 Connection Confirm PDU, and returns the negotiated
// selectedProtocol. Non-TLS PROTOCOL_RDP (0x0) replies wrap ErrDecoyProtocolRDP.
func ExchangeX224(rw io.ReadWriter) (uint32, error) {
	if _, err := rw.Write(X224ConnReq); err != nil {
		return 0, &HandshakeError{Category: ErrCatX224, Err: err}
	}
	ccPDU, err := ReadTPKT(rw)
	if err != nil {
		return 0, &HandshakeError{Category: ErrCatX224, Err: fmt.Errorf("read X.224 confirm: %w", err)}
	}
	sel, err := ParseX224ConnConfirm(ccPDU)
	if err != nil {
		return 0, &HandshakeError{Category: ErrCatX224, Err: fmt.Errorf("invalid RDP X.224 confirm: %w", err)}
	}
	return sel, nil
}

// HandshakeControlTLS performs the Win11 SChannel uTLS handshake with the
// ClientHello-bound knock and fail-closed certificate pin verification over raw,
// returning the TLS connection and the leaf certificate's SHA-256 pin.
func HandshakeControlTLS(raw net.Conn, opts ControlClientOptions) (net.Conn, CertPin, error) {
	if len(opts.PSK) == 0 {
		return nil, CertPin{}, errors.New("empty PSK")
	}
	if !opts.Insecure && len(opts.CertPins) == 0 {
		return nil, CertPin{}, errors.New("refusing to connect without TLS certificate pin")
	}

	var presentedPin CertPin
	pins := append([]CertPin(nil), opts.CertPins...)
	utlsCfg := &utls.Config{
		ServerName:         opts.SNI,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				if opts.Insecure {
					return nil
				}
				return errors.New("server presented no TLS certificates")
			}
			presentedPin = CertPinFromDER(rawCerts[0])
			if !opts.Insecure && !MatchCertPin(rawCerts[0], pins) {
				return &CertPinMismatchError{
					Presented:  presentedPin,
					Configured: pins,
				}
			}
			return nil
		},
	}

	uConn := utls.UClient(raw, utlsCfg, utls.HelloCustom)
	spec := Win11SChannelSpec(opts.SNI)
	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil, presentedPin, err
	}
	if err := ApplyUTLSKnock(uConn, opts.PSK); err != nil {
		return nil, presentedPin, err
	}
	if err := uConn.Handshake(); err != nil {
		cat := ErrCatTLS
		var pinErr *CertPinMismatchError
		if errors.As(err, &pinErr) {
			cat = ErrCatCertPin
		}
		return nil, presentedPin, &HandshakeError{Category: cat, Err: fmt.Errorf("uTLS handshake: %w", err)}
	}
	return uConn, presentedPin, nil
}

// ClientControlHandshake performs the X.224 CR/CC exchange, Win11 SChannel uTLS
// handshake with the ClientHello-bound knock, fail-closed certificate pin
// verification, and reads the server's SessionGrant over raw.
func ClientControlHandshake(ctx context.Context, raw net.Conn, opts ControlClientOptions) (net.Conn, SessionGrant, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(opts.PSK) == 0 {
		return nil, SessionGrant{}, errors.New("empty PSK")
	}
	if !opts.Insecure && len(opts.CertPins) == 0 {
		return nil, SessionGrant{}, errors.New("refusing to connect without TLS certificate pin")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultControlHandshakeTimeout
	}

	if err := ctx.Err(); err != nil {
		return nil, SessionGrant{}, err
	}

	handshakeDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	defer func() {
		close(handshakeDone)
		wg.Wait()
	}()
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			_ = raw.Close()
		case <-handshakeDone:
		}
	}()

	_ = raw.SetDeadline(time.Now().Add(timeout))

	if _, err := ExchangeX224(raw); err != nil {
		return nil, SessionGrant{}, err
	}

	uConn, _, err := HandshakeControlTLS(raw, opts)
	if err != nil {
		return nil, SessionGrant{}, err
	}

	grant, err := ReadSessionGrant(uConn)
	if err != nil {
		return nil, SessionGrant{}, &HandshakeError{Category: ErrCatSessionGrant, Err: fmt.Errorf("read session grant: %w", err)}
	}
	_ = raw.SetDeadline(time.Time{})
	return uConn, grant, nil
}
