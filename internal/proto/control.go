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
	ErrCatServerDNS         ErrorCategory = "server_dns"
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

func (e *HandshakeError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}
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

// Remediation returns concise operator remediation guidance for a given
// ErrorCategory.
func Remediation(cat ErrorCategory) string {
	switch cat {
	case ErrCatConfig:
		return "Fix the invalid client configuration flags (e.g. provide -pin or -insecure and non-empty PSK)."
	case ErrCatServerDNS:
		return "Check the saved server name and your system DNS settings."
	case ErrCatTCPDial:
		return "Verify -server host/port, host or network firewalls, and that rdp-broker-server is listening on TCP."
	case ErrCatX224:
		return "Verify the server speaks RDP X.224 (selectedProtocol=0x0 means non-TLS decoy) and, if -fallback is configured on rdp-broker-server, that the decoy backend is reachable."
	case ErrCatCertPin:
		return "Verify -pin matches server sha256:... pin (not MITMed); run preflight check or update -pin if rotated."
	case ErrCatTLS:
		return "Verify the server completes TLS after X.224 CC and check -sni; if rdp-broker-server runs without -fallback, an immediate close after ClientHello can also indicate a PSK mismatch or UTC clock drift past ±30s."
	case ErrCatSessionGrant:
		return "Verify client and server PSKs match (-psk / -psk-file / RDP_BROKER_PSK) and UTC system clocks on both hosts are synchronized within ±30s."
	case ErrCatTargetUnreachable:
		return "Verify the target host:port is reachable from rdp-broker-server; if targeting a loopback, private, or link-local IP, note that rdp-broker-server blocks non-public egress by default unless -allow-private is enabled."
	case ErrCatSOCKS5Handshake:
		return "Local SOCKS5 client handshake failed."
	case ErrCatTransport:
		return "Control channel or mux failed; verify server health and network connectivity."
	default:
		return "Run 5-stage preflight check or inspect debug logs."
	}
}

// ControlStage identifies a discrete protocol phase within ClientControlHandshake.
type ControlStage string

const (
	StageX224         ControlStage = "x224"
	StageTLS          ControlStage = "tls"
	StageSessionGrant ControlStage = "session_grant"
)

// StageEvent reports the timing, outcome, and stage-specific metadata for one
// completed or failed stage of ClientControlHandshake.
type StageEvent struct {
	Stage            ControlStage
	Duration         time.Duration
	Err              error
	Category         ErrorCategory
	SelectedProtocol uint32
	PresentedPin     CertPin
	SessionGrant     SessionGrant
}

// ControlClientOptions configures the RDP-shaped client control-channel
// handshake: Win11 SChannel uTLS profile, ClientHello.Random knock, fail-closed
// certificate pinning, and v4 SessionGrant receipt.
type ControlClientOptions struct {
	PSK          []byte
	SNI          string
	CertPins     []CertPin
	Insecure     bool
	Timeout      time.Duration
	StageTimeout time.Duration
	OnStage      func(StageEvent)
}

// exchangeX224 sends the client X.224 Connection Request PDU over rw, reads
// the server's X.224 Connection Confirm PDU, and returns the negotiated
// selectedProtocol. Non-TLS PROTOCOL_RDP (0x0) replies wrap ErrDecoyProtocolRDP.
func exchangeX224(rw io.ReadWriter) (uint32, error) {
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

// handshakeControlTLS performs the Win11 SChannel uTLS handshake with the
// ClientHello-bound knock and fail-closed certificate pin verification over raw,
// returning the TLS connection and the leaf certificate's SHA-256 pin.
func handshakeControlTLS(raw net.Conn, opts ControlClientOptions) (net.Conn, CertPin, error) {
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
		return nil, presentedPin, &HandshakeError{Category: ErrCatTLS, Err: err}
	}
	if err := ApplyUTLSKnock(uConn, opts.PSK); err != nil {
		return nil, presentedPin, &HandshakeError{Category: ErrCatTLS, Err: err}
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

func errorCategoryFor(err error, fallback ErrorCategory) ErrorCategory {
	var pinErr *CertPinMismatchError
	if errors.As(err, &pinErr) {
		return ErrCatCertPin
	}
	var hsErr *HandshakeError
	if errors.As(err, &hsErr) && hsErr.Category != "" {
		return hsErr.Category
	}
	return fallback
}

// ClientControlHandshake performs the X.224 CR/CC exchange, Win11 SChannel uTLS
// handshake with the ClientHello-bound knock, fail-closed certificate pin
// verification, and reads the server's SessionGrant over raw.
func ClientControlHandshake(ctx context.Context, raw net.Conn, opts ControlClientOptions) (net.Conn, SessionGrant, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(opts.PSK) == 0 {
		return nil, SessionGrant{}, &HandshakeError{Category: ErrCatConfig, Err: errors.New("empty PSK")}
	}
	if !opts.Insecure && len(opts.CertPins) == 0 {
		return nil, SessionGrant{}, &HandshakeError{Category: ErrCatConfig, Err: errors.New("refusing to connect without TLS certificate pin")}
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
	var stopOnce sync.Once
	stopWatcher := func() {
		stopOnce.Do(func() {
			close(handshakeDone)
			wg.Wait()
		})
	}
	wg.Add(1)
	defer stopWatcher()
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			_ = raw.Close()
		case <-handshakeDone:
		}
	}()

	emit := func(ev StageEvent) {
		if opts.OnStage != nil {
			opts.OnStage(ev)
		}
	}

	if opts.StageTimeout > 0 {
		_ = raw.SetDeadline(time.Now().Add(opts.StageTimeout))
	} else {
		_ = raw.SetDeadline(time.Now().Add(timeout))
	}

	x224Start := time.Now()
	sel, err := exchangeX224(raw)
	x224Dur := time.Since(x224Start)
	if err != nil {
		emit(StageEvent{
			Stage:    StageX224,
			Duration: x224Dur,
			Err:      err,
			Category: errorCategoryFor(err, ErrCatX224),
		})
		return nil, SessionGrant{}, err
	}
	emit(StageEvent{
		Stage:            StageX224,
		Duration:         x224Dur,
		SelectedProtocol: sel,
	})

	if opts.StageTimeout > 0 {
		_ = raw.SetDeadline(time.Now().Add(opts.StageTimeout))
	}
	tlsStart := time.Now()
	uConn, presentedPin, err := handshakeControlTLS(raw, opts)
	tlsDur := time.Since(tlsStart)
	if err != nil {
		emit(StageEvent{
			Stage:        StageTLS,
			Duration:     tlsDur,
			Err:          err,
			Category:     errorCategoryFor(err, ErrCatTLS),
			PresentedPin: presentedPin,
		})
		return nil, SessionGrant{}, err
	}
	emit(StageEvent{
		Stage:        StageTLS,
		Duration:     tlsDur,
		PresentedPin: presentedPin,
	})

	if opts.StageTimeout > 0 {
		_ = uConn.SetDeadline(time.Now().Add(opts.StageTimeout))
	}
	grantStart := time.Now()
	grant, err := ReadSessionGrant(uConn)
	grantDur := time.Since(grantStart)
	if err != nil {
		grantErr := &HandshakeError{Category: ErrCatSessionGrant, Err: fmt.Errorf("read session grant: %w", err)}
		emit(StageEvent{
			Stage:    StageSessionGrant,
			Duration: grantDur,
			Err:      grantErr,
			Category: ErrCatSessionGrant,
		})
		return nil, SessionGrant{}, grantErr
	}
	emit(StageEvent{
		Stage:        StageSessionGrant,
		Duration:     grantDur,
		SessionGrant: grant,
	})

	stopWatcher()
	if err := ctx.Err(); err != nil {
		_ = uConn.Close()
		return nil, SessionGrant{}, err
	}
	_ = uConn.SetDeadline(time.Time{})
	return uConn, grant, nil
}
