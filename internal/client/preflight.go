package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const defaultPreflightStageTimeout = 5 * time.Second

// PreflightStatus represents the outcome of a single preflight check stage.
type PreflightStatus string

const (
	PreflightPass PreflightStatus = "pass"
	PreflightWarn PreflightStatus = "warn"
	PreflightFail PreflightStatus = "fail"
	PreflightSkip PreflightStatus = "skip"
)

// PreflightStage records the result of one layer of the client preflight check.
type PreflightStage struct {
	Number      int             `json:"number"`
	Name        string          `json:"name"`
	Status      PreflightStatus `json:"status"`
	Duration    time.Duration   `json:"duration"`
	Detail      string          `json:"detail"`
	Remediation string          `json:"remediation,omitempty"`
}

// PreflightOptions configures optional behavior for RunPreflight.
type PreflightOptions struct {
	// Target is an optional host:port destination for opt-in Stage 6 proxy
	// stream dialing. Empty skips Stage 6 so no third-party traffic is emitted.
	Target string
	// Timeout bounds individual preflight network stages (0 defaults to 5s).
	Timeout time.Duration
	// UDPHandshakeTimeout optionally overrides Stage 5's UDP cover handshake
	// timeout (0 uses the transport default).
	UDPHandshakeTimeout time.Duration
}

// PreflightReport summarizes all 6 stages of an isolated client preflight check.
type PreflightReport struct {
	ServerAddr    string           `json:"server_addr"`
	UDPAddr       string           `json:"udp_addr,omitempty"`
	Transport     string           `json:"transport"`
	Target        string           `json:"target,omitempty"`
	PresentedPin  string           `json:"presented_pin,omitempty"`
	TCPRTT        time.Duration    `json:"tcp_rtt,omitempty"`
	UDPRTT        time.Duration    `json:"udp_rtt,omitempty"`
	AutoThreshold time.Duration    `json:"auto_threshold,omitempty"`
	Stages        []PreflightStage `json:"stages"`
	TotalDuration time.Duration    `json:"total_duration"`
}

// Passed reports whether no preflight stage failed.
func (r PreflightReport) Passed() bool {
	return !r.HasFailures()
}

// HasFailures reports whether any preflight stage recorded PreflightFail.
func (r PreflightReport) HasFailures() bool {
	for _, s := range r.Stages {
		if s.Status == PreflightFail {
			return true
		}
	}
	return false
}

// Format renders a human-readable stage-by-stage preflight check report.
func (r PreflightReport) Format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "rdp-broker preflight check: server=%s", r.ServerAddr)
	if r.UDPAddr != "" && r.UDPAddr != r.ServerAddr {
		fmt.Fprintf(&b, " udp=%s", r.UDPAddr)
	}
	fmt.Fprintf(&b, " transport=%s", r.Transport)
	if r.Target != "" {
		fmt.Fprintf(&b, " target=%s", r.Target)
	}
	fmt.Fprintf(&b, " total=%s\n", r.TotalDuration.Round(time.Microsecond))

	for _, s := range r.Stages {
		tag := strings.ToUpper(string(s.Status))
		if s.Duration > 0 {
			fmt.Fprintf(&b, "  [%s] %d. %s (%s): %s\n", tag, s.Number, s.Name, s.Duration.Round(time.Microsecond), s.Detail)
		} else {
			fmt.Fprintf(&b, "  [%s] %d. %s: %s\n", tag, s.Number, s.Name, s.Detail)
		}
		if s.Remediation != "" {
			fmt.Fprintf(&b, "         remediation: %s\n", s.Remediation)
		}
	}

	if r.Passed() {
		fmt.Fprintf(&b, "result: PASS\n")
	} else {
		fmt.Fprintf(&b, "result: FAIL\n")
	}
	return b.String()
}

// WriteReport writes the formatted preflight check report to w.
func (r PreflightReport) WriteReport(w io.Writer) error {
	_, err := io.WriteString(w, r.Format())
	return err
}

// RunPreflight executes an isolated, user-triggered 6-stage preflight check
// against the configured server without touching any active client session or
// local SOCKS5 listener.
func RunPreflight(ctx context.Context, cfg Config, opts PreflightOptions) PreflightReport {
	if ctx == nil {
		ctx = context.Background()
	}
	totalStart := time.Now()
	stageTimeout := opts.Timeout
	if stageTimeout <= 0 {
		stageTimeout = defaultPreflightStageTimeout
	}

	mode, modeErr := transport.ParseTransportMode(string(cfg.Transport))
	transportLabel := string(mode)
	if modeErr != nil {
		transportLabel = string(cfg.Transport)
	}

	udpAddr := cfg.UDPAddr
	udpPinned := udpAddr != ""
	if udpAddr == "" {
		udpAddr = cfg.ServerAddr
	}

	report := PreflightReport{
		ServerAddr: cfg.ServerAddr,
		UDPAddr:    udpAddr,
		Transport:  transportLabel,
		Target:     opts.Target,
		Stages: []PreflightStage{
			{Number: 1, Name: "TCP Dial", Status: PreflightSkip},
			{Number: 2, Name: "X.224 CR/CC", Status: PreflightSkip},
			{Number: 3, Name: "uTLS + Cert Pin", Status: PreflightSkip},
			{Number: 4, Name: "Knock + Session Grant", Status: PreflightSkip},
			{Number: 5, Name: "UDP Cover Handshake", Status: PreflightSkip},
			{Number: 6, Name: "SOCKS5 Target Dial", Status: PreflightSkip},
		},
	}
	skipRemaining := func(fromIdx int, reason string) {
		for i := fromIdx; i < len(report.Stages); i++ {
			report.Stages[i].Status = PreflightSkip
			report.Stages[i].Detail = reason
		}
		report.TotalDuration = time.Since(totalStart)
	}

	if err := cfg.Validate(); err != nil {
		report.Stages[0].Status = PreflightFail
		report.Stages[0].Detail = fmt.Sprintf("invalid client configuration: %v", err)
		report.Stages[0].Remediation = "Fix the invalid client configuration flags (e.g. provide -pin or -insecure, non-empty PSK, and valid -transport)."
		skipRemaining(1, "skipped because configuration validation failed")
		return report
	}

	// Stage 1: TCP Dial.
	s1Start := time.Now()
	rawTCP, err := (&net.Dialer{Timeout: stageTimeout}).DialContext(ctx, "tcp", cfg.ServerAddr)
	s1Dur := time.Since(s1Start)
	report.Stages[0].Duration = s1Dur
	if err != nil {
		report.Stages[0].Status = PreflightFail
		report.Stages[0].Detail = fmt.Sprintf("TCP dial to %s failed: %v", cfg.ServerAddr, err)
		report.Stages[0].Remediation = "Verify -server host/port, host or network firewalls, and that rdp-broker-server is listening on TCP."
		skipRemaining(1, "skipped because Stage 1 (TCP Dial) failed")
		return report
	}
	report.Stages[0].Status = PreflightPass
	report.Stages[0].Detail = fmt.Sprintf("connected to %s (tcp_dial_rtt=%v)", cfg.ServerAddr, s1Dur)

	var activeConn net.Conn = rawTCP
	cancelDone := make(chan struct{})
	defer close(cancelDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = activeConn.Close()
		case <-cancelDone:
		}
	}()
	cleanupConn := func() {
		if activeConn != nil {
			_ = activeConn.Close()
			activeConn = nil
		}
	}
	defer cleanupConn()

	// Stage 2: X.224 CR/CC.
	s2Start := time.Now()
	_ = rawTCP.SetDeadline(time.Now().Add(stageTimeout))
	sel, err := proto.ExchangeX224(rawTCP)
	s2Dur := time.Since(s2Start)
	report.Stages[1].Duration = s2Dur
	tcpRTT := max(s1Dur, s2Dur)
	report.TCPRTT = tcpRTT
	if err != nil {
		report.Stages[1].Status = PreflightFail
		if errors.Is(err, proto.ErrDecoyProtocolRDP) {
			report.Stages[1].Detail = fmt.Sprintf("decoy/server returned non-TLS X.224 CC selectedProtocol=0x0 (PROTOCOL_RDP): %v", err)
			report.Stages[1].Remediation = "Configure TLS on the xrdp decoy (set security_layer=tls or negotiate in /etc/xrdp/xrdp.ini, verify cert/key_file permissions, and add xrdp to ssl-cert: usermod -a -G ssl-cert xrdp)."
		} else {
			report.Stages[1].Detail = fmt.Sprintf("X.224 CR/CC exchange failed: %v", err)
			report.Stages[1].Remediation = "Verify the server speaks RDP X.224 and, if -fallback is configured on rdp-broker-server, that the decoy backend is reachable."
		}
		skipRemaining(2, "skipped because Stage 2 (X.224 CR/CC) failed")
		return report
	}
	report.Stages[1].Status = PreflightPass
	report.Stages[1].Detail = fmt.Sprintf("X.224 CC accepted (selectedProtocol=0x%x, rtt=%v)", sel, s2Dur)

	// Stage 3: uTLS + Cert Pin.
	s3Start := time.Now()
	_ = rawTCP.SetDeadline(time.Now().Add(stageTimeout))
	tlsConn, presentedPin, err := proto.HandshakeControlTLS(rawTCP, proto.ControlClientOptions{
		PSK:      cfg.PSK,
		SNI:      cfg.SNI,
		CertPins: cfg.CertPins,
		Insecure: cfg.Insecure,
	})
	s3Dur := time.Since(s3Start)
	report.Stages[2].Duration = s3Dur
	var zeroPin proto.CertPin
	if presentedPin != zeroPin {
		report.PresentedPin = presentedPin.String()
	}
	if err != nil {
		report.Stages[2].Status = PreflightFail
		var pinErr *proto.CertPinMismatchError
		if errors.As(err, &pinErr) {
			configured := make([]string, 0, len(pinErr.Configured))
			for _, p := range pinErr.Configured {
				configured = append(configured, p.String())
			}
			report.Stages[2].Detail = fmt.Sprintf("TLS cert pin mismatch: presented=%s configured=[%s]",
				pinErr.Presented, strings.Join(configured, ", "))
			report.Stages[2].Remediation = fmt.Sprintf("Verify the server was not MITMed; if the server rotated its certificate, update -pin to %s.", pinErr.Presented)
		} else {
			report.Stages[2].Detail = fmt.Sprintf("uTLS handshake failed: %v", err)
			report.Stages[2].Remediation = "Verify the server completes TLS after X.224 CC and check -sni; if rdp-broker-server runs without -fallback, an immediate close after ClientHello can also indicate a PSK mismatch or UTC clock drift past ±30s."
		}
		skipRemaining(3, "skipped because Stage 3 (uTLS + Cert Pin) failed")
		return report
	}
	activeConn = tlsConn
	report.Stages[2].Status = PreflightPass
	if cfg.Insecure {
		report.Stages[2].Detail = fmt.Sprintf("uTLS handshake succeeded (presented_pin=%s, cert pin check bypassed by -insecure)", presentedPin)
	} else {
		report.Stages[2].Detail = fmt.Sprintf("uTLS handshake succeeded and cert pin matched (%s)", presentedPin)
	}

	// Stage 4: Knock + Session Grant.
	s4Start := time.Now()
	_ = tlsConn.SetDeadline(time.Now().Add(stageTimeout))
	grant, err := proto.ReadSessionGrant(tlsConn)
	s4Dur := time.Since(s4Start)
	report.Stages[3].Duration = s4Dur
	_ = tlsConn.SetDeadline(time.Time{})
	if err != nil {
		report.Stages[3].Status = PreflightFail
		report.Stages[3].Detail = fmt.Sprintf("failed to read 48-byte v3 session grant (%v); server likely rejected knock and spliced connection to decoy", err)
		report.Stages[3].Remediation = "Verify client and server PSKs match (-psk / -psk-file / RDP_BROKER_PSK) and UTC system clocks on both hosts are synchronized within ±30s."
		skipRemaining(4, "skipped because Stage 4 (Knock + Session Grant) failed")
		return report
	}
	report.Stages[3].Status = PreflightPass
	report.Stages[3].Detail = fmt.Sprintf("received v3 session grant (sessionID=%08x, udp=%t, fec=%d:%d, hop=%d-%d/%ds)",
		grant.SessionID, grant.Flags&proto.GrantFlagUDP != 0, grant.FECData, grant.FECParity, grant.PortMin, grant.PortMax, grant.HopSeconds)

	// Stage 5: UDP Cover Handshake.
	threshold := transport.AutoSlowUDPThreshold(tcpRTT)
	report.AutoThreshold = threshold
	var udpPF *transport.UDPPreflight
	defer func() {
		if udpPF != nil {
			_ = udpPF.Close()
		}
	}()

	s5Start := time.Now()
	if mode == transport.TransportTCP {
		report.Stages[4].Status = PreflightSkip
		report.Stages[4].Detail = fmt.Sprintf("skipped because -transport is set to tcp (tcp_rtt=%v, auto_threshold=%v)", tcpRTT, threshold)
	} else if grant.Flags&proto.GrantFlagUDP == 0 {
		report.Stages[4].Status = PreflightSkip
		report.Stages[4].Detail = "skipped because server session grant disabled UDP"
	} else {
		udpOpts := buildClientSessionOptions(cfg, udpAddr, udpPinned, mode, tcpRTT, opts.UDPHandshakeTimeout, log.New(io.Discard, "", 0))
		pf, uerr := transport.RunUDPCoverHandshake(ctx, grant, udpOpts)
		report.Stages[4].Duration = time.Since(s5Start)
		if uerr != nil {
			report.Stages[4].Status = PreflightFail
			report.Stages[4].Detail = fmt.Sprintf("UDP cover handshake failed (udp_addr=%s, tcp_rtt=%v, auto_threshold=%v): %v",
				udpAddr, tcpRTT, threshold, uerr)
			report.Stages[4].Remediation = "Check server UDP firewall/port range (or hop range), NAT UDP path, or -udp override; -transport auto or -transport tcp can still use the TCP control channel."
		} else {
			udpPF = pf
			ures := pf.Result()
			report.UDPRTT = ures.RTT
			report.AutoThreshold = ures.AutoThreshold
			if ures.AutoSelects == transport.TransportUDP {
				report.Stages[4].Status = PreflightPass
				report.Stages[4].Detail = fmt.Sprintf("UDP cover handshake succeeded (udp_rtt=%v, tcp_rtt=%v, auto_threshold=%v): -transport auto selects UDP",
					ures.RTT, tcpRTT, ures.AutoThreshold)
			} else if mode == transport.TransportAuto {
				report.Stages[4].Status = PreflightWarn
				report.Stages[4].Detail = fmt.Sprintf("UDP cover handshake succeeded (udp_rtt=%v > auto_threshold=%v, tcp_rtt=%v): -transport auto selects TCP",
					ures.RTT, ures.AutoThreshold, tcpRTT)
				report.Stages[4].Remediation = "UDP works but latency exceeds the auto threshold; -transport auto will start on TCP until probes recover, or pass -transport udp to force UDP."
			} else {
				report.Stages[4].Status = PreflightPass
				report.Stages[4].Detail = fmt.Sprintf("UDP cover handshake succeeded (udp_rtt=%v > auto_threshold=%v, tcp_rtt=%v): -transport auto would select TCP, but -transport udp keeps UDP",
					ures.RTT, ures.AutoThreshold, tcpRTT)
			}
		}
	}

	// Stage 6: Opt-in SOCKS5 Target Dial.
	if opts.Target == "" {
		report.Stages[5].Status = PreflightSkip
		report.Stages[5].Detail = "skipped (pass -doctor-target <host:port> to test end-to-end proxy stream dial)"
		report.TotalDuration = time.Since(totalStart)
		return report
	}

	s6Start := time.Now()
	rawAddr, err := proto.EncodeSOCKS5Addr(opts.Target)
	if err != nil {
		report.Stages[5].Duration = time.Since(s6Start)
		report.Stages[5].Status = PreflightFail
		report.Stages[5].Detail = fmt.Sprintf("invalid -doctor-target %q: %v", opts.Target, err)
		report.Stages[5].Remediation = "Pass -doctor-target in host:port form (e.g. 198.51.100.10:443 or [2001:db8::1]:443)."
		report.TotalDuration = time.Since(totalStart)
		return report
	}

	sessionOpts := buildClientSessionOptions(cfg, udpAddr, udpPinned, mode, tcpRTT, 0, log.New(io.Discard, "", 0))
	var router *transport.FailoverRouter
	if udpPF != nil {
		router, err = udpPF.DialRouter(tlsConn, sessionOpts)
	} else {
		sessionOpts.Transport = transport.TransportTCP
		router, err = transport.DialClientSession(ctx, tlsConn, grant, sessionOpts)
	}
	if err != nil {
		report.Stages[5].Duration = time.Since(s6Start)
		report.Stages[5].Status = PreflightFail
		report.Stages[5].Detail = fmt.Sprintf("failed to open isolated proxy mux session: %v", err)
		report.Stages[5].Remediation = "Check server stability and control channel connectivity."
		report.TotalDuration = time.Since(totalStart)
		return report
	}
	activeConn = nil // Ownership transferred to router.
	defer router.Close()

	plane := router.ActivePlane()
	stream, err := router.OpenProxyStream(rawAddr)
	report.Stages[5].Duration = time.Since(s6Start)
	if err != nil {
		report.Stages[5].Status = PreflightFail
		if errors.Is(err, proto.ErrTargetUnreachable) {
			report.Stages[5].Detail = fmt.Sprintf("target %s unreachable from server (%v; possible egress ACL block or closed destination port)", opts.Target, err)
			report.Stages[5].Remediation = "Verify the target host:port is reachable from rdp-broker-server; if targeting a loopback, private, or link-local IP, note that rdp-broker-server blocks non-public egress by default unless -allow-private is enabled."
		} else {
			report.Stages[5].Detail = fmt.Sprintf("transport failure opening proxy stream to %s: %v", opts.Target, err)
			report.Stages[5].Remediation = "Control channel or mux failed while opening the proxy stream; verify server health and network connectivity."
		}
		report.TotalDuration = time.Since(totalStart)
		return report
	}
	_ = stream.Close()

	report.Stages[5].Status = PreflightPass
	report.Stages[5].Detail = fmt.Sprintf("proxy stream dial to %s succeeded (plane=%s)", opts.Target, router.ActivePlane())
	if plane != "" && plane != router.ActivePlane() {
		report.Stages[5].Detail = fmt.Sprintf("proxy stream dial to %s succeeded (plane=%s, initial=%s)", opts.Target, router.ActivePlane(), plane)
	}
	report.TotalDuration = time.Since(totalStart)
	return report
}
