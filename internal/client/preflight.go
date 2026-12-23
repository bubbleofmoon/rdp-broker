package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const (
	defaultPreflightStageTimeout = 5 * time.Second
	// MaxPreflightTimeout bounds the per-stage timeout accepted by RunPreflight and POST /api/v1/preflight.
	MaxPreflightTimeout = 30 * time.Second
)

// PreflightStatus represents the outcome of a single preflight check stage.
type PreflightStatus string

const (
	PreflightPass PreflightStatus = "pass"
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
	// Target is an optional host:port destination for opt-in Stage 5 proxy
	// stream dialing. Empty skips Stage 5 so no third-party traffic is emitted.
	Target string `json:"target,omitempty"`
	// Timeout bounds individual preflight network stages (0 defaults to 5s).
	Timeout time.Duration `json:"timeout,omitempty"`
}

// Validate checks PreflightOptions bounds and optional Target syntax.
func (opts PreflightOptions) Validate() error {
	if opts.Timeout < 0 {
		return errors.New("preflight timeout must not be negative")
	}
	if opts.Timeout > MaxPreflightTimeout {
		return fmt.Errorf("preflight timeout must not exceed %s", MaxPreflightTimeout)
	}
	if opts.Target != "" {
		if _, err := proto.EncodeSOCKS5Addr(opts.Target); err != nil {
			return fmt.Errorf("invalid preflight target: %w", err)
		}
	}
	return nil
}

// PreflightReport summarizes all 5 stages of an isolated client preflight check.
type PreflightReport struct {
	ServerAddr    string           `json:"server_addr"`
	Target        string           `json:"target,omitempty"`
	PresentedPin  string           `json:"presented_pin,omitempty"`
	TCPRTT        time.Duration    `json:"tcp_rtt,omitempty"`
	Stages        []PreflightStage `json:"stages"`
	TotalDuration time.Duration    `json:"total_duration"`
	Conflict      bool             `json:"conflict,omitempty"`
}

// Redacted returns a copy of r with secrets stripped and, when privacy is true,
// ServerAddr, Target, PresentedPin, and stage details/remediation masked.
func (r PreflightReport) Redacted(red *obs.Redactor, privacy bool) PreflightReport {
	if red == nil {
		red = &obs.Redactor{}
	}
	out := r
	out.ServerAddr = red.MaskHostIf(out.ServerAddr, privacy)
	if out.PresentedPin != "" {
		out.PresentedPin = red.MaskCertPinIf(out.PresentedPin, privacy)
	}
	if out.Target != "" {
		if privacy {
			out.Target = red.MaskTarget(out.Target)
		} else {
			out.Target = red.StripSecrets(out.Target)
		}
	}
	if len(r.Stages) > 0 {
		stages := make([]PreflightStage, len(r.Stages))
		copy(stages, r.Stages)
		for i := range stages {
			stages[i].Detail = red.RedactText(stages[i].Detail, privacy)
			stages[i].Remediation = red.RedactText(stages[i].Remediation, privacy)
		}
		out.Stages = stages
	}
	return out
}

// Passed reports whether no preflight stage failed.
func (r PreflightReport) Passed() bool {
	return !r.Conflict && !r.HasFailures()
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
	fmt.Fprintf(&b, "rdp-broker preflight check: server=%s", obs.SanitizeTerminal(r.ServerAddr))
	if r.Target != "" {
		fmt.Fprintf(&b, " target=%s", obs.SanitizeTerminal(r.Target))
	}
	fmt.Fprintf(&b, " total=%s\n", r.TotalDuration.Round(time.Microsecond))

	for _, s := range r.Stages {
		tag := obs.SanitizeTerminal(strings.ToUpper(string(s.Status)))
		name := obs.SanitizeTerminal(s.Name)
		detail := obs.SanitizeTerminal(s.Detail)
		if s.Duration > 0 {
			fmt.Fprintf(&b, "  [%s] %d. %s (%s): %s\n", tag, s.Number, name, s.Duration.Round(time.Microsecond), detail)
		} else {
			fmt.Fprintf(&b, "  [%s] %d. %s: %s\n", tag, s.Number, name, detail)
		}
		if s.Remediation != "" {
			fmt.Fprintf(&b, "         remediation: %s\n", obs.SanitizeTerminal(s.Remediation))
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

// RunPreflight executes an isolated, user-triggered 5-stage preflight check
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
	} else if stageTimeout > MaxPreflightTimeout {
		stageTimeout = MaxPreflightTimeout
	}

	report := PreflightReport{
		ServerAddr: cfg.ServerAddr,
		Target:     opts.Target,
		Stages: []PreflightStage{
			{Number: 1, Name: "TCP Dial", Status: PreflightSkip},
			{Number: 2, Name: "X.224 CR/CC", Status: PreflightSkip},
			{Number: 3, Name: "uTLS + Cert Pin", Status: PreflightSkip},
			{Number: 4, Name: "Knock + Session Grant", Status: PreflightSkip},
			{Number: 5, Name: "SOCKS5 Target Dial", Status: PreflightSkip},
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
		report.Stages[0].Remediation = proto.Remediation(proto.ErrCatConfig)
		skipRemaining(1, "skipped because configuration validation failed")
		return report
	}

	// Stages 1-4: TCP Dial, X.224 CR/CC, uTLS + Cert Pin, and Knock + Session Grant.
	var s1Dur time.Duration
	var tcpRTT time.Duration
	var tcpDialFailed bool
	failedStageIdx := -1
	res, errCat, err := transport.DialControl(ctx, transport.DialControlOptions{
		ServerAddr:   cfg.ServerAddr,
		PSK:          cfg.PSK,
		SNI:          cfg.SNI,
		CertPins:     cfg.CertPins,
		Insecure:     cfg.Insecure,
		DialTimeout:  stageTimeout,
		StageTimeout: stageTimeout,
		OnTCPDial: func(dur time.Duration, derr error) {
			s1Dur = dur
			report.Stages[0].Duration = dur
			if derr != nil {
				tcpDialFailed = true
				report.Stages[0].Status = PreflightFail
				report.Stages[0].Detail = fmt.Sprintf("TCP dial to %s failed: %v", cfg.ServerAddr, derr)
				report.Stages[0].Remediation = proto.Remediation(transport.ClassifyServerDialError(derr))
				return
			}
			report.Stages[0].Status = PreflightPass
			report.Stages[0].Detail = fmt.Sprintf("connected to %s (tcp_dial_rtt=%v)", cfg.ServerAddr, dur)
		},
		OnStage: func(ev proto.StageEvent) {
			switch ev.Stage {
			case proto.StageX224:
				report.Stages[1].Duration = ev.Duration
				tcpRTT = max(s1Dur, ev.Duration)
				report.TCPRTT = tcpRTT
				if ev.Err != nil {
					failedStageIdx = 1
					report.Stages[1].Status = PreflightFail
					if errors.Is(ev.Err, proto.ErrDecoyProtocolRDP) {
						report.Stages[1].Detail = fmt.Sprintf("decoy/server returned non-TLS X.224 CC selectedProtocol=0x0 (PROTOCOL_RDP): %v", ev.Err)
						report.Stages[1].Remediation = "Configure TLS on the xrdp decoy (set security_layer=tls or negotiate in /etc/xrdp/xrdp.ini, verify cert/key_file permissions, and add xrdp to ssl-cert: usermod -a -G ssl-cert xrdp)."
					} else {
						report.Stages[1].Detail = fmt.Sprintf("X.224 CR/CC exchange failed: %v", ev.Err)
						report.Stages[1].Remediation = proto.Remediation(proto.ErrCatX224)
					}
					return
				}
				report.Stages[1].Status = PreflightPass
				report.Stages[1].Detail = fmt.Sprintf("X.224 CC accepted (selectedProtocol=0x%x, rtt=%v)", ev.SelectedProtocol, ev.Duration)

			case proto.StageTLS:
				report.Stages[2].Duration = ev.Duration
				var zeroPin proto.CertPin
				if ev.PresentedPin != zeroPin {
					report.PresentedPin = ev.PresentedPin.String()
				}
				if ev.Err != nil {
					failedStageIdx = 2
					report.Stages[2].Status = PreflightFail
					var pinErr *proto.CertPinMismatchError
					if errors.As(ev.Err, &pinErr) {
						configured := make([]string, 0, len(pinErr.Configured))
						for _, p := range pinErr.Configured {
							configured = append(configured, p.String())
						}
						report.Stages[2].Detail = fmt.Sprintf("TLS cert pin mismatch: presented=%s configured=[%s]",
							pinErr.Presented, strings.Join(configured, ", "))
						report.Stages[2].Remediation = fmt.Sprintf("Verify the server was not MITMed; if the server rotated its certificate, update -pin to %s.", pinErr.Presented)
					} else {
						report.Stages[2].Detail = fmt.Sprintf("uTLS handshake failed: %v", ev.Err)
						report.Stages[2].Remediation = proto.Remediation(proto.ErrCatTLS)
					}
					return
				}
				report.Stages[2].Status = PreflightPass
				if cfg.Insecure {
					report.Stages[2].Detail = fmt.Sprintf("uTLS handshake succeeded (presented_pin=%s, cert pin check bypassed by -insecure)", ev.PresentedPin)
				} else {
					report.Stages[2].Detail = fmt.Sprintf("uTLS handshake succeeded and cert pin matched (%s)", ev.PresentedPin)
				}

			case proto.StageSessionGrant:
				report.Stages[3].Duration = ev.Duration
				if ev.Err != nil {
					failedStageIdx = 3
					report.Stages[3].Status = PreflightFail
					report.Stages[3].Detail = fmt.Sprintf("failed to read 8-byte v4 session grant (%v); server likely rejected knock and spliced connection to decoy", ev.Err)
					report.Stages[3].Remediation = proto.Remediation(proto.ErrCatSessionGrant)
					return
				}
				report.Stages[3].Status = PreflightPass
				report.Stages[3].Detail = fmt.Sprintf("received v4 session grant (sessionID=%08x)", ev.SessionGrant.SessionID)
			}
		},
	})

	var sess *transport.ClientSession
	defer func() {
		if sess != nil {
			_ = sess.Close()
		} else if res.Conn != nil {
			_ = res.Conn.Close()
		}
	}()

	if err != nil {
		if tcpDialFailed {
			skipRemaining(1, "skipped because Stage 1 (TCP Dial) failed")
			return report
		}
		if failedStageIdx < 0 {
			cat := errCat
			if cat == "" {
				cat = transport.ClassifyHandshakeError(err)
			}
			switch cat {
			case proto.ErrCatCertPin, proto.ErrCatTLS:
				failedStageIdx = 2
				report.Stages[2].Status = PreflightFail
				report.Stages[2].Detail = fmt.Sprintf("uTLS handshake failed: %v", err)
				report.Stages[2].Remediation = proto.Remediation(cat)
			case proto.ErrCatSessionGrant:
				failedStageIdx = 3
				report.Stages[3].Status = PreflightFail
				report.Stages[3].Detail = fmt.Sprintf("failed to read 8-byte v4 session grant (%v); server likely rejected knock and spliced connection to decoy", err)
				report.Stages[3].Remediation = proto.Remediation(cat)
			default:
				failedStageIdx = 1
				report.Stages[1].Status = PreflightFail
				report.Stages[1].Detail = fmt.Sprintf("X.224 CR/CC exchange failed: %v", err)
				report.Stages[1].Remediation = proto.Remediation(cat)
			}
		}
		skipRemaining(failedStageIdx+1, fmt.Sprintf("skipped because Stage %d (%s) failed", report.Stages[failedStageIdx].Number, report.Stages[failedStageIdx].Name))
		return report
	}
	report.TCPRTT = res.TCPRTT

	// Stage 5: Opt-in SOCKS5 Target Dial.
	if opts.Target == "" {
		report.Stages[4].Status = PreflightSkip
		report.Stages[4].Detail = "skipped (pass -doctor-target <host:port> to test end-to-end proxy stream dial)"
		report.TotalDuration = time.Since(totalStart)
		return report
	}

	s5Start := time.Now()
	rawAddr, err := proto.EncodeSOCKS5Addr(opts.Target)
	if err != nil {
		report.Stages[4].Duration = time.Since(s5Start)
		report.Stages[4].Status = PreflightFail
		report.Stages[4].Detail = fmt.Sprintf("invalid -doctor-target %q: %v", opts.Target, err)
		report.Stages[4].Remediation = "Pass -doctor-target in host:port form (e.g. 198.51.100.10:443 or [2001:db8::1]:443)."
		report.TotalDuration = time.Since(totalStart)
		return report
	}

	sess, err = transport.DialClientSession(res.Conn, res.Grant, transport.ClientSessionOptions{
		ServerAddr: cfg.ServerAddr,
		TCPRTT:     res.TCPRTT,
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		report.Stages[4].Duration = time.Since(s5Start)
		report.Stages[4].Status = PreflightFail
		report.Stages[4].Detail = fmt.Sprintf("failed to open isolated proxy mux session: %v", err)
		report.Stages[4].Remediation = "Check server stability and control channel connectivity."
		report.TotalDuration = time.Since(totalStart)
		return report
	}

	stage5Ctx, stage5Cancel := context.WithTimeout(ctx, stageTimeout)
	stream, err := sess.OpenProxyStream(stage5Ctx, rawAddr)
	stage5Cancel()
	report.Stages[4].Duration = time.Since(s5Start)
	if err != nil {
		report.Stages[4].Status = PreflightFail
		if errors.Is(err, proto.ErrTargetUnreachable) {
			report.Stages[4].Detail = fmt.Sprintf("target %s unreachable from server (%v; possible egress ACL block or closed destination port)", opts.Target, err)
			report.Stages[4].Remediation = proto.Remediation(proto.ErrCatTargetUnreachable)
		} else {
			report.Stages[4].Detail = fmt.Sprintf("transport failure opening proxy stream to %s: %v", opts.Target, err)
			report.Stages[4].Remediation = proto.Remediation(proto.ErrCatTransport)
		}
		report.TotalDuration = time.Since(totalStart)
		return report
	}
	_ = stream.Close()

	report.Stages[4].Status = PreflightPass
	report.Stages[4].Detail = fmt.Sprintf("proxy stream dial to %s succeeded (transport=TCP)", opts.Target)
	report.TotalDuration = time.Since(totalStart)
	return report
}
