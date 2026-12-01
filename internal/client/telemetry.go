package client

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const clientBytesPerMbps = 125_000

// ConnectionState represents the client's high-level tunnel connection state.
type ConnectionState string

const (
	StateDisconnected         ConnectionState = "disconnected"
	StateConnecting           ConnectionState = "connecting"
	StateConnectedUDP         ConnectionState = "connected_udp"
	StateConnectedTCPAuto     ConnectionState = "connected_tcp_auto"
	StateConnectedTCPFailover ConnectionState = "connected_tcp_failover"
	StateError                ConnectionState = "error"
)

// HopStatusSnapshot summarizes the client's UDP port-hopping schedule and
// currently targeted hop bucket and port.
type HopStatusSnapshot struct {
	Status      string `json:"status"`
	Enabled     bool   `json:"enabled"`
	Pinned      bool   `json:"pinned"`
	PortMin     uint16 `json:"port_min,omitempty"`
	PortMax     uint16 `json:"port_max,omitempty"`
	HopSeconds  uint16 `json:"hop_seconds,omitempty"`
	Bucket      uint64 `json:"bucket,omitempty"`
	CurrentPort uint16 `json:"current_port,omitempty"`
}

// StreamSnapshot describes an active SOCKS5 proxy stream.
type StreamSnapshot struct {
	ID        uint64        `json:"id"`
	Target    string        `json:"target"`
	Plane     string        `json:"plane"`
	StartedAt time.Time     `json:"started_at"`
	Duration  time.Duration `json:"duration"`
	BytesTX   uint64        `json:"bytes_tx"`
	BytesRX   uint64        `json:"bytes_rx"`
}

// RecentStreamSnapshot describes a recently completed or failed SOCKS5 proxy
// stream (retained in most-recent-first order).
type RecentStreamSnapshot struct {
	ID        uint64        `json:"id"`
	Target    string        `json:"target"`
	Plane     string        `json:"plane"`
	StartedAt time.Time     `json:"started_at"`
	ClosedAt  time.Time     `json:"closed_at"`
	Duration  time.Duration `json:"duration"`
	BytesTX   uint64        `json:"bytes_tx"`
	BytesRX   uint64        `json:"bytes_rx"`
	Outcome   string        `json:"outcome"`
	Error     string        `json:"error,omitempty"`
}

// SOCKS5ErrorCounters tracks client-side SOCKS5 and proxy-stream failures.
type SOCKS5ErrorCounters struct {
	Handshake         uint64 `json:"handshake"`
	TargetUnreachable uint64 `json:"target_unreachable"`
	Transport         uint64 `json:"transport"`
}

// ClientStatusSnapshot is a thread-safe, point-in-time telemetry snapshot of
// an rdp-broker client.
type ClientStatusSnapshot struct {
	Timestamp            time.Time                       `json:"timestamp"`
	State                ConnectionState                 `json:"state"`
	StateReason          string                          `json:"state_reason"`
	ServerAddr           string                          `json:"server_addr"`
	UDPAddr              string                          `json:"udp_addr,omitempty"`
	SOCKSAddr            string                          `json:"socks_addr,omitempty"`
	CertPins             []string                        `json:"cert_pins,omitempty"`
	Insecure             bool                            `json:"insecure,omitempty"`
	ConfiguredTransport  transport.TransportMode         `json:"configured_transport"`
	ActiveTransport      string                          `json:"active_transport,omitempty"`
	SessionID            uint32                          `json:"session_id,omitempty"`
	SessionIDHex         string                          `json:"session_id_hex,omitempty"`
	ConnectedAt          time.Time                       `json:"connected_at,omitempty"`
	TCPRTT               time.Duration                   `json:"tcp_rtt,omitempty"`
	UDPCoverRTT          time.Duration                   `json:"udp_cover_rtt,omitempty"`
	LatestUDPRTT         time.Duration                   `json:"latest_udp_rtt,omitempty"`
	LastProbeAt          time.Time                       `json:"last_probe_at,omitempty"`
	MinRTT               time.Duration                   `json:"min_rtt,omitempty"`
	FailoverThreshold    time.Duration                   `json:"failover_threshold,omitempty"`
	RecoverThreshold     time.Duration                   `json:"recover_threshold,omitempty"`
	AutoSlowThreshold    time.Duration                   `json:"auto_slow_threshold,omitempty"`
	CongestionThreshold  time.Duration                   `json:"congestion_threshold,omitempty"`
	RateRecoverThreshold time.Duration                   `json:"rate_recover_threshold,omitempty"`
	ProbeFailStreak      int                             `json:"probe_fail_streak"`
	ProbeRecoverStreak   int                             `json:"probe_recover_streak"`
	PacerCongestStreak   int                             `json:"pacer_congest_streak"`
	PacerRecoverStreak   int                             `json:"pacer_recover_streak"`
	MaxMbps              int                             `json:"max_mbps"`
	RateCeilingBps       uint32                          `json:"rate_ceiling_bps"`
	ActiveRateBps        uint32                          `json:"active_rate_bps"`
	ActiveRateMbps       float64                         `json:"active_rate_mbps"`
	FECData              uint8                           `json:"fec_data"`
	FECParity            uint8                           `json:"fec_parity"`
	FEC                  string                          `json:"fec,omitempty"`
	Hop                  HopStatusSnapshot               `json:"hop"`
	ActiveStreams        int                             `json:"active_streams"`
	TotalStreams         uint64                          `json:"total_streams"`
	Streams              []StreamSnapshot                `json:"streams,omitempty"`
	RecentStreams        []RecentStreamSnapshot          `json:"recent_streams,omitempty"`
	UDPBytesTX           uint64                          `json:"udp_bytes_tx"`
	UDPBytesRX           uint64                          `json:"udp_bytes_rx"`
	TCPBytesTX           uint64                          `json:"tcp_bytes_tx"`
	TCPBytesRX           uint64                          `json:"tcp_bytes_rx"`
	FailoverCount        uint64                          `json:"failover_count"`
	ReconnectCount       uint64                          `json:"reconnect_count"`
	SOCKS5Errors         SOCKS5ErrorCounters             `json:"socks5_errors"`
	UDPDrops             transport.ClientUDPDropCounters `json:"udp_drops"`
	LastError            string                          `json:"last_error,omitempty"`
	LastErrorCategory    proto.ErrorCategory             `json:"last_error_category,omitempty"`
	LastErrorAt          time.Time                       `json:"last_error_at,omitempty"`
}

// Redacted returns a copy of the snapshot with registered secrets stripped and,
// when privacy is true, server addresses, stream target hostnames, and error/reason
// text masked.
func (s ClientStatusSnapshot) Redacted(r *obs.Redactor, privacy bool) ClientStatusSnapshot {
	if r == nil {
		r = &obs.Redactor{}
	}
	out := s
	out.StateReason = redactText(r, out.StateReason, privacy)
	out.LastError = redactText(r, out.LastError, privacy)
	out.ServerAddr = redactHostIf(r, out.ServerAddr, privacy)
	out.UDPAddr = redactHostIf(r, out.UDPAddr, privacy)
	out.CertPins = redactCertPinStrings(s.CertPins, r, privacy)
	if len(s.Streams) > 0 {
		out.Streams = make([]StreamSnapshot, len(s.Streams))
		copy(out.Streams, s.Streams)
		if privacy {
			for i := range out.Streams {
				out.Streams[i].Target = r.MaskTarget(out.Streams[i].Target)
			}
		}
	}
	if len(s.RecentStreams) > 0 {
		out.RecentStreams = make([]RecentStreamSnapshot, len(s.RecentStreams))
		copy(out.RecentStreams, s.RecentStreams)
		for i := range out.RecentStreams {
			out.RecentStreams[i].Error = redactText(r, out.RecentStreams[i].Error, privacy)
			if privacy {
				out.RecentStreams[i].Target = r.MaskTarget(out.RecentStreams[i].Target)
			}
		}
	}
	return out
}

type activeStream struct {
	id        uint64
	target    string
	plane     string
	startedAt time.Time
	bytesTX   atomic.Uint64
	bytesRX   atomic.Uint64
}

func mbpsCeilingBps(mbps int) uint32 {
	if mbps <= 0 {
		return 0
	}
	const maxMbps = math.MaxUint32 / clientBytesPerMbps
	if uint64(mbps) > maxMbps {
		return math.MaxUint32
	}
	return uint32(uint64(mbps) * clientBytesPerMbps)
}

func hopStatusFromTelemetry(udpSt transport.ClientUDPStats, pinned bool) HopStatusSnapshot {
	if pinned {
		return HopStatusSnapshot{
			Status: "pinned",
			Pinned: true,
		}
	}
	if !udpSt.HopEnabled {
		return HopStatusSnapshot{Status: "off"}
	}
	return HopStatusSnapshot{
		Status:      "active",
		Enabled:     true,
		PortMin:     udpSt.HopPortMin,
		PortMax:     udpSt.HopPortMax,
		HopSeconds:  udpSt.HopSeconds,
		Bucket:      udpSt.CurrentBucket,
		CurrentPort: udpSt.CurrentPort,
	}
}

// Snapshot returns a consistent, thread-safe telemetry snapshot of the client.
func (c *Client) Snapshot() ClientStatusSnapshot {
	now := time.Now()

	t := c.tunnel
	t.mu.Lock()
	closed := t.closed
	connecting := t.connecting
	serverAddr := t.cfg.ServerAddr
	udpAddr := t.cfg.UDPAddr
	certPins := t.cfg.CertPins
	insecure := t.cfg.Insecure
	configuredTransport := t.cfg.Transport
	maxMbps := t.cfg.MaxMbps
	router := t.router
	connectedAt := t.connectedAt
	baseFailovers := t.baseFailovers
	baseUDPDrops := t.baseUDPDrops
	reconnectCount := t.reconnectCount
	lastErr := t.lastError
	lastErrCat := t.lastErrorCat
	lastErrAt := t.lastErrorAt
	t.mu.Unlock()

	socksAddr := ""
	if c.ln != nil {
		socksAddr = c.ln.Addr().String()
	} else {
		socksAddr = c.cfg.SOCKSAddr
	}

	c.streamMu.Lock()
	streams := make([]StreamSnapshot, 0, len(c.activeStreams))
	for _, st := range c.activeStreams {
		dur := now.Sub(st.startedAt)
		if dur < 0 {
			dur = 0
		}
		streams = append(streams, StreamSnapshot{
			ID:        st.id,
			Target:    st.target,
			Plane:     st.plane,
			StartedAt: st.startedAt,
			Duration:  dur,
			BytesTX:   st.bytesTX.Load(),
			BytesRX:   st.bytesRX.Load(),
		})
	}
	var recent []RecentStreamSnapshot
	if len(c.recentStreams) > 0 {
		recent = make([]RecentStreamSnapshot, len(c.recentStreams))
		copy(recent, c.recentStreams)
	}
	c.streamMu.Unlock()
	sort.Slice(streams, func(i, j int) bool {
		return streams[i].ID < streams[j].ID
	})

	pinStrings := formatCertPins(certPins)

	snap := ClientStatusSnapshot{
		Timestamp:           now,
		ServerAddr:          serverAddr,
		UDPAddr:             udpAddr,
		SOCKSAddr:           socksAddr,
		CertPins:            pinStrings,
		Insecure:            insecure,
		ConfiguredTransport: configuredTransport,
		MaxMbps:             maxMbps,
		RateCeilingBps:      mbpsCeilingBps(maxMbps),
		Hop:                 HopStatusSnapshot{Status: "off", Pinned: t.udpPinned},
		ActiveStreams:       len(streams),
		TotalStreams:        c.totalStreams.Load(),
		Streams:             streams,
		RecentStreams:       recent,
		UDPBytesTX:          c.udpBytesTX.Load(),
		UDPBytesRX:          c.udpBytesRX.Load(),
		TCPBytesTX:          c.tcpBytesTX.Load(),
		TCPBytesRX:          c.tcpBytesRX.Load(),
		FailoverCount:       baseFailovers,
		ReconnectCount:      reconnectCount,
		SOCKS5Errors: SOCKS5ErrorCounters{
			Handshake:         c.socksHandshakeErrs.Load(),
			TargetUnreachable: c.socksTargetErrs.Load(),
			Transport:         c.socksTransportErrs.Load(),
		},
		UDPDrops:          baseUDPDrops,
		LastError:         lastErr,
		LastErrorCategory: lastErrCat,
		LastErrorAt:       lastErrAt,
	}

	if router != nil && !router.IsClosed() {
		rt := router.TelemetrySnapshot()
		snap.SessionID = rt.SessionID
		snap.SessionIDHex = fmt.Sprintf("%08x", rt.SessionID)
		snap.ConnectedAt = connectedAt
		snap.ActiveTransport = rt.ActivePlane
		snap.TCPRTT = rt.TCPRTT
		snap.UDPCoverRTT = rt.UDPCoverRTT
		snap.LatestUDPRTT = rt.LatestUDPRTT
		snap.LastProbeAt = rt.LastProbeAt
		snap.MinRTT = rt.MinRTT
		snap.FailoverThreshold = rt.FailoverThreshold
		snap.RecoverThreshold = rt.RecoverThreshold
		snap.AutoSlowThreshold = transport.AutoSlowUDPThreshold(rt.TCPRTT)
		if rt.AutoMaxUDPRTT > 0 {
			snap.AutoSlowThreshold = rt.AutoMaxUDPRTT
		}
		snap.CongestionThreshold = rt.CongestionThreshold
		snap.RateRecoverThreshold = rt.RateRecoverThreshold
		snap.ProbeFailStreak = rt.ProbeFailStreak
		snap.ProbeRecoverStreak = rt.ProbeRecoverStreak
		snap.PacerCongestStreak = rt.PacerCongestStreak
		snap.PacerRecoverStreak = rt.PacerRecoverStreak
		snap.RateCeilingBps = rt.RateCeilingBps
		snap.ActiveRateBps = rt.ActiveRateBps
		snap.ActiveRateMbps = float64(rt.ActiveRateBps) / float64(clientBytesPerMbps)
		snap.FECData = rt.FECData
		snap.FECParity = rt.FECParity
		snap.FEC = fmt.Sprintf("%d:%d", rt.FECData, rt.FECParity)
		snap.Hop = hopStatusFromTelemetry(rt.UDPStats, rt.UDPPinned)
		snap.FailoverCount = baseFailovers + rt.FailoverCount
		snap.UDPDrops = baseUDPDrops.Add(rt.UDPStats.Drops)

		switch {
		case closed:
			snap.State = StateDisconnected
			snap.StateReason = "client closed"
		case rt.ActivePlane == "UDP":
			snap.State = StateConnectedUDP
			snap.StateReason = "UDP data plane healthy"
		case rt.FailoverCount > 0 || rt.FailoverReason != "":
			snap.State = StateConnectedTCPFailover
			snap.StateReason = rt.FailoverReason
			if snap.StateReason == "" {
				snap.StateReason = "UDP degraded -> TCP fallback"
			}
		default:
			snap.State = StateConnectedTCPAuto
			if rt.AutoStartReason != "" {
				snap.StateReason = rt.AutoStartReason
			} else if configuredTransport == transport.TransportTCP {
				snap.StateReason = "transport mode set to tcp"
			} else if rt.UDPDisabledByGrant {
				snap.StateReason = "server session grant disabled UDP"
			} else {
				snap.StateReason = "TCP control channel active"
			}
		}
		return snap
	}

	switch {
	case closed:
		snap.State = StateDisconnected
		snap.StateReason = "client closed"
	case connecting:
		snap.State = StateConnecting
		snap.StateReason = fmt.Sprintf("connecting to %s", serverAddr)
	case !c.started.Load():
		snap.State = StateDisconnected
		snap.StateReason = "not started"
	case lastErr != "":
		snap.State = StateError
		snap.StateReason = lastErr
	default:
		snap.State = StateDisconnected
		snap.StateReason = "disconnected"
	}
	return snap
}

// SetTransportMode validates mode, updates the configured transport mode, and
// triggers a clean session reconnect if the client is running.
func (c *Client) SetTransportMode(mode transport.TransportMode) error {
	parsed, err := transport.ParseTransportMode(string(mode))
	if err != nil {
		return err
	}
	if err := c.tunnel.setTransportMode(parsed); err != nil {
		return err
	}
	c.slog.Info("updated transport mode", "transport", string(parsed))
	c.triggerAsyncReconnect()
	return nil
}

// SetMaxMbps validates mbps >= 0 and updates the live ratePacer and rateGuard
// ceiling in place without disturbing active SOCKS5 streams.
func (c *Client) SetMaxMbps(mbps int) error {
	if mbps < 0 {
		return errors.New("negative max mbps")
	}
	if err := c.tunnel.setMaxMbps(mbps); err != nil {
		return err
	}
	c.slog.Info("updated max mbps", "max_mbps", mbps, "ceiling_bps", mbpsCeilingBps(mbps))
	return nil
}

// Reconnect cleanly closes any active tunnel session and initiates a fresh
// session connection.
func (c *Client) Reconnect() error {
	if err := c.tunnel.beginReconnect(); err != nil {
		return err
	}
	c.slog.Info("reconnecting tunnel session")
	c.triggerAsyncReconnect()
	return nil
}

// SetLogLevel dynamically updates the client's structured log verbosity
// ("info" or "debug").
func (c *Client) SetLogLevel(level string) error {
	if err := c.logStore.SetLevelString(level); err != nil {
		return err
	}
	norm := strings.ToLower(c.logStore.Level().String())
	c.tunnel.setLogLevel(norm)
	c.slog.Info("updated log level", "log_level", norm)
	return nil
}

// RunPreflight executes an isolated, user-triggered 6-stage preflight check
// using the client's current configuration without disturbing active streams.
func (c *Client) RunPreflight(ctx context.Context, opts PreflightOptions) PreflightReport {
	c.tunnel.mu.Lock()
	cfg := c.tunnel.cfg
	if !c.tunnel.udpPinned {
		cfg.UDPAddr = ""
	}
	c.tunnel.mu.Unlock()
	return RunPreflight(ctx, cfg, opts)
}

func (c *Client) triggerAsyncReconnect() {
	if !c.started.Load() {
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		if _, err := c.tunnel.ensureRouter(); err != nil && !errors.Is(err, net.ErrClosed) {
			c.slog.Warn(fmt.Sprintf("[client] reconnect failed: %v", err))
		}
	}()
}
