package client

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/cpu"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// ConnectionState represents the client's high-level tunnel connection state.
type ConnectionState string

const (
	StateDisconnected ConnectionState = "disconnected"
	StateConnecting   ConnectionState = "connecting"
	StateConnected    ConnectionState = "connected"
	StateError        ConnectionState = "error"
)

// DatagramStatus is empty for a disconnected client or an older dashboard peer.
type DatagramStatus string

const (
	DatagramSupported   DatagramStatus = "available"
	DatagramUnsupported DatagramStatus = "server_upgrade_required"
	DatagramLocalOnly   DatagramStatus = "loopback_required"
)

// StreamSnapshot describes an active SOCKS5 proxy stream.
type StreamSnapshot struct {
	Setup     transport.StreamSetup `json:"setup,omitzero"`
	ID        uint64                `json:"id"`
	Target    string                `json:"target"`
	StartedAt time.Time             `json:"started_at"`
	Duration  time.Duration         `json:"duration"`
	BytesTX   uint64                `json:"bytes_tx"`
	BytesRX   uint64                `json:"bytes_rx"`
}

// RecentStreamSnapshot describes a recently completed or failed SOCKS5 proxy
// stream (retained in most-recent-first order).
type RecentStreamSnapshot struct {
	Setup     transport.StreamSetup `json:"setup,omitzero"`
	ID        uint64                `json:"id"`
	Target    string                `json:"target"`
	StartedAt time.Time             `json:"started_at"`
	ClosedAt  time.Time             `json:"closed_at"`
	Duration  time.Duration         `json:"duration"`
	BytesTX   uint64                `json:"bytes_tx"`
	BytesRX   uint64                `json:"bytes_rx"`
	Outcome   string                `json:"outcome"`
	Error     string                `json:"error,omitempty"`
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
	Datagrams                DatagramStatus       `json:"datagrams,omitempty"`
	SupportsHistory          bool                 `json:"supports_history,omitempty"`
	HistoryEnabled           bool                 `json:"history_enabled,omitempty"`
	HistoryError             bool                 `json:"history_error,omitempty"`
	SupportsUploadComparison bool                 `json:"supports_upload_comparison,omitempty"`
	PoolActive               int                  `json:"pool_active"`
	PoolSize                 int                  `json:"pool_size"`
	StreamIdle               transport.StreamIdle `json:"stream_idle,omitempty"`

	Version               string                 `json:"version,omitempty"`
	LogLevel              string                 `json:"log_level,omitempty"`
	Timestamp             time.Time              `json:"timestamp"`
	StartedAt             time.Time              `json:"started_at"`
	State                 ConnectionState        `json:"state"`
	StateReason           string                 `json:"state_reason"`
	ServerAddr            string                 `json:"server_addr"`
	SOCKSAddr             string                 `json:"socks_addr,omitempty"`
	AllowNonLoopbackSOCKS bool                   `json:"allow_non_loopback_socks,omitempty"`
	CertPins              []string               `json:"cert_pins,omitempty"`
	Insecure              bool                   `json:"insecure,omitempty"`
	SessionID             uint32                 `json:"session_id,omitempty"`
	SessionIDHex          string                 `json:"session_id_hex,omitempty"`
	ConnectedAt           time.Time              `json:"connected_at,omitempty"`
	TCPRTT                time.Duration          `json:"tcp_rtt,omitempty"`
	ActiveStreams         int                    `json:"active_streams"`
	TotalStreams          uint64                 `json:"total_streams"`
	Streams               []StreamSnapshot       `json:"streams,omitempty"`
	RecentStreams         []RecentStreamSnapshot `json:"recent_streams,omitempty"`
	BytesTX               uint64                 `json:"bytes_tx"`
	BytesRX               uint64                 `json:"bytes_rx"`
	ReconnectCount        uint64                 `json:"reconnect_count"`
	SOCKS5Errors          SOCKS5ErrorCounters    `json:"socks5_errors"`
	LastError             string                 `json:"last_error,omitempty"`
	LastErrorCategory     proto.ErrorCategory    `json:"last_error_category,omitempty"`
	LastErrorAt           time.Time              `json:"last_error_at,omitempty"`
	DNSRetryAt            time.Time              `json:"dns_retry_at,omitzero"`
	TCPRetryAt            time.Time              `json:"tcp_retry_at,omitzero"`
}

// Redacted returns a copy of the snapshot with registered secrets stripped and,
// when privacy is true, server addresses, stream target hostnames, and error/reason
// text masked.
func (s ClientStatusSnapshot) Redacted(r *obs.Redactor, privacy bool) ClientStatusSnapshot {
	if r == nil {
		r = &obs.Redactor{}
	}
	out := s
	switch out.Datagrams {
	case DatagramSupported, DatagramUnsupported, DatagramLocalOnly:
	default:
		out.Datagrams = ""
	}
	switch out.State {
	case "", StateDisconnected, StateConnecting, StateConnected, StateError:
	default:
		out.State = "unknown"
	}
	switch out.LastErrorCategory {
	case "", proto.ErrCatConfig, proto.ErrCatServerDNS, proto.ErrCatTCPDial, proto.ErrCatX224, proto.ErrCatCertPin,
		proto.ErrCatTLS, proto.ErrCatSessionGrant, proto.ErrCatTransport,
		proto.ErrCatSOCKS5Handshake, proto.ErrCatTargetUnreachable:
	default:
		out.LastErrorCategory = "unknown"
	}
	out.Version = r.StripSecrets(out.Version)
	out.LogLevel = r.StripSecrets(out.LogLevel)
	out.SessionIDHex = r.StripSecrets(out.SessionIDHex)
	out.StateReason = r.RedactText(out.StateReason, privacy)
	out.LastError = r.RedactText(out.LastError, privacy)
	out.ServerAddr = r.MaskHostIf(out.ServerAddr, privacy)
	if out.SOCKSAddr != "" {
		out.SOCKSAddr = r.StripSecrets(out.SOCKSAddr)
		if privacy && adminapi.ValidateLoopbackAdminConfig(out.SOCKSAddr) != nil {
			out.SOCKSAddr = r.MaskHost(out.SOCKSAddr)
		}
	}
	out.CertPins = redactCertPinStrings(s.CertPins, r, privacy)
	if len(s.Streams) > 0 {
		out.Streams = make([]StreamSnapshot, len(s.Streams))
		copy(out.Streams, s.Streams)
		for i := range out.Streams {
			out.Streams[i].Setup = out.Streams[i].Setup.Validated()
			out.Streams[i].Target = r.MaskHostIf(out.Streams[i].Target, privacy)
		}
	}
	if len(s.RecentStreams) > 0 {
		out.RecentStreams = make([]RecentStreamSnapshot, len(s.RecentStreams))
		copy(out.RecentStreams, s.RecentStreams)
		for i := range out.RecentStreams {
			out.RecentStreams[i].Outcome = r.StripSecrets(out.RecentStreams[i].Outcome)
			out.RecentStreams[i].Error = r.RedactText(out.RecentStreams[i].Error, privacy)
			out.RecentStreams[i].Setup = out.RecentStreams[i].Setup.Validated()
			out.RecentStreams[i].Target = r.MaskHostIf(out.RecentStreams[i].Target, privacy)
		}
	}
	return out
}

type activeStream struct {
	setup     transport.StreamSetup
	id        uint64
	target    string
	startedAt time.Time
	_         cpu.CacheLinePad
	bytesTX   atomic.Uint64
	_         cpu.CacheLinePad
	bytesRX   atomic.Uint64
	_         cpu.CacheLinePad
}

// Snapshot returns a consistent, thread-safe telemetry snapshot of the client.
func (c *Client) Snapshot() ClientStatusSnapshot {
	now := time.Now()

	st := c.tunnel.Status()
	c.cfgMu.Lock()
	serverAddr := c.cfg.ServerAddr
	cfgSOCKSAddr := c.cfg.SOCKSAddr
	allowNonLoopbackSOCKS := c.cfg.AllowNonLoopbackSOCKS
	certPins := c.cfg.CertPins
	insecure := c.cfg.Insecure
	cfgLogLevel := c.cfg.LogLevel
	c.cfgMu.Unlock()

	c.lifecycleMu.RLock()
	ln := c.ln
	c.lifecycleMu.RUnlock()

	socksAddr := ""
	if ln != nil {
		socksAddr = ln.Addr().String()
	} else {
		socksAddr = cfgSOCKSAddr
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
			Setup:     st.setup,
			Target:    st.target,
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

	logLevel := cfgLogLevel
	if c.logStore != nil {
		logLevel = strings.ToLower(c.logStore.Level().String())
	} else if logLevel == "" {
		logLevel = "info"
	}

	enabled, failed := c.history.Status()
	snap := ClientStatusSnapshot{
		SupportsHistory: c.history != nil, HistoryEnabled: enabled, HistoryError: failed,
		SupportsUploadComparison: true,
		PoolActive:               st.PoolActive,
		PoolSize:                 st.PoolSize,
		StreamIdle:               c.cfg.StreamIdle,
		Version:                  version.Version,
		LogLevel:                 logLevel,
		Timestamp:                now,
		StartedAt:                c.startedAt,
		ServerAddr:               serverAddr,
		SOCKSAddr:                socksAddr,
		AllowNonLoopbackSOCKS:    allowNonLoopbackSOCKS,
		CertPins:                 formatCertPins(certPins),
		Insecure:                 insecure,
		ActiveStreams:            len(streams),
		TotalStreams:             c.totalStreams.Load(),
		Streams:                  streams,
		RecentStreams:            recent,
		BytesTX:                  c.bytesTX.Load(),
		BytesRX:                  c.bytesRX.Load(),
		ReconnectCount:           st.ReconnectCount,
		SOCKS5Errors: SOCKS5ErrorCounters{
			Handshake:         c.socksHandshakeErrs.Load(),
			TargetUnreachable: c.socksTargetErrs.Load(),
			Transport:         c.socksTransportErrs.Load(),
		},
		LastError:         st.LastError,
		LastErrorCategory: st.LastErrorCategory,
		LastErrorAt:       st.LastErrorAt,
		DNSRetryAt:        st.DNSRetryAt,
		TCPRetryAt:        st.TCPRetryAt,
	}

	if st.Connected {
		snap.SessionID = st.SessionID
		snap.SessionIDHex = fmt.Sprintf("%08x", st.SessionID)
		snap.ConnectedAt = st.ConnectedAt
		snap.TCPRTT = st.TCPRTT
		if st.Closed {
			snap.State = StateDisconnected
			snap.StateReason = "client closed"
		} else {
			snap.State = StateConnected
			snap.StateReason = "TCP control channel active"
			switch {
			case !st.SupportsUDP:
				snap.Datagrams = DatagramUnsupported
			case adminapi.ValidateLoopbackAdminConfig(socksAddr) != nil:
				snap.Datagrams = DatagramLocalOnly
			default:
				snap.Datagrams = DatagramSupported
			}
		}
		return snap
	}

	switch {
	case st.Closed:
		snap.State = StateDisconnected
		snap.StateReason = "client closed"
	case st.Connecting:
		snap.State = StateConnecting
		snap.StateReason = fmt.Sprintf("connecting to %s", serverAddr)
	case !c.started.Load():
		snap.State = StateDisconnected
		snap.StateReason = "not started"
	case st.LastError != "":
		snap.State = StateError
		snap.StateReason = st.LastError
	default:
		snap.State = StateDisconnected
		snap.StateReason = "disconnected"
	}
	return snap
}

// Reconnect cleanly closes any active tunnel session and initiates a fresh
// session connection.
func (c *Client) Reconnect() error {
	c.history.Record(history.Reconnect, transport.StreamSetup{})
	return c.tunnel.Reconnect()
}

// SetLogLevel dynamically updates the client's structured log verbosity
// ("info" or "debug").
func (c *Client) SetLogLevel(level string) error {
	if err := c.logStore.SetLevelString(level); err != nil {
		return err
	}
	norm := strings.ToLower(c.logStore.Level().String())
	c.cfgMu.Lock()
	c.cfg.LogLevel = norm
	c.cfgMu.Unlock()
	c.slog.Info("updated log level", "log_level", norm)
	return nil
}

// RunPreflight executes an isolated, user-triggered 5-stage preflight check
// using the client's current configuration without disturbing active streams.
func (c *Client) RunPreflight(ctx context.Context, opts PreflightOptions) PreflightReport {
	c.cfgMu.Lock()
	cfg := c.cfg
	c.cfgMu.Unlock()
	return RunPreflight(ctx, cfg, opts)
}
