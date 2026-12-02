package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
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

// StreamSnapshot describes an active SOCKS5 proxy stream.
type StreamSnapshot struct {
	ID        uint64        `json:"id"`
	Target    string        `json:"target"`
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
	Version           string                 `json:"version,omitempty"`
	LogLevel          string                 `json:"log_level,omitempty"`
	Timestamp         time.Time              `json:"timestamp"`
	State             ConnectionState        `json:"state"`
	StateReason       string                 `json:"state_reason"`
	ServerAddr        string                 `json:"server_addr"`
	SOCKSAddr         string                 `json:"socks_addr,omitempty"`
	CertPins          []string               `json:"cert_pins,omitempty"`
	Insecure          bool                   `json:"insecure,omitempty"`
	SessionID         uint32                 `json:"session_id,omitempty"`
	SessionIDHex      string                 `json:"session_id_hex,omitempty"`
	ConnectedAt       time.Time              `json:"connected_at,omitempty"`
	TCPRTT            time.Duration          `json:"tcp_rtt,omitempty"`
	ActiveStreams     int                    `json:"active_streams"`
	TotalStreams      uint64                 `json:"total_streams"`
	Streams           []StreamSnapshot       `json:"streams,omitempty"`
	RecentStreams     []RecentStreamSnapshot `json:"recent_streams,omitempty"`
	BytesTX           uint64                 `json:"bytes_tx"`
	BytesRX           uint64                 `json:"bytes_rx"`
	ReconnectCount    uint64                 `json:"reconnect_count"`
	SOCKS5Errors      SOCKS5ErrorCounters    `json:"socks5_errors"`
	LastError         string                 `json:"last_error,omitempty"`
	LastErrorCategory proto.ErrorCategory    `json:"last_error_category,omitempty"`
	LastErrorAt       time.Time              `json:"last_error_at,omitempty"`
}

// Redacted returns a copy of the snapshot with registered secrets stripped and,
// when privacy is true, server addresses, stream target hostnames, and error/reason
// text masked.
func (s ClientStatusSnapshot) Redacted(r *obs.Redactor, privacy bool) ClientStatusSnapshot {
	if r == nil {
		r = &obs.Redactor{}
	}
	out := s
	out.StateReason = r.RedactText(out.StateReason, privacy)
	out.LastError = r.RedactText(out.LastError, privacy)
	out.ServerAddr = r.MaskHostIf(out.ServerAddr, privacy)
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
			out.RecentStreams[i].Error = r.RedactText(out.RecentStreams[i].Error, privacy)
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
	startedAt time.Time
	bytesTX   atomic.Uint64
	bytesRX   atomic.Uint64
}

// Snapshot returns a consistent, thread-safe telemetry snapshot of the client.
func (c *Client) Snapshot() ClientStatusSnapshot {
	now := time.Now()

	t := c.tunnel
	t.mu.Lock()
	closed := t.closed
	connecting := t.connecting
	serverAddr := t.cfg.ServerAddr
	certPins := t.cfg.CertPins
	insecure := t.cfg.Insecure
	sess := t.sess
	connectedAt := t.connectedAt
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

	logLevel := c.cfg.LogLevel
	if c.logStore != nil {
		logLevel = strings.ToLower(c.logStore.Level().String())
	} else if logLevel == "" {
		logLevel = "info"
	}

	snap := ClientStatusSnapshot{
		Version:        version.Version,
		LogLevel:       logLevel,
		Timestamp:      now,
		ServerAddr:     serverAddr,
		SOCKSAddr:      socksAddr,
		CertPins:       formatCertPins(certPins),
		Insecure:       insecure,
		ActiveStreams:  len(streams),
		TotalStreams:   c.totalStreams.Load(),
		Streams:        streams,
		RecentStreams:  recent,
		BytesTX:        c.bytesTX.Load(),
		BytesRX:        c.bytesRX.Load(),
		ReconnectCount: reconnectCount,
		SOCKS5Errors: SOCKS5ErrorCounters{
			Handshake:         c.socksHandshakeErrs.Load(),
			TargetUnreachable: c.socksTargetErrs.Load(),
			Transport:         c.socksTransportErrs.Load(),
		},
		LastError:         lastErr,
		LastErrorCategory: lastErrCat,
		LastErrorAt:       lastErrAt,
	}

	if sess != nil && !sess.IsClosed() {
		snap.SessionID = sess.SessionID()
		snap.SessionIDHex = fmt.Sprintf("%08x", sess.SessionID())
		snap.ConnectedAt = connectedAt
		snap.TCPRTT = sess.TCPRTT()
		if closed {
			snap.State = StateDisconnected
			snap.StateReason = "client closed"
		} else {
			snap.State = StateConnected
			snap.StateReason = "TCP control channel active"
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

// RunPreflight executes an isolated, user-triggered 5-stage preflight check
// using the client's current configuration without disturbing active streams.
func (c *Client) RunPreflight(ctx context.Context, opts PreflightOptions) PreflightReport {
	c.tunnel.mu.Lock()
	cfg := c.tunnel.cfg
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
		if _, err := c.tunnel.ensureSession(c.tunnel.ctx); err != nil && !errors.Is(err, net.ErrClosed) {
			c.slog.Warn(fmt.Sprintf("[client] reconnect failed: %v", err))
		}
	}()
}
