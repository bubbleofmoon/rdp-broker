package server

import (
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

// Version identifies the server build generation exposed in telemetry snapshots.
const Version = "v5"

// SemaphoreUsage reports current in-use permits and total capacity for a bounded gate.
type SemaphoreUsage struct {
	InUse    int `json:"in_use"`
	Capacity int `json:"capacity"`
}

// DecoySpliceStats breaks down connections spliced to the decoy by trigger.
type DecoySpliceStats struct {
	NonTLSX224     uint64 `json:"non_tls_x224"`
	MalformedHello uint64 `json:"malformed_hello"`
	FailedKnock    uint64 `json:"failed_knock"`
	Total          uint64 `json:"total"`
}

// KnockStats counts knock verification outcomes by internal attribution reason.
type KnockStats struct {
	OK           uint64 `json:"ok"`
	InvalidHMAC  uint64 `json:"invalid_hmac"`
	ClockSkew    uint64 `json:"clock_skew"`
	Replay       uint64 `json:"replay"`
	PersistError uint64 `json:"persist_error"`
}

// ServerStatusSnapshot is a point-in-time read-only telemetry view of Server.
type ServerStatusSnapshot struct {
	Version        string                       `json:"version"`
	ListenAddr     string                       `json:"listen_addr"`
	CertPin        string                       `json:"cert_pin"`
	CertNotAfter   time.Time                    `json:"cert_not_after"`
	UptimeSeconds  int64                        `json:"uptime_seconds"`
	StartedAt      time.Time                    `json:"started_at"`
	ActiveSessions int64                        `json:"active_sessions"`
	PendingConns   SemaphoreUsage               `json:"pending_conns"`
	FallbackConns  SemaphoreUsage               `json:"fallback_conns"`
	DecoySplices   DecoySpliceStats             `json:"decoy_splices"`
	Knocks         KnockStats                   `json:"knocks"`
	UDPDrops       transport.ServerUDPDropStats `json:"udp_drops"`
	EgressBlocked  uint64                       `json:"egress_blocked"`
	ActiveHopPorts []uint16                     `json:"active_hop_ports"`
}

// Status returns a point-in-time read-only telemetry snapshot backed by
// atomic counters and lightweight state reads.
func (s *Server) Status() ServerStatusSnapshot {
	listenAddr := s.cfg.ListenAddr
	if s.tcpLn != nil {
		listenAddr = s.tcpLn.Addr().String()
	}

	var startedAt time.Time
	var uptimeSec int64
	if p := s.startedAt.Load(); p != nil {
		startedAt = *p
		if d := time.Since(startedAt); d > 0 {
			uptimeSec = int64(d / time.Second)
		}
	}

	var hopPorts []uint16
	if s.udp != nil {
		hopPorts = s.udp.ActiveHopPorts()
	}
	if hopPorts == nil {
		hopPorts = []uint16{}
	}

	return ServerStatusSnapshot{
		Version:        Version,
		ListenAddr:     listenAddr,
		CertPin:        s.CertPin(),
		CertNotAfter:   s.certNotAfter,
		UptimeSeconds:  uptimeSec,
		StartedAt:      startedAt,
		ActiveSessions: s.activeSessions.Load(),
		PendingConns:   s.gate.pendingUsage(),
		FallbackConns:  s.gate.fallbackUsage(),
		DecoySplices:   s.gate.decoyStats(),
		Knocks:         s.gate.knockStats(),
		UDPDrops:       s.udp.DropStats(),
		EgressBlocked:  s.egressBlocked.Load(),
		ActiveHopPorts: hopPorts,
	}
}
