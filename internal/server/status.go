package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/usage"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// ErrPublicHostUnresolved is returned when no local public host can be
// determined for building a connection link without an explicit override.
var ErrPublicHostUnresolved = errors.New("public host could not be resolved locally; set -public-host or supply a host")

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
// It never includes PSK, AdminToken, or connection links.
type ServerStatusSnapshot struct {
	BBRRequested   bool     `json:"bbr_requested,omitempty"`
	BBRUnavailable bool     `json:"bbr_unavailable,omitempty"`
	BBRActive      int64    `json:"bbr_active"`
	BBRReason      BBRIssue `json:"bbr_reason,omitempty"`
	StreamIdle     string   `json:"stream_idle,omitempty"`

	Version        string           `json:"version"`
	ListenAddr     string           `json:"listen_addr"`
	PublicHost     string           `json:"public_host,omitempty"`
	LinkAvailable  bool             `json:"link_available"`
	LogLevel       string           `json:"log_level"`
	CertPin        string           `json:"cert_pin"`
	CertNotAfter   time.Time        `json:"cert_not_after"`
	UptimeSeconds  int64            `json:"uptime_seconds"`
	StartedAt      time.Time        `json:"started_at"`
	ActiveSessions int64            `json:"active_sessions"`
	SessionLimit   int              `json:"session_limit,omitempty"`
	Traffic        *usage.Snapshot  `json:"traffic,omitempty"`
	PendingConns   SemaphoreUsage   `json:"pending_conns"`
	FallbackConns  SemaphoreUsage   `json:"fallback_conns"`
	DecoySplices   DecoySpliceStats `json:"decoy_splices"`
	Knocks         KnockStats       `json:"knocks"`
	EgressBlocked  uint64           `json:"egress_blocked"`
}

// Redacted returns a copy of the snapshot with secrets stripped and, when
// privacy is true, listen/public hosts and the cert pin masked.
func (s ServerStatusSnapshot) Redacted(r *obs.Redactor, privacy bool) ServerStatusSnapshot {
	if r == nil {
		r = &obs.Redactor{}
	}
	out := s
	out.Version = r.StripSecrets(out.Version)
	out.LogLevel = r.StripSecrets(out.LogLevel)
	out.CertPin = r.StripSecrets(out.CertPin)
	out.ListenAddr = r.StripSecrets(out.ListenAddr)
	out.PublicHost = r.StripSecrets(out.PublicHost)
	if s.Traffic != nil {
		stats := *s.Traffic
		stats.Clients = append([]usage.Client(nil), stats.Clients...)
		for i := range stats.Clients {
			row := &stats.Clients[i]
			if privacy {
				row.App, row.System = "", ""
			} else {
				row.App = obs.SanitizeTerminal(r.StripSecrets(row.App))
				row.System = obs.SanitizeTerminal(r.StripSecrets(row.System))
			}
		}
		out.Traffic = &stats
	}
	if !privacy {
		return out
	}
	out.ListenAddr = r.MaskHost(out.ListenAddr)
	if out.PublicHost != "" {
		out.PublicHost = r.MaskHost(out.PublicHost)
	}
	if out.CertPin != "" {
		out.CertPin = r.MaskCertPin(out.CertPin)
	}
	return out
}

func (s *Server) currentListenAddr() string {
	s.lifecycleMu.RLock()
	ln := s.tcpLn
	s.lifecycleMu.RUnlock()
	if ln != nil {
		return ln.Addr().String()
	}
	return s.cfg.ListenAddr
}

const publicHostCacheTTL = 30 * time.Second

func (s *Server) resolvedPublicHost() string {
	if h, ok := resolveExplicitOrListenHost(s.cfg.PublicHost, s.currentListenAddr()); ok {
		return h
	}
	nowFn := s.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	s.publicHostMu.Lock()
	defer s.publicHostMu.Unlock()
	if s.cachedPublicHostOK {
		if elapsed := now.Sub(s.cachedPublicHostAt); elapsed >= 0 && elapsed < publicHostCacheTTL {
			return s.cachedPublicHost
		}
	}
	ifaceFn := s.ifaceAddrs
	if ifaceFn == nil {
		ifaceFn = net.InterfaceAddrs
	}
	host := resolveLocalNonPrivateIP(ifaceFn)
	s.cachedPublicHost = host
	s.cachedPublicHostAt = now
	s.cachedPublicHostOK = true
	return host
}

func resolveExplicitOrListenHost(publicHost, listenAddr string) (string, bool) {
	if h := strings.TrimSpace(publicHost); h != "" {
		return h, true
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr)); err == nil {
		h := strings.Trim(strings.TrimSpace(host), "[]")
		if !isWildcardHost(h) {
			return h, true
		}
	}
	return "", false
}

func resolveLocalNonPrivateIP(ifaceAddrs func() ([]net.Addr, error)) string {
	if ifaceAddrs == nil {
		return ""
	}
	addrs, err := ifaceAddrs()
	if err != nil {
		return ""
	}
	var firstV4, firstV6 string
	for _, a := range addrs {
		ip := extractNetIP(a)
		if ip == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap().WithZone("")
		if !addr.IsValid() || !addr.IsGlobalUnicast() || CheckEgressIP(addr) != nil {
			continue
		}
		if addr.Is4() && firstV4 == "" {
			firstV4 = addr.String()
		} else if addr.Is6() && firstV6 == "" {
			firstV6 = addr.String()
		}
	}
	if firstV4 != "" {
		return firstV4
	}
	return firstV6
}

func isWildcardHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" || h == "0.0.0.0" || h == "::" || h == "*" {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().IsUnspecified()
	}
	return false
}

func extractNetIP(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}

// Status returns a point-in-time read-only telemetry snapshot backed by
// atomic counters and lightweight state reads.
func (s *Server) Status() ServerStatusSnapshot {
	return s.status()
}

func (s *Server) status() ServerStatusSnapshot {
	listenAddr := s.currentListenAddr()
	publicHost := s.resolvedPublicHost()
	logLevel := "info"
	if s.logStore != nil {
		logLevel = strings.ToLower(s.logStore.Level().String())
	}

	var startedAt time.Time
	var uptimeSec int64
	if p := s.startedAt.Load(); p != nil {
		startedAt = *p
		if d := time.Since(startedAt); d > 0 {
			uptimeSec = int64(d / time.Second)
		}
	}

	var issue BBRIssue
	if failure := s.bbrFailure.Load(); failure != nil {
		issue = *failure
	}
	traffic := s.traffic.Snapshot()
	return ServerStatusSnapshot{
		Version:        version.Version,
		ListenAddr:     listenAddr,
		PublicHost:     publicHost,
		LinkAvailable:  publicHost != "" && len(s.cfg.PSK) > 0 && s.CertPin() != "",
		LogLevel:       logLevel,
		CertPin:        s.CertPin(),
		CertNotAfter:   s.certNotAfter,
		UptimeSeconds:  uptimeSec,
		StartedAt:      startedAt,
		ActiveSessions: traffic.Sessions(),
		SessionLimit:   cap(s.sessionSem),
		Traffic:        &traffic,
		BBRRequested:   s.cfg.BBR,
		BBRUnavailable: issue != "",
		BBRReason:      issue,
		BBRActive:      s.bbrActive.Load(),
		StreamIdle:     s.cfg.StreamIdle.String(),
		PendingConns:   s.gate.pendingUsage(),
		FallbackConns:  s.gate.fallbackUsage(),
		DecoySplices:   s.gate.decoyStats(),
		Knocks:         s.gate.knockStats(),
		EgressBlocked:  s.egress.BlockedCount(),
	}
}

// SetTrafficResetDay changes the next boundary, preserving the existing totals.
func (s *Server) SetTrafficResetDay(day int) error { return s.traffic.SetResetDay(day) }

// SetLogLevel dynamically updates the server's structured log threshold ("info" or "debug").
func (s *Server) SetLogLevel(level string) error {
	if s.logStore == nil {
		return errors.New("log store unavailable")
	}
	return s.logStore.SetLevelString(level)
}

// BuildConnectionLink builds the single-line rdpbroker:// share link using
// hostOverride if non-empty or the locally resolved public host otherwise.
func (s *Server) BuildConnectionLink(hostOverride string) (string, error) {
	link, _, err := s.buildConnectionLink(hostOverride)
	return link, err
}

func (s *Server) buildConnectionLink(hostOverride string) (string, string, error) {
	effectiveHost := strings.TrimSpace(hostOverride)
	if effectiveHost == "" {
		effectiveHost = s.resolvedPublicHost()
	}
	if effectiveHost == "" {
		return "", "", ErrPublicHostUnresolved
	}
	serverAddr, err := proto.ResolvePublicServerAddr(effectiveHost, s.currentListenAddr())
	if err != nil {
		return "", "", fmt.Errorf("invalid public host: %w", err)
	}
	uri, err := proto.FormatConnectionLink(proto.ConnectionLink{
		ServerAddr: serverAddr,
		PSK:        s.cfg.PSK,
		CertPins:   []proto.CertPin{s.certPin},
	})
	if err != nil {
		return "", "", err
	}
	if s.logStore != nil {
		s.logStore.Redactor().RegisterLink(uri, s.cfg.PSK)
	}
	return uri, effectiveHost, nil
}
