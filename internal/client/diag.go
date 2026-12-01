package client

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

// DefaultClientVersion is reported in diagnostic bundles when no explicit
// version or VCS build info is embedded.
const DefaultClientVersion = "v5-dev"

// DiagnosticBuildInfo records build and platform metadata for a diagnostic bundle.
type DiagnosticBuildInfo struct {
	Version     string    `json:"version"`
	GoVersion   string    `json:"go_version"`
	GOOS        string    `json:"goos"`
	GOARCH      string    `json:"goarch"`
	GeneratedAt time.Time `json:"generated_at"`
}

// RedactedClientConfig holds non-secret client configuration fields for bug reports.
// Secret fields (PSK and per-session UDPKey) are unconditionally omitted.
type RedactedClientConfig struct {
	ServerAddr      string                  `json:"server_addr"`
	UDPAddr         string                  `json:"udp_addr,omitempty"`
	SOCKSAddr       string                  `json:"socks_addr,omitempty"`
	PSKConfigured   bool                    `json:"psk_configured"`
	SNI             string                  `json:"sni,omitempty"`
	CertPins        []string                `json:"cert_pins,omitempty"`
	Insecure        bool                    `json:"insecure"`
	MaxMbps         int                     `json:"max_mbps"`
	Transport       transport.TransportMode `json:"transport"`
	LogLevel        string                  `json:"log_level"`
	PrivacyRedacted bool                    `json:"privacy_redacted"`
}

// DiagnosticRuntimeStats records Go runtime memory and goroutine statistics.
type DiagnosticRuntimeStats struct {
	NumGoroutine int    `json:"num_goroutine"`
	NumCPU       int    `json:"num_cpu"`
	GOMAXPROCS   int    `json:"gomaxprocs"`
	HeapAlloc    uint64 `json:"heap_alloc_bytes"`
	HeapSys      uint64 `json:"heap_sys_bytes"`
	TotalAlloc   uint64 `json:"total_alloc_bytes"`
	NumGC        uint32 `json:"num_gc"`
}

// DiagnosticBundle is the redacted JSON payload exported by rdp-broker-client for
// self-service bug reporting.
type DiagnosticBundle struct {
	Build    DiagnosticBuildInfo    `json:"build"`
	Config   RedactedClientConfig   `json:"config"`
	Snapshot ClientStatusSnapshot   `json:"snapshot"`
	Logs     []obs.LogEntry         `json:"logs"`
	Runtime  DiagnosticRuntimeStats `json:"runtime"`
}

// DiagnosticBundleOptions configures diagnostic bundle generation.
type DiagnosticBundleOptions struct {
	Privacy bool
	Version string
}

func resolveVersion(override string) string {
	if v := strings.TrimSpace(override); v != "" {
		return v
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := strings.TrimSpace(bi.Main.Version); v != "" && v != "(devel)" {
			return v
		}
	}
	return DefaultClientVersion
}

func redactText(r *obs.Redactor, s string, privacy bool) string {
	out := r.StripSecrets(s)
	if privacy {
		out = r.PrivacyText(out)
	}
	return out
}

func redactHostIf(r *obs.Redactor, host string, privacy bool) string {
	if !privacy || host == "" {
		return host
	}
	return r.MaskHost(host)
}

func formatCertPins(pins []proto.CertPin) []string {
	if len(pins) == 0 {
		return nil
	}
	out := make([]string, len(pins))
	for i, p := range pins {
		out[i] = p.String()
	}
	return out
}

func redactCertPinStrings(pins []string, r *obs.Redactor, privacy bool) []string {
	if len(pins) == 0 {
		return nil
	}
	out := make([]string, len(pins))
	for i, ps := range pins {
		if privacy {
			ps = r.MaskCertPin(ps)
		}
		out[i] = ps
	}
	return out
}

// BuildDiagnosticBundle assembles a redacted DiagnosticBundle containing build
// info, redacted client configuration, live telemetry snapshot, recent log
// ring-buffer entries, and Go runtime statistics.
func (c *Client) BuildDiagnosticBundle(opts DiagnosticBundleOptions) DiagnosticBundle {
	redactor := c.logStore.Redactor()
	snap := c.Snapshot().Redacted(redactor, opts.Privacy)

	c.tunnel.mu.Lock()
	cfg := c.tunnel.cfg
	c.tunnel.mu.Unlock()

	pins := redactCertPinStrings(formatCertPins(cfg.CertPins), redactor, opts.Privacy)
	if pins == nil {
		pins = []string{}
	}
	serverAddr := redactHostIf(redactor, cfg.ServerAddr, opts.Privacy)
	udpAddr := redactHostIf(redactor, cfg.UDPAddr, opts.Privacy)
	sni := redactHostIf(redactor, cfg.SNI, opts.Privacy)

	logLevel := cfg.LogLevel
	if c.logStore != nil {
		logLevel = strings.ToLower(c.logStore.Level().String())
	}

	rawLogs := c.logStore.Entries()
	logs := make([]obs.LogEntry, 0, len(rawLogs))
	for _, entry := range rawLogs {
		logs = append(logs, redactor.RedactEntry(entry, opts.Privacy))
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	return DiagnosticBundle{
		Build: DiagnosticBuildInfo{
			Version:     resolveVersion(opts.Version),
			GoVersion:   runtime.Version(),
			GOOS:        runtime.GOOS,
			GOARCH:      runtime.GOARCH,
			GeneratedAt: time.Now().UTC(),
		},
		Config: RedactedClientConfig{
			ServerAddr:      serverAddr,
			UDPAddr:         udpAddr,
			SOCKSAddr:       snap.SOCKSAddr,
			PSKConfigured:   len(cfg.PSK) > 0,
			SNI:             sni,
			CertPins:        pins,
			Insecure:        cfg.Insecure,
			MaxMbps:         cfg.MaxMbps,
			Transport:       cfg.Transport,
			LogLevel:        logLevel,
			PrivacyRedacted: opts.Privacy,
		},
		Snapshot: snap,
		Logs:     logs,
		Runtime: DiagnosticRuntimeStats{
			NumGoroutine: runtime.NumGoroutine(),
			NumCPU:       runtime.NumCPU(),
			GOMAXPROCS:   runtime.GOMAXPROCS(0),
			HeapAlloc:    mem.HeapAlloc,
			HeapSys:      mem.HeapSys,
			TotalAlloc:   mem.TotalAlloc,
			NumGC:        mem.NumGC,
		},
	}
}

// ExportDiagnosticBundle writes a redacted DiagnosticBundle JSON file to path
// (or ./rdp-broker-diag-<UTC>.json when path is empty) with mode 0600, returning
// the written file path.
func (c *Client) ExportDiagnosticBundle(path string, opts DiagnosticBundleOptions) (string, error) {
	outPath := strings.TrimSpace(path)
	if outPath == "" {
		outPath = filepath.Join(".", fmt.Sprintf("rdp-broker-diag-%s.json", time.Now().UTC().Format("20060102T150405Z")))
	}

	bundle := c.BuildDiagnosticBundle(opts)
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal diagnostic bundle: %w", err)
	}
	data = append(data, '\n')

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("open diagnostic bundle %s: %w", outPath, err)
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return "", fmt.Errorf("chmod diagnostic bundle %s: %w", outPath, err)
		}
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write diagnostic bundle %s: %w", outPath, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close diagnostic bundle %s: %w", outPath, err)
	}
	return outPath, nil
}
