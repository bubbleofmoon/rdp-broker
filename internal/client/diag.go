package client

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// DiagnosticBuildInfo records build and platform metadata for a diagnostic bundle.
type DiagnosticBuildInfo struct {
	Version     string    `json:"version"`
	GoVersion   string    `json:"go_version"`
	GOOS        string    `json:"goos"`
	GOARCH      string    `json:"goarch"`
	GeneratedAt time.Time `json:"generated_at"`
}

// RedactedClientConfig holds non-secret client configuration fields for bug reports.
// Secret fields (PSK) are unconditionally omitted.
type RedactedClientConfig struct {
	ServerAddr      string   `json:"server_addr"`
	SOCKSAddr       string   `json:"socks_addr,omitempty"`
	PSKConfigured   bool     `json:"psk_configured"`
	SNI             string   `json:"sni,omitempty"`
	CertPins        []string `json:"cert_pins,omitempty"`
	Insecure        bool     `json:"insecure"`
	LogLevel        string   `json:"log_level"`
	PrivacyRedacted bool     `json:"privacy_redacted"`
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
	History  history.Report         `json:"history,omitzero"`
	Build    DiagnosticBuildInfo    `json:"build"`
	Config   RedactedClientConfig   `json:"config"`
	Snapshot ClientStatusSnapshot   `json:"snapshot"`
	Logs     []obs.LogEntry         `json:"logs"`
	Runtime  DiagnosticRuntimeStats `json:"runtime"`
}

// DiagnosticBundleOptions configures diagnostic bundle generation.
type DiagnosticBundleOptions struct {
	Privacy bool   `json:"privacy,omitempty"`
	Version string `json:"version,omitempty"`
}

func resolveVersion(override string) string {
	if v := strings.TrimSpace(override); v != "" {
		return v
	}
	if v := strings.TrimSpace(version.Version); v != "" && v != "dev" {
		return v
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := strings.TrimSpace(bi.Main.Version); v != "" && v != "(devel)" {
			return v
		}
	}
	if v := strings.TrimSpace(version.Version); v != "" {
		return v
	}
	return "dev"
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
		out[i] = r.MaskCertPinIf(ps, privacy)
	}
	return out
}

// BuildDiagnosticBundle assembles a redacted DiagnosticBundle containing build
// info, redacted client configuration, live telemetry snapshot, recent log
// ring-buffer entries, and Go runtime statistics.
func (c *Client) BuildDiagnosticBundle(opts DiagnosticBundleOptions) DiagnosticBundle {
	redactor := c.logStore.Redactor()
	snap := c.Snapshot().Redacted(redactor, opts.Privacy)

	c.cfgMu.Lock()
	cfg := c.cfg
	c.cfgMu.Unlock()

	pins := redactCertPinStrings(formatCertPins(cfg.CertPins), redactor, opts.Privacy)
	if pins == nil {
		pins = []string{}
	}
	serverAddr := redactor.MaskHostIf(cfg.ServerAddr, opts.Privacy)
	sni := redactor.MaskHostIf(cfg.SNI, opts.Privacy)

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

	saved := c.history.Snapshot()
	return DiagnosticBundle{
		History: saved,
		Build: DiagnosticBuildInfo{
			Version:     resolveVersion(opts.Version),
			GoVersion:   runtime.Version(),
			GOOS:        runtime.GOOS,
			GOARCH:      runtime.GOARCH,
			GeneratedAt: time.Now().UTC(),
		},
		Config: RedactedClientConfig{
			ServerAddr:      serverAddr,
			SOCKSAddr:       snap.SOCKSAddr,
			PSKConfigured:   len(cfg.PSK) > 0,
			SNI:             sni,
			CertPins:        pins,
			Insecure:        cfg.Insecure,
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

// Redacted returns a copy of b with registered secrets stripped and, when
// privacy is true, hosts, cert pins, stream targets, and log payloads masked.
func (b DiagnosticBundle) Redacted(r *obs.Redactor, privacy bool) DiagnosticBundle {
	if r == nil {
		r = &obs.Redactor{}
	}
	out := b
	out.History = b.History.Validated()
	out.Build.Version = r.StripSecrets(out.Build.Version)
	out.Build.GoVersion = r.StripSecrets(out.Build.GoVersion)
	out.Build.GOOS = r.StripSecrets(out.Build.GOOS)
	out.Build.GOARCH = r.StripSecrets(out.Build.GOARCH)
	out.Config.ServerAddr = r.MaskHostIf(out.Config.ServerAddr, privacy)
	if out.Config.SOCKSAddr != "" {
		out.Config.SOCKSAddr = r.StripSecrets(out.Config.SOCKSAddr)
		if privacy && adminapi.ValidateLoopbackAdminConfig(out.Config.SOCKSAddr) != nil {
			out.Config.SOCKSAddr = r.MaskHost(out.Config.SOCKSAddr)
		}
	}
	out.Config.SNI = r.MaskHostIf(out.Config.SNI, privacy)
	if len(b.Config.CertPins) > 0 {
		out.Config.CertPins = redactCertPinStrings(b.Config.CertPins, r, privacy)
	} else if b.Config.CertPins != nil {
		out.Config.CertPins = []string{}
	}
	out.Config.LogLevel = r.StripSecrets(out.Config.LogLevel)
	out.Config.PrivacyRedacted = b.Config.PrivacyRedacted || privacy
	out.Snapshot = b.Snapshot.Redacted(r, privacy)
	if len(b.Logs) > 0 {
		logs := make([]obs.LogEntry, len(b.Logs))
		for i, entry := range b.Logs {
			logs[i] = r.RedactEntry(entry, privacy)
		}
		out.Logs = logs
	}
	return out
}

// ExportDiagnosticBundle writes a redacted DiagnosticBundle JSON file to path
// (or ./rdp-broker-diag-<UTC>.json when path is empty) as an owner-only file
// (0600 on POSIX; protected owner-only DACL on Windows), returning the written
// file path.
func (c *Client) ExportDiagnosticBundle(path string, opts DiagnosticBundleOptions) (string, error) {
	return WriteDiagnosticBundleFile(path, c.BuildDiagnosticBundle(opts))
}

// WriteDiagnosticBundleFile writes bundle as indented JSON to path (or
// ./rdp-broker-diag-<UTC>.json when path is empty) atomically as an owner-only
// file (0600 on POSIX; protected owner-only DACL on Windows), returning the
// written file path.
func WriteDiagnosticBundleFile(path string, bundle DiagnosticBundle) (string, error) {
	outPath := strings.TrimSpace(path)
	if outPath == "" {
		outPath = filepath.Join(".", fmt.Sprintf("rdp-broker-diag-%s.json", time.Now().UTC().Format("20060102T150405Z")))
	}

	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal diagnostic bundle: %w", err)
	}
	data = append(data, '\n')

	if err := securefile.WriteOwnerOnlyFileAt(outPath, data); err != nil {
		return "", fmt.Errorf("write diagnostic bundle %s: %w", outPath, err)
	}
	return outPath, nil
}

// ManageHistory accepts only the four local history actions.
func (c *Client) ManageHistory(action history.Action) (history.Report, error) {
	return c.history.Manage(action)
}
