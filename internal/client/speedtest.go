package client

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const (
	// DefaultSpeedTestLatencyURL is the HTTP endpoint used for cold + warm TTFB probes.
	DefaultSpeedTestLatencyURL = "https://cp.cloudflare.com/generate_204"
	// DefaultSpeedTestDownloadURL is the HTTP endpoint template used for download throughput.
	DefaultSpeedTestDownloadURL = "https://speed.cloudflare.com/__down?bytes={bytes}"
	// DefaultSpeedTestUploadURL is the HTTP endpoint used for upload POST throughput.
	DefaultSpeedTestUploadURL = "https://speed.cloudflare.com/__up"

	// DefaultSpeedTestDownloadBytes is the total byte budget for each download phase.
	DefaultSpeedTestDownloadBytes int64 = 6_000_000
	// DefaultSpeedTestMultiStreams is the parallel stream count for multi-stream download.
	DefaultSpeedTestMultiStreams = 4
	// UploadComparisonStreams is independent of a custom download count.
	UploadComparisonStreams = 4
	// DefaultSpeedTestMultiStreamBytes is the default per-request share.
	DefaultSpeedTestMultiStreamBytes int64 = DefaultSpeedTestDownloadBytes / DefaultSpeedTestMultiStreams
	// DefaultSpeedTestUploadBytes is the byte budget per upload phase (5 MB).
	DefaultSpeedTestUploadBytes int64 = 5_000_000
	// DefaultSpeedTestLatencyProbes is the number of warm HTTP requests after the cold probe.
	DefaultSpeedTestLatencyProbes = 5

	// MaxSpeedTestMultiStreams caps parallel download streams in SpeedTestOptions.
	MaxSpeedTestMultiStreams = 32
	// MaxSpeedTestLatencyProbes caps warm HTTP latency probes in SpeedTestOptions.
	MaxSpeedTestLatencyProbes = 50
	// MaxSpeedTestTimeout caps total speedtest duration in SpeedTestOptions.
	MaxSpeedTestTimeout = 60 * time.Second
	// maxSpeedTestSmallRespBytes caps latency probe and upload response bodies.
	maxSpeedTestSmallRespBytes int64 = 64 << 10
	// MaxSpeedTestBytes caps per-phase byte counts in SpeedTestOptions (256 MiB).
	MaxSpeedTestBytes int64 = 256 << 20

	defaultSpeedTestTimeout = 60 * time.Second
)

// SpeedTestOptions configures built-in client latency and bandwidth measurements.
type SpeedTestOptions struct {
	CompareUploads   bool          `json:"compare_uploads,omitempty"`
	LatencyURL       string        `json:"latency_url,omitempty"`
	DownloadURL      string        `json:"download_url,omitempty"`
	UploadURL        string        `json:"upload_url,omitempty"`
	DownloadBytes    int64         `json:"download_bytes,omitempty"`
	MultiStreams     int           `json:"multi_streams,omitempty"`
	MultiStreamBytes int64         `json:"multi_stream_bytes,omitempty"`
	UploadBytes      int64         `json:"upload_bytes,omitempty"`
	LatencyProbes    int           `json:"latency_probes,omitempty"`
	SkipUpload       bool          `json:"skip_upload,omitempty"`
	Timeout          time.Duration `json:"timeout,omitempty"`
}

// SpeedTestProgress describes incremental phase transitions during a speed test.
type SpeedTestProgress struct {
	Phase   int    `json:"phase"`
	Total   int    `json:"total"`
	Message string `json:"message"`
}

// SpeedTestStreamEvent is one NDJSON line emitted by POST /api/v1/speedtest.
type SpeedTestStreamEvent struct {
	Type     string             `json:"type"`
	Progress *SpeedTestProgress `json:"progress,omitempty"`
	Report   *SpeedTestReport   `json:"report,omitempty"`
}

// LatencyResult summarizes cold and warm HTTP TTFB latency measurements.
type LatencyResult struct {
	ColdTTFB   time.Duration   `json:"cold_ttfb"`
	WarmMin    time.Duration   `json:"warm_min"`
	WarmMedian time.Duration   `json:"warm_median"`
	WarmMax    time.Duration   `json:"warm_max"`
	Samples    []time.Duration `json:"samples,omitempty"`
	Error      string          `json:"error,omitempty"`
}

// ThroughputResult summarizes one throughput phase (bytes, elapsed, MB/s, Mbps).
type ThroughputResult struct {
	HTTPConnections int `json:"http_connections,omitempty"`
	TunnelSessions  int `json:"tunnel_sessions,omitempty"`

	Bytes    int64         `json:"bytes"`
	Duration time.Duration `json:"duration"`
	MBps     float64       `json:"mbytes_per_sec"`
	Mbps     float64       `json:"mbits_per_sec"`
	Skipped  bool          `json:"skipped,omitempty"`
	Error    string        `json:"error,omitempty"`
}

// SpeedTestReport captures the enabled phases of a built-in speed test.
type SpeedTestReport struct {
	MultiUpload    *ThroughputResult `json:"multi_upload,omitempty"`
	ServerAddr     string            `json:"server_addr"`
	TotalDuration  time.Duration     `json:"total_duration"`
	Latency        LatencyResult     `json:"latency"`
	SingleDownload ThroughputResult  `json:"single_download"`
	MultiDownload  ThroughputResult  `json:"multi_download"`
	SingleUpload   ThroughputResult  `json:"single_upload"`
	MultiStreams   int               `json:"multi_streams"`
	Cancelled      bool              `json:"cancelled,omitempty"`
	Conflict       bool              `json:"conflict,omitempty"`
}

// Redacted returns a copy of r with secrets stripped and, when privacy is true,
// ServerAddr and error text masked.
func (r SpeedTestReport) Redacted(red *obs.Redactor, privacy bool) SpeedTestReport {
	if red == nil {
		red = &obs.Redactor{}
	}
	out := r
	out.ServerAddr = red.MaskHostIf(out.ServerAddr, privacy)
	out.Latency.Error = red.RedactText(out.Latency.Error, privacy)
	out.SingleDownload.Error = red.RedactText(out.SingleDownload.Error, privacy)
	out.MultiDownload.Error = red.RedactText(out.MultiDownload.Error, privacy)
	out.SingleUpload.Error = red.RedactText(out.SingleUpload.Error, privacy)
	if r.MultiUpload != nil {
		upload := *r.MultiUpload
		upload.Error = red.RedactText(upload.Error, privacy)
		out.MultiUpload = &upload
	}
	return out
}

// Passed reports whether every enabled speed test phase succeeded without error.
func (r SpeedTestReport) Passed() bool {
	if r.Conflict || r.Cancelled || r.Latency.Error != "" || r.SingleDownload.Error != "" || r.MultiDownload.Error != "" {
		return false
	}
	if !r.SingleUpload.Skipped && (r.SingleUpload.Error != "" || r.SingleUpload.Bytes <= 0) {
		return false
	}
	if m := r.MultiUpload; m != nil && (r.SingleUpload.Skipped || m.Skipped || m.Error != "" || m.Bytes != r.SingleUpload.Bytes) {
		return false
	}
	return r.Latency.ColdTTFB > 0 && r.SingleDownload.Bytes > 0 && r.MultiDownload.Bytes > 0
}

// Format renders a concise, human-readable latency and throughput summary.
func (r SpeedTestReport) Format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "rdp-broker speedtest: server=%s total=%s\n", obs.SanitizeTerminal(r.ServerAddr), r.TotalDuration.Round(time.Millisecond))
	if r.Cancelled {
		fmt.Fprintf(&b, "  [CANCELLED] speedtest aborted\n")
	}

	if r.Latency.Error != "" {
		fmt.Fprintf(&b, "  1. Latency       : [FAIL] %s\n", obs.SanitizeTerminal(r.Latency.Error))
	} else {
		fmt.Fprintf(&b, "  1. Latency       : cold=%s  warm min=%s  med=%s  max=%s (n=%d)\n",
			r.Latency.ColdTTFB.Round(100*time.Microsecond),
			r.Latency.WarmMin.Round(100*time.Microsecond),
			r.Latency.WarmMedian.Round(100*time.Microsecond),
			r.Latency.WarmMax.Round(100*time.Microsecond),
			len(r.Latency.Samples),
		)
	}

	writeThroughputLine(&b, "2. Single DL", r.SingleDownload)
	writeThroughputLine(&b, fmt.Sprintf("3. %d-Stream DL", max(1, r.MultiStreams)), r.MultiDownload)
	writeThroughputLine(&b, "4. Single UL", r.SingleUpload)
	if r.MultiUpload != nil {
		writeThroughputLine(&b, "5. 4-Stream UL", *r.MultiUpload)
	}

	if r.Passed() {
		fmt.Fprintf(&b, "result: PASS\n")
	} else {
		fmt.Fprintf(&b, "result: FAIL\n")
	}
	return b.String()
}

func writeThroughputLine(b *strings.Builder, label string, res ThroughputResult) {
	switch {
	case res.Skipped:
		fmt.Fprintf(b, "  %-17s: [SKIP]\n", label)
	case res.Error != "":
		fmt.Fprintf(b, "  %-17s: [FAIL] %s\n", label, obs.SanitizeTerminal(res.Error))
	default:
		fmt.Fprintf(b, "  %-17s: %.2f MB/s (%.2f Mbps) [%s in %s]%s\n",
			label, res.MBps, res.Mbps, formatSIBytes(res.Bytes), res.Duration.Round(time.Millisecond), res.ConnectionSummary())
	}
}

func formatSIBytes(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1f MB", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1f KB", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// WriteReport writes the formatted speed test report to w.
func (r SpeedTestReport) WriteReport(w io.Writer) error {
	_, err := io.WriteString(w, r.Format())
	return err
}

// PhaseCount is shared by the dashboard's first frame and progress events.
func (o SpeedTestOptions) PhaseCount() int {
	switch {
	case o.SkipUpload:
		return 3
	case o.CompareUploads:
		return 5
	default:
		return 4
	}
}

// Validate checks that any explicitly provided SpeedTestOptions values are valid.
// Zero values mean "use default" and are populated by normalizeSpeedTestOptions.
func (o SpeedTestOptions) Validate() error {
	if o.CompareUploads && o.SkipUpload {
		return errors.New("cannot compare uploads when uploads are disabled")
	}
	if o.CompareUploads && o.UploadBytes > 0 && o.UploadBytes < UploadComparisonStreams {
		return errors.New("upload comparison needs at least one byte per request")
	}
	if o.DownloadBytes < 0 || o.DownloadBytes > MaxSpeedTestBytes {
		return fmt.Errorf("speedtest DownloadBytes must be between 0 and %d", MaxSpeedTestBytes)
	}
	if o.MultiStreams < 0 || o.MultiStreams > MaxSpeedTestMultiStreams {
		return fmt.Errorf("speedtest MultiStreams must be between 0 and %d", MaxSpeedTestMultiStreams)
	}
	if o.MultiStreamBytes < 0 || o.MultiStreamBytes > MaxSpeedTestBytes {
		return fmt.Errorf("speedtest MultiStreamBytes must be between 0 and %d", MaxSpeedTestBytes)
	}
	if o.UploadBytes < 0 || o.UploadBytes > MaxSpeedTestBytes {
		return fmt.Errorf("speedtest UploadBytes must be between 0 and %d", MaxSpeedTestBytes)
	}
	streams := o.MultiStreams
	if streams == 0 {
		streams = DefaultSpeedTestMultiStreams
	}
	perStream := o.MultiStreamBytes
	if perStream == 0 && o.DownloadBytes > 0 && o.DownloadBytes < int64(streams) {
		return errors.New("speedtest requires at least one byte per stream")
	}
	if perStream > MaxSpeedTestBytes/int64(streams) {
		return fmt.Errorf("speedtest aggregate MultiStreams * MultiStreamBytes exceeds %d", MaxSpeedTestBytes)
	}
	if o.LatencyProbes < 0 || o.LatencyProbes > MaxSpeedTestLatencyProbes {
		return fmt.Errorf("speedtest LatencyProbes must be between 0 and %d", MaxSpeedTestLatencyProbes)
	}
	if o.Timeout < 0 || o.Timeout > MaxSpeedTestTimeout {
		return fmt.Errorf("speedtest Timeout must be between 0 and %s", MaxSpeedTestTimeout)
	}
	for _, tc := range []struct {
		name string
		raw  string
		tmpl bool
	}{
		{name: "LatencyURL", raw: o.LatencyURL},
		{name: "DownloadURL", raw: o.DownloadURL, tmpl: true},
		{name: "UploadURL", raw: o.UploadURL},
	} {
		if tc.raw == "" {
			continue
		}
		candidate := tc.raw
		if tc.tmpl {
			candidate = formatBytesURL(candidate, 1000)
		}
		u, err := url.Parse(candidate)
		if err != nil {
			return fmt.Errorf("speedtest %s invalid: %w", tc.name, sanitizeSpeedTestURLError(err))
		}
		if err := validateSpeedTestURL(u); err != nil {
			return fmt.Errorf("speedtest %s invalid: %w", tc.name, err)
		}
	}
	return nil
}

func sanitizeSpeedTestURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		if ue.Op != "" {
			return fmt.Errorf("%s: %w", ue.Op, ue.Err)
		}
		return ue.Err
	}
	return err
}

const maxSpeedTestRedirects = 10

func validateSpeedTestURL(u *url.URL) error {
	if u == nil {
		return errors.New("missing URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (must be http or https)", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("URL host must not be empty")
	}
	if u.User != nil {
		return errors.New("URL must not contain userinfo")
	}
	return nil
}

func newSpeedTestHTTPClient(rt http.RoundTripper) *http.Client {
	return &http.Client{
		Transport:     rt,
		CheckRedirect: checkSpeedTestRedirect,
	}
}

func checkSpeedTestRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return errors.New("speedtest redirect missing prior request")
	}
	if len(via) >= maxSpeedTestRedirects {
		return fmt.Errorf("stopped after %d redirects", maxSpeedTestRedirects)
	}
	if req == nil || req.URL == nil {
		return errors.New("speedtest redirect missing target URL")
	}
	if err := validateSpeedTestURL(req.URL); err != nil {
		return fmt.Errorf("speedtest redirect blocked: %w", err)
	}
	prev := via[len(via)-1]
	if prev != nil && prev.URL != nil && strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("speedtest redirect blocked: scheme downgrade from %s to %s", prev.URL.Scheme, req.URL.Scheme)
	}
	if via[0] == nil || via[0].URL == nil {
		return errors.New("speedtest redirect missing origin URL")
	}
	if !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) ||
		effectiveSpeedTestPort(req.URL) != effectiveSpeedTestPort(via[0].URL) {
		return fmt.Errorf("speedtest redirect blocked: cross-host redirect from %q to %q", via[0].URL.Host, req.URL.Host)
	}
	return nil
}

func effectiveSpeedTestPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func normalizeSpeedTestOptions(opts SpeedTestOptions) SpeedTestOptions {
	if strings.TrimSpace(opts.LatencyURL) == "" {
		opts.LatencyURL = DefaultSpeedTestLatencyURL
	}
	if strings.TrimSpace(opts.DownloadURL) == "" {
		opts.DownloadURL = DefaultSpeedTestDownloadURL
	}
	if strings.TrimSpace(opts.UploadURL) == "" {
		opts.UploadURL = DefaultSpeedTestUploadURL
	}
	if opts.DownloadBytes <= 0 {
		opts.DownloadBytes = DefaultSpeedTestDownloadBytes
	}
	if opts.MultiStreams <= 0 {
		opts.MultiStreams = DefaultSpeedTestMultiStreams
	}
	if opts.UploadBytes <= 0 {
		opts.UploadBytes = DefaultSpeedTestUploadBytes
	}
	if opts.LatencyProbes <= 0 {
		opts.LatencyProbes = DefaultSpeedTestLatencyProbes
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultSpeedTestTimeout
	}
	return opts
}

// RunSpeedTest establishes a temporary client without binding a local SOCKS5
// port, connects to cfg.ServerAddr, runs all configured speed & latency phases,
// and closes cleanly before returning.
func RunSpeedTest(ctx context.Context, cfg Config, opts SpeedTestOptions, onProgress func(SpeedTestProgress)) SpeedTestReport {
	if ctx == nil {
		ctx = context.Background()
	}
	c := New(cfg)
	defer func() { _ = c.Close() }()
	return c.RunSpeedTest(ctx, opts, onProgress)
}

// RunSpeedTest measures latency and throughput over the active client pool.
// A four-connection upload runs only on an explicit comparison request.
func (c *Client) RunSpeedTest(ctx context.Context, opts SpeedTestOptions, onProgress func(SpeedTestProgress)) SpeedTestReport {
	if ctx == nil {
		ctx = context.Background()
	}
	c.cfgMu.Lock()
	cfg := c.cfg
	c.cfgMu.Unlock()
	if err := opts.Validate(); err != nil {
		return failedConfigSpeedTestReport(cfg.ServerAddr, opts, err)
	}
	opts = normalizeSpeedTestOptions(opts)
	totalPhases := opts.PhaseCount()
	report := SpeedTestReport{
		ServerAddr:   cfg.ServerAddr,
		MultiStreams: opts.MultiStreams,
	}
	if err := cfg.Validate(); err != nil {
		return failedConfigSpeedTestReport(cfg.ServerAddr, opts, err)
	}

	runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	start := time.Now()
	tr := &http.Transport{
		DialContext:           c.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          max(16, opts.MultiStreams*2),
		MaxIdleConnsPerHost:   max(8, opts.MultiStreams+2),
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}
	defer tr.CloseIdleConnections()
	httpClient := newSpeedTestHTTPClient(tr)

	emit := func(phase int, msg string) {
		if onProgress != nil {
			onProgress(SpeedTestProgress{Phase: phase, Total: totalPhases, Message: msg})
		}
	}

	emit(1, fmt.Sprintf("Latency probe (1 cold + %d warm HTTP requests)...", opts.LatencyProbes))
	report.Latency = measureTunnelLatency(runCtx, httpClient, opts.LatencyURL, opts.LatencyProbes)

	if runCtx.Err() == nil {
		emit(2, fmt.Sprintf("Single-stream download (%s)...", formatSIBytes(opts.DownloadBytes)))
		tr.CloseIdleConnections()
		report.SingleDownload = measureTransfers(runCtx, httpClient, opts.DownloadURL, 1, opts.DownloadBytes, downloadPayload)
	} else {
		report.SingleDownload.Error = runCtx.Err().Error()
	}

	if runCtx.Err() == nil {
		total := opts.DownloadBytes
		// Existing API callers may supply an explicit per-request budget.
		if opts.MultiStreamBytes > 0 {
			total = opts.MultiStreamBytes * int64(opts.MultiStreams)
		}
		emit(3, fmt.Sprintf("%d independent downloads (%s total)...", opts.MultiStreams, formatSIBytes(total)))
		report.MultiDownload = measureTransfers(runCtx, httpClient, opts.DownloadURL, opts.MultiStreams, total, downloadPayload)
	} else {
		report.MultiDownload.Error = runCtx.Err().Error()
	}

	if opts.SkipUpload {
		report.SingleUpload = ThroughputResult{Skipped: true}
	} else if runCtx.Err() == nil {
		emit(4, fmt.Sprintf("Single-stream upload (%s)...", formatSIBytes(opts.UploadBytes)))
		report.SingleUpload = measureTransfers(runCtx, httpClient, opts.UploadURL, 1, opts.UploadBytes, uploadPayload)
	} else {
		report.SingleUpload.Error = runCtx.Err().Error()
	}
	if opts.CompareUploads {
		compare := ThroughputResult{Skipped: true}
		if err := runCtx.Err(); err != nil {
			compare = ThroughputResult{Error: err.Error()}
		} else if report.SingleUpload.Error == "" {
			emit(5, fmt.Sprintf("4 independent uploads (%s total)...", formatSIBytes(opts.UploadBytes)))
			compare = measureTransfers(runCtx, httpClient, opts.UploadURL, UploadComparisonStreams, opts.UploadBytes, uploadPayload)
		}
		report.MultiUpload = &compare
	}

	if errors.Is(ctx.Err(), context.Canceled) {
		report.Cancelled = true
	}
	report.TotalDuration = time.Since(start)
	return report
}

func failedConfigSpeedTestReport(serverAddr string, opts SpeedTestOptions, err error) SpeedTestReport {
	norm := normalizeSpeedTestOptions(opts)
	rep := SpeedTestReport{
		ServerAddr:     serverAddr,
		MultiStreams:   norm.MultiStreams,
		Latency:        LatencyResult{Error: err.Error()},
		SingleDownload: ThroughputResult{Error: "skipped due to config error"},
		MultiDownload:  ThroughputResult{Error: "skipped due to config error"},
	}
	if norm.SkipUpload {
		rep.SingleUpload.Skipped = true
	} else {
		rep.SingleUpload.Error = "skipped due to config error"
	}
	return rep
}

func formatBytesURL(tmpl string, size int64) string {
	return strings.ReplaceAll(tmpl, "{bytes}", strconv.FormatInt(size, 10))
}

func measureTunnelLatency(ctx context.Context, hc *http.Client, targetURL string, warmCount int) LatencyResult {
	var res LatencyResult
	warm := make([]time.Duration, 0, warmCount)
	for i := 0; i < 1+warmCount; i++ {
		d, err := probeHTTPTTFB(ctx, hc, targetURL)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		if i == 0 {
			res.ColdTTFB = d
			continue
		}
		warm = append(warm, d)
	}
	res.Samples = append([]time.Duration(nil), warm...)
	res.WarmMin, res.WarmMedian, res.WarmMax = durationStats(warm)
	return res
}

func probeHTTPTTFB(ctx context.Context, hc *http.Client, targetURL string) (time.Duration, error) {
	var firstByteAt time.Time
	reqStart := time.Now()
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			firstByteAt = time.Now()
		},
	}
	reqCtx := httptrace.WithClientTrace(ctx, trace)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, sanitizeSpeedTestURLError(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, sanitizeSpeedTestURLError(err)
	}
	_, drainErr := drainCapped(resp.Body, maxSpeedTestSmallRespBytes)
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if drainErr != nil {
		return 0, drainErr
	}
	var d time.Duration
	if firstByteAt.IsZero() {
		d = time.Since(reqStart)
	} else {
		d = firstByteAt.Sub(reqStart)
	}
	if d <= 0 {
		d = time.Microsecond
	}
	return d, nil
}

func durationStats(vals []time.Duration) (minD, medD, maxD time.Duration) {
	if len(vals) == 0 {
		return 0, 0, 0
	}
	sorted := make([]time.Duration, len(vals))
	copy(sorted, vals)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	n := len(sorted)
	minD = sorted[0]
	maxD = sorted[n-1]
	if n%2 == 1 {
		medD = sorted[n/2]
	} else {
		medD = (sorted[n/2-1] + sorted[n/2]) / 2
	}
	return minD, medD, maxD
}

// ConnectionSummary counts the paths that actually delivered data, excluding
// idle pool entries and unrelated traffic. Older daemons omit these fields.
func (r ThroughputResult) ConnectionSummary() string {
	if r.HTTPConnections == 0 {
		return ""
	}
	return fmt.Sprintf("  HTTP %d · TCP sessions %d", r.HTTPConnections, r.TunnelSessions)
}

func sessionForTransfer(conn net.Conn) *transport.ClientSession {
	if tlsConn, ok := conn.(interface{ NetConn() net.Conn }); ok {
		conn = tlsConn.NetConn()
	}
	if cc, ok := conn.(*countingConn); ok {
		return transport.SessionForStream(cc.Conn)
	}
	return nil
}

type transferPayload func(context.Context, *http.Client, string, int64) (int64, error)

// Use a separate HTTP transport for each request. This allows HTTP/2 but
// prevents it from folding concurrent measurements onto one connection.
// Include setup time and never compute a rate for an incomplete phase.
func measureTransfers(ctx context.Context, hc *http.Client, endpoint string, streams int, total int64, transfer transferPayload) ThroughputResult {
	base, ok := hc.Transport.(*http.Transport)
	if streams > 1 && (!ok || base == nil) {
		return ThroughputResult{Error: "independent measurements require an HTTP transport"}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := make(map[net.Conn]struct{})
	sessions := make(map[*transport.ClientSession]struct{})
	var bytes int64
	start := time.Now()
	for i := 0; i < streams && ctx.Err() == nil; i++ {
		budget := total / int64(streams)
		if int64(i) < total%int64(streams) {
			budget++
		}
		wg.Go(func() {
			perRequest := *hc
			if base != nil {
				tr := base.Clone()
				tr.DisableCompression = true
				defer tr.CloseIdleConnections()
				perRequest.Transport = tr
			}
			var conn net.Conn
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
				mu.Lock()
				conn = info.Conn
				mu.Unlock()
			}}
			n, err := transfer(httptrace.WithClientTrace(ctx, trace), &perRequest, endpoint, budget)
			if err != nil {
				cancel(err)
			}
			mu.Lock()
			bytes += n
			if n > 0 && conn != nil {
				conns[conn] = struct{}{}
				if session := sessionForTransfer(conn); session != nil {
					sessions[session] = struct{}{}
				}
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	result := ThroughputResult{Bytes: bytes, Duration: time.Since(start)}
	if err := context.Cause(ctx); err != nil {
		result.Error = fmt.Sprintf("%d/%d bytes: %v", bytes, total, err)
	} else if bytes != total {
		result.Error = fmt.Sprintf("incomplete transfer (%d/%d bytes)", bytes, total)
	} else {
		result = buildThroughputResult(bytes, result.Duration)
	}
	result.HTTPConnections, result.TunnelSessions = len(conns), len(sessions)
	return result
}

func downloadPayload(ctx context.Context, hc *http.Client, tmpl string, budget int64) (int64, error) {
	n, err := fetchAndDiscard(ctx, hc, formatBytesURL(tmpl, budget), budget)
	if err == nil && n != budget {
		err = fmt.Errorf("received %d of %d requested bytes, use a download URL with {bytes}", n, budget)
	}
	if err != nil && n > budget && !strings.Contains(tmpl, "{bytes}") {
		err = fmt.Errorf("%w, use a download URL with {bytes}", err)
	}
	return n, err
}

func drainCapped(r io.Reader, limit int64) (int64, error) {
	if limit <= 0 || limit > MaxSpeedTestBytes {
		limit = MaxSpeedTestBytes
	}
	n, err := io.Copy(io.Discard, io.LimitReader(r, limit+1))
	if err != nil {
		return n, err
	}
	if n > limit {
		return n, fmt.Errorf("response body exceeded %d byte limit", limit)
	}
	return n, nil
}

func fetchAndDiscard(ctx context.Context, hc *http.Client, targetURL string, maxBytes int64) (int64, error) {
	if maxBytes <= 0 || maxBytes > MaxSpeedTestBytes {
		maxBytes = MaxSpeedTestBytes
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, sanitizeSpeedTestURLError(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, sanitizeSpeedTestURLError(err)
	}
	n, copyErr := drainCapped(resp.Body, maxBytes)
	_ = resp.Body.Close()
	if copyErr != nil {
		return n, copyErr
	}
	if resp.StatusCode >= 400 {
		return n, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if n <= 0 {
		return 0, errors.New("empty response body")
	}
	return n, nil
}

type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

// A reader can be consumed before the request is written. Count bytes for
// diagnostics and also require a completed write plus a successful response.
// These observations do not constitute a remote byte-for-byte acknowledgement.
func uploadPayload(ctx context.Context, hc *http.Client, targetURL string, budget int64) (int64, error) {
	pattern := make([]byte, min(budget, 64*1024))
	if _, err := rand.Read(pattern); err != nil {
		return 0, err
	}
	counter := &countingReader{r: &repeatReader{buf: pattern, remaining: budget}}
	var written atomic.Bool
	trace := &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) { written.Store(info.Err == nil) }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, targetURL, counter)
	if err != nil {
		return 0, sanitizeSpeedTestURLError(err)
	}
	req.ContentLength = budget
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := hc.Do(req)
	if err != nil {
		return counter.n.Load(), sanitizeSpeedTestURLError(err)
	}
	_, drainErr := drainCapped(resp.Body, maxSpeedTestSmallRespBytes)
	_ = resp.Body.Close()
	n := counter.n.Load()
	switch {
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return n, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	case drainErr != nil:
		return n, drainErr
	case resp.Request != nil && resp.Request.Method != http.MethodPost:
		return n, errors.New("upload redirected to another HTTP method")
	case n != budget || !written.Load():
		return n, errors.New("upload did not finish writing the request")
	default:
		return n, nil
	}
}

type repeatReader struct {
	buf       []byte
	offset    int
	remaining int64
}

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	copied := 0
	for copied < len(p) {
		n := copy(p[copied:], r.buf[r.offset:])
		copied += n
		r.offset += n
		if r.offset >= len(r.buf) {
			r.offset = 0
		}
	}
	r.remaining -= int64(copied)
	return copied, nil
}

func buildThroughputResult(n int64, dur time.Duration) ThroughputResult {
	sec := dur.Seconds()
	if sec <= 0 {
		sec = 1e-6
	}
	return ThroughputResult{
		Bytes:    n,
		Duration: dur,
		MBps:     float64(n) / sec / 1_000_000,
		Mbps:     float64(n) * 8 / sec / 1_000_000,
	}
}
