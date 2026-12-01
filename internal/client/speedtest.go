package client

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultSpeedTestLatencyURL is the HTTP endpoint used for cold + warm TTFB probes.
	DefaultSpeedTestLatencyURL = "https://cp.cloudflare.com/generate_204"
	// DefaultSpeedTestDownloadURL is the HTTP endpoint template used for download throughput.
	DefaultSpeedTestDownloadURL = "https://speed.cloudflare.com/__down?bytes={bytes}"
	// DefaultSpeedTestUploadURL is the HTTP endpoint used for upload POST throughput.
	DefaultSpeedTestUploadURL = "https://speed.cloudflare.com/__up"

	// DefaultSpeedTestDownloadBytes is the single-stream download byte count (10 MB).
	DefaultSpeedTestDownloadBytes int64 = 10_000_000
	// DefaultSpeedTestMultiStreams is the parallel stream count for multi-stream download.
	DefaultSpeedTestMultiStreams = 4
	// DefaultSpeedTestMultiStreamBytes is the per-stream download byte count (5 MB).
	DefaultSpeedTestMultiStreamBytes int64 = 5_000_000
	// DefaultSpeedTestUploadBytes is the single-stream upload byte count (5 MB).
	DefaultSpeedTestUploadBytes int64 = 5_000_000
	// DefaultSpeedTestLatencyProbes is the number of warm HTTP requests after the cold probe.
	DefaultSpeedTestLatencyProbes = 5

	defaultSpeedTestTimeout = 90 * time.Second
)

// SpeedTestOptions configures built-in client latency and bandwidth measurements.
type SpeedTestOptions struct {
	LatencyURL       string
	DownloadURL      string
	UploadURL        string
	DownloadBytes    int64
	MultiStreams     int
	MultiStreamBytes int64
	UploadBytes      int64
	LatencyProbes    int
	SkipUpload       bool
	Timeout          time.Duration
}

// SpeedTestProgress describes incremental phase transitions during a speed test.
type SpeedTestProgress struct {
	Phase   int
	Total   int
	Message string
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
	Bytes    int64         `json:"bytes"`
	Duration time.Duration `json:"duration"`
	MBps     float64       `json:"mbytes_per_sec"`
	Mbps     float64       `json:"mbits_per_sec"`
	Skipped  bool          `json:"skipped,omitempty"`
	Error    string        `json:"error,omitempty"`
}

// SpeedTestReport captures all four phases of a built-in client speed & latency test.
type SpeedTestReport struct {
	ServerAddr     string           `json:"server_addr"`
	TotalDuration  time.Duration    `json:"total_duration"`
	Latency        LatencyResult    `json:"latency"`
	SingleDownload ThroughputResult `json:"single_download"`
	MultiDownload  ThroughputResult `json:"multi_download"`
	SingleUpload   ThroughputResult `json:"single_upload"`
	MultiStreams   int              `json:"multi_streams"`
	Cancelled      bool             `json:"cancelled,omitempty"`
}

// Passed reports whether every enabled speed test phase succeeded without error.
func (r SpeedTestReport) Passed() bool {
	if r.Cancelled || r.Latency.Error != "" || r.SingleDownload.Error != "" || r.MultiDownload.Error != "" {
		return false
	}
	if !r.SingleUpload.Skipped && r.SingleUpload.Error != "" {
		return false
	}
	return r.Latency.ColdTTFB > 0 && r.SingleDownload.Bytes > 0 && r.MultiDownload.Bytes > 0
}

// Format renders a concise, human-readable latency and throughput summary.
func (r SpeedTestReport) Format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "rdp-broker speedtest: server=%s total=%s\n", r.ServerAddr, r.TotalDuration.Round(time.Millisecond))
	if r.Cancelled {
		fmt.Fprintf(&b, "  [CANCELLED] speedtest aborted\n")
	}

	if r.Latency.Error != "" {
		fmt.Fprintf(&b, "  1. Latency       : [FAIL] %s\n", r.Latency.Error)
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
		fmt.Fprintf(b, "  %-17s: [FAIL] %s\n", label, res.Error)
	default:
		fmt.Fprintf(b, "  %-17s: %.2f MB/s (%.2f Mbps) [%s in %s]\n",
			label, res.MBps, res.Mbps, formatSIBytes(res.Bytes), res.Duration.Round(time.Millisecond))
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

// Validate checks that any explicitly provided SpeedTestOptions values are valid.
// Zero values mean "use default" and are populated by normalizeSpeedTestOptions.
func (o SpeedTestOptions) Validate() error {
	if o.DownloadBytes < 0 {
		return errors.New("speedtest DownloadBytes must not be negative")
	}
	if o.MultiStreams < 0 {
		return errors.New("speedtest MultiStreams must not be negative")
	}
	if o.MultiStreamBytes < 0 {
		return errors.New("speedtest MultiStreamBytes must not be negative")
	}
	if o.UploadBytes < 0 {
		return errors.New("speedtest UploadBytes must not be negative")
	}
	if o.LatencyProbes < 0 {
		return errors.New("speedtest LatencyProbes must not be negative")
	}
	if o.Timeout < 0 {
		return errors.New("speedtest Timeout must not be negative")
	}
	return nil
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
	if opts.MultiStreamBytes <= 0 {
		opts.MultiStreamBytes = DefaultSpeedTestMultiStreamBytes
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
	opts = normalizeSpeedTestOptions(opts)
	c := New(cfg)
	defer func() { _ = c.Close() }()
	return c.RunSpeedTest(ctx, opts, onProgress)
}

// RunSpeedTest measures HTTP/2 latency plus single-stream download,
// multi-stream download, and single-stream upload throughput directly through
// this client's active tunnel session.
func (c *Client) RunSpeedTest(ctx context.Context, opts SpeedTestOptions, onProgress func(SpeedTestProgress)) SpeedTestReport {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := opts.Validate(); err != nil {
		return failedConfigSpeedTestReport(c.cfg.ServerAddr, opts, err)
	}
	opts = normalizeSpeedTestOptions(opts)
	totalPhases := 4
	if opts.SkipUpload {
		totalPhases = 3
	}
	report := SpeedTestReport{
		ServerAddr:   c.cfg.ServerAddr,
		MultiStreams: opts.MultiStreams,
	}
	if err := c.cfg.Validate(); err != nil {
		return failedConfigSpeedTestReport(c.cfg.ServerAddr, opts, err)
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
	httpClient := &http.Client{Transport: tr}

	emit := func(phase int, msg string) {
		if onProgress != nil {
			onProgress(SpeedTestProgress{Phase: phase, Total: totalPhases, Message: msg})
		}
	}

	emit(1, fmt.Sprintf("Latency probe (1 cold + %d warm HTTP requests)...", opts.LatencyProbes))
	report.Latency = measureTunnelLatency(runCtx, httpClient, opts.LatencyURL, opts.LatencyProbes)

	if runCtx.Err() == nil {
		emit(2, fmt.Sprintf("Single-stream download (%s)...", formatSIBytes(opts.DownloadBytes)))
		dlURL := formatBytesURL(opts.DownloadURL, opts.DownloadBytes)
		report.SingleDownload = measureSingleDownload(runCtx, httpClient, dlURL)
	} else {
		report.SingleDownload.Error = runCtx.Err().Error()
	}

	if runCtx.Err() == nil {
		emit(3, fmt.Sprintf("%d-stream download (%d x %s)...", opts.MultiStreams, opts.MultiStreams, formatSIBytes(opts.MultiStreamBytes)))
		multiURL := formatBytesURL(opts.DownloadURL, opts.MultiStreamBytes)
		report.MultiDownload = measureMultiDownload(runCtx, httpClient, multiURL, opts.MultiStreams)
	} else {
		report.MultiDownload.Error = runCtx.Err().Error()
	}

	if opts.SkipUpload {
		report.SingleUpload = ThroughputResult{Skipped: true}
	} else if runCtx.Err() == nil {
		emit(4, fmt.Sprintf("Single-stream upload (%s)...", formatSIBytes(opts.UploadBytes)))
		report.SingleUpload = measureSingleUpload(runCtx, httpClient, opts.UploadURL, opts.UploadBytes)
	} else {
		report.SingleUpload.Error = runCtx.Err().Error()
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
		return 0, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if firstByteAt.IsZero() {
		return time.Since(reqStart), nil
	}
	return firstByteAt.Sub(reqStart), nil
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

func measureSingleDownload(ctx context.Context, hc *http.Client, targetURL string) ThroughputResult {
	start := time.Now()
	n, err := fetchAndDiscard(ctx, hc, targetURL)
	if err != nil {
		return ThroughputResult{Error: err.Error()}
	}
	return buildThroughputResult(n, time.Since(start))
}

func measureMultiDownload(ctx context.Context, hc *http.Client, targetURL string, streams int) ThroughputResult {
	var totalBytes atomic.Int64
	var firstErr atomic.Value
	var wg sync.WaitGroup

	multiCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	start := time.Now()
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := fetchAndDiscard(multiCtx, hc, targetURL)
			if err != nil {
				if firstErr.CompareAndSwap(nil, err.Error()) {
					cancel()
				}
				return
			}
			totalBytes.Add(n)
		}()
	}
	wg.Wait()

	if errAny := firstErr.Load(); errAny != nil {
		return ThroughputResult{Error: errAny.(string)}
	}
	return buildThroughputResult(totalBytes.Load(), time.Since(start))
}

func fetchAndDiscard(ctx context.Context, hc *http.Client, targetURL string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(io.Discard, resp.Body)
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

func measureSingleUpload(ctx context.Context, hc *http.Client, targetURL string, uploadBytes int64) ThroughputResult {
	pattern := make([]byte, 64*1024)
	if _, err := rand.Read(pattern); err != nil {
		return ThroughputResult{Error: err.Error()}
	}
	body := &repeatReader{buf: pattern, remaining: uploadBytes}

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, body)
	if err != nil {
		return ThroughputResult{Error: err.Error()}
	}
	req.ContentLength = uploadBytes
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := hc.Do(req)
	if err != nil {
		return ThroughputResult{Error: err.Error()}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return ThroughputResult{Error: fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)}
	}
	return buildThroughputResult(uploadBytes, time.Since(start))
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
