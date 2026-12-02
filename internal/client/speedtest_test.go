package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

func TestSpeedTestReportFormatAndPassed(t *testing.T) {
	t.Parallel()

	ok := SpeedTestReport{
		ServerAddr:    "64.90.7.239:3389",
		TotalDuration: 4 * time.Second,
		MultiStreams:  4,
		Latency: LatencyResult{
			ColdTTFB:   200 * time.Millisecond,
			WarmMin:    60 * time.Millisecond,
			WarmMedian: 72 * time.Millisecond,
			WarmMax:    85 * time.Millisecond,
			Samples:    []time.Duration{60 * time.Millisecond, 72 * time.Millisecond, 85 * time.Millisecond},
		},
		SingleDownload: buildThroughputResult(10_000_000, 2*time.Second),
		MultiDownload:  buildThroughputResult(20_000_000, 2*time.Second),
		SingleUpload:   buildThroughputResult(5_000_000, 1*time.Second),
	}
	if !ok.Passed() {
		t.Fatal("expected ok report Passed() = true")
	}
	text := ok.Format()
	for _, want := range []string{
		"1. Latency",
		"5.00 MB/s (40.00 Mbps)",
		"10.00 MB/s (80.00 Mbps)",
		"3. 4-Stream DL",
		"result: PASS",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("Format() missing %q:\n%s", want, text)
		}
	}

	skipUL := ok
	skipUL.SingleUpload = ThroughputResult{Skipped: true}
	if !skipUL.Passed() || !strings.Contains(skipUL.Format(), "[SKIP]") {
		t.Fatalf("expected SkipUpload report to pass and display [SKIP]:\n%s", skipUL.Format())
	}

	failRep := ok
	failRep.MultiDownload.Error = "dial failed"
	if failRep.Passed() || !strings.Contains(failRep.Format(), "result: FAIL") {
		t.Fatalf("expected failed report Passed()=false:\n%s", failRep.Format())
	}
}

func TestRepeatReaderProducesExactByteCount(t *testing.T) {
	t.Parallel()

	const total int64 = 200_003
	rr := &repeatReader{buf: []byte("0123456789abcdef"), remaining: total}
	h := sha256.New()
	n, err := io.CopyBuffer(h, rr, make([]byte, 137))
	if err != nil {
		t.Fatalf("CopyBuffer: %v", err)
	}
	if n != total {
		t.Fatalf("copied = %d, want %d", n, total)
	}
}

func TestRunSpeedTestInvalidConfigFailsClosed(t *testing.T) {
	t.Parallel()

	rep := RunSpeedTest(context.Background(), Config{
		ServerAddr: "127.0.0.1:1",
		PSK:        []byte("psk"),
	}, SpeedTestOptions{}, nil)
	if rep.Passed() {
		t.Fatal("expected invalid config without pin/-insecure to fail")
	}
	if rep.Latency.Error == "" {
		t.Fatalf("expected latency config error, got %+v", rep.Latency)
	}
}

func TestDurationStatsOddEven(t *testing.T) {
	t.Parallel()

	minO, medO, maxO := durationStats([]time.Duration{90, 10, 50})
	if minO != 10 || medO != 50 || maxO != 90 {
		t.Fatalf("odd stats = (%v,%v,%v)", minO, medO, maxO)
	}
	minE, medE, maxE := durationStats([]time.Duration{40, 10, 30, 20})
	if minE != 10 || medE != 25 || maxE != 40 {
		t.Fatalf("even stats = (%v,%v,%v)", minE, medE, maxE)
	}
}

func TestSpeedTestOptionsUpperBoundsValidation(t *testing.T) {
	t.Parallel()

	valid := SpeedTestOptions{
		MultiStreams:     MaxSpeedTestMultiStreams,
		LatencyProbes:    MaxSpeedTestLatencyProbes,
		Timeout:          MaxSpeedTestTimeout,
		DownloadBytes:    MaxSpeedTestBytes,
		MultiStreamBytes: MaxSpeedTestBytes,
		UploadBytes:      MaxSpeedTestBytes,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid max-bound options failed Validate(): %v", err)
	}

	oversized := []struct {
		name string
		opts SpeedTestOptions
	}{
		{"streams_over_max", SpeedTestOptions{MultiStreams: MaxSpeedTestMultiStreams + 1}},
		{"latency_probes_over_max", SpeedTestOptions{LatencyProbes: MaxSpeedTestLatencyProbes + 1}},
		{"timeout_over_max", SpeedTestOptions{Timeout: MaxSpeedTestTimeout + time.Millisecond}},
		{"download_bytes_over_max", SpeedTestOptions{DownloadBytes: MaxSpeedTestBytes + 1}},
		{"multistream_bytes_over_max", SpeedTestOptions{MultiStreamBytes: MaxSpeedTestBytes + 1}},
		{"upload_bytes_over_max", SpeedTestOptions{UploadBytes: MaxSpeedTestBytes + 1}},
	}
	for _, tc := range oversized {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.opts.Validate(); err == nil {
				t.Fatalf("expected Validate() error for %s (%+v)", tc.name, tc.opts)
			}
		})
	}
}

func TestMeasureMultiDownloadStopsSpawningOnCancel(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "fail fast", http.StatusInternalServerError)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res := measureMultiDownload(ctx, srv.Client(), srv.URL, 16, MaxSpeedTestBytes)
	if res.Error == "" {
		t.Fatal("expected error for pre-canceled measureMultiDownload")
	}
	if hits.Load() != 0 {
		t.Fatalf("measureMultiDownload spawned requests despite canceled ctx: hits=%d", hits.Load())
	}
}

func TestSpeedTestReportRedacted(t *testing.T) {
	t.Parallel()

	r := &obs.Redactor{}
	r.RegisterSecret([]byte("secret-psk-speedtest"))
	rep := SpeedTestReport{
		ServerAddr:     "203.0.113.99:3389",
		Latency:        LatencyResult{Error: "dial 203.0.113.99:3389 with secret-psk-speedtest failed"},
		SingleDownload: ThroughputResult{Error: "err secret-psk-speedtest"},
	}

	noPriv := rep.Redacted(r, false)
	if strings.Contains(noPriv.Latency.Error, "secret-psk-speedtest") || !strings.Contains(noPriv.ServerAddr, "203.0.113.99:3389") {
		t.Fatalf("Redacted(false) = %+v", noPriv)
	}
	priv := rep.Redacted(r, true)
	if strings.Contains(priv.ServerAddr, "203.0.113.99") || strings.Contains(priv.Latency.Error, "203.0.113.99") || strings.Contains(priv.Latency.Error, "secret-psk-speedtest") {
		t.Fatalf("Redacted(true) leaked host or secret: %+v", priv)
	}
}

func TestSpeedTestRejectsOversizedLatencyAndDownloadBodies(t *testing.T) {
	t.Parallel()

	oversizedSmall := bytes.Repeat([]byte("a"), int(maxSpeedTestSmallRespBytes)+16)
	latSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(oversizedSmall)
	}))
	defer latSrv.Close()

	if _, err := probeHTTPTTFB(context.Background(), latSrv.Client(), latSrv.URL); err == nil {
		t.Fatal("probeHTTPTTFB succeeded for oversized (>64 KiB) response body, want error")
	}

	const dlBudget int64 = 1024
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("b"), int(dlBudget)+64))
	}))
	defer dlSrv.Close()

	single := measureSingleDownload(context.Background(), dlSrv.Client(), dlSrv.URL, dlBudget)
	if single.Error == "" {
		t.Fatal("measureSingleDownload succeeded when server exceeded budget, want error")
	}
	multi := measureMultiDownload(context.Background(), dlSrv.Client(), dlSrv.URL, 2, dlBudget)
	if multi.Error == "" {
		t.Fatal("measureMultiDownload succeeded when server exceeded budget, want error")
	}
}

func TestSpeedTestUploadReportsActualBytesOnEarlyResponseAndRejectsOversizedResp(t *testing.T) {
	t.Parallel()

	const uploadSize int64 = 4 << 20 // 4 MiB
	earlySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Respond immediately without reading r.Body and force close.
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer earlySrv.Close()

	res := measureSingleUpload(context.Background(), earlySrv.Client(), earlySrv.URL, uploadSize)
	if res.Error != "" {
		t.Fatalf("measureSingleUpload early response unexpected error: %s", res.Error)
	}
	if res.Bytes >= uploadSize {
		t.Fatalf("measureSingleUpload reported %d bytes on early response, want < %d", res.Bytes, uploadSize)
	}

	oversizedRespSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("x"), int(maxSpeedTestSmallRespBytes)+16))
	}))
	defer oversizedRespSrv.Close()

	badRes := measureSingleUpload(context.Background(), oversizedRespSrv.Client(), oversizedRespSrv.URL, 1024)
	if badRes.Error == "" {
		t.Fatal("measureSingleUpload succeeded with oversized (>64 KiB) response body, want error")
	}
}
