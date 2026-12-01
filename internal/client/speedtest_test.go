package client

import (
	"context"
	"crypto/sha256"
	"io"
	"strings"
	"testing"
	"time"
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
