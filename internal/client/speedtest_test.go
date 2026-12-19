package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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
		MultiStreamBytes: MaxSpeedTestBytes / MaxSpeedTestMultiStreams,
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
		{"multistream_aggregate_over_max", SpeedTestOptions{MultiStreams: 2, MultiStreamBytes: MaxSpeedTestBytes}},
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

	res := measureDownloads(ctx, srv.Client(), srv.URL, 16, MaxSpeedTestBytes)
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

	single := measureDownloads(context.Background(), dlSrv.Client(), dlSrv.URL, 1, dlBudget)
	if single.Error == "" {
		t.Fatal("measureSingleDownload succeeded when server exceeded budget, want error")
	}
	multi := measureDownloads(context.Background(), dlSrv.Client(), dlSrv.URL, 2, dlBudget)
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

func TestSpeedTestOptionsURLValidation(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		name string
		opts SpeedTestOptions
	}{
		{
			name: "zero_defaults",
			opts: SpeedTestOptions{},
		},
		{
			name: "explicit_local_http_endpoints",
			opts: SpeedTestOptions{
				LatencyURL:  "http://127.0.0.1:18080/generate_204",
				DownloadURL: "http://127.0.0.1:18080/__down?bytes={bytes}",
				UploadURL:   "http://127.0.0.1:18080/__up",
			},
		},
		{
			name: "https_and_mixed_case_and_ipv6",
			opts: SpeedTestOptions{
				LatencyURL:  "HTTPS://example.com/generate_204",
				DownloadURL: "https://example.com/down/{bytes}",
				UploadURL:   "HTTP://[::1]:8080/up",
			},
		},
	}
	for _, tc := range validCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if err := tc.opts.Validate(); err != nil {
				t.Fatalf("Validate() failed for %s: %v", tc.name, err)
			}
		})
	}

	invalidCases := []struct {
		name string
		opts SpeedTestOptions
	}{
		{"latency_ftp_scheme", SpeedTestOptions{LatencyURL: "ftp://example.com/lat"}},
		{"download_file_scheme", SpeedTestOptions{DownloadURL: "file:///etc/passwd"}},
		{"upload_javascript_scheme", SpeedTestOptions{UploadURL: "javascript:alert(1)"}},
		{"latency_missing_scheme", SpeedTestOptions{LatencyURL: "example.com/lat"}},
		{"latency_empty_host", SpeedTestOptions{LatencyURL: "https:///lat"}},
		{"upload_port_only_host", SpeedTestOptions{UploadURL: "http://:8080/up"}},
		{"latency_userinfo", SpeedTestOptions{LatencyURL: "https://user:pass@example.com/lat"}},
		{"download_userinfo", SpeedTestOptions{DownloadURL: "http://user@127.0.0.1:8080/__down?bytes={bytes}"}},
		{"download_template_userinfo", SpeedTestOptions{DownloadURL: "https://{bytes}@example.com/__down"}},
		{"upload_empty_userinfo", SpeedTestOptions{UploadURL: "https://@example.com/up"}},
		{"whitespace_only_latency", SpeedTestOptions{LatencyURL: "   "}},
		{"malformed_url_with_secret", SpeedTestOptions{LatencyURL: "http://user:secret-password@[::1"}},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			err := tc.opts.Validate()
			if err == nil {
				t.Fatalf("Validate() succeeded for %s (%+v), want error", tc.name, tc.opts)
			}
			if strings.Contains(err.Error(), "secret-password") {
				t.Fatalf("Validate() leaked credential in error: %v", err)
			}
		})
	}

	rep := RunSpeedTest(context.Background(), Config{
		ServerAddr: "127.0.0.1:1",
		PSK:        []byte("psk"),
		Insecure:   true,
	}, SpeedTestOptions{
		LatencyURL: "https://user:secret-password@127.0.0.1:1/lat",
	}, nil)
	if rep.Passed() || rep.Latency.Error == "" {
		t.Fatalf("RunSpeedTest should fail closed on invalid URL option, got %+v", rep)
	}
	if strings.Contains(rep.Latency.Error, "secret-password") {
		t.Fatalf("RunSpeedTest report leaked credential: %q", rep.Latency.Error)
	}
}

type recordingRoundTripper struct {
	base http.RoundTripper
	reqs atomic.Int32
}

func (r *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	r.reqs.Add(1)
	return r.base.RoundTrip(req)
}

func TestSpeedTestCheckRedirect(t *testing.T) {
	t.Parallel()

	t.Run("same_host_http_redirect_allowed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/ok", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		hc := newSpeedTestHTTPClient(srv.Client().Transport)
		if _, err := probeHTTPTTFB(context.Background(), hc, srv.URL+"/start"); err != nil {
			t.Fatalf("same-host http redirect failed: %v", err)
		}
	})

	t.Run("same_host_https_redirect_allowed", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/ok", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		hc := newSpeedTestHTTPClient(srv.Client().Transport)
		if _, err := probeHTTPTTFB(context.Background(), hc, srv.URL+"/start"); err != nil {
			t.Fatalf("same-host https redirect failed: %v", err)
		}
	})

	t.Run("https_to_http_downgrade_blocked", func(t *testing.T) {
		var httpHits atomic.Int32
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer httpSrv.Close()

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpSrv.URL+"/ok", http.StatusFound)
		}))
		defer tlsSrv.Close()

		rec := &recordingRoundTripper{base: tlsSrv.Client().Transport}
		hc := newSpeedTestHTTPClient(rec)
		_, err := probeHTTPTTFB(context.Background(), hc, tlsSrv.URL+"/start")
		if err == nil || !strings.Contains(err.Error(), "scheme downgrade") {
			t.Fatalf("expected https -> http scheme downgrade error, got: %v", err)
		}
		if rec.reqs.Load() != 1 || httpHits.Load() != 0 {
			t.Fatalf("downgrade attempted %d transport calls (httpHits=%d), want (1, 0)", rec.reqs.Load(), httpHits.Load())
		}
	})

	t.Run("cross_host_redirect_blocked", func(t *testing.T) {
		var targetHits atomic.Int32
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer targetSrv.Close()
		targetURL, err := url.Parse(targetSrv.URL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", targetSrv.URL, err)
		}
		localhostTarget := "http://localhost:" + targetURL.Port() + "/ok"

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, localhostTarget, http.StatusFound)
		}))
		defer srv.Close()

		rec := &recordingRoundTripper{base: srv.Client().Transport}
		hc := newSpeedTestHTTPClient(rec)
		_, err = probeHTTPTTFB(context.Background(), hc, srv.URL+"/start")
		if err == nil || !strings.Contains(err.Error(), "cross-host redirect") {
			t.Fatalf("expected cross-host redirect error, got: %v", err)
		}
		if rec.reqs.Load() != 1 || targetHits.Load() != 0 {
			t.Fatalf("cross-host redirect attempted %d transport calls (targetHits=%d), want (1, 0)", rec.reqs.Load(), targetHits.Load())
		}
	})

	t.Run("non_http_and_userinfo_redirects_blocked", func(t *testing.T) {
		for _, tc := range []struct {
			target  string
			wantErr string
		}{
			{target: "ftp://127.0.0.1/file", wantErr: "unsupported URL scheme"},
			{target: "http://user:secret-password@127.0.0.1:8080/ok", wantErr: "userinfo"},
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, tc.target, http.StatusFound)
			}))
			rec := &recordingRoundTripper{base: srv.Client().Transport}
			hc := newSpeedTestHTTPClient(rec)
			_, err := probeHTTPTTFB(context.Background(), hc, srv.URL+"/start")
			srv.Close()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("redirect to %q: got err=%v, want substring %q", tc.target, err, tc.wantErr)
			}
			if rec.reqs.Load() != 1 {
				t.Fatalf("redirect to %q attempted %d transport calls, want 1", tc.target, rec.reqs.Load())
			}
			if strings.Contains(err.Error(), "secret-password") {
				t.Fatalf("redirect error leaked credential: %v", err)
			}
		}
	})

	t.Run("redirect_limit_enforced", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, _ := strconv.Atoi(r.URL.Query().Get("n"))
			maxHops, _ := strconv.Atoi(r.URL.Query().Get("max"))
			if n < maxHops {
				http.Redirect(w, r, fmt.Sprintf("/hop?n=%d&max=%d", n+1, maxHops), http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		hc := newSpeedTestHTTPClient(srv.Client().Transport)
		if _, err := probeHTTPTTFB(context.Background(), hc, srv.URL+"/hop?n=0&max=9"); err != nil {
			t.Fatalf("9 redirects should succeed, got: %v", err)
		}
		if _, err := probeHTTPTTFB(context.Background(), hc, srv.URL+"/hop?n=0&max=10"); err == nil {
			t.Fatal("10 redirects should be rejected, got nil error")
		}
	})

	t.Run("direct_edge_cases", func(t *testing.T) {
		reqOK, _ := http.NewRequest(http.MethodGet, "https://example.com/b", nil)
		originHTTP, _ := http.NewRequest(http.MethodGet, "http://example.com/a", nil)
		originHTTPS, _ := http.NewRequest(http.MethodGet, "https://example.com/a", nil)
		downgradeReq, _ := http.NewRequest(http.MethodGet, "http://example.com/c", nil)

		if err := checkSpeedTestRedirect(reqOK, nil); err == nil {
			t.Fatal("expected error for empty via slice")
		}
		if err := checkSpeedTestRedirect(&http.Request{}, []*http.Request{originHTTPS}); err == nil {
			t.Fatal("expected error for nil target URL")
		}
		if err := checkSpeedTestRedirect(&http.Request{URL: &url.URL{Scheme: "http", Host: ":8080"}}, []*http.Request{originHTTP}); err == nil {
			t.Fatal("expected error for empty redirect hostname")
		}
		if err := checkSpeedTestRedirect(downgradeReq, []*http.Request{originHTTP, originHTTPS}); err == nil {
			t.Fatal("expected error for http -> https -> http downgrade")
		}
		crossPortReq, _ := http.NewRequest(http.MethodGet, "https://example.com:8443/d", nil)
		if err := checkSpeedTestRedirect(crossPortReq, []*http.Request{originHTTPS}); err == nil {
			t.Fatal("expected error for cross-port redirect :443 -> :8443")
		}
		explicitDefaultPortReq, _ := http.NewRequest(http.MethodGet, "https://example.com:443/d", nil)
		if err := checkSpeedTestRedirect(explicitDefaultPortReq, []*http.Request{originHTTPS}); err != nil {
			t.Fatalf("explicit :443 matching default https port rejected: %v", err)
		}
	})
}

func TestSpeedTestFourDistinctHTTP2Connections(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("unexpected protocol %s", r.Proto)
		}
		if r.Header.Get("Accept-Encoding") != "" {
			t.Error("download requested compressed bodies")
		}
		requests.Add(1)
		n, err := strconv.Atoi(r.URL.Query().Get("bytes"))
		if err != nil || n < 1 || n > 65539 {
			t.Error("unexpected byte budget")
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write(make([]byte, n))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, count := range []int{1, 4} {
		result := measureDownloads(ctx, srv.Client(), srv.URL+"/?bytes={bytes}", count, 65539)
		if result.Error != "" || result.HTTPConnections != count || result.Bytes != 65539 {
			t.Fatalf("%d independent downloads: %+v", count, result)
		}
	}
	if requests.Load() != 5 {
		t.Fatal("unexpected request count")
	}
}

func TestSpeedTestFlagsIncompleteDownload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "short") }))
	defer srv.Close()
	res := measureDownloads(context.Background(), srv.Client(), srv.URL+"/?bytes={bytes}", 4, 1024)
	if res.Error == "" || res.Mbps != 0 {
		t.Fatalf("incomplete transfer reported a rate: %+v", res)
	}
}
