package e2e

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
)

func TestBuiltInSpeedTestAndConnectionLinkE2E(t *testing.T) {
	decoyAddr, _ := startDecoy(t)
	sLog, _ := newLogger(t)
	srv := startServer(t, sLog, decoyAddr)

	// Spin up an HTTP test origin replicating /generate_204, /__down?bytes=..., and /__up.
	payload := make([]byte, 256*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/generate_204":
			w.WriteHeader(http.StatusNoContent)
		case "/__down":
			n, _ := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
			if n <= 0 {
				n = 65536
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
			for n > 0 {
				chunk := int64(len(payload))
				if n < chunk {
					chunk = n
				}
				_, _ = w.Write(payload[:chunk])
				n -= chunk
			}
		case "/__up":
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	pin, err := proto.ParseCertPin(srv.CertPin())
	if err != nil {
		t.Fatal(err)
	}
	uri, err := proto.FormatConnectionLink(proto.ConnectionLink{
		ServerAddr: srv.Addr().String(),
		PSK:        testPSK,
		CertPins:   []proto.CertPin{pin},
		Label:      "e2e",
	})
	if err != nil {
		t.Fatalf("FormatConnectionLink: %v", err)
	}
	parsed, err := proto.ParseConnectionLink(uri)
	if err != nil {
		t.Fatalf("ParseConnectionLink: %v", err)
	}

	cLog, _ := newLogger(t)
	cfg := client.Config{
		ServerAddr: parsed.ServerAddr,
		SOCKSAddr:  "127.0.0.1:0",
		PSK:        parsed.PSK,
		CertPins:   parsed.CertPins,
		Logger:     cLog,
	}

	var phases []int
	rep := client.RunSpeedTest(context.Background(), cfg, client.SpeedTestOptions{
		LatencyURL:       origin.URL + "/generate_204",
		DownloadURL:      origin.URL + "/__down?bytes={bytes}",
		UploadURL:        origin.URL + "/__up",
		DownloadBytes:    256 * 1024,
		MultiStreams:     4,
		MultiStreamBytes: 128 * 1024,
		UploadBytes:      192 * 1024,
		LatencyProbes:    3,
		Timeout:          15 * time.Second,
	}, func(p client.SpeedTestProgress) {
		phases = append(phases, p.Phase)
	})
	if !rep.Passed() || rep.MultiUpload != nil || rep.SingleUpload.HTTPConnections != 1 || rep.SingleUpload.TunnelSessions != 1 {
		t.Fatalf("expected E2E speedtest to pass:\n%s", rep.Format())
	}
	if len(phases) != 4 || rep.SingleDownload.Bytes != 256*1024 || rep.MultiDownload.Bytes != 4*128*1024 || rep.SingleUpload.Bytes != 192*1024 {
		t.Fatalf("unexpected speedtest totals/phases: phases=%v report=%+v", phases, rep)
	}
	if len(rep.Latency.Samples) != 3 {
		t.Fatalf("latency samples = %d, want 3", len(rep.Latency.Samples))
	}

	// Verify SkipUpload skips phase 4 and passes cleanly.
	skipRep := client.RunSpeedTest(context.Background(), cfg, client.SpeedTestOptions{
		LatencyURL:       origin.URL + "/generate_204",
		DownloadURL:      origin.URL + "/__down?bytes={bytes}",
		DownloadBytes:    65536,
		MultiStreams:     2,
		MultiStreamBytes: 32768,
		LatencyProbes:    2,
		SkipUpload:       true,
		Timeout:          15 * time.Second,
	}, nil)
	if !skipRep.Passed() || !skipRep.SingleUpload.Skipped || !strings.Contains(skipRep.Format(), "[SKIP]") {
		t.Fatalf("expected SkipUpload E2E pass:\n%s", skipRep.Format())
	}
}

func TestSpeedTestCountsOnlySessionsCarryingDownloads(t *testing.T) {
	logger, _ := newLogger(t)
	srv := startServer(t, logger, "")
	for _, limit := range []int{1, 2, 8} {
		t.Run(fmt.Sprintf("limit_%d", limit), func(t *testing.T) {
			const total = 65539
			var started atomic.Int32
			ready := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ping" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				n, err := strconv.Atoi(r.URL.Query().Get("bytes"))
				if err != nil || n < 1 || n > total {
					t.Error("unexpected byte budget")
					w.WriteHeader(400)
					return
				}
				if n != total {
					if started.Add(1) == 4 {
						close(ready)
					}
					select {
					case <-ready:
					case <-r.Context().Done():
						return
					}
				}
				_, _ = w.Write(make([]byte, n))
			}))
			defer origin.Close()
			cfg := client.Config{ServerAddr: srv.Addr().String(), SOCKSAddr: "127.0.0.1:0", PSK: testPSK, Insecure: true, PoolSize: limit, Logger: logger}
			rep := client.RunSpeedTest(context.Background(), cfg, client.SpeedTestOptions{
				LatencyURL: origin.URL + "/ping", DownloadURL: origin.URL + "/?bytes={bytes}",
				DownloadBytes: total, SkipUpload: true, Timeout: 12 * time.Second,
			}, nil)
			if !rep.Passed() || rep.SingleDownload.Bytes != total || rep.MultiDownload.Bytes != total ||
				rep.SingleDownload.HTTPConnections != 1 || rep.SingleDownload.TunnelSessions != 1 ||
				rep.MultiDownload.HTTPConnections != 4 || rep.MultiDownload.TunnelSessions != min(4, limit) {
				t.Fatalf("expected equal byte totals, one HTTP connection per request and real session counts. %s", rep.Format())
			}
		})
	}
}

func TestAttachedUploadComparisonUsesEqualTotals(t *testing.T) {
	logger, _ := newLogger(t)
	srv := startServer(t, logger, "")
	const budget = 65539
	for _, limit := range []int{1, 2, 8} {
		t.Run(fmt.Sprintf("pool_%d", limit), func(t *testing.T) {
			var calls atomic.Int32
			var total atomic.Int64
			ready := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/ping":
					w.WriteHeader(http.StatusNoContent)
				case "/dl":
					n, err := strconv.Atoi(r.URL.Query().Get("bytes"))
					if err != nil || n < 1 || n > budget {
						http.Error(w, "bad size", 400)
						return
					}
					_, _ = w.Write(make([]byte, n))
				case "/ul":
					n, err := io.Copy(io.Discard, r.Body)
					if err != nil || n != r.ContentLength || r.Method != http.MethodPost {
						t.Errorf("bad upload: %v", err)
						http.Error(w, "bad request", 400)
						return
					}
					total.Add(n)
					request := calls.Add(1)
					if request == 1 {
						if n != budget {
							t.Errorf("single request got %d bytes", n)
						}
					} else {
						if n != budget/4 && n != budget/4+1 {
							t.Errorf("parallel request got %d bytes", n)
						}
						if request == 5 {
							close(ready)
						}
						select {
						case <-ready:
						case <-r.Context().Done():
							return
						}
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					http.NotFound(w, r)
				}
			}))
			defer origin.Close()
			state := filepath.Join(t.TempDir(), "state", adminapi.ClientStateFile)
			local := client.New(client.Config{ServerAddr: srv.Addr().String(), SOCKSAddr: "127.0.0.1:0",
				PSK: testPSK, Insecure: true, PoolSize: limit, Logger: logger, AdminAddr: "127.0.0.1:0", StateFile: state})
			if err := local.Start(); err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			rc, err := tui.NewRemoteClient(adminapi.ClientConfig{StateFile: state})
			if err != nil {
				t.Fatal(err)
			}
			defer rc.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			if err := rc.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			if !rc.Snapshot().SupportsUploadComparison {
				t.Fatal("missing opt-in capability")
			}
			opts := client.SpeedTestOptions{LatencyURL: origin.URL + "/ping", DownloadURL: origin.URL + "/dl?bytes={bytes}",
				UploadURL: origin.URL + "/ul", DownloadBytes: budget, UploadBytes: budget, CompareUploads: true, Timeout: 12 * time.Second}
			phases := 0
			rep := rc.RunSpeedTest(ctx, opts, func(p client.SpeedTestProgress) {
				phases++
				if p.Phase != phases || p.Total != 5 {
					t.Errorf("bad progress event %+v", p)
				}
			})
			if !rep.Passed() || phases != 5 || calls.Load() != 5 || total.Load() != 2*budget || rep.SingleUpload.Bytes != budget ||
				rep.SingleUpload.HTTPConnections != 1 || rep.SingleUpload.TunnelSessions != 1 || rep.MultiUpload == nil ||
				rep.MultiUpload.HTTPConnections != 4 || rep.MultiUpload.TunnelSessions != min(limit, 4) || rep.MultiUpload.Bytes != budget {
				t.Fatalf("unexpected report, calls=%d phases=%d total=%d\n%s", calls.Load(), phases, total.Load(), rep.Format())
			}
		})
	}
}
