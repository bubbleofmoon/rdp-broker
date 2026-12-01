package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
)

var runTUI = func(ctx context.Context, c tui.Client, opts tui.Options) error {
	return tui.Run(ctx, c, opts)
}

type clientCLIOptions struct {
	Config          client.Config
	Doctor          bool
	DoctorTarget    string
	SpeedTest       bool
	SpeedTestOpts   client.SpeedTestOptions
	DiagOut         string
	TUIMode         tui.Mode
	RawLink         string
	LinkFromCLIFlag bool
}

func parseClientArgs(args []string, errOut io.Writer) (client.Config, error) {
	opts, err := parseClientCLI(args, errOut)
	if err != nil {
		return client.Config{}, err
	}
	return opts.Config, nil
}

func parseClientCLI(args []string, errOut io.Writer) (clientCLIOptions, error) {
	fs := flag.NewFlagSet("rdp-broker-client", flag.ContinueOnError)
	if errOut != nil {
		fs.SetOutput(errOut)
	}
	linkStr := fs.String("link", "", "Single-line rdpbroker:// share link (prefer -link-file or RDP_BROKER_LINK)")
	linkFile := fs.String("link-file", "", "Path to file containing rdpbroker:// share link")
	serverAddr := fs.String("server", "127.0.0.1:3389", "Server TCP address")
	socksAddr := fs.String("socks", "127.0.0.1:1080", "Local SOCKS5 listen address")
	pskStr := fs.String("psk", cli.DefaultDevPSK, "Pre-shared key (prefer -psk-file or RDP_BROKER_PSK)")
	pskFile := fs.String("psk-file", "", "Path to file containing pre-shared key (overrides -psk and RDP_BROKER_PSK)")
	sni := fs.String("sni", "", "Optional TLS SNI hostname (omitted by default)")
	pinCSV := fs.String("pin", "", "Comma-separated server leaf cert SHA-256 pin(s) (sha256:<hex>)")
	insecure := fs.Bool("insecure", false, "Bypass TLS certificate pin verification (dev/test only)")
	doctor := fs.Bool("doctor", false, "Run isolated 5-stage preflight check and exit")
	doctorTarget := fs.String("doctor-target", "", "Optional host:port target for Stage 5 proxy stream dial during -doctor")
	speedTest := fs.Bool("speedtest", false, "Run built-in latency and download/upload speed test over the tunnel and exit")
	speedBytes := fs.Int64("speedtest-bytes", client.DefaultSpeedTestDownloadBytes, "Single-stream download bytes for -speedtest")
	speedDLURL := fs.String("speedtest-dl-url", client.DefaultSpeedTestDownloadURL, "Download URL template for -speedtest ({bytes} placeholder)")
	speedULURL := fs.String("speedtest-ul-url", client.DefaultSpeedTestUploadURL, "Upload POST URL for -speedtest")
	speedLatencyURL := fs.String("speedtest-latency-url", client.DefaultSpeedTestLatencyURL, "Latency probe URL for -speedtest")
	speedNoUpload := fs.Bool("speedtest-no-upload", false, "Skip upload phase during -speedtest")
	diagOut := fs.String("diag-out", "", "Optional file path for redacted diagnostic bundle JSON export")
	logLevel := fs.String("log-level", "info", "Log verbosity: info or debug")
	tuiFlag := fs.String("tui", string(tui.ModeAuto), "Interactive CLI TUI mode: auto, on, or off")
	if err := fs.Parse(args); err != nil {
		return clientCLIOptions{}, err
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	if *doctor && *speedTest {
		return clientCLIOptions{}, errors.New("-doctor and -speedtest cannot be combined")
	}
	if *doctorTarget != "" && !*doctor {
		return clientCLIOptions{}, errors.New("-doctor-target requires -doctor")
	}
	if !*speedTest {
		for _, flagName := range []string{"speedtest-bytes", "speedtest-dl-url", "speedtest-ul-url", "speedtest-latency-url", "speedtest-no-upload"} {
			if visited[flagName] {
				return clientCLIOptions{}, fmt.Errorf("-%s requires -speedtest", flagName)
			}
		}
	}
	if *speedBytes <= 0 {
		return clientCLIOptions{}, errors.New("-speedtest-bytes must be positive")
	}
	if *doctorTarget != "" {
		if _, err := proto.EncodeSOCKS5Addr(*doctorTarget); err != nil {
			return clientCLIOptions{}, fmt.Errorf("invalid -doctor-target: %w", err)
		}
	}
	if strings.TrimSpace(*logLevel) == "" {
		return clientCLIOptions{}, errors.New("invalid -log-level: empty value")
	}
	tuiMode, err := tui.ParseMode(*tuiFlag)
	if err != nil {
		return clientCLIOptions{}, err
	}

	rawLink, linkSource, err := cli.ResolveLinkFromFlagSet(fs, *linkFile, *linkStr)
	if err != nil {
		return clientCLIOptions{}, err
	}

	var cfg client.Config
	if rawLink != "" {
		for _, conflict := range []string{"server", "pin", "sni", "psk", "psk-file", "insecure"} {
			if visited[conflict] {
				return clientCLIOptions{}, fmt.Errorf("cannot combine connection link with -%s", conflict)
			}
		}
		parsed, err := proto.ParseConnectionLink(rawLink)
		if err != nil {
			return clientCLIOptions{}, err
		}
		cfg = client.Config{
			ServerAddr: parsed.ServerAddr,
			SOCKSAddr:  *socksAddr,
			PSK:        parsed.PSK,
			SNI:        parsed.SNI,
			CertPins:   parsed.CertPins,
			LogLevel:   strings.ToLower(strings.TrimSpace(*logLevel)),
		}
	} else {
		psk, err := cli.ResolvePSKFromFlagSet(fs, *pskFile, *pskStr)
		if err != nil {
			return clientCLIOptions{}, err
		}
		pins, err := proto.ParseCertPins(*pinCSV)
		if err != nil {
			return clientCLIOptions{}, err
		}
		cfg = client.Config{
			ServerAddr: *serverAddr,
			SOCKSAddr:  *socksAddr,
			PSK:        psk,
			SNI:        *sni,
			CertPins:   pins,
			Insecure:   *insecure,
			LogLevel:   strings.ToLower(strings.TrimSpace(*logLevel)),
		}
	}
	if err := cfg.Validate(); err != nil {
		return clientCLIOptions{}, err
	}
	return clientCLIOptions{
		Config:       cfg,
		Doctor:       *doctor,
		DoctorTarget: *doctorTarget,
		SpeedTest:    *speedTest,
		SpeedTestOpts: client.SpeedTestOptions{
			LatencyURL:    *speedLatencyURL,
			DownloadURL:   *speedDLURL,
			UploadURL:     *speedULURL,
			DownloadBytes: *speedBytes,
			SkipUpload:    *speedNoUpload,
		},
		DiagOut:         strings.TrimSpace(*diagOut),
		TUIMode:         tuiMode,
		RawLink:         rawLink,
		LinkFromCLIFlag: linkSource == cli.LinkSourceFlag,
	}, nil
}

func runDoctor(ctx context.Context, opts clientCLIOptions, out io.Writer) int {
	report := client.RunPreflight(ctx, opts.Config, client.PreflightOptions{
		Target: opts.DoctorTarget,
	})
	_ = report.WriteReport(out)
	if !report.Passed() {
		return 1
	}
	return 0
}

func runSpeedTest(ctx context.Context, opts clientCLIOptions, out io.Writer) int {
	report := client.RunSpeedTest(ctx, opts.Config, opts.SpeedTestOpts, func(p client.SpeedTestProgress) {
		fmt.Fprintf(out, "[speedtest %d/%d] %s\n", p.Phase, p.Total, p.Message)
	})
	_ = report.WriteReport(out)
	if !report.Passed() {
		return 1
	}
	return 0
}

func registerLinkSecrets(r *obs.Redactor, opts clientCLIOptions) {
	if r == nil {
		return
	}
	r.RegisterSecret(opts.Config.PSK)
	if opts.RawLink != "" {
		r.RegisterSecretString(opts.RawLink)
		// Also register the percent-encoded userinfo form if special chars are present.
		encodedUser := strings.TrimSuffix(strings.TrimPrefix((&url.URL{User: url.User(string(opts.Config.PSK))}).String(), "//"), "@")
		r.RegisterSecretString(encodedUser)
	}
}

func runClient(args []string, stdout, stderr io.Writer, sigCh <-chan os.Signal) int {
	opts, err := parseClientCLI(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "init: %v\n", err)
		return 1
	}

	if opts.Doctor || opts.SpeedTest {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if sigCh != nil {
			go func() {
				select {
				case <-sigCh:
					cancel()
				case <-ctx.Done():
				}
			}()
		}
		if opts.Doctor {
			return runDoctor(ctx, opts, stdout)
		}
		return runSpeedTest(ctx, opts, stdout)
	}

	useTUI := tui.ShouldEnableTUI(opts.TUIMode, stdout, stderr)
	var plainOut io.Writer = stderr
	if useTUI {
		plainOut = nil
	}
	store := obs.NewLogStore(obs.LogStoreOptions{
		LevelString: opts.Config.LogLevel,
		PlainWriter: plainOut,
	})
	registerLinkSecrets(store.Redactor(), opts)
	opts.Config.LogStore = store

	if opts.LinkFromCLIFlag {
		store.Logger("client").Warn("passing -link on the command line exposes secrets in process listings; prefer -link-file or RDP_BROKER_LINK")
	}

	c := client.New(opts.Config)
	if err := c.Start(); err != nil {
		if opts.DiagOut != "" {
			if _, derr := c.ExportDiagnosticBundle(opts.DiagOut, client.DiagnosticBundleOptions{}); derr != nil {
				fmt.Fprintf(stderr, "diag-out: %v\n", derr)
			}
		}
		fmt.Fprintf(stderr, "start: %v\n", err)
		return 1
	}

	exitCode := 0
	if useTUI {
		ctx, cancel := context.WithCancel(context.Background())
		sigDone := make(chan struct{})
		if sigCh != nil {
			go func() {
				defer close(sigDone)
				select {
				case <-sigCh:
					cancel()
				case <-ctx.Done():
				}
			}()
		} else {
			close(sigDone)
		}
		if err := runTUI(ctx, c, tui.Options{Output: stdout}); err != nil && ctx.Err() == nil {
			fmt.Fprintf(stderr, "tui: %v\n", err)
			exitCode = 1
		}
		cancel()
		<-sigDone
		store.SetPlainWriter(stderr)
	} else if sigCh != nil {
		<-sigCh
	}

	if opts.DiagOut != "" {
		written, err := c.ExportDiagnosticBundle(opts.DiagOut, client.DiagnosticBundleOptions{})
		if err != nil {
			store.Logger("client").Warn("failed to export diagnostic bundle", "path", opts.DiagOut, "err", err)
		} else {
			store.Logger("client").Info("exported diagnostic bundle", "path", written)
		}
	}
	store.Logger("client").Info("[client] shutting down")
	_ = c.Close()
	return exitCode
}

func main() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	os.Exit(runClient(os.Args[1:], os.Stdout, os.Stderr, ch))
}
