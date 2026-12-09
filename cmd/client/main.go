package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

type clientRunnerDeps struct {
	runTUI       func(context.Context, tui.Client, tui.Options) error
	runUpdater   func(context.Context, updater.Options, io.Writer, string) error
	newAutostart func() *autostart.Manager
}

func (d clientRunnerDeps) tuiRunner() func(context.Context, tui.Client, tui.Options) error {
	if d.runTUI != nil {
		return d.runTUI
	}
	return tui.Run
}

func (d clientRunnerDeps) updaterRunner() func(context.Context, updater.Options, io.Writer, string) error {
	if d.runUpdater != nil {
		return d.runUpdater
	}
	return cli.RunUpdate
}

func (d clientRunnerDeps) autostartManager() *autostart.Manager {
	if d.newAutostart != nil {
		return d.newAutostart()
	}
	return autostart.New(autostart.Options{})
}

type clientCLIOptions struct {
	Config             client.Config
	Version            bool
	Daemon             bool
	Stop               bool
	Attach             bool
	Update             bool
	NoUpdateCheck      bool
	AdminTokenExplicit bool
	UpdateSOCKSAddr    string
	AutostartConfig    autostart.Config
	Doctor             bool
	DoctorTarget       string
	SpeedTest          bool
	SpeedTestOpts      client.SpeedTestOptions
	DiagOut            string
	TUIMode            tui.Mode
	RawLink            string
	LinkFilePath       string
	CanonicalLink      string
	LinkFromCLIFlag    bool
}

func validatedAutostartConfig(mode autostart.Mode, socksAddr string, allowNonLoopback, insecure bool, canonicalLink, linkFilePath string) (autostart.Config, error) {
	cfg := autostart.Config{
		Mode:                  mode,
		SOCKSAddr:             socksAddr,
		AllowNonLoopbackSOCKS: allowNonLoopback,
		Insecure:              insecure,
		CanonicalLink:         canonicalLink,
		LinkFilePath:          linkFilePath,
		AllowSave:             mode == autostart.ModeOn,
	}
	if err := cfg.Validate(); err != nil {
		return autostart.Config{}, err
	}
	return cfg, nil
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
	allowNonLoopbackSOCKS := fs.Bool("socks-allow-non-loopback", false, "Allow -socks to bind on non-loopback addresses without SOCKS5 authentication")
	pskStr := fs.String("psk", "", "Pre-shared key (prefer -psk-file or RDP_BROKER_PSK)")
	pskFile := fs.String("psk-file", "", "Path to file containing pre-shared key (overrides -psk and RDP_BROKER_PSK)")
	sni := fs.String("sni", "", "Optional TLS SNI hostname (omitted by default)")
	pinCSV := fs.String("pin", "", "Comma-separated server leaf cert SHA-256 pin(s) (sha256:<hex>)")
	insecure := fs.Bool("insecure", false, "Bypass TLS certificate pin verification (dev/test only)")
	poolSize := fs.Int("pool", transport.DefaultPoolSize, "Control-channel TCP connection pool size (1..8)")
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
	daemon := fs.Bool("daemon", false, "Run headlessly as a background daemon with loopback Admin API")
	stop := fs.Bool("stop", false, "Stop a running client daemon via its runtime state file and exit")
	attach := fs.Bool("attach", false, "Attach interactive TUI to a running client daemon")
	adminAddr := fs.String("admin", "", "HTTP Admin API listen address (defaults to 127.0.0.1:0 when -daemon is set)")
	adminToken := fs.String("admin-token", "", "Optional Bearer token for -admin (prefer -admin-token-file or RDP_BROKER_ADMIN_TOKEN)")
	adminTokenFile := fs.String("admin-token-file", "", "Optional path to file containing Bearer token for -admin")
	stateFile := fs.String("state-file", "", "Optional runtime state file path (defaults to user config dir for -daemon/-stop/-attach; pass -state-file= to disable)")
	showVersion := fs.Bool("version", false, "Print build version metadata and exit")
	doUpdate := fs.Bool("update", false, "Check GitHub Releases and self-update the binary, then exit")
	noUpdateCheck := fs.Bool("no-update-check", false, "Disable automatic GitHub release check on interactive TUI startup")
	autostartFlag := fs.String("autostart", "", "Manage OS start-on-boot client daemon: on, off, or status")
	if err := fs.Parse(args); err != nil {
		return clientCLIOptions{}, err
	}
	if *showVersion {
		return clientCLIOptions{Version: true}, nil
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	autostartMode, err := autostart.ParseMode(*autostartFlag)
	if err != nil {
		return clientCLIOptions{}, err
	}

	if *doUpdate {
		if *doctor || *speedTest || *daemon || *stop || *attach || autostartMode != autostart.ModeUnset {
			return clientCLIOptions{}, errors.New("-update cannot be combined with -doctor, -speedtest, -daemon, -stop, -attach, or -autostart")
		}
		for _, conflict := range []string{
			"link", "link-file", "psk", "psk-file", "server", "pin", "sni", "insecure",
			"socks-allow-non-loopback", "pool", "diag-out", "admin", "admin-token", "admin-token-file",
			"state-file", "tui", "log-level", "doctor-target", "speedtest-bytes", "speedtest-dl-url",
			"speedtest-ul-url", "speedtest-latency-url", "speedtest-no-upload", "no-update-check",
		} {
			if visited[conflict] {
				return clientCLIOptions{}, fmt.Errorf("-update cannot be combined with -%s", conflict)
			}
		}
		var updateSOCKS string
		if visited["socks"] {
			updateSOCKS = strings.TrimSpace(*socksAddr)
			if _, err := client.ValidateSOCKSAddr(updateSOCKS, false); err != nil {
				return clientCLIOptions{}, fmt.Errorf("invalid -socks for -update: %w", err)
			}
		}
		return clientCLIOptions{
			Update:          true,
			UpdateSOCKSAddr: updateSOCKS,
		}, nil
	}

	if autostartMode != autostart.ModeUnset {
		if *doctor || *speedTest || *daemon || *stop || *attach {
			return clientCLIOptions{}, errors.New("-autostart cannot be combined with -doctor, -speedtest, -daemon, -stop, or -attach")
		}
		for _, conflict := range []string{
			"pool", "diag-out", "admin", "admin-token", "admin-token-file", "state-file",
			"tui", "log-level", "doctor-target", "speedtest-bytes", "speedtest-dl-url",
			"speedtest-ul-url", "speedtest-latency-url", "speedtest-no-upload", "no-update-check",
		} {
			if visited[conflict] {
				return clientCLIOptions{}, fmt.Errorf("-autostart=%s cannot be combined with -%s", autostartMode, conflict)
			}
		}
		if autostartMode == autostart.ModeStatus || autostartMode == autostart.ModeOff {
			for _, conflict := range []string{"link", "link-file", "psk", "psk-file", "server", "pin", "sni", "insecure", "socks", "socks-allow-non-loopback"} {
				if visited[conflict] {
					return clientCLIOptions{}, fmt.Errorf("-autostart=%s cannot be combined with -%s", autostartMode, conflict)
				}
			}
			asCfg, err := validatedAutostartConfig(autostartMode, "", false, false, "", "")
			if err != nil {
				return clientCLIOptions{}, err
			}
			return clientCLIOptions{AutostartConfig: asCfg}, nil
		}
	}

	if *daemon && *stop {
		return clientCLIOptions{}, errors.New("-daemon and -stop cannot be combined")
	}
	if *attach && (*daemon || *stop) {
		return clientCLIOptions{}, errors.New("-attach cannot be combined with -daemon or -stop")
	}
	if *doctor && *speedTest {
		return clientCLIOptions{}, errors.New("-doctor and -speedtest cannot be combined")
	}
	if *daemon && (*doctor || *speedTest) {
		return clientCLIOptions{}, errors.New("-daemon cannot be combined with -doctor or -speedtest")
	}
	if *stop && (*doctor || *speedTest) {
		return clientCLIOptions{}, errors.New("-stop cannot be combined with -doctor or -speedtest")
	}
	if *attach && (*doctor || *speedTest) {
		return clientCLIOptions{}, errors.New("-attach cannot be combined with -doctor or -speedtest")
	}
	if *attach && (visited["link"] || visited["link-file"] || visited["psk"] || visited["psk-file"]) {
		return clientCLIOptions{}, errors.New("-attach cannot be combined with -link, -link-file, -psk, or -psk-file")
	}
	if *stop && (visited["link"] || visited["link-file"] || visited["psk"] || visited["psk-file"]) {
		return clientCLIOptions{}, errors.New("-stop cannot be combined with -link, -link-file, -psk, or -psk-file")
	}
	if *stop || *attach {
		modeName := "-stop"
		if *attach {
			modeName = "-attach"
		}
		for _, incompatible := range []string{"server", "pin", "sni", "insecure", "socks", "socks-allow-non-loopback", "pool", "diag-out"} {
			if visited[incompatible] {
				return clientCLIOptions{}, fmt.Errorf("%s cannot be combined with -%s", modeName, incompatible)
			}
		}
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
		if err := (client.PreflightOptions{Target: *doctorTarget}).Validate(); err != nil {
			return clientCLIOptions{}, fmt.Errorf("invalid -doctor-target: %w", err)
		}
	}
	if strings.TrimSpace(*logLevel) == "" {
		return clientCLIOptions{}, errors.New("invalid -log-level: empty value")
	}
	if _, err := obs.ParseLogLevel(*logLevel); err != nil {
		return clientCLIOptions{}, fmt.Errorf("invalid -log-level: %w", err)
	}
	if *poolSize < transport.MinPoolSize || *poolSize > transport.MaxPoolSize {
		return clientCLIOptions{}, fmt.Errorf("-pool must be between %d and %d (got %d)", transport.MinPoolSize, transport.MaxPoolSize, *poolSize)
	}
	tuiMode, err := tui.ParseMode(*tuiFlag)
	if err != nil {
		return clientCLIOptions{}, err
	}
	if *daemon && visited["tui"] && tuiMode == tui.ModeOn {
		return clientCLIOptions{}, errors.New("-daemon cannot be combined with -tui=on")
	}
	if *stop && visited["tui"] && tuiMode == tui.ModeOn {
		return clientCLIOptions{}, errors.New("-stop cannot be combined with -tui=on")
	}
	if *attach && visited["tui"] && tuiMode == tui.ModeOff {
		return clientCLIOptions{}, errors.New("-attach cannot be combined with -tui=off")
	}

	resolvedToken, tokenExplicit, err := cli.ResolveAdminTokenFromFlagSet(fs, *adminTokenFile, *adminToken)
	if err != nil {
		return clientCLIOptions{}, err
	}
	resolvedAdminAddr := strings.TrimSpace(*adminAddr)
	resolvedStateFile := strings.TrimSpace(*stateFile)
	if (*daemon || *stop || *attach) && !visited["state-file"] && (*daemon || resolvedAdminAddr == "") {
		defaultState, derr := adminapi.DefaultStatePath(adminapi.ClientStateFile)
		if derr != nil {
			return clientCLIOptions{}, derr
		}
		resolvedStateFile = defaultState
	}
	if *stop || *attach {
		modeName := "-stop"
		if *attach {
			modeName = "-attach"
		}
		if resolvedAdminAddr == "" && resolvedStateFile == "" {
			return clientCLIOptions{}, fmt.Errorf("%s requires a runtime state file or explicit -admin and -admin-token", modeName)
		}
		if resolvedAdminAddr != "" {
			if err := adminapi.ValidateLoopbackAdminConfig(resolvedAdminAddr); err != nil {
				return clientCLIOptions{}, err
			}
			if resolvedToken == "" {
				return clientCLIOptions{}, fmt.Errorf("%s with explicit -admin requires -admin-token or -admin-token-file", modeName)
			}
		}
		return clientCLIOptions{
			Stop:               *stop,
			Attach:             *attach,
			NoUpdateCheck:      *noUpdateCheck,
			AdminTokenExplicit: tokenExplicit,
			Config: client.Config{
				AdminAddr:  resolvedAdminAddr,
				AdminToken: resolvedToken,
				StateFile:  resolvedStateFile,
			},
			TUIMode: tuiMode,
		}, nil
	}

	if *daemon {
		if visited["admin"] && resolvedAdminAddr == "" {
			return clientCLIOptions{}, errors.New("-daemon requires a non-empty -admin address")
		}
		if !visited["admin"] {
			resolvedAdminAddr = "127.0.0.1:0"
		}
	}

	rawLink, linkSource, err := cli.ResolveLinkFromFlagSet(fs, *linkFile, *linkStr)
	if err != nil {
		return clientCLIOptions{}, err
	}

	var (
		cfg           client.Config
		linkFilePath  string
		canonicalLink string
	)
	if rawLink != "" {
		for _, conflict := range []string{"server", "pin", "sni", "psk", "psk-file", "insecure"} {
			if visited[conflict] {
				return clientCLIOptions{}, fmt.Errorf("cannot combine connection link with -%s", conflict)
			}
		}
		parsed, err := proto.ParseConnectionLink(rawLink)
		if err != nil {
			var r obs.Redactor
			r.RegisterLink(rawLink, nil)
			r.RegisterSecretString(rawLink)
			return clientCLIOptions{}, errors.New(r.SanitizeError(err))
		}
		cfg = client.Config{
			ServerAddr:            parsed.ServerAddr,
			SOCKSAddr:             *socksAddr,
			AllowNonLoopbackSOCKS: *allowNonLoopbackSOCKS,
			PSK:                   parsed.PSK,
			SNI:                   parsed.SNI,
			CertPins:              parsed.CertPins,
			PoolSize:              *poolSize,
			LogLevel:              strings.ToLower(strings.TrimSpace(*logLevel)),
			AdminAddr:             resolvedAdminAddr,
			AdminToken:            resolvedToken,
			StateFile:             resolvedStateFile,
		}
		canonicalLink = strings.TrimSpace(rawLink)
		if linkSource == cli.LinkSourceFile {
			linkFilePath = strings.TrimSpace(*linkFile)
		}
	} else {
		if autostartMode == autostart.ModeOn && !visited["server"] && !visited["pin"] && !visited["sni"] && !visited["psk"] && !visited["psk-file"] {
			asCfg, verr := validatedAutostartConfig(autostart.ModeOn, *socksAddr, *allowNonLoopbackSOCKS, *insecure, "", "")
			if verr != nil {
				return clientCLIOptions{}, verr
			}
			return clientCLIOptions{AutostartConfig: asCfg}, nil
		}
		psk, err := cli.ResolvePSKFromFlagSet(fs, *pskFile, *pskStr)
		if err != nil {
			if autostartMode == autostart.ModeOn && errors.Is(err, cli.ErrMissingPSK) && !visited["server"] && !visited["pin"] && !visited["sni"] {
				asCfg, verr := validatedAutostartConfig(autostart.ModeOn, *socksAddr, *allowNonLoopbackSOCKS, *insecure, "", "")
				if verr != nil {
					return clientCLIOptions{}, verr
				}
				return clientCLIOptions{AutostartConfig: asCfg}, nil
			}
			return clientCLIOptions{}, err
		}
		pins, err := proto.ParseCertPins(*pinCSV)
		if err != nil {
			return clientCLIOptions{}, err
		}
		cfg = client.Config{
			ServerAddr:            *serverAddr,
			SOCKSAddr:             *socksAddr,
			AllowNonLoopbackSOCKS: *allowNonLoopbackSOCKS,
			PSK:                   psk,
			SNI:                   *sni,
			CertPins:              pins,
			Insecure:              *insecure,
			PoolSize:              *poolSize,
			LogLevel:              strings.ToLower(strings.TrimSpace(*logLevel)),
			AdminAddr:             resolvedAdminAddr,
			AdminToken:            resolvedToken,
			StateFile:             resolvedStateFile,
		}
		if !cfg.Insecure && len(cfg.CertPins) > 0 && len(cfg.PSK) > 0 {
			formatted, ferr := proto.FormatConnectionLink(proto.ConnectionLink{
				ServerAddr: cfg.ServerAddr,
				PSK:        cfg.PSK,
				CertPins:   cfg.CertPins,
				SNI:        cfg.SNI,
			})
			if ferr != nil {
				if autostartMode == autostart.ModeOn {
					return clientCLIOptions{}, ferr
				}
			} else {
				canonicalLink = formatted
			}
		}
	}
	if err := cfg.Validate(); err != nil {
		return clientCLIOptions{}, err
	}
	var autostartCfg autostart.Config
	if autostartMode == autostart.ModeOn {
		autostartCfg, err = validatedAutostartConfig(autostart.ModeOn, cfg.SOCKSAddr, cfg.AllowNonLoopbackSOCKS, cfg.Insecure, canonicalLink, linkFilePath)
		if err != nil {
			return clientCLIOptions{}, err
		}
	}
	speedOpts := client.SpeedTestOptions{
		LatencyURL:    *speedLatencyURL,
		DownloadURL:   *speedDLURL,
		UploadURL:     *speedULURL,
		DownloadBytes: *speedBytes,
		SkipUpload:    *speedNoUpload,
	}
	if err := speedOpts.Validate(); err != nil {
		return clientCLIOptions{}, err
	}
	return clientCLIOptions{
		Config:          cfg,
		Daemon:          *daemon,
		NoUpdateCheck:   *noUpdateCheck,
		AutostartConfig: autostartCfg,
		Doctor:          *doctor,
		DoctorTarget:    *doctorTarget,
		SpeedTest:       *speedTest,
		SpeedTestOpts:   speedOpts,
		DiagOut:         strings.TrimSpace(*diagOut),
		TUIMode:         tuiMode,
		RawLink:         rawLink,
		LinkFilePath:    linkFilePath,
		CanonicalLink:   canonicalLink,
		LinkFromCLIFlag: linkSource == cli.LinkSourceFlag,
	}, nil
}

func newClientCLIErrorRedactor(opts clientCLIOptions) *obs.Redactor {
	r := &obs.Redactor{}
	r.RegisterLink(opts.RawLink, opts.Config.PSK)
	r.RegisterLink(opts.CanonicalLink, opts.Config.PSK)
	r.RegisterSecretString(opts.Config.AdminToken)
	return r
}

func runDoctor(ctx context.Context, opts clientCLIOptions, out io.Writer) int {
	report := client.RunPreflight(ctx, opts.Config, client.PreflightOptions{
		Target: opts.DoctorTarget,
	})
	redactor := newClientCLIErrorRedactor(opts)
	_, _ = io.WriteString(out, redactor.StripSecrets(report.Format()))
	if !report.Passed() {
		return 1
	}
	return 0
}

func runSpeedTest(ctx context.Context, opts clientCLIOptions, out io.Writer) int {
	redactor := newClientCLIErrorRedactor(opts)
	report := client.RunSpeedTest(ctx, opts.Config, opts.SpeedTestOpts, func(p client.SpeedTestProgress) {
		fmt.Fprintf(out, "[speedtest %d/%d] %s\n", p.Phase, p.Total, obs.SanitizeTerminal(redactor.StripSecrets(p.Message)))
	})
	_, _ = io.WriteString(out, redactor.StripSecrets(report.Format()))
	if !report.Passed() {
		return 1
	}
	return 0
}

const linkCLIWarning = "passing -link on the command line exposes secrets in process listings; prefer -link-file or RDP_BROKER_LINK"

func runClientUpdate(opts clientCLIOptions, stdout, stderr io.Writer, sigCh <-chan os.Signal, deps clientRunnerDeps) int {
	ctx, cancel := cli.SignalContext(sigCh)
	defer cancel()
	if err := deps.updaterRunner()(ctx, updater.Options{
		Role:           updater.RoleClient,
		CurrentVersion: version.Version,
		SOCKSAddr:      opts.UpdateSOCKSAddr,
	}, stdout, ""); err != nil {
		fmt.Fprintf(stderr, "update: %s\n", cli.SanitizeError(nil, "", err))
		return 1
	}
	return 0
}

func runClient(args []string, stdout, stderr io.Writer, sigCh <-chan os.Signal) int {
	return runClientWithDeps(args, stdout, stderr, sigCh, clientRunnerDeps{})
}

func runClientWithDeps(args []string, stdout, stderr io.Writer, sigCh <-chan os.Signal, deps clientRunnerDeps) int {
	updater.CleanupOldBinary("")
	opts, err := parseClientCLI(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "init: %s\n", cli.SanitizeError(nil, "", err))
		return 1
	}
	if opts.Version {
		fmt.Fprintln(stdout, version.Format("rdp-broker-client"))
		return 0
	}
	if opts.Stop {
		return runStop(opts, stdout, stderr)
	}
	if opts.Attach {
		return runAttach(opts, stdout, stderr, sigCh, deps)
	}
	if opts.Update {
		return runClientUpdate(opts, stdout, stderr, sigCh, deps)
	}
	if opts.AutostartConfig.Mode != autostart.ModeUnset {
		return runAutostart(opts, stdout, stderr, deps)
	}

	if opts.Doctor || opts.SpeedTest {
		if opts.LinkFromCLIFlag {
			fmt.Fprintf(stderr, "warning: %s\n", linkCLIWarning)
		}
		ctx, cancel := cli.SignalContext(sigCh)
		defer cancel()
		if opts.Doctor {
			return runDoctor(ctx, opts, stdout)
		}
		return runSpeedTest(ctx, opts, stdout)
	}

	useTUI := !opts.Daemon && tui.ShouldEnableTUI(opts.TUIMode, stdout, stderr)
	var plainOut io.Writer = stderr
	if useTUI {
		plainOut = nil
	}
	store, err := cli.NewLogStore(opts.Config.LogLevel, plainOut)
	if err != nil {
		fmt.Fprintf(stderr, "init: %s\n", newClientCLIErrorRedactor(opts).SanitizeError(err))
		return 1
	}
	store.Redactor().RegisterLink(opts.RawLink, opts.Config.PSK)
	store.Redactor().RegisterLink(opts.CanonicalLink, opts.Config.PSK)
	store.Redactor().RegisterSecretString(opts.Config.AdminToken)
	opts.Config.LogStore = store

	if opts.LinkFromCLIFlag {
		store.Logger("client").Warn(linkCLIWarning)
	}

	c := client.New(opts.Config)
	if err := c.Start(); err != nil {
		if opts.DiagOut != "" {
			if _, derr := c.ExportDiagnosticBundle(opts.DiagOut, client.DiagnosticBundleOptions{}); derr != nil {
				fmt.Fprintf(stderr, "diag-out: %s\n", cli.SanitizeError(store, opts.Config.AdminToken, derr))
			}
		}
		fmt.Fprintf(stderr, "start: %s\n", cli.SanitizeError(store, opts.Config.AdminToken, err))
		_ = c.Close()
		return 1
	}

	exitCode := 0
	if useTUI {
		ctx, cancel := cli.SignalContext(sigCh)
		if err := deps.tuiRunner()(ctx, tui.NewLocalClient(c), tui.Options{
			Output:        stdout,
			Version:       version.Version,
			NoUpdateCheck: opts.NoUpdateCheck,
			Autostart: newClientAutostartAdapter(clientAutostartAdapterOptions{
				Manager:       deps.autostartManager(),
				LinkFilePath:  opts.LinkFilePath,
				CanonicalLink: opts.CanonicalLink,
				Insecure:      opts.Config.Insecure,
				SOCKSAddrFn: func() string {
					if addr := strings.TrimSpace(c.Snapshot().SOCKSAddr); addr != "" {
						return addr
					}
					return opts.Config.SOCKSAddr
				},
				AllowNonLoopbackSOCKS: opts.Config.AllowNonLoopbackSOCKS,
			}),
		}); err != nil && ctx.Err() == nil {
			fmt.Fprintf(stderr, "tui: %s\n", cli.SanitizeError(store, opts.Config.AdminToken, err))
			exitCode = 1
		}
		cancel()
		store.SetPlainWriter(stderr)
	} else if sigCh != nil {
		select {
		case <-sigCh:
		case <-c.Done():
		}
	} else if opts.Daemon || c.AdminAddr() != nil {
		<-c.Done()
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
	if c.RestartRequested() {
		exitCode = client.RestartExitCode
	}
	return exitCode
}

func readLiveClientStateFile(stateFile, actionName string, stderr io.Writer) (adminapi.RuntimeState, bool) {
	st, err := adminapi.LookupLiveRuntimeState(stateFile)
	if err != nil {
		safePath := obs.SanitizeTerminal(stateFile)
		switch {
		case errors.Is(err, adminapi.ErrNoRuntimeState):
			fmt.Fprintf(stderr, "%s: no running client daemon (state file %q not found)\n", actionName, safePath)
		case errors.Is(err, adminapi.ErrStaleRuntimeState):
			fmt.Fprintf(stderr, "%s: no running daemon / removed stale runtime state file %q\n", actionName, safePath)
		default:
			fmt.Fprintf(stderr, "%s: check daemon state file %q: %s\n", actionName, safePath, cli.SanitizeError(nil, "", err))
		}
		return adminapi.RuntimeState{}, false
	}
	return st, true
}

func runAttach(opts clientCLIOptions, stdout, stderr io.Writer, sigCh <-chan os.Signal, deps clientRunnerDeps) int {
	if opts.Config.AdminAddr == "" {
		if _, ok := readLiveClientStateFile(opts.Config.StateFile, "attach", stderr); !ok {
			return 1
		}
	}

	rc, err := tui.NewRemoteClient(adminapi.ClientConfig{
		StateFile:     opts.Config.StateFile,
		AdminAddr:     opts.Config.AdminAddr,
		Token:         opts.Config.AdminToken,
		ExplicitToken: opts.AdminTokenExplicit,
	})
	if err != nil {
		fmt.Fprintf(stderr, "attach: %s\n", cli.SanitizeError(nil, opts.Config.AdminToken, err))
		return 1
	}
	defer rc.Close()

	initCtx, initCancel := context.WithTimeout(context.Background(), 5*time.Second)
	err = rc.Sync(initCtx)
	initCancel()
	if err != nil {
		target := opts.Config.AdminAddr
		if target == "" {
			target = opts.Config.StateFile
		}
		fmt.Fprintf(stderr, "attach: failed to connect to client daemon (%s): %s\n", obs.SanitizeTerminal(target), cli.SanitizeError(rc.LogStore(), opts.Config.AdminToken, err))
		return 1
	}

	ctx, cancel := cli.SignalContext(sigCh)
	defer cancel()

	exitCode := 0
	if err := deps.tuiRunner()(ctx, rc, tui.Options{
		Output:        stdout,
		Version:       version.Version,
		NoUpdateCheck: opts.NoUpdateCheck,
		Autostart: newClientAutostartAdapter(clientAutostartAdapterOptions{
			Manager:     deps.autostartManager(),
			Insecure:    rc.Snapshot().Insecure,
			AttachMode:  true,
			SOCKSAddrFn: func() string { return rc.Snapshot().SOCKSAddr },
		}),
	}); err != nil && ctx.Err() == nil {
		fmt.Fprintf(stderr, "tui: %s\n", cli.SanitizeError(rc.LogStore(), opts.Config.AdminToken, err))
		exitCode = 1
	}
	return exitCode
}

func runStop(opts clientCLIOptions, stdout, stderr io.Writer) int {
	adminAddr := opts.Config.AdminAddr
	token := opts.Config.AdminToken
	pid := 0
	usingStateFile := adminAddr == ""

	if usingStateFile {
		st, ok := readLiveClientStateFile(opts.Config.StateFile, "stop", stderr)
		if !ok {
			return 1
		}
		adminAddr = st.AdminAddr
		if (!opts.AdminTokenExplicit && st.Token != "") || token == "" {
			token = st.Token
		}
		pid = st.PID
	}

	stopRedactor := &obs.Redactor{}
	stopRedactor.RegisterSecretString(token)
	safeAddr := obs.SanitizeTerminal(adminAddr)

	apiClient, err := adminapi.NewClient(adminapi.ClientConfig{
		AdminAddr: adminAddr,
		Token:     token,
		Timeout:   5 * time.Second,
		Redactor:  stopRedactor,
	})
	if err != nil {
		fmt.Fprintf(stderr, "stop: build shutdown client: %s\n", stopRedactor.SanitizeError(err))
		return 1
	}
	defer apiClient.Close()

	if err := apiClient.DoJSON(context.Background(), http.MethodPost, "/api/v1/shutdown", struct{}{}, nil); err != nil {
		var se *adminapi.StatusError
		if errors.As(err, &se) {
			fmt.Fprintf(stderr, "stop: shutdown returned HTTP %d: %s\n", se.StatusCode, obs.SanitizeTerminal(stopRedactor.StripSecrets(se.Message)))
			return 1
		}
		fmt.Fprintf(stderr, "stop: shutdown request to %s failed: %s\n", safeAddr, stopRedactor.SanitizeError(err))
		return 1
	}

	dialAddr := adminapi.NormalizeLoopbackAddr(adminAddr)

	deadline := time.Now().Add(5 * time.Second)
	for {
		stateGone := true
		if usingStateFile && opts.Config.StateFile != "" {
			_, serr := os.Stat(opts.Config.StateFile)
			stateGone = errors.Is(serr, os.ErrNotExist)
		}
		procGone := true
		if pid > 0 && pid != os.Getpid() {
			procGone = !isProcessAlive(pid)
		} else if !usingStateFile {
			conn, derr := net.DialTimeout("tcp", dialAddr, 100*time.Millisecond)
			if derr == nil {
				_ = conn.Close()
				procGone = false
			}
		}
		if stateGone && procGone {
			break
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(stderr, "stop: timed out waiting for client daemon (pid=%d, admin=%s) to exit\n", pid, safeAddr)
			return 1
		}
		time.Sleep(25 * time.Millisecond)
	}

	if pid > 0 {
		fmt.Fprintf(stdout, "stopped rdp-broker-client daemon (pid=%d)\n", pid)
	} else {
		fmt.Fprintf(stdout, "stopped rdp-broker-client daemon (%s)\n", safeAddr)
	}
	return 0
}

func runAutostart(opts clientCLIOptions, stdout, stderr io.Writer, deps clientRunnerDeps) int {
	mgr := deps.autostartManager()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sanitize := func(err error) string {
		var r obs.Redactor
		r.RegisterLink(opts.CanonicalLink, opts.Config.PSK)
		return r.SanitizeError(err)
	}

	st, err := mgr.Apply(ctx, opts.AutostartConfig)
	if err != nil {
		fmt.Fprintf(stderr, "autostart %s: %s\n", opts.AutostartConfig.Mode, sanitize(err))
		return 1
	}

	switch opts.AutostartConfig.Mode {
	case autostart.ModeStatus:
		if !st.Supported {
			fmt.Fprintln(stdout, "autostart: unsupported on this platform")
			return 0
		}
		stateText := "disabled"
		if st.Enabled {
			stateText = "enabled"
		}
		fmt.Fprintf(stdout, "autostart: %s (backend=%s, config=%s)\n", stateText, st.Backend, obs.SanitizeTerminal(st.ConfigPath))
		return 0

	case autostart.ModeOff:
		fmt.Fprintf(stdout, "autostart disabled (backend=%s, config=%s)\n", st.Backend, obs.SanitizeTerminal(st.ConfigPath))
		return 0

	case autostart.ModeOn:
		fmt.Fprintf(stdout, "autostart enabled (backend=%s, config=%s, link_file=%s)\n", st.Backend, obs.SanitizeTerminal(st.ConfigPath), obs.SanitizeTerminal(st.LinkFile))
		return 0
	}
	return 0
}

type clientAutostartAdapterOptions struct {
	Manager               *autostart.Manager
	LinkFilePath          string
	CanonicalLink         string
	Insecure              bool
	AttachMode            bool
	SOCKSAddrFn           func() string
	AllowNonLoopbackSOCKS bool
}

type clientAutostartAdapter struct {
	mgr              *autostart.Manager
	linkFilePath     string
	canonicalLink    string
	insecure         bool
	attachMode       bool
	socksAddrFn      func() string
	allowNonLoopback bool
}

func newClientAutostartAdapter(opts clientAutostartAdapterOptions) *clientAutostartAdapter {
	return &clientAutostartAdapter{
		mgr:              opts.Manager,
		linkFilePath:     strings.TrimSpace(opts.LinkFilePath),
		canonicalLink:    strings.TrimSpace(opts.CanonicalLink),
		insecure:         opts.Insecure,
		attachMode:       opts.AttachMode,
		socksAddrFn:      opts.SOCKSAddrFn,
		allowNonLoopback: opts.AllowNonLoopbackSOCKS,
	}
}

func (a *clientAutostartAdapter) config(mode autostart.Mode, allowSave bool) autostart.Config {
	socksAddr := ""
	if a.socksAddrFn != nil {
		socksAddr = strings.TrimSpace(a.socksAddrFn())
	}
	if socksAddr == "" {
		socksAddr = autostart.DefaultSOCKSAddr
	}
	allowNonLoopback := a.allowNonLoopback
	if a.attachMode && !allowNonLoopback {
		if host, _, err := net.SplitHostPort(socksAddr); err == nil && !adminapi.IsLoopbackHost(host) {
			allowNonLoopback = true
		}
	}
	return autostart.Config{
		Mode:                  mode,
		SOCKSAddr:             socksAddr,
		AllowNonLoopbackSOCKS: allowNonLoopback,
		Insecure:              a.insecure,
		CanonicalLink:         a.canonicalLink,
		LinkFilePath:          a.linkFilePath,
		AllowSave:             allowSave,
	}
}

func toTUIAutostartInfo(st autostart.Status) tui.AutostartInfo {
	return tui.AutostartInfo{
		Enabled:       st.Enabled,
		Supported:     st.Supported,
		Backend:       st.Backend,
		ConfigPath:    st.ConfigPath,
		NeedsSaveLink: st.NeedsSaveLink,
		SaveLinkPath:  st.SaveLinkPath,
		BlockedReason: st.BlockedReason,
	}
}

func (a *clientAutostartAdapter) apply(ctx context.Context, mode autostart.Mode, allowSave bool) (tui.AutostartInfo, error) {
	st, err := a.mgr.Apply(ctx, a.config(mode, allowSave))
	if err != nil {
		return tui.AutostartInfo{}, err
	}
	return toTUIAutostartInfo(st), nil
}

func (a *clientAutostartAdapter) Status(ctx context.Context) (tui.AutostartInfo, error) {
	return a.apply(ctx, autostart.ModeStatus, false)
}

func (a *clientAutostartAdapter) Enable(ctx context.Context, saveLink bool) (tui.AutostartInfo, error) {
	return a.apply(ctx, autostart.ModeOn, saveLink)
}

func (a *clientAutostartAdapter) Disable(ctx context.Context) (tui.AutostartInfo, error) {
	return a.apply(ctx, autostart.ModeOff, false)
}

func main() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	os.Exit(runClient(os.Args[1:], os.Stdout, os.Stderr, ch))
}
