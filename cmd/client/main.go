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
	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

type clientRunnerDeps struct {
	runTUI     func(context.Context, tui.Client, tui.Options) error
	runUpdater func(context.Context, updater.Options, io.Writer, string) error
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

type clientCLIOptions struct {
	Config          client.Config
	Version         bool
	Daemon          bool
	Stop            bool
	Attach          bool
	Update          bool
	NoUpdateCheck   bool
	UpdateSOCKSAddr string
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
	allowNonLoopbackSOCKS := fs.Bool("socks-allow-non-loopback", false, "Allow -socks to bind on non-loopback addresses without SOCKS5 authentication")
	pskStr := fs.String("psk", "", "Pre-shared key (prefer -psk-file or RDP_BROKER_PSK)")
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

	if *doUpdate {
		if *doctor || *speedTest || *daemon || *stop || *attach {
			return clientCLIOptions{}, errors.New("-update cannot be combined with -doctor, -speedtest, -daemon, -stop, or -attach")
		}
		var updateSOCKS string
		if visited["socks"] {
			updateSOCKS = strings.TrimSpace(*socksAddr)
		}
		return clientCLIOptions{
			Update:          true,
			UpdateSOCKSAddr: updateSOCKS,
		}, nil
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
	if *daemon && visited["tui"] && tuiMode == tui.ModeOn {
		return clientCLIOptions{}, errors.New("-daemon cannot be combined with -tui=on")
	}
	if *stop && visited["tui"] && tuiMode == tui.ModeOn {
		return clientCLIOptions{}, errors.New("-stop cannot be combined with -tui=on")
	}
	if *attach && visited["tui"] && tuiMode == tui.ModeOff {
		return clientCLIOptions{}, errors.New("-attach cannot be combined with -tui=off")
	}

	resolvedToken, _, err := cli.ResolveAdminTokenFromFlagSet(fs, *adminTokenFile, *adminToken)
	if err != nil {
		return clientCLIOptions{}, err
	}
	resolvedStateFile := strings.TrimSpace(*stateFile)
	if (*daemon || *stop || *attach) && !visited["state-file"] {
		defaultState, derr := adminapi.DefaultStatePath(adminapi.ClientStateFile)
		if derr != nil {
			return clientCLIOptions{}, derr
		}
		resolvedStateFile = defaultState
	}
	resolvedAdminAddr := strings.TrimSpace(*adminAddr)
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
			Stop:          *stop,
			Attach:        *attach,
			NoUpdateCheck: *noUpdateCheck,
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
			ServerAddr:            parsed.ServerAddr,
			SOCKSAddr:             *socksAddr,
			AllowNonLoopbackSOCKS: *allowNonLoopbackSOCKS,
			PSK:                   parsed.PSK,
			SNI:                   parsed.SNI,
			CertPins:              parsed.CertPins,
			LogLevel:              strings.ToLower(strings.TrimSpace(*logLevel)),
			AdminAddr:             resolvedAdminAddr,
			AdminToken:            resolvedToken,
			StateFile:             resolvedStateFile,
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
			ServerAddr:            *serverAddr,
			SOCKSAddr:             *socksAddr,
			AllowNonLoopbackSOCKS: *allowNonLoopbackSOCKS,
			PSK:                   psk,
			SNI:                   *sni,
			CertPins:              pins,
			Insecure:              *insecure,
			LogLevel:              strings.ToLower(strings.TrimSpace(*logLevel)),
			AdminAddr:             resolvedAdminAddr,
			AdminToken:            resolvedToken,
			StateFile:             resolvedStateFile,
		}
	}
	if err := cfg.Validate(); err != nil {
		return clientCLIOptions{}, err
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
		Doctor:          *doctor,
		DoctorTarget:    *doctorTarget,
		SpeedTest:       *speedTest,
		SpeedTestOpts:   speedOpts,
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

const linkCLIWarning = "passing -link on the command line exposes secrets in process listings; prefer -link-file or RDP_BROKER_LINK"

func runClientUpdate(opts clientCLIOptions, stdout, stderr io.Writer, sigCh <-chan os.Signal, deps clientRunnerDeps) int {
	ctx, cancel := cli.SignalContext(sigCh)
	defer cancel()
	if err := deps.updaterRunner()(ctx, updater.Options{
		Role:           updater.RoleClient,
		CurrentVersion: version.Version,
		SOCKSAddr:      opts.UpdateSOCKSAddr,
	}, stdout, ""); err != nil {
		fmt.Fprintf(stderr, "update: %v\n", err)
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
		fmt.Fprintf(stderr, "init: %v\n", err)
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
		fmt.Fprintf(stderr, "init: %v\n", err)
		return 1
	}
	store.Redactor().RegisterLink(opts.RawLink, opts.Config.PSK)
	store.Redactor().RegisterSecretString(opts.Config.AdminToken)
	opts.Config.LogStore = store

	if opts.LinkFromCLIFlag {
		store.Logger("client").Warn(linkCLIWarning)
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
		ctx, cancel := cli.SignalContext(sigCh)
		if err := deps.tuiRunner()(ctx, tui.NewLocalClient(c), tui.Options{
			Output:        stdout,
			Version:       version.Version,
			NoUpdateCheck: opts.NoUpdateCheck,
		}); err != nil && ctx.Err() == nil {
			fmt.Fprintf(stderr, "tui: %v\n", err)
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
	st, err := adminapi.ReadRuntimeState(stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "%s: no running client daemon (state file %q not found)\n", actionName, stateFile)
			return adminapi.RuntimeState{}, false
		}
		fmt.Fprintf(stderr, "%s: invalid daemon state file %q: %v\n", actionName, stateFile, err)
		return adminapi.RuntimeState{}, false
	}
	if !adminapi.IsProcessAlive(st.PID) {
		_ = adminapi.RemoveRuntimeState(stateFile, st.PID, st.Token)
		fmt.Fprintf(stderr, "%s: no running client daemon (removed stale state file %q for pid %d)\n", actionName, stateFile, st.PID)
		return adminapi.RuntimeState{}, false
	}
	return st, true
}

func sanitizeCLIError(store *obs.LogStore, token string, err error) string {
	msg := err.Error()
	if store != nil {
		msg = store.Redactor().StripSecrets(msg)
	} else if token != "" {
		r := obs.NewLogStore(obs.LogStoreOptions{}).Redactor()
		r.RegisterSecretString(token)
		msg = r.StripSecrets(msg)
	}
	return obs.SanitizeTerminal(msg)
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
		ExplicitToken: opts.Config.AdminToken != "",
	})
	if err != nil {
		fmt.Fprintf(stderr, "attach: %s\n", sanitizeCLIError(nil, opts.Config.AdminToken, err))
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
		fmt.Fprintf(stderr, "attach: failed to connect to client daemon (%s): %s\n", obs.SanitizeTerminal(target), sanitizeCLIError(rc.LogStore(), opts.Config.AdminToken, err))
		return 1
	}

	ctx, cancel := cli.SignalContext(sigCh)
	defer cancel()

	exitCode := 0
	if err := deps.tuiRunner()(ctx, rc, tui.Options{
		Output:        stdout,
		Version:       version.Version,
		NoUpdateCheck: opts.NoUpdateCheck,
	}); err != nil && ctx.Err() == nil {
		fmt.Fprintf(stderr, "tui: %s\n", sanitizeCLIError(rc.LogStore(), opts.Config.AdminToken, err))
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
		if token == "" {
			token = st.Token
		}
		pid = st.PID
	}

	apiClient, err := adminapi.NewClient(adminapi.ClientConfig{
		AdminAddr: adminAddr,
		Token:     token,
		Timeout:   5 * time.Second,
	})
	if err != nil {
		fmt.Fprintf(stderr, "stop: build shutdown client: %v\n", err)
		return 1
	}
	defer apiClient.Close()

	if err := apiClient.DoJSON(context.Background(), http.MethodPost, "/api/v1/shutdown", struct{}{}, nil); err != nil {
		var se *adminapi.StatusError
		if errors.As(err, &se) {
			fmt.Fprintf(stderr, "stop: shutdown returned HTTP %d: %s\n", se.StatusCode, se.Message)
			return 1
		}
		fmt.Fprintf(stderr, "stop: shutdown request to %s failed: %v\n", adminAddr, err)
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
			procGone = !adminapi.IsProcessAlive(pid)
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
			fmt.Fprintf(stderr, "stop: timed out waiting for client daemon (pid=%d, admin=%s) to exit\n", pid, adminAddr)
			return 1
		}
		time.Sleep(25 * time.Millisecond)
	}

	if pid > 0 {
		fmt.Fprintf(stdout, "stopped rdp-broker-client daemon (pid=%d)\n", pid)
	} else {
		fmt.Fprintf(stdout, "stopped rdp-broker-client daemon (%s)\n", adminAddr)
	}
	return 0
}

func main() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	os.Exit(runClient(os.Args[1:], os.Stdout, os.Stderr, ch))
}
