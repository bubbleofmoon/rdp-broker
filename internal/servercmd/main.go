package servercmd

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

const (
	defaultAutoCertFile = "rdp-broker-cert.pem"
	defaultAutoKeyFile  = "rdp-broker-key.pem"
	defaultReplayFile   = "./rdp-broker-replay.log"
)

type serverRunnerDeps struct {
	settings       *tui.SetupSession
	unified        bool
	identityDir    string
	runTUI         func(context.Context, tui.ServerBackend, tui.Options) error
	runUpdater     func(context.Context, updater.Options, io.Writer, string) error
	listenTCP      func(network, address string) (net.Listener, error)
	serviceUpdater tui.UpdateService
}

func (d serverRunnerDeps) tuiRunner() func(context.Context, tui.ServerBackend, tui.Options) error {
	if d.runTUI != nil {
		return d.runTUI
	}
	return tui.RunServer
}

func (d serverRunnerDeps) updaterRunner() func(context.Context, updater.Options, io.Writer, string) error {
	if d.runUpdater != nil {
		return d.runUpdater
	}
	return cli.RunUpdate
}

type serverCLIOptions struct {
	Config              server.Config
	Systemd             bool
	Version             bool
	Update              bool
	NoUpdateCheck       bool
	Attach              bool
	AttachAdminExplicit bool
	AttachCertPin       string
	AttachToken         string
	AttachTokenExplicit bool
	AttachStatePath     string
	AttachStateDisabled bool
	PrintLink           string
	TUIMode             tui.Mode
	CheckStatePath      string
	AlreadyRunning      *adminapi.RuntimeState
}

func liveRunningServerState(statePath string) (adminapi.RuntimeState, bool, error) {
	st, err := adminapi.LookupLiveRuntimeState(statePath)
	if errors.Is(err, adminapi.ErrNoRuntimeState) || errors.Is(err, adminapi.ErrStaleRuntimeState) {
		return adminapi.RuntimeState{}, false, nil
	}
	return st, err == nil, err
}

func formatAlreadyRunningHint(st adminapi.RuntimeState) string {
	return fmt.Sprintf("server already running (pid=%d, admin_addr=%s); run `rdp-broker-server -attach` to attach to its TUI", st.PID, obs.SanitizeTerminal(st.AdminAddr))
}

func parseServerArgs(args []string, errOut io.Writer) (server.Config, error) {
	opts, err := parseServerCLI(args, errOut)
	if err != nil {
		return server.Config{}, err
	}
	if opts.AlreadyRunning != nil {
		return server.Config{}, errors.New(formatAlreadyRunningHint(*opts.AlreadyRunning))
	}
	return opts.Config, nil
}

func parseServerCLI(args []string, errOut io.Writer) (serverCLIOptions, error) {
	fs := flag.NewFlagSet("rdp-broker-server", flag.ContinueOnError)
	var flagOut bytes.Buffer
	fs.SetOutput(&flagOut)
	listenAddr := fs.String("listen", ":3389", "TCP listen address")
	publicHost := fs.String("public-host", "", "Optional public host[:port] advertised in status and rdpbroker:// share links")
	fallbackAddr := fs.String("fallback", "127.0.0.1:33890", "Real xrdp decoy backend for active probes")
	pskStr := fs.String("psk", "", "Pre-shared key (prefer -psk-file or RDP_BROKER_PSK)")
	pskFile := fs.String("psk-file", "", "Path to file containing pre-shared key (overrides -psk and RDP_BROKER_PSK)")
	certFile := fs.String("cert", "", "Optional TLS cert PEM (with -key; auto-persists ./rdp-broker-cert.pem if both omitted)")
	keyFile := fs.String("key", "", "Optional TLS key PEM (with -cert; auto-persists ./rdp-broker-key.pem if both omitted)")
	var streamIdle transport.StreamIdle
	fs.Var(&streamIdle, "stream-idle", "Close silent streams after this duration (0 disables)")
	bbr := fs.Bool("bbr", false, "Request BBR for new Linux server connections")
	allowPrivate := fs.Bool("allow-private", false, "Allow proxy egress to loopback/private/link-local targets (dev/test only)")
	replayFile := fs.String("replay-file", defaultReplayFile, "Path to persistent knock replay log (empty disables disk persistence)")
	trafficFile := fs.String("traffic-file", "", "Aggregate traffic state (defaults to <replay-file>.traffic.json, empty keeps usage in memory)")
	logLevel := fs.String("log-level", "info", "Log verbosity: info or debug")
	tuiFlag := fs.String("tui", string(tui.ModeAuto), "Interactive CLI TUI mode: auto, on, or off")
	systemdMode := fs.Bool("systemd", false, "Run under the installed Linux systemd unit with live binary handoff")
	adminAddr := fs.String("admin", "", "Optional HTTP/HTTPS admin listen address (e.g. 127.0.0.1:9090)")
	adminToken := fs.String("admin-token", "", "Optional bearer token for -admin / -attach (required for non-loopback -admin binds)")
	adminTokenFile := fs.String("admin-token-file", "", "Path to file containing bearer token for -admin / -attach (overrides -admin-token and RDP_BROKER_ADMIN_TOKEN)")
	adminCertPin := fs.String("admin-cert-pin", "", "Optional SHA-256 cert pin for -attach over HTTPS (sha256:<hex>)")
	stateFile := fs.String("state-file", "", "Protected runtime state path (defaults to user config dir, required for loopback -admin)")
	pprofEnabled := fs.Bool("pprof", false, "Enable /debug/pprof/ on -admin (requires -admin)")
	attach := fs.Bool("attach", false, "Attach interactive TUI to a running server via its Admin API without stopping it")
	printLink := fs.String("print-link", "", "Print single-line rdpbroker:// share link for <host[:port]> to stdout and exit")
	showVersion := fs.Bool("version", false, "Print build version metadata and exit")
	doUpdate := fs.Bool("update", false, "Check GitHub Releases and self-update the binary, then exit")
	noUpdateCheck := fs.Bool("no-update-check", false, "Disable automatic GitHub release check on interactive TUI startup")
	if err := fs.Parse(args); err != nil {
		return serverCLIOptions{}, cli.SanitizeFlagSetOutput(err, flagOut.String(), errOut, *pskStr, *adminToken)
	}
	if fs.NArg() != 0 {
		return serverCLIOptions{}, errors.New("unexpected positional argument (see -help)")
	}
	if *showVersion {
		return serverCLIOptions{Version: true}, nil
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	if *doUpdate {
		if err := cli.RequireOnlyFlags(visited, "-update", "update"); err != nil {
			return serverCLIOptions{}, err
		}
		return serverCLIOptions{Update: true}, nil
	}
	if visited["print-link"] && strings.TrimSpace(*printLink) == "" {
		return serverCLIOptions{}, errors.New("-print-link requires a non-empty host[:port]")
	}
	if visited["print-link"] {
		if err := cli.RequireOnlyFlags(visited, "-print-link", "print-link", "listen", "psk", "psk-file", "cert", "key"); err != nil {
			return serverCLIOptions{}, err
		}
	}

	tuiMode, err := tui.ParseMode(*tuiFlag)
	if err != nil {
		return serverCLIOptions{}, err
	}
	if *systemdMode {
		if visited["psk"] || visited["admin-token"] || strings.TrimSpace(*pskFile) == "" || strings.TrimSpace(*replayFile) == "" {
			return serverCLIOptions{}, errors.New("-systemd requires -psk-file and a replay file and forbids command-line secrets")
		}
		if tuiMode == tui.ModeOn {
			return serverCLIOptions{}, errors.New("-systemd runs headless, use rdp-broker to open the dashboard")
		}
		tuiMode = tui.ModeOff
	}

	resolvedAdminToken, tokenExplicit, err := cli.ResolveServerAdminTokenFromFlagSet(fs, *adminTokenFile, *adminToken)
	if err != nil {
		return serverCLIOptions{}, err
	}

	stateFileSet := visited["state-file"]
	trimmedStateFile := strings.TrimSpace(*stateFile)

	if *attach {
		if err := cli.RequireOnlyFlags(
			visited,
			"-attach",
			"attach", "admin", "admin-token", "admin-token-file",
			"admin-cert-pin", "state-file", "no-update-check", "tui",
		); err != nil {
			return serverCLIOptions{}, err
		}
		if tuiMode == tui.ModeOff {
			return serverCLIOptions{}, errors.New("-attach cannot be combined with -tui=off")
		}
		adminExplicit := visited["admin"]
		trimmedAdmin := strings.TrimSpace(*adminAddr)
		if adminExplicit && trimmedAdmin == "" {
			return serverCLIOptions{}, errors.New("-admin cannot be empty with -attach")
		}
		stateDisabled := stateFileSet && trimmedStateFile == ""
		if !adminExplicit && stateDisabled {
			return serverCLIOptions{}, errors.New("-attach requires -admin or a non-empty -state-file")
		}
		attachStatePath := trimmedStateFile
		if !stateDisabled && attachStatePath == "" {
			defaultState, derr := adminapi.DefaultStatePath(adminapi.ServerStateFile)
			if derr != nil && !adminExplicit {
				return serverCLIOptions{}, derr
			}
			attachStatePath = defaultState
		}
		trimmedAdminCertPin := strings.TrimSpace(*adminCertPin)
		if trimmedAdminCertPin != "" {
			parsedPin, perr := proto.ParseCertPin(trimmedAdminCertPin)
			if perr != nil {
				return serverCLIOptions{}, fmt.Errorf("invalid -admin-cert-pin: %w", perr)
			}
			trimmedAdminCertPin = parsedPin.String()
		}
		return serverCLIOptions{
			Config: server.Config{
				AdminAddr: trimmedAdmin,
			},
			Attach:              true,
			NoUpdateCheck:       *noUpdateCheck,
			AttachAdminExplicit: adminExplicit,
			AttachCertPin:       trimmedAdminCertPin,
			AttachToken:         resolvedAdminToken,
			AttachTokenExplicit: tokenExplicit,
			AttachStatePath:     attachStatePath,
			AttachStateDisabled: stateDisabled,
			TUIMode:             tuiMode,
		}, nil
	}
	if strings.TrimSpace(*adminCertPin) != "" {
		return serverCLIOptions{}, errors.New("-admin-cert-pin can only be used with -attach")
	}

	if strings.TrimSpace(*logLevel) == "" {
		return serverCLIOptions{}, errors.New("invalid -log-level: empty value")
	}
	resolvedStateFile := trimmedStateFile
	if stateFileSet && resolvedStateFile == "" && strings.TrimSpace(*adminAddr) != "" && adminapi.ValidateLoopbackAdminConfig(strings.TrimSpace(*adminAddr)) == nil {
		return serverCLIOptions{}, errors.New("local admin TLS requires a non-empty -state-file")
	}
	if !stateFileSet && strings.TrimSpace(*adminAddr) != "" {
		defaultState, derr := adminapi.DefaultStatePath(adminapi.ServerStateFile)
		if derr != nil {
			return serverCLIOptions{}, derr
		}
		resolvedStateFile = defaultState
	}
	checkStatePath := resolvedStateFile
	if checkStatePath == "" && !stateFileSet {
		if defaultState, derr := adminapi.DefaultStatePath(adminapi.ServerStateFile); derr == nil {
			checkStatePath = defaultState
		}
	}
	psk, err := cli.ResolveServerPSKFromFlagSet(fs, *pskFile, *pskStr)
	if err != nil {
		if len(visited) == 0 {
			if st, live, stateErr := liveRunningServerState(checkStatePath); stateErr != nil {
				return serverCLIOptions{}, stateErr
			} else if live {
				return serverCLIOptions{
					AlreadyRunning: &st,
					CheckStatePath: checkStatePath,
				}, nil
			}
		}
		return serverCLIOptions{}, err
	}
	if !visited["traffic-file"] && strings.TrimSpace(*replayFile) != "" {
		*trafficFile = strings.TrimSpace(*replayFile) + ".traffic.json"
	}
	cfg := server.Config{
		ListenAddr:   *listenAddr,
		PublicHost:   strings.TrimSpace(*publicHost),
		FallbackAddr: *fallbackAddr,
		StreamIdle:   streamIdle,
		BBR:          *bbr,
		PSK:          psk,
		CertFile:     *certFile,
		KeyFile:      *keyFile,
		AllowPrivate: *allowPrivate,
		ReplayFile:   *replayFile,
		TrafficFile:  *trafficFile,
		LogLevel:     strings.ToLower(strings.TrimSpace(*logLevel)),
		AdminAddr:    strings.TrimSpace(*adminAddr),
		AdminToken:   resolvedAdminToken,
		StateFile:    resolvedStateFile,
		Pprof:        *pprofEnabled,
	}
	if cfg.CertFile == "" && cfg.KeyFile == "" {
		cfg.AutoCertFile = defaultAutoCertFile
		cfg.AutoKeyFile = defaultAutoKeyFile
	}
	if err := cfg.Validate(); err != nil {
		return serverCLIOptions{}, err
	}
	return serverCLIOptions{
		Config:         cfg,
		Systemd:        *systemdMode,
		NoUpdateCheck:  *noUpdateCheck,
		PrintLink:      strings.TrimSpace(*printLink),
		TUIMode:        tuiMode,
		CheckStatePath: checkStatePath,
	}, nil
}

func initServer(args []string, errOut io.Writer, logger *log.Logger) (*server.Server, error) {
	cfg, err := parseServerArgs(args, errOut)
	if err != nil {
		return nil, err
	}
	return newServerWithConfig(cfg, logger)
}

func newServerWithConfig(cfg server.Config, logger *log.Logger) (*server.Server, error) {
	if logger != nil {
		cfg.Logger = logger
	} else {
		store, err := cli.NewLogStore(cfg.LogLevel, os.Stderr)
		if err != nil {
			return nil, err
		}
		store.Redactor().RegisterSecret(cfg.PSK)
		store.Redactor().RegisterSecretString(cfg.AdminToken)
		cfg.LogStore = store
	}
	return server.New(cfg)
}

func runServerUpdate(stdout, stderr io.Writer, sigCh <-chan os.Signal, deps serverRunnerDeps) int {
	ctx, cancel := cli.SignalContext(sigCh)
	defer cancel()
	role := updater.RoleServer
	if deps.unified {
		role = updater.RoleBroker
	}
	if err := deps.updaterRunner()(ctx, updater.Options{
		Role:           role,
		CurrentVersion: version.Version,
	}, stdout, "Restart the service manually when ready: sudo systemctl restart rdp-broker-server"); err != nil {
		fmt.Fprintf(stderr, "update: %s\n", cli.SanitizeError(nil, "", err))
		return 1
	}
	return 0
}

func runServer(args []string, stdout, stderr io.Writer, sigCh <-chan os.Signal) int {
	return runServerWithDeps(args, stdout, stderr, sigCh, serverRunnerDeps{})
}

// Run starts the server side of the unified executable. Foreground profiles
// store their automatic TLS identity in a private per-user directory.
func Run(args []string, identityDir string, serviceUpdater tui.UpdateService, sigCh <-chan os.Signal, settings *tui.SetupSession) int {
	if code, ok := platformCommand(args); ok {
		return code
	}
	return runServerWithDeps(args, os.Stdout, os.Stderr, sigCh, serverRunnerDeps{
		unified: true, identityDir: identityDir, serviceUpdater: serviceUpdater, settings: settings,
	})
}

func runServerWithDeps(args []string, stdout, stderr io.Writer, sigCh <-chan os.Signal, deps serverRunnerDeps) int {
	opts, err := parseServerCLI(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "init: %s\n", cli.SanitizeStartupError(err))
		return 1
	}
	if opts.Version {
		fmt.Fprintln(stdout, version.Format("rdp-broker-server"))
		return 0
	}
	if deps.identityDir != "" && opts.Config.AutoCertFile != "" {
		opts.Config.AutoCertFile = filepath.Join(deps.identityDir, defaultAutoCertFile)
		opts.Config.AutoKeyFile = filepath.Join(deps.identityDir, defaultAutoKeyFile)
	}
	updater.CleanupOldBinary("")
	if opts.Update {
		return runServerUpdate(stdout, stderr, sigCh, deps)
	}
	if opts.Attach {
		return runServerAttach(opts, stdout, stderr, sigCh, deps)
	}
	if opts.AlreadyRunning != nil {
		fmt.Fprintln(stderr, formatAlreadyRunningHint(*opts.AlreadyRunning))
		return 1
	}

	sanitizeServerErr := func(store *obs.LogStore, err error) string {
		if store != nil {
			return cli.SanitizeError(store, opts.Config.AdminToken, err)
		}
		var r obs.Redactor
		r.RegisterSecret(opts.Config.PSK)
		r.RegisterSecretString(opts.Config.AdminToken)
		return r.SanitizeError(err)
	}

	if opts.PrintLink != "" {
		pin, err := server.ResolveCertPin(opts.Config)
		if err != nil {
			fmt.Fprintf(stderr, "print-link: %s\n", sanitizeServerErr(nil, err))
			return 1
		}
		serverAddr, err := proto.ResolvePublicServerAddr(opts.PrintLink, opts.Config.ListenAddr)
		if err != nil {
			fmt.Fprintf(stderr, "print-link: %s\n", sanitizeServerErr(nil, err))
			return 1
		}
		uri, err := proto.FormatConnectionLink(proto.ConnectionLink{
			ServerAddr: serverAddr,
			PSK:        opts.Config.PSK,
			CertPins:   []proto.CertPin{pin},
		})
		if err != nil {
			fmt.Fprintf(stderr, "print-link: %s\n", sanitizeServerErr(nil, err))
			return 1
		}
		fmt.Fprintln(stdout, uri)
		return 0
	}

	if st, live, err := liveRunningServerState(opts.CheckStatePath); err != nil {
		fmt.Fprintf(stderr, "state: %s\n", sanitizeServerErr(nil, err))
		return 1
	} else if live {
		fmt.Fprintln(stderr, formatAlreadyRunningHint(st))
		return 1
	}

	useTUI := tui.ShouldEnableTUI(opts.TUIMode, stdout, stderr)
	var plainOut io.Writer = stderr
	if useTUI {
		plainOut = nil
	}
	store, err := cli.NewLogStore(opts.Config.LogLevel, plainOut)
	if err != nil {
		fmt.Fprintf(stderr, "init: %s\n", sanitizeServerErr(nil, err))
		return 1
	}
	store.Redactor().RegisterSecret(opts.Config.PSK)
	store.Redactor().RegisterSecretString(opts.Config.AdminToken)
	opts.Config.LogStore = store
	opts.Config.ListenTCP = deps.listenTCP
	if opts.Systemd {
		ctx, cancel := cli.SignalContext(sigCh)
		defer cancel()
		if err := runSystemd(ctx, opts.Config, args); err != nil {
			fmt.Fprintf(stderr, "systemd: %s\n", sanitizeServerErr(store, err))
			return 1
		}
		return 0
	}

	srv, err := server.New(opts.Config)
	if err != nil {
		fmt.Fprintf(stderr, "init: %s\n", sanitizeServerErr(store, err))
		return 1
	}
	if err := srv.Start(); err != nil {
		fmt.Fprintf(stderr, "start: %s\n", sanitizeServerErr(store, err))
		_ = srv.Close()
		return 1
	}

	exitCode := 0
	if useTUI {
		role := updater.RoleServer
		if deps.unified {
			role = updater.RoleBroker
		}
		ctx, cancel := cli.SignalOrDoneContext(sigCh, srv.Done())
		if err := deps.tuiRunner()(ctx, tui.NewLocalServerBackend(srv), tui.Options{
			Updater:       updater.New(updater.Options{Role: role, CurrentVersion: version.Version}),
			Unified:       deps.unified,
			Settings:      deps.settings,
			Output:        stdout,
			Version:       version.Version,
			NoUpdateCheck: opts.NoUpdateCheck,
		}); err != nil && ctx.Err() == nil {
			fmt.Fprintf(stderr, "tui: %s\n", sanitizeServerErr(store, err))
			exitCode = 1
		}
		cancel()
		store.SetPlainWriter(stderr)
	} else if sigCh != nil {
		select {
		case <-sigCh:
		case <-srv.Done():
		}
	}
	srv.LogStore().Logger("server").Info("[server] shutting down")
	_ = srv.Close()
	if err := srv.Err(); err != nil {
		fmt.Fprintf(stderr, "server: %s\n", sanitizeServerErr(store, err))
		return 1
	}
	return exitCode
}

func runServerAttach(opts serverCLIOptions, stdout, stderr io.Writer, sigCh <-chan os.Signal, deps serverRunnerDeps) int {
	remoteCfg, err := resolveAttachRemoteConfig(opts)
	if err != nil {
		fmt.Fprintf(stderr, "attach: %s\n", cli.SanitizeError(nil, opts.AttachToken, err))
		return 1
	}
	remote, err := tui.NewRemoteServerBackend(remoteCfg)
	if err != nil {
		fmt.Fprintf(stderr, "attach: %s\n", cli.SanitizeError(nil, remoteCfg.Token, err))
		return 1
	}
	defer remote.Close()

	ctx, cancel := cli.SignalContext(sigCh)
	defer cancel()

	initCtx, initCancel := context.WithTimeout(ctx, 2*time.Second)
	pollErr := remote.SyncStatus(initCtx)
	initCancel()
	if tui.IsRemoteAuthError(pollErr) {
		fmt.Fprintf(stderr, "attach: %s\n", cli.SanitizeError(remote.LogStore(), remoteCfg.Token, pollErr))
		return 1
	}

	upd := deps.serviceUpdater
	serviceUpdate := deps.serviceUpdater != nil
	if upd == nil {
		role := updater.RoleServer
		if deps.unified {
			role = updater.RoleBroker
		}
		upd = updater.New(updater.Options{Role: role, CurrentVersion: version.Version})
	}
	exitCode := 0
	if err := deps.tuiRunner()(ctx, remote, tui.Options{
		Unified:       deps.unified,
		Settings:      deps.settings,
		Output:        stdout,
		Version:       version.Version,
		NoUpdateCheck: opts.NoUpdateCheck,
		Updater:       upd,
		ServiceUpdate: serviceUpdate,
	}); err != nil && ctx.Err() == nil {
		fmt.Fprintf(stderr, "attach tui: %s\n", cli.SanitizeError(remote.LogStore(), remoteCfg.Token, err))
		exitCode = 1
	}
	return exitCode
}

func resolveAttachRemoteConfig(opts serverCLIOptions) (adminapi.ClientConfig, error) {
	cfg := adminapi.ClientConfig{
		AdminAddr:       opts.Config.AdminAddr,
		CertPin:         opts.AttachCertPin,
		ExplicitCertPin: opts.AttachCertPin != "",
		Token:           opts.AttachToken,
		ExplicitToken:   opts.AttachTokenExplicit,
	}
	if !opts.AttachStateDisabled {
		cfg.StateFile = opts.AttachStatePath
	}
	if !opts.AttachAdminExplicit && opts.AttachStatePath == "" {
		return adminapi.ClientConfig{}, errors.New("no running server state file path configured")
	}
	hydrated, err := adminapi.HydrateClientConfig(cfg)
	if err != nil {
		statePath := opts.AttachStatePath
		switch {
		case errors.Is(err, adminapi.ErrNoRuntimeState):
			return adminapi.ClientConfig{}, fmt.Errorf("no running server found at %q (start server with -admin or pass -admin <addr>)", statePath)
		case errors.Is(err, adminapi.ErrStaleRuntimeState):
			return adminapi.ClientConfig{}, fmt.Errorf("no running daemon / removed stale runtime state file %q (start server with -admin or pass -admin <addr>)", statePath)
		default:
			return adminapi.ClientConfig{}, fmt.Errorf("check runtime state %q: %w", statePath, err)
		}
	}
	return hydrated, nil
}

// Main is the legacy standalone entry point.
func Main() {
	ctx := make(chan os.Signal, 1)
	signal.Notify(ctx, os.Interrupt, syscall.SIGTERM)
	if code, ok := platformCommand(os.Args[1:]); ok {
		os.Exit(code)
	}
	os.Exit(runServer(os.Args[1:], os.Stdout, os.Stderr, ctx))
}
