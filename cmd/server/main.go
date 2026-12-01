package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

const (
	defaultAutoCertFile = "rdp-broker-cert.pem"
	defaultAutoKeyFile  = "rdp-broker-key.pem"
	defaultReplayFile   = "./rdp-broker-replay.log"
)

type serverCLIOptions struct {
	Config    server.Config
	PrintLink string
}

func parseServerArgs(args []string, errOut io.Writer) (server.Config, error) {
	opts, err := parseServerCLI(args, errOut)
	if err != nil {
		return server.Config{}, err
	}
	return opts.Config, nil
}

func parseServerCLI(args []string, errOut io.Writer) (serverCLIOptions, error) {
	fs := flag.NewFlagSet("rdp-broker-server", flag.ContinueOnError)
	if errOut != nil {
		fs.SetOutput(errOut)
	}
	listenAddr := fs.String("listen", ":3389", "TCP listen address")
	fallbackAddr := fs.String("fallback", "127.0.0.1:33890", "Real xrdp decoy backend for active probes")
	pskStr := fs.String("psk", cli.DefaultDevPSK, "Pre-shared key (prefer -psk-file or RDP_BROKER_PSK)")
	pskFile := fs.String("psk-file", "", "Path to file containing pre-shared key (overrides -psk and RDP_BROKER_PSK)")
	certFile := fs.String("cert", "", "Optional TLS cert PEM (with -key; auto-persists ./rdp-broker-cert.pem if both omitted)")
	keyFile := fs.String("key", "", "Optional TLS key PEM (with -cert; auto-persists ./rdp-broker-key.pem if both omitted)")
	allowPrivate := fs.Bool("allow-private", false, "Allow proxy egress to loopback/private/link-local targets (dev/test only)")
	replayFile := fs.String("replay-file", defaultReplayFile, "Path to persistent knock replay log (empty disables disk persistence)")
	logLevel := fs.String("log-level", "info", "Log verbosity: info or debug")
	adminAddr := fs.String("admin", "", "Optional read-only HTTP admin listen address (e.g. 127.0.0.1:9090)")
	adminToken := fs.String("admin-token", "", "Optional bearer token for -admin (required for non-loopback -admin binds)")
	pprofEnabled := fs.Bool("pprof", false, "Enable /debug/pprof/ on -admin (requires -admin)")
	printLink := fs.String("print-link", "", "Print single-line rdpbroker:// share link for <host[:port]> to stdout and exit")
	if err := fs.Parse(args); err != nil {
		return serverCLIOptions{}, err
	}
	if strings.TrimSpace(*logLevel) == "" {
		return serverCLIOptions{}, errors.New("invalid -log-level: empty value")
	}
	psk, err := cli.ResolvePSKFromFlagSet(fs, *pskFile, *pskStr)
	if err != nil {
		return serverCLIOptions{}, err
	}
	cfg := server.Config{
		ListenAddr:   *listenAddr,
		FallbackAddr: *fallbackAddr,
		PSK:          psk,
		CertFile:     *certFile,
		KeyFile:      *keyFile,
		AllowPrivate: *allowPrivate,
		ReplayFile:   *replayFile,
		LogLevel:     strings.ToLower(strings.TrimSpace(*logLevel)),
		AdminAddr:    strings.TrimSpace(*adminAddr),
		AdminToken:   *adminToken,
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
		Config:    cfg,
		PrintLink: strings.TrimSpace(*printLink),
	}, nil
}

func resolvePublicServerAddr(publicHostPort, listenAddr string) (string, error) {
	raw := strings.TrimSpace(publicHostPort)
	if raw == "" {
		return "", errors.New("empty -print-link host")
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		if strings.TrimSpace(host) == "" {
			return "", fmt.Errorf("invalid -print-link %q: empty host", publicHostPort)
		}
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid -print-link port %q", port)
		}
		return net.JoinHostPort(host, port), nil
	}

	port := "3389"
	if _, listenPort, err := net.SplitHostPort(strings.TrimSpace(listenAddr)); err == nil {
		if p, perr := strconv.Atoi(listenPort); perr == nil && p >= 1 && p <= 65535 {
			port = listenPort
		}
	}
	host := strings.Trim(raw, "[]")
	if host == "" {
		return "", fmt.Errorf("invalid -print-link %q: empty host", publicHostPort)
	}
	return net.JoinHostPort(host, port), nil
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
		store := obs.NewLogStore(obs.LogStoreOptions{
			LevelString: cfg.LogLevel,
			PlainWriter: os.Stderr,
		})
		store.Redactor().RegisterSecret(cfg.PSK)
		store.Redactor().RegisterSecretString(cfg.AdminToken)
		cfg.LogStore = store
	}
	return server.New(cfg)
}

func runServer(args []string, stdout, stderr io.Writer, sigCh <-chan os.Signal) int {
	opts, err := parseServerCLI(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "init: %v\n", err)
		return 1
	}

	if opts.PrintLink != "" {
		pin, err := server.ResolveCertPin(opts.Config)
		if err != nil {
			fmt.Fprintf(stderr, "print-link: %v\n", err)
			return 1
		}
		serverAddr, err := resolvePublicServerAddr(opts.PrintLink, opts.Config.ListenAddr)
		if err != nil {
			fmt.Fprintf(stderr, "print-link: %v\n", err)
			return 1
		}
		uri, err := proto.FormatConnectionLink(proto.ConnectionLink{
			ServerAddr: serverAddr,
			PSK:        opts.Config.PSK,
			CertPins:   []proto.CertPin{pin},
		})
		if err != nil {
			fmt.Fprintf(stderr, "print-link: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, uri)
		return 0
	}

	srv, err := newServerWithConfig(opts.Config, nil)
	if err != nil {
		fmt.Fprintf(stderr, "init: %v\n", err)
		return 1
	}
	if err := srv.Start(); err != nil {
		fmt.Fprintf(stderr, "start: %v\n", err)
		return 1
	}

	if sigCh != nil {
		<-sigCh
	}
	srv.LogStore().Logger("server").Info("[server] shutting down")
	_ = srv.Close()
	return 0
}

func main() {
	ctx := make(chan os.Signal, 1)
	signal.Notify(ctx, os.Interrupt, syscall.SIGTERM)
	os.Exit(runServer(os.Args[1:], os.Stdout, os.Stderr, ctx))
}
