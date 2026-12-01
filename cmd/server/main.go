package main

import (
	"errors"
	"flag"
	"io"
	"log"
	"os"
	"os/signal"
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

func parseServerArgs(args []string, errOut io.Writer) (server.Config, error) {
	fs := flag.NewFlagSet("rdp-broker-server", flag.ContinueOnError)
	if errOut != nil {
		fs.SetOutput(errOut)
	}
	listenAddr := fs.String("listen", ":3389", "TCP+UDP listen address")
	fallbackAddr := fs.String("fallback", "127.0.0.1:33890", "Real xrdp decoy backend for active probes")
	pskStr := fs.String("psk", cli.DefaultDevPSK, "Pre-shared key (prefer -psk-file or RDP_BROKER_PSK)")
	pskFile := fs.String("psk-file", "", "Path to file containing pre-shared key (overrides -psk and RDP_BROKER_PSK)")
	certFile := fs.String("cert", "", "Optional TLS cert PEM (with -key; auto-persists ./rdp-broker-cert.pem if both omitted)")
	keyFile := fs.String("key", "", "Optional TLS key PEM (with -cert; auto-persists ./rdp-broker-key.pem if both omitted)")
	fecStr := fs.String("fec", proto.DefaultFEC, "Reed-Solomon FEC shards <data>:<parity> (0:0 disables FEC)")
	mbps := fs.Int("mbps", 50, "Max UDP KCP rate ceiling in Mbps (0 = unlimited)")
	udpPorts := fs.String("udp-ports", "", "Optional UDP port-hopping range <min>-<max> (empty disables hopping)")
	hopInterval := fs.Duration("hop-interval", proto.DefaultHopInterval, "UDP port-hopping bucket interval (1s..3600s)")
	allowPrivate := fs.Bool("allow-private", false, "Allow proxy egress to loopback/private/link-local targets (dev/test only)")
	replayFile := fs.String("replay-file", defaultReplayFile, "Path to persistent knock replay log (empty disables disk persistence)")
	logLevel := fs.String("log-level", "info", "Log verbosity: info or debug")
	adminAddr := fs.String("admin", "", "Optional read-only HTTP admin listen address (e.g. 127.0.0.1:9090)")
	adminToken := fs.String("admin-token", "", "Optional bearer token for -admin (required for non-loopback -admin binds)")
	pprofEnabled := fs.Bool("pprof", false, "Enable /debug/pprof/ on -admin (requires -admin)")
	if err := fs.Parse(args); err != nil {
		return server.Config{}, err
	}
	if strings.TrimSpace(*logLevel) == "" {
		return server.Config{}, errors.New("invalid -log-level: empty value")
	}
	if *fecStr == "" {
		return server.Config{}, errors.New("invalid -fec: empty value")
	}
	if *hopInterval == 0 {
		return server.Config{}, errors.New("invalid -hop-interval: must be non-zero (1s..3600s)")
	}
	psk, err := cli.ResolvePSKFromFlagSet(fs, *pskFile, *pskStr)
	if err != nil {
		return server.Config{}, err
	}
	cfg := server.Config{
		ListenAddr:   *listenAddr,
		FallbackAddr: *fallbackAddr,
		PSK:          psk,
		CertFile:     *certFile,
		KeyFile:      *keyFile,
		FEC:          *fecStr,
		UDPPorts:     *udpPorts,
		HopInterval:  *hopInterval,
		MaxMbps:      *mbps,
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
		return server.Config{}, err
	}
	return cfg, nil
}

func initServer(args []string, errOut io.Writer, logger *log.Logger) (*server.Server, error) {
	cfg, err := parseServerArgs(args, errOut)
	if err != nil {
		return nil, err
	}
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

func main() {
	srv, err := initServer(os.Args[1:], os.Stderr, nil)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		log.Fatalf("init: %v", err)
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("start: %v", err)
	}

	ctx := make(chan os.Signal, 1)
	signal.Notify(ctx, os.Interrupt, syscall.SIGTERM)
	<-ctx
	srv.LogStore().Logger("server").Info("[server] shutting down")
	_ = srv.Close()
}
