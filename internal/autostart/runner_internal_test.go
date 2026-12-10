package autostart

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestAutostartRunnerEnvHelper(t *testing.T) {
	if os.Getenv("TEST_AUTOSTART_RUNNER_CHECK") != "1" {
		return
	}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(strings.ToUpper(kv), "RDP_BROKER_") {
			os.Stderr.WriteString("LEAKED:" + kv + "\n")
			os.Exit(2)
		}
	}
	os.Exit(0)
}

func TestExecCommandRunnerStripsRDPBrokerEnv(t *testing.T) {
	t.Setenv("RDP_BROKER_LINK", "rdpbroker://secret@203.0.113.10:3389?pin=0123")
	t.Setenv("RDP_BROKER_PSK", "secret-psk")
	t.Setenv("RDP_BROKER_ADMIN_TOKEN", "secret-admin")
	t.Setenv("TEST_AUTOSTART_RUNNER_CHECK", "1")

	res := (execCommandRunner{}).Run(context.Background(), os.Args[0], "-test.run=^TestAutostartRunnerEnvHelper$")
	if res.Err != nil || res.ExitCode != 0 {
		t.Fatalf("execCommandRunner failed or leaked RDP_BROKER_* env: code=%d err=%v out=%s", res.ExitCode, res.Err, res.Output)
	}
}
