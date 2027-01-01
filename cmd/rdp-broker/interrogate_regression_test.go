package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func captureStdoutPipe(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = orig }()
	fn()
	_ = w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestLegacyBinaryNameVersionDispatch(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	for _, bin := range []string{"rdp-broker-server", "rdp-broker-client"} {
		os.Args = []string{bin, "-version"}
		out := captureStdoutPipe(t, func() {
			_, _ = run([]string{"-version"}, nil)
		})
		if _, _, _, ok := version.Parse(out, bin); !ok {
			t.Fatalf("%s -version printed %q, failed version.Parse", bin, strings.TrimSpace(out))
		}
	}
}

func TestServerFlagsNormalizedRouting(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"rdp-broker"}
	for _, args := range [][]string{
		{"-listen=:3389", "-help"},
		{"--listen", ":3389", "-help"},
		{"-public-host=vpn.example", "-help"},
		{"--print-link", "-help"},
	} {
		origStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = w
		_, _ = run(args, nil)
		_ = w.Close()
		os.Stderr = origStderr
		errOut, _ := io.ReadAll(r)
		if strings.Contains(string(errOut), "flag provided but not defined") {
			t.Fatalf("server flag %v misrouted to clientcmd: %s", args, strings.TrimSpace(string(errOut)))
		}
	}
}
