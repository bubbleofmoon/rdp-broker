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
		{"--print-link=vpn.example", "-help"},
	} {
		origStderr := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan []byte, 1)
		go func() {
			data, _ := io.ReadAll(r)
			done <- data
		}()
		os.Stderr = w
		code, runErr := run(args, nil)
		_ = w.Close()
		os.Stderr = origStderr
		errOut := string(<-done)
		_ = r.Close()
		if code != 0 || runErr != nil || !strings.Contains(errOut, "-print-link") {
			t.Fatalf("server flag %v: code=%d err=%v stderr=%q", args, code, runErr, strings.TrimSpace(errOut))
		}
	}
	if code, err := run([]string{"uninstall=false", "--yes"}, nil); code == 0 || err == nil {
		t.Fatalf("uninstall=false was accepted: code=%d err=%v", code, err)
	}
}
