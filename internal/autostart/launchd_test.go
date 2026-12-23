package autostart_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestLaunchAgentOwnershipAndSystemState(t *testing.T) {
	dir := testutil.ExecutableDir(t)
	var denied, overrides string
	r := &fakeRunner{handler: func(_ string, args []string) autostart.CommandResult {
		if args[0] == denied {
			return autostart.CommandResult{ExitCode: 5, Err: errors.New("denied")}
		}
		if args[0] == "print-disabled" {
			return autostart.CommandResult{Output: []byte(overrides)}
		}
		return autostart.CommandResult{}
	}}
	manager := func(name string) *autostart.Manager {
		return autostart.New(autostart.Options{
			OS: "darwin", UID: "501", Runner: r, HomeDir: filepath.Join(dir, "home"),
			ConfigDir: filepath.Join(dir, "cfg"), ExecPath: writeTestExecutable(t, filepath.Join(dir, name)),
		})
	}
	first := manager("first & current")
	ctx := t.Context()
	st, err := first.Disable(ctx)
	if err != nil || len(r.calls) != 0 {
		t.Fatalf("missing agent must not modify launchd: %v %v", r.calls, err)
	}
	cfg := autostart.Config{CanonicalLink: testSampleLink, AllowSave: true, SOCKSAddr: autostart.DefaultSOCKSAddr}
	denied = "enable"
	if _, err := first.Enable(ctx, cfg); err == nil {
		t.Fatal("ignored enable failure")
	}
	if _, err := os.Stat(st.ConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("left a new login agent after denied registration")
	}
	denied = ""
	st, err = first.Enable(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	const label = `"com.bubbleofmoon.rdp-broker-client"`
	for _, value := range []string{"true", "disabled"} {
		overrides = "disabled services = {\n\t" + label + " => " + value + "\n}\n"
		if got, err := first.Status(ctx); err != nil || got.Enabled {
			t.Fatalf("ignored system override %s: %+v %v", value, got, err)
		}
	}
	overrides = "disabled services = {\n\t" + label + " => enabled\n}\n"
	if got, err := first.Status(ctx); err != nil || !got.Enabled {
		t.Fatalf("got %+v %v", got, err)
	}
	denied = "print-disabled"
	if _, err := first.Status(ctx); err == nil {
		t.Fatal("unknown status reported as enabled")
	}
	other := manager("other")
	r.calls = nil
	if _, err := other.Enable(ctx, cfg); err == nil {
		t.Fatal("overwrote another install's job")
	}
	if _, err := other.Disable(ctx); err == nil {
		t.Fatal("removed another install's job")
	}
	if len(r.calls) != 0 {
		t.Fatal("touched launchd before checking ownership")
	}
	r.calls = nil
	if err := first.RemoveLoginAgent(ctx); err == nil || len(r.calls) != 1 || r.calls[0].args[0] != "print" {
		t.Fatalf("must not unload a job without proof of ownership: %v", r.calls)
	}
	denied = "disable"
	if _, err := first.Disable(ctx); err == nil {
		t.Fatal("ignored disable failure")
	}
	if _, err := os.Stat(st.ConfigPath); err != nil {
		t.Fatal("lost registration after failed disable")
	}
	denied = ""
	r.handler = func(_ string, args []string) autostart.CommandResult {
		if args[0] == "print" {
			return autostart.CommandResult{ExitCode: 113}
		}
		return autostart.CommandResult{}
	}
	if err := first.RemoveLoginAgent(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestLaunchAgentSupervisesOnlyTheLoadedDefaultLink(t *testing.T) {
	root := testutil.ExecutableDir(t)
	exe := writeTestExecutable(t, filepath.Join(root, "rdp-broker"))
	canonical, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	var printed string
	runner := &fakeRunner{handler: func(_ string, args []string) autostart.CommandResult {
		if args[0] == "print" {
			return autostart.CommandResult{Output: []byte(printed)}
		}
		return autostart.CommandResult{}
	}}
	m := autostart.New(autostart.Options{OS: "darwin", ExecPath: exe, HomeDir: filepath.Join(root, "user"), Runner: runner, UID: "501"})
	cfg := autostart.Config{CanonicalLink: testSampleLink, AllowSave: true, SOCKSAddr: autostart.DefaultSOCKSAddr}
	st, err := m.Enable(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	job := "path = " + st.ConfigPath + "\nprogram = " + canonical + "\npid = 123\n"
	printed = job
	if !m.SupervisesDefaultLink(t.Context(), 123) || m.SupervisesDefaultLink(t.Context(), 456) {
		t.Fatal("wrong process identity")
	}
	for _, other := range []string{"pid = 123\n", "path = elsewhere\n" + job, "program = elsewhere\n" + job} {
		printed = other
		if m.SupervisesDefaultLink(t.Context(), 123) {
			t.Fatal("accepted a different loaded launch agent with the same PID")
		}
	}
	printed = job
	cfg.LinkFilePath = filepath.Join(root, "private.link")
	if err := securefile.WriteOwnerOnlyFile(cfg.LinkFilePath, []byte(testSampleLink)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Enable(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if m.SupervisesDefaultLink(t.Context(), 123) {
		t.Fatal("a custom link does not reload client.link")
	}
}

func TestLaunchAgentDeclinesRedirectedLog(t *testing.T) {
	dir := testutil.ExecutableDir(t)
	home := filepath.Join(dir, "home")
	logs := filepath.Join(home, "Library", "Logs")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "unrelated")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(logs, "rdp-broker-client.err.log")); err != nil {
		t.Skipf("symlink not available: %v", err)
	}
	r := &fakeRunner{}
	mgr := autostart.New(autostart.Options{
		OS: "darwin", UID: "501", Runner: r, HomeDir: home,
		ConfigDir: filepath.Join(dir, "cfg"), ExecPath: writeTestExecutable(t, filepath.Join(dir, "rdp-broker")),
	})
	if _, err := mgr.Enable(t.Context(), autostart.Config{CanonicalLink: testSampleLink, AllowSave: true,
		SOCKSAddr: autostart.DefaultSOCKSAddr}); err == nil || len(r.calls) != 0 {
		t.Fatal("registered a job with redirected log output")
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "keep" {
		t.Fatal("modified external file")
	}
}
