package clientcmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
)

func isolateUpdateHome(t *testing.T) profile.Store {
	t.Helper()
	root := testutil.ExecutableDir(t)
	for _, name := range []string{"XDG_CONFIG_HOME", "APPDATA", "HOME"} {
		t.Setenv(name, root)
	}
	t.Setenv("RDP_BROKER_LINK", "")
	store, err := profile.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// Changing APPDATA cannot isolate the Windows service's machine-wide state.
func noUpdateService() (adminapi.RuntimeState, error) {
	return adminapi.RuntimeState{}, adminapi.ErrNoRuntimeState
}

func TestUpdateCommandServiceFailureDoesNotFallBack(t *testing.T) {
	isolateUpdateHome(t)
	lookups, updates := 0, 0
	deps := clientRunnerDeps{
		updateService: func() (adminapi.RuntimeState, error) {
			lookups++
			return adminapi.RuntimeState{}, errors.New("service unavailable")
		},
		runUpdater: func(_ context.Context, opts updater.Options, _ io.Writer, _ string) error {
			updates++
			if opts.SOCKSAddr != "127.0.0.1:43612" {
				t.Fatal("unverified service fell back to a different update route")
			}
			return nil
		},
	}
	if runClientWithDeps([]string{"-update"}, io.Discard, io.Discard, nil, deps) == 0 || lookups != 1 || updates != 0 {
		t.Fatal("an unavailable service must block the update")
	}
	if runClientWithDeps([]string{"-update", "-socks", "127.0.0.1:43612"}, io.Discard, io.Discard, nil, deps) != 0 || lookups != 1 || updates != 1 {
		t.Fatal("explicit route should not consult the service")
	}
}

func TestUpdateCommandUsesLiveDaemon(t *testing.T) {
	isolateUpdateHome(t)
	path, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
	if err != nil {
		t.Fatal(err)
	}
	cl := client.New(client.Config{ServerAddr: "127.0.0.1:1", PSK: []byte("update-route-test"), Insecure: true,
		SOCKSAddr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0", StateFile: path, LogStore: obs.NewLogStore(obs.LogStoreOptions{})})
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	for _, override := range []string{"", "127.0.0.1:43612"} {
		args := []string{"-update"}
		want := cl.Addr().String()
		if override != "" {
			args = append(args, "-socks", override)
			want = override
		}
		calls := 0
		deps := clientRunnerDeps{updateService: noUpdateService, unified: true, runUpdater: func(ctx context.Context, opts updater.Options, _ io.Writer, _ string) error {
			calls++
			if opts.SOCKSAddr != want || opts.AllowDirectFallback || opts.Role != updater.RoleBroker {
				t.Fatalf("unexpected updater route %q (want %q), fallback=%v role=%s", opts.SOCKSAddr, want, opts.AllowDirectFallback, opts.Role)
			}
			return errors.New("test route unavailable")
		}}
		var stderr bytes.Buffer
		code := runClientWithDeps(args, io.Discard, &stderr, nil, deps)
		if code != 1 || calls != 1 || !strings.Contains(stderr.String(), "test route unavailable") || !strings.Contains(stderr.String(), "retry") {
			t.Fatalf("exit=%d calls=%d stderr=%q", code, calls, stderr.String())
		}
	}
}

func TestUpdateCommandRejectsUntrustedLocalState(t *testing.T) {
	store := isolateUpdateHome(t)
	path, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "test-private-update-credential"
	lease, err := adminapi.AcquireRuntimeState(path, adminapi.RuntimeState{AdminAddr: "127.0.0.1:1", Token: secret, SOCKSAddr: "127.0.0.1:1080"})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	deps := clientRunnerDeps{updateService: noUpdateService, runUpdater: func(context.Context, updater.Options, io.Writer, string) error {
		t.Fatal("unsafe metadata must not select a listener or fall back to direct")
		return nil
	}}
	var stderr bytes.Buffer
	if code := runClientWithDeps([]string{"-update"}, io.Discard, &stderr, nil, deps); code == 0 || strings.Contains(stderr.String(), secret) {
		t.Fatalf("invalid live state: exit=%d", code)
	}
	if err := lease.Release(); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(store.LinkPath(), []byte("rdpbroker://"+secret+"@localhost:3389")); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := runClientWithDeps([]string{"-update"}, io.Discard, &stderr, nil, deps); code == 0 || strings.Contains(stderr.String(), secret) {
		t.Fatalf("invalid saved link: exit=%d", code)
	}
}

func TestUpdateCommandNoClientUsesSystemNetwork(t *testing.T) {
	store := isolateUpdateHome(t)
	state, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(state, []byte(`{"pid":1234,"admin_addr":"127.0.0.1:1234","token":"old","socks_addr":"127.0.0.1:45678"}`)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	deps := clientRunnerDeps{updateService: noUpdateService, runUpdater: func(_ context.Context, opt updater.Options, _ io.Writer, _ string) error {
		if opt.SOCKSAddr != "" {
			t.Fatalf("used stale or guessed address: %s", opt.SOCKSAddr)
		}
		calls++
		return nil
	}}
	if runClientWithDeps([]string{"-update"}, io.Discard, io.Discard, nil, deps) != 0 {
		t.Fatal("unconfigured update failed")
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("stale state left on disk")
	}
	if err := store.Save(profile.Settings{Mode: profile.Server, Host: "localhost", Port: 3389}, ""); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(filepath.Join(store.Dir, "client.link"), []byte("inactive")); err != nil {
		t.Fatal(err)
	}
	if runClientWithDeps([]string{"-update"}, io.Discard, io.Discard, nil, deps) != 0 || calls != 2 {
		t.Fatal("server profile consulted an inactive client link")
	}
}
