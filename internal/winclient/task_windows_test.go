package winclient_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/winclient"
)

// No system task or service calls. The scheduler records the adapter's
// real XML and the local processes use real runtime locks and mutual TLS.
type scheduler struct {
	t       *testing.T
	xml     []byte
	runs    int
	running atomic.Bool
	onRun   func()
}

func (s *scheduler) Run(ctx context.Context, name string, args ...string) autostart.CommandResult {
	if strings.EqualFold(filepath.Base(name), "powershell.exe") {
		state := "3"
		if s.running.Load() {
			state = "4"
		}
		return autostart.CommandResult{Output: []byte(state)}
	}
	if name != "schtasks.exe" || len(args) < 3 || args[2] != autostart.WindowsTaskName {
		s.t.Fatal("unexpected OS command")
	}
	switch args[0] {
	case "/Query":
		return autostart.CommandResult{Output: s.xml}
	case "/Create":
		if len(s.xml) != 0 {
			s.t.Fatal("registration was rewritten")
		}
		b, err := os.ReadFile(args[4])
		if err != nil {
			s.t.Fatal(err)
		}
		s.xml = b
	case "/Run":
		s.runs++
		if s.onRun != nil {
			s.onRun()
		}
	default:
		s.t.Fatal("unexpected scheduler command")
	}
	return autostart.CommandResult{}
}

func TestRecoverLoginClient(t *testing.T) {
	for _, scenario := range []string{"running", "stopped", "different-executable", "different-generation", "stop-rejected", "open-stopped", "not-ready"} {
		t.Run(scenario, func(t *testing.T) {
			root := testutil.ExecutableDir(t)
			t.Setenv("APPDATA", root)
			exe := filepath.Join(root, "rdp-broker.exe")
			for _, file := range []string{exe, filepath.Join(root, "rdp-broker-background.exe")} {
				if err := securefile.WriteOwnerOnlyFile(file, []byte("test image")); err != nil {
					t.Fatal(err)
				}
			}
			sch := &scheduler{t: t}
			mgr := autostart.New(autostart.Options{ExecPath: exe, Runner: sch})
			local, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			listen := local.Addr().String()
			path, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
			if err != nil {
				t.Fatal(err)
			}
			_, err = mgr.Enable(t.Context(), autostart.Config{SOCKSAddr: listen, PoolSize: 12, StreamIdle: "2h", AllowSave: true, CanonicalLink: "rdpbroker://local-only-fixture@127.0.0.1:1?pin=" + strings.Repeat("a", 64)})
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "not-ready" {
				local.Close()
				ctx, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
				defer cancel()
				task, err := mgr.LoginTask(ctx)
				if err != nil || task == nil {
					t.Fatal("registration not found")
				}
				if winclient.Start(ctx, task) == nil || sch.runs != 1 {
					t.Fatal("reported ready from the scheduler result alone")
				}
				return
			}
			var stopped atomic.Int32
			var queries atomic.Int32
			start := func() *adminapi.Host {
				id := adminapi.ExecutableID(exe)
				if scenario == "different-executable" {
					id = "other"
				}
				var h *adminapi.Host
				var err error
				h, err = adminapi.NewHost(adminapi.HostConfig{
					Addr: "127.0.0.1:0", LoopbackOnly: true, LocalMutualTLS: true, Token: "test-only-credential",
					StateFile: path, BuildState: func(addr, scheme string) adminapi.RuntimeState {
						return adminapi.RuntimeState{AdminAddr: addr, AdminScheme: scheme, Token: "test-only-credential", ExecID: id, SOCKSAddr: listen, PID: os.Getpid(), StartedAt: time.Now().UTC()}
					}, RegisterRoutes: func(m *http.ServeMux) {
						m.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
							queries.Add(1)
							adminapi.WriteJSON(w, 200, map[string]string{"socks_addr": listen})
						})
						m.HandleFunc("/api/v1/shutdown", func(w http.ResponseWriter, r *http.Request) {
							if scenario == "stop-rejected" {
								adminapi.WriteError(w, http.StatusConflict, "busy")
								return
							}
							stopped.Add(1)
							adminapi.WriteJSON(w, 200, struct{}{})
							go func() { local.Close(); sch.running.Store(false); _ = h.Close() }()
						})
					}})
				if err != nil {
					t.Fatal(err)
				}
				if err := h.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = h.Close() })
				return h
			}
			if scenario == "open-stopped" {
				local.Close()
				task, err := mgr.LoginTask(t.Context())
				if err != nil || task == nil {
					t.Fatal("existing task was not identified")
				}
				sch.onRun = func() {
					running, err := net.Listen("tcp", listen)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { running.Close() })
					sch.running.Store(true)
					start()
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				for range 2 {
					if err := winclient.Start(ctx, task); err != nil {
						t.Fatal(err)
					}
				}
				if sch.runs != 1 || queries.Load() != 2 || stopped.Load() != 0 {
					t.Fatal("two opens must reuse one authenticated daemon")
				}
				return
			}
			sch.running.Store(scenario != "stopped")
			h := start()
			active, err := winclient.Running(t.Context(), mgr)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "stopped" || scenario == "different-executable" {
				if active != nil || sch.runs != 0 || stopped.Load() != 0 {
					t.Fatal("selected unmanaged process")
				}
				return
			}
			if active == nil {
				t.Fatal("missing running login task")
			}
			if scenario == "stop-rejected" {
				digest, err := active.PauseForInstall(t.Context())
				if err == nil || digest != "" || sch.runs != 0 || stopped.Load() != 0 {
					t.Fatal("failed prepare allowed an unintended start")
				}
				if _, err := adminapi.LookupLiveRuntimeState(path); err != nil {
					t.Fatal("original client lost after failed prepare")
				}
				return
			}
			if scenario == "different-generation" {
				_ = h.Close()
				start()
				if active.Restart() == nil || sch.runs != 0 || stopped.Load() != 0 {
					t.Fatal("touched replacement client")
				}
				return
			}
			sch.onRun = func() {
				newLocal, err := net.Listen("tcp", listen)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { newLocal.Close() })
				sch.running.Store(true)
				start()
			}
			if err := active.Restart(); err != nil {
				t.Fatal(err)
			}
			if stopped.Load() != 1 || sch.runs != 1 || queries.Load() < 3 {
				t.Fatal("expected one verified restart")
			}
			if _, err := adminapi.LookupLiveRuntimeState(path); err != nil {
				t.Fatal("missing restored client state")
			}
		})
	}
}

// This fixture is registered by scripts/test_windows_task_repair.ps1.
// Ordinary workstation tests use the scheduler double above.
func TestHostedOpenStoppedLoginTask(t *testing.T) {
	if os.Getenv("RDP_BROKER_TEST_LOGIN_OPEN") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("requires an isolated, preconfigured Windows runner")
	}
	root, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	mgr := autostart.New(autostart.Options{ExecPath: filepath.Join(root, "rdp-broker", "rdp-broker.exe")})
	path, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adminapi.LookupLiveRuntimeState(path); !errors.Is(err, adminapi.ErrNoRuntimeState) {
		t.Fatal("unexpected running client")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	task, err := mgr.LoginTask(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if task == nil || task.PoolSize != 13 || task.StreamIdle != "2h" {
		t.Fatal("expected the hosted fixture registration")
	}
	var previous int
	for range 2 {
		if err := winclient.Start(ctx, task); err != nil {
			t.Fatal(err)
		}
		st, err := adminapi.LookupLiveRuntimeState(path)
		if err != nil || st.PID <= 0 || st.SOCKSAddr != task.Address || previous != 0 && previous != st.PID {
			t.Fatal("dashboard did not reuse the running task")
		}
		previous = st.PID
	}
}
