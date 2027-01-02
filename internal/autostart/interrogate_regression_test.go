package autostart_test

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestSchtasksQueryFailureFailsClosed(t *testing.T) {
	for _, tc := range []struct{ label, detail string }{
		{"English", "ERROR: Access is denied."},
		{"Chinese", "错误: 拒绝访问。"},
		{"RPC", "ERROR: The RPC server is unavailable."},
		{"Unknown", "ERROR: Something unexpected happened."},
	} {
		t.Run(tc.label, func(t *testing.T) {
			runner := &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
				if name != "schtasks.exe" || len(args) == 0 || args[0] != "/Query" {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				return autostart.CommandResult{ExitCode: 1, Err: errors.New("exit status 1"), Output: []byte(tc.detail)}
			}}
			mgr := autostart.New(autostart.Options{OS: "windows", ConfigDir: t.TempDir(), Runner: runner})
			if _, err := mgr.Apply(t.Context(), autostart.Config{Mode: autostart.ModeOff}); err == nil {
				t.Fatalf("%s: expected error for non-not-found /Query failure", tc.label)
			}
		})
	}
}

func TestSchtasksDisableOwnershipAndDisabledOwnedTask(t *testing.T) {
	root := testutil.ExecutableDir(t)
	ownExe := writeTestExecutable(t, filepath.Join(root, "own", "rdp-broker.exe"))
	ownLauncher := writeTestExecutable(t, filepath.Join(root, "own", "rdp-broker-background.exe"))
	foreignExe := writeTestExecutable(t, filepath.Join(root, "other-install", "rdp-broker-background.exe"))

	makeXML := func(cmd, enabled string) string {
		return `<?xml version="1.0" encoding="UTF-16"?><Task><Settings><Enabled>` + enabled + `</Enabled></Settings><Actions><Exec><Command>` + cmd + `</Command></Exec></Actions></Task>`
	}

	t.Run("refuses_relative_command_task", func(t *testing.T) {
		deleted := false
		runner := &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
			if name == "schtasks.exe" && args[0] == "/Query" {
				return autostart.CommandResult{Output: []byte(makeXML("rdp-broker.exe", "true"))}
			}
			if name == "schtasks.exe" && args[0] == "/Delete" {
				deleted = true
			}
			return autostart.CommandResult{}
		}}
		mgr := autostart.New(autostart.Options{OS: "windows", Runner: runner, ExecPath: ownExe, UID: testTaskSID})
		if _, err := mgr.Disable(context.Background()); err == nil {
			t.Fatal("expected error refusing relative command task")
		}
		if deleted {
			t.Fatal("deleted task with relative command path")
		}
	})

	t.Run("refuses_foreign_task", func(t *testing.T) {
		deleted := false
		runner := &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
			if name == "schtasks.exe" && args[0] == "/Query" {
				return autostart.CommandResult{Output: []byte(makeXML(foreignExe, "true"))}
			}
			if name == "schtasks.exe" && args[0] == "/Delete" {
				deleted = true
			}
			return autostart.CommandResult{}
		}}
		mgr := autostart.New(autostart.Options{OS: "windows", Runner: runner, ExecPath: ownExe, UID: testTaskSID})
		if _, err := mgr.Disable(context.Background()); err == nil {
			t.Fatal("expected error refusing foreign task")
		}
		if deleted {
			t.Fatal("deleted foreign task")
		}
	})

	t.Run("deletes_owned_disabled_task", func(t *testing.T) {
		deleted := false
		runner := &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
			if name == "schtasks.exe" && args[0] == "/Query" {
				return autostart.CommandResult{Output: []byte(makeXML(ownLauncher, "false"))}
			}
			if name == "schtasks.exe" && args[0] == "/Delete" {
				deleted = true
			}
			return autostart.CommandResult{}
		}}
		mgr := autostart.New(autostart.Options{OS: "windows", Runner: runner, ExecPath: ownExe, UID: testTaskSID})
		if _, err := mgr.Disable(context.Background()); err != nil {
			t.Fatalf("Disable owned disabled task: %v", err)
		}
		if !deleted {
			t.Fatal("expected owned disabled task to be deleted")
		}
	})

	t.Run("enable_refuses_foreign_task_without_writing_link", func(t *testing.T) {
		created := false
		runner := &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
			if name == "schtasks.exe" && args[0] == "/Query" {
				return autostart.CommandResult{Output: []byte(makeXML(foreignExe, "true"))}
			}
			if name == "schtasks.exe" && args[0] == "/Create" {
				created = true
			}
			return autostart.CommandResult{}
		}}
		cfgDir := filepath.Join(root, "enable-cfg")
		mgr := autostart.New(autostart.Options{OS: "windows", Runner: runner, ExecPath: ownExe, ConfigDir: cfgDir, UID: testTaskSID})
		if _, err := mgr.Enable(context.Background(), autostart.Config{
			SOCKSAddr:     autostart.DefaultSOCKSAddr,
			CanonicalLink: testSampleLink,
			AllowSave:     true,
		}); err == nil {
			t.Fatal("expected Enable to refuse overwriting foreign task")
		}
		if created {
			t.Fatal("Enable invoked /Create over foreign task")
		}
	})

	t.Run("refuses_multi_action_and_non_exec_tasks", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			xml  string
		}{
			{
				name: "extra_exec_action_enabled",
				xml:  `<?xml version="1.0" encoding="UTF-16"?><Task><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>` + ownLauncher + `</Command></Exec><Exec><Command>` + foreignExe + `</Command></Exec></Actions></Task>`,
			},
			{
				name: "extra_exec_action_disabled",
				xml:  `<?xml version="1.0" encoding="UTF-16"?><Task><Settings><Enabled>false</Enabled></Settings><Actions><Exec><Command>` + ownLauncher + `</Command></Exec><Exec><Command>` + foreignExe + `</Command></Exec></Actions></Task>`,
			},
			{
				name: "com_handler_action_disabled",
				xml:  `<?xml version="1.0" encoding="UTF-16"?><Task><Settings><Enabled>false</Enabled></Settings><Actions><ComHandler><ClassId>{00000000-0000-0000-0000-000000000000}</ClassId></ComHandler></Actions></Task>`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mutated := false
				runner := &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
					if name == "schtasks.exe" && args[0] == "/Query" {
						return autostart.CommandResult{Output: []byte(tc.xml)}
					}
					if name == "schtasks.exe" && (args[0] == "/Delete" || args[0] == "/Create") {
						mutated = true
					}
					return autostart.CommandResult{}
				}}
				mgr := autostart.New(autostart.Options{OS: "windows", Runner: runner, ExecPath: ownExe, ConfigDir: filepath.Join(root, "multi-"+tc.name), UID: testTaskSID})
				if _, err := mgr.Disable(context.Background()); err == nil {
					t.Fatalf("%s: expected Disable to refuse ambiguous task", tc.name)
				}
				if _, err := mgr.Enable(context.Background(), autostart.Config{
					SOCKSAddr:     autostart.DefaultSOCKSAddr,
					CanonicalLink: testSampleLink,
					AllowSave:     true,
				}); err == nil {
					t.Fatalf("%s: expected Enable to refuse ambiguous task", tc.name)
				}
				if mutated {
					t.Fatalf("%s: mutated ambiguous task", tc.name)
				}
			})
		}
	})

	t.Run("rejects_junction_link_file_windows", func(t *testing.T) {
		if filepath.Separator != '\\' {
			t.Skip("Windows-only junction test")
		}
		realDir := filepath.Join(root, "real-secrets")
		if _, err := securefile.EnsurePrivateDir(realDir); err != nil {
			t.Fatal(err)
		}
		if err := securefile.WriteOwnerOnlyFile(filepath.Join(realDir, "client.link"), []byte(testSampleLink+"\n")); err != nil {
			t.Fatal(err)
		}
		juncDir := filepath.Join(root, "junc-secrets")
		if out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", juncDir, realDir).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v (%s)", err, out)
		}
		mgr := autostart.New(autostart.Options{
			OS: "windows",
			Runner: &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
				if name == "schtasks.exe" && len(args) > 0 && args[0] == "/Query" {
					return autostart.CommandResult{ExitCode: 1, Output: []byte("ERROR: The system cannot find the file specified.")}
				}
				return autostart.CommandResult{}
			}},
			ExecPath:  ownExe,
			ConfigDir: filepath.Join(root, "cfg"),
			UID:       testTaskSID,
		})
		_, err := mgr.Enable(context.Background(), autostart.Config{
			SOCKSAddr:    autostart.DefaultSOCKSAddr,
			LinkFilePath: filepath.Join(juncDir, "client.link"),
		})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected junction rejection error, got: %v", err)
		}
	})
}
