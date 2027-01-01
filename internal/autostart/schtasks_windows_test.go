package autostart_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"golang.org/x/sys/windows"
)

// Opt in on a non-elevated Windows desktop. Test the real XML importer with
// an isolated name and an inert action. Never replace or run a user's task.
func TestWindowsTaskRegistration(t *testing.T) {
	if os.Getenv("RDP_BROKER_TEST_SCHTASKS") != "1" {
		t.Skip("set RDP_BROKER_TEST_SCHTASKS=1 to exercise Task Scheduler")
	}
	dir := testutil.ExecutableDir(t)
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	task := "rdp-broker-xml-test-" + rand.Text()
	exe := filepath.Join(system, "schtasks.exe")
	run := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, exe, args...).CombinedOutput()
	}
	runner := &fakeRunner{handler: func(name string, args []string) autostart.CommandResult {
		if strings.EqualFold(name, filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")) {
			last := len(args) - 1
			const lookup = "GetTask('" + autostart.WindowsTaskName + "')"
			if strings.Count(args[last], lookup) != 1 || !strings.HasSuffix(args[last], "$task.Xml") {
				t.Fatal("expected a single task definition lookup")
			}
			args[last] = strings.Replace(args[last], lookup, "GetTask('"+task+"')", 1)
			output, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
			return autostart.CommandResult{Output: output, Err: err}
		}
		if name != "schtasks.exe" || len(args) < 3 || args[1] != "/TN" || args[2] != autostart.WindowsTaskName {
			t.Fatalf("unexpected task command %s %v", name, args)
		}
		args[2] = task
		if args[0] == "/Create" {
			args = args[:len(args)-1] // no /F
		} else if args[0] != "/Query" {
			t.Fatalf("unexpected task action %s", args[0])
		}
		output, err := run(args...)
		if err == nil && args[0] == "/Create" {
			t.Cleanup(func() {
				if b, err := run("/Delete", "/TN", task, "/F"); err != nil {
					t.Errorf("remove temporary task %s: %v %s", task, err, b)
				}
			})
		}
		if err != nil {
			return autostart.CommandResult{Output: output, ExitCode: 1, Err: fmt.Errorf("%w: %s", err, output)}
		}
		return autostart.CommandResult{Output: output}
	}}
	writeTestExecutable(t, filepath.Join(dir, "临时 文件", "rdp-broker-background.exe"))
	manager := autostart.New(autostart.Options{
		ExecPath:  writeTestExecutable(t, filepath.Join(dir, "临时 文件", "rdp-broker.exe")),
		ConfigDir: dir,
		Runner:    runner,
	})
	if _, err := manager.Enable(t.Context(), autostart.Config{SOCKSAddr: autostart.DefaultSOCKSAddr, CanonicalLink: testSampleLink, AllowSave: true}); err != nil {
		t.Fatal(err)
	}
	if status, err := manager.Status(t.Context()); err != nil || !status.Enabled {
		t.Fatalf("scheduled task is not enabled: %+v %v", status, err)
	}
	if task, err := manager.LoginTask(t.Context()); err != nil || task == nil {
		t.Fatalf("cannot recognize the scheduler's exported registration: %v", err)
	}
}
